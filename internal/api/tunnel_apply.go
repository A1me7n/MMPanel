package api

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"
)

func sameTunnelRecord(a, b *cfRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Type != b.Type || !strings.EqualFold(strings.TrimSuffix(a.Name, "."), b.Name) || a.Proxied != b.Proxied || a.TTL != b.TTL {
		return false
	}
	if a.Type == "CNAME" {
		return strings.EqualFold(strings.TrimSuffix(a.Content, "."), b.Content)
	}
	return a.Content == b.Content
}

// Cloudflare no longer accepts a record type change in-place. Use one
// batch transaction and retain the newly issued ID for any future rollback.
func (q tunnelPlan) writeDNS(ctx context.Context, token string, from, to *cfRecord) (string, error) {
	if from != nil && !cfID.MatchString(from.ID) {
		return "", cfBadResponse
	}
	path := q.recordsPath()
	var result cfRecord
	if to == nil {
		if from == nil {
			return "", cfBadResponse
		}
		_, err := cfCall(ctx, token, http.MethodDelete, path+"/"+from.ID, nil, &result)
		if err != nil {
			return "", err
		}
		if result.ID != from.ID {
			return "", cfBadResponse
		}
		return result.ID, nil
	}
	record := struct {
		cfRecord
		tunnelMetadata
	}{cfRecord{Name: q.Host, Type: to.Type, Content: to.Content, Proxied: to.Proxied, TTL: to.TTL}, q.metadata}
	if from != nil {
		body := map[string]any{"deletes": []map[string]string{{"id": from.ID}}, "posts": []any{record}}
		var batch struct{ Deletes, Posts []cfRecord }
		if _, err := cfCall(ctx, token, http.MethodPost, path+"/batch", body, &batch); err != nil {
			return "", err
		}
		if len(batch.Deletes) != 1 || batch.Deletes[0].ID != from.ID || len(batch.Posts) != 1 {
			return "", cfBadResponse
		}
		result = batch.Posts[0]
	} else if _, err := cfCall(ctx, token, http.MethodPost, path, record, &result); err != nil {
		return "", err
	}
	if !cfID.MatchString(result.ID) || !sameTunnelRecord(&result, to) {
		return "", errors.New("Cloudflare DNS 回执与预览不一致")
	}
	return result.ID, nil
}

func (p tunnelPlan) dnsUnchanged(record *tunnelRecord) bool {
	if record == nil || p.Current == nil {
		return record == nil && p.Current == nil
	}
	return record.cfRecord == *p.Current && reflect.DeepEqual(record.tunnelMetadata, p.metadata)
}

func ensureTunnelConfig(ctx context.Context, token string, s *tunnelSettings) error {
	cfg, _, err := readTunnelConfig(ctx, token, s.Ref)
	if err != nil {
		return err
	}
	if !s.matchesConfig(cfg) {
		return errors.New("Tunnel 配置与主控不一致，请先核对 Cloudflare 的路由和回源设置")
	}
	return nil
}

func (a *API) applyTunnel(s *tunnelSettings, p tunnelPlan, token string) error {
	// Changing DNS can disconnect the client in the middle of the operation.
	// Complete the confirmed change (or the compensating steps) independently.
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	next := p.next(s)
	if err := putTunnelConfig(ctx, token, s.Ref, next.ingress()); err != nil {
		return a.tunnelFailure(s, next, p, token, "", false, err)
	}
	if err := ensureTunnelConfig(ctx, token, next); err != nil {
		return a.tunnelFailure(s, next, p, token, "", false, err)
	}
	// Recheck DNS after the separate configuration write.
	current, err := p.lookup(ctx, token)
	if err != nil || !p.dnsUnchanged(current) {
		return a.tunnelFailure(s, next, p, token, "", false, errors.New("DNS 已改变或读取失败，已停止写入"))
	}
	change := p.DNS != "keep" && p.DNS != "reuse"
	var id string
	if change {
		id, err = p.writeDNS(ctx, token, p.Current, p.Desired)
		if err != nil {
			return a.tunnelFailure(s, next, p, token, "", true, err)
		}
	} else {
		id = current.ID
	}
	if b := next.binding(p.Kind); b != nil {
		b.RecordID = id
	}
	if err = a.saveTunnel(next); err != nil {
		return a.tunnelFailure(s, next, p, token, id, change, errors.New("主控未能保存绑定状态"))
	}
	return nil
}

// Do not overwrite an administrator's concurrent changes. A lost create
// receipt does not prove we own a newly observed CNAME.
func (a *API) tunnelFailure(before, after *tunnelSettings, p tunnelPlan, token, id string, touched bool, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	dnsOK := !touched
	if touched {
		observed, err := p.lookup(ctx, token)
		var current *cfRecord
		if observed != nil {
			current = &observed.cfRecord
		}
		if err == nil {
			switch {
			case sameTunnelRecord(current, p.Current) && (current == nil || current.ID == p.Current.ID):
				dnsOK = true
			case id != "" && sameTunnelRecord(current, p.Desired) && (current == nil || current.ID == id && reflect.DeepEqual(observed.tunnelMetadata, p.metadata)):
				restored, err := p.writeDNS(ctx, token, current, p.Current)
				dnsOK = err == nil
				if dnsOK && before.binding(p.Kind) != nil {
					// A recreated record has a new ID. Never keep a reference to the old one.
					copyState := *before
					copyState.Bindings = append([]tunnelBinding(nil), before.Bindings...)
					copyState.binding(p.Kind).RecordID = restored
					dnsOK = a.saveTunnel(&copyState) == nil
				}
			}
		}
	}
	raw, _, err := readTunnelConfig(ctx, token, before.Ref)
	routeOK := err == nil && before.matchesConfig(raw)
	if err == nil && !routeOK && after.matchesConfig(raw) {
		routeOK = putTunnelConfig(ctx, token, before.Ref, before.ingress()) == nil && ensureTunnelConfig(ctx, token, before) == nil
	}
	if dnsOK && routeOK {
		return errors.New(cause.Error() + "。已核对或恢复原路由，本地绑定未更改，请重新预览")
	}
	return errors.New(cause.Error() + "。无法确认全部变更已回退，请通过备用入口核对 Cloudflare 中的 DNS 与 Tunnel 路由，勿直接重试")
}
