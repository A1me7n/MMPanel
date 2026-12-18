package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type cfDNSRequest struct {
	ZoneID   string `json:"zone_id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	Proxied  bool   `json:"proxied"`
	Revision string `json:"revision"`
	Confirm  bool   `json:"confirm"`
}

type cfRecord struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	Proxied  bool   `json:"proxied"`
	TTL      int    `json:"ttl"`
	Modified string `json:"modified_on,omitempty"`
}

type cfDNSPlan struct {
	OK       bool       `json:"ok"`
	Zone     cfZone     `json:"zone"`
	Name     string     `json:"name"`
	Records  []cfRecord `json:"records"`
	Desired  *cfRecord  `json:"desired,omitempty"`
	Action   string     `json:"action"`
	Reason   string     `json:"reason"`
	Revision string     `json:"revision"`
	target   string
}

func (p *cfDNSPlan) block(reason string) {
	p.Action = "blocked"
	p.Reason = reason
}

func (p *cfDNSPlan) planChange() {
	d := p.Desired
	if d == nil {
		p.Action = "inspect"
		return
	}
	if p.Zone.Status != "active" {
		p.block("请先在 Cloudflare 激活区域")
		return
	}
	if d.Proxied && p.Zone.Paused {
		p.block("该区域已暂停代理，请先在 Cloudflare 检查")
		return
	}
	var existing *cfRecord
	for i := range p.Records {
		rec := &p.Records[i]
		switch {
		case rec.Type == "CNAME":
			p.block("存在同名 CNAME，无法直接写入地址记录")
			return
		case rec.Type != d.Type:
			// Cloudflare proxies all A/AAAA records at a name when one is
			// proxied. Never change the effective routing of a sibling.
			if rec.Proxied != d.Proxied {
				p.block("同名 A 与 AAAA 的代理设置会相互影响，请先在 Cloudflare 核对")
				return
			}
		case existing != nil:
			p.block("存在多条同名同类型记录，请在 Cloudflare 中逐条核对")
			return
		default:
			existing = rec
		}
	}
	if existing == nil {
		p.Action = "create"
		return
	}
	p.target = existing.ID
	if !d.Proxied && !existing.Proxied {
		d.TTL = existing.TTL
	}
	if d.Content == existing.Content && d.Proxied == existing.Proxied {
		p.Action = "unchanged"
		p.Reason = "记录已经一致，无需写入"
		return
	}
	p.Action = "update"
}

// The preview is bound to this running process, the credential and the
// complete observed record set, not a browser-provided Cloudflare record ID.
var cfPreviewKey = []byte(rand.Text())

const cfPreviewTTL = 5 * time.Minute

func (p cfDNSPlan) signature(token string, at int64) string {
	p.Revision = ""
	mac := hmac.New(sha256.New, cfPreviewKey)
	_ = json.NewEncoder(mac).Encode([]any{token, at, p})
	return strconv.FormatInt(at, 10) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (p *cfDNSPlan) matches(token, revision string) bool {
	raw, _, ok := strings.Cut(revision, ".")
	at, err := strconv.ParseInt(raw, 10, 64)
	age := time.Since(time.Unix(at, 0))
	return ok && err == nil && age >= 0 && age < cfPreviewTTL && hmac.Equal([]byte(revision), []byte(p.signature(token, at)))
}

func (a *API) hCFPreview(w http.ResponseWriter, r *http.Request) {
	a.handleCFDNS(w, r, false)
}

func (a *API) hCFApply(w http.ResponseWriter, r *http.Request) {
	a.handleCFDNS(w, r, true)
}

func (a *API) handleCFDNS(w http.ResponseWriter, r *http.Request, apply bool) {
	var req cfDNSRequest
	if !cfDecode(w, r, &req) {
		return
	}
	if !cfID.MatchString(req.ZoneID) {
		writeErr(w, 400, "请选择 Cloudflare 区域")
		return
	}
	name, err := normalizeCertDomain(req.Name, false, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := cfDNSPlan{OK: true, Name: name, Records: []cfRecord{}}
	if content := strings.TrimSpace(req.Content); content != "" {
		addr, err := netip.ParseAddr(content)
		typ := strings.ToUpper(strings.TrimSpace(req.Type))
		if err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() ||
			!(typ == "A" && addr.Is4() || typ == "AAAA" && addr.Is6()) {
			writeErr(w, 400, "请为 A 填写 IPv4 地址，为 AAAA 填写 IPv6 地址，不含端口或协议")
			return
		}
		p.Desired = &cfRecord{Name: name, Type: typ, Content: addr.String(), Proxied: req.Proxied, TTL: 1}
	}
	if apply {
		if !req.Confirm || p.Desired == nil || req.Revision == "" {
			writeErr(w, 400, "请先预览并明确确认 DNS 变更")
			return
		}
		cfWriteMu.Lock()
		defer cfWriteMu.Unlock()
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	zone, ok := cfFindZone(w, ctx, token, req.ZoneID, name)
	if !ok {
		return
	}
	p.Zone = zone
	path := "/zones/" + zone.ID + "/dns_records"
	records, err := cfList[cfRecord](ctx, token, path, url.Values{"name": {name}})
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	for _, record := range records {
		if record.Type != "A" && record.Type != "AAAA" && record.Type != "CNAME" {
			continue
		}
		if !strings.EqualFold(strings.TrimSuffix(record.Name, "."), name) || !cfID.MatchString(record.ID) || record.Content == "" || record.TTL < 1 {
			writeErr(w, 502, cfBadResponse.Error())
			return
		}
		if record.Type != "CNAME" {
			ip, err := netip.ParseAddr(record.Content)
			if err != nil || ip.Zone() != "" || (record.Type == "A") != ip.Is4() {
				writeErr(w, 502, cfBadResponse.Error())
				return
			}
			record.Content = ip.String()
		}
		p.Records = append(p.Records, record)
	}
	sort.Slice(p.Records, func(i, j int) bool { return p.Records[i].ID < p.Records[j].ID })
	p.planChange()
	mutable := p.Action == "create" || p.Action == "update"
	if !apply {
		if mutable {
			p.Revision = p.signature(token, time.Now().Unix())
		}
		writeJSON(w, p)
		return
	}
	if !mutable || !p.matches(token, req.Revision) {
		writeErr(w, http.StatusConflict, "DNS 记录、令牌或目标已变化，或预览已过期，请重新预览后确认")
		return
	}
	var result cfRecord
	if p.Action == "create" {
		_, err = cfCall(ctx, token, "POST", path, p.Desired, &result)
	} else {
		// PATCH only the reviewed values. Keep metadata and any custom TTL on
		// existing DNS-only records. Proxied records always require automatic TTL.
		patch := map[string]any{"content": p.Desired.Content, "proxied": p.Desired.Proxied}
		if p.Desired.Proxied {
			patch["ttl"] = 1
		}
		_, err = cfCall(ctx, token, "PATCH", path+"/"+p.target, patch, &result)
	}
	if err != nil {
		writeErr(w, 502, err.Error()+"。请重新读取记录后再试")
		return
	}
	ip, err := netip.ParseAddr(result.Content)
	if err != nil || ip.String() != p.Desired.Content || !strings.EqualFold(result.Name, name) || result.Type != p.Desired.Type ||
		result.Proxied != p.Desired.Proxied || !cfID.MatchString(result.ID) || p.target != "" && result.ID != p.target {
		writeErr(w, 502, "Cloudflare 写入回执与预览不一致，请重新读取记录核对")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "action": p.Action, "record": result})
}
