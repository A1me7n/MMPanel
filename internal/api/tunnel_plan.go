package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type tunnelChange struct {
	Kind   string `json:"kind"`
	ZoneID string `json:"zone_id"`
	Host   string `json:"host"`
	Action string `json:"action"`
}

type tunnelMetadata struct {
	Comment string   `json:"comment,omitempty"`
	Tags    []string `json:"tags,omitempty"`
}

type tunnelRecord struct {
	cfRecord
	tunnelMetadata
	Locked   bool           `json:"locked"`
	Settings map[string]any `json:"settings"`
	Meta     struct {
		Managed         bool `json:"managed_by_apps"`
		Auto            bool `json:"auto_added"`
		ManagedByTunnel bool `json:"managed_by_tunnel"`
	} `json:"meta"`
}

type tunnelPlan struct {
	metadata tunnelMetadata
	tunnelChange
	OK       bool      `json:"ok"`
	Origin   string    `json:"origin"`
	DNS      string    `json:"dns_action"`
	Target   string    `json:"target"`
	Current  *cfRecord `json:"current,omitempty"`
	Desired  *cfRecord `json:"desired,omitempty"`
	Before   string    `json:"before_url"`
	After    string    `json:"after_url"`
	Revision string    `json:"revision,omitempty"`
	Warning  string    `json:"warning,omitempty"`
}

func (p tunnelPlan) signature(token string, s *tunnelSettings, version, at int64) string {
	mac := hmac.New(sha256.New, cfPreviewKey)
	p.Revision = ""
	_ = json.NewEncoder(mac).Encode([]any{"tunnel", token, s, version, p, p.metadata, at})
	return strconv.FormatInt(at, 10) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (p tunnelPlan) matches(token string, s *tunnelSettings, version int64, revision string) bool {
	raw, _, ok := strings.Cut(revision, ".")
	at, err := strconv.ParseInt(raw, 10, 64)
	age := time.Since(time.Unix(at, 0))
	return ok && err == nil && age >= 0 && age < cfPreviewTTL && hmac.Equal([]byte(revision), []byte(p.signature(token, s, version, at)))
}

func (q tunnelChange) recordsPath() string { return "/zones/" + q.ZoneID + "/dns_records" }

func (q tunnelChange) lookup(ctx context.Context, token string) (*tunnelRecord, error) {
	rows, err := cfList[tunnelRecord](ctx, token, q.recordsPath(), url.Values{"name": {q.Host}})
	if err != nil {
		return nil, err
	}
	var current *tunnelRecord
	for i := range rows {
		row := &rows[i]
		row.Name = strings.ToLower(strings.TrimSuffix(row.Name, "."))
		if row.Name != q.Host || !cfID.MatchString(row.ID) {
			return nil, cfBadResponse
		}
		switch row.Type {
		case "CNAME":
			row.Content = strings.ToLower(strings.TrimSuffix(row.Content, "."))
			if row.Content == "" {
				return nil, cfBadResponse
			}
		case "A", "AAAA":
			ip, e := netip.ParseAddr(row.Content)
			if e != nil || ip.Zone() != "" || ip.Is4In6() || (row.Type == "A") != ip.Is4() {
				return nil, cfBadResponse
			}
			row.Content = ip.String()
		case "NS", "MX":
			return nil, errors.New("该主机名已有委派或邮件记录，请选择独立子域名")
		default:
			continue
		}
		if row.Locked || row.Meta.Managed || row.Meta.Auto || row.Meta.ManagedByTunnel {
			return nil, errors.New("这条记录由其他服务管理，请选择空闲的子域名")
		}
		for _, value := range row.Settings {
			if value != nil && value != false && value != "" {
				return nil, errors.New("该记录使用了特殊 DNS 设置，请选择空闲的子域名")
			}
		}
		if row.TTL < 1 {
			return nil, cfBadResponse
		}
		if current != nil {
			return nil, errors.New("同名地址记录不止一条，无法安全替换。请换用空闲子域名")
		}
		current = row
	}
	return current, nil
}

func (p *tunnelPlan) planDNS(b *tunnelBinding) error {
	r := p.Current
	target := &cfRecord{Type: "CNAME", Name: p.Host, Content: p.Target, TTL: 1, Proxied: true}
	if p.Action == "bind" {
		p.Desired = target
		switch {
		case r == nil:
			p.DNS = "create"
		case r.Type == "A" || r.Type == "AAAA":
			p.DNS = "replace"
			p.Warning = "将替换现有地址记录，可能中断原服务。建议先试用空闲域名，保留 SSH 管理入口并检查旧的回源端口规则。"
		case r.Content == p.Target && r.Proxied:
			p.DNS = "reuse"
		default:
			return errors.New("该域名已指向其他 CNAME 或未启用代理，请核对 Cloudflare 记录")
		}
		return nil
	}
	if r == nil || r.ID != b.RecordID || r.Type != "CNAME" || r.Content != p.Target || !r.Proxied {
		return errors.New("当前 DNS 与绑定时的记录不符，已停止自动回退，请先核对 Cloudflare 记录")
	}
	switch {
	case b.Previous == nil:
		p.DNS = "delete"
	case b.Previous.Type == "CNAME":
		p.DNS = "keep"
		p.Desired = r
	default:
		p.DNS = "restore"
		p.Desired = b.Previous
	}
	p.Warning = "解绑后此 Tunnel 路由将失效，请先确认备用入口。已有设备和 Agent 不会自动改用其他域名。"
	return nil
}

func (a *API) localPlan(q tunnelChange, s *tunnelSettings, r *http.Request) (tunnelPlan, error) {
	p := tunnelPlan{tunnelChange: q, OK: true, Target: strings.ToLower(s.Ref.ID) + ".cfargotunnel.com", Before: a.publishedURL(q.Kind)}
	b := s.binding(q.Kind)
	if q.Action == "unbind" {
		if b == nil || b.Host != q.Host || b.ZoneID != q.ZoneID {
			return p, errors.New("未找到一致的绑定，请刷新 Tunnel 状态")
		}
		if q.Kind == "panel" && isTunnelRequest(r) {
			if l := a.listener.Load(); l != nil && l.Loopback && !l.HTTPSActive {
				return p, errors.New("当前正在使用此 Tunnel。请先从 SSH 转发或其他已验证的面板入口登录，再解绑")
			}
		}
		p.Origin = b.Origin
		if q.Kind == "status" {
			return p, nil
		}
		key := panelBaseKey
		if q.Kind == "sub" {
			key = subBaseKey
		}
		p.After = a.st.GetSetting(key)
		return p, nil
	}
	if b != nil {
		return p, errors.New("已有同用途的 Tunnel 绑定，请先解绑")
	}
	origin, err := a.tunnelOrigin()
	if err != nil {
		return p, err
	}
	if l := a.listener.Load(); l.HTTPSAddress == "" {
		if cert, err := a.st.ReadSetting("tls_cert_name"); err != nil || cert != "" {
			return p, errors.New("请先确认主控服务证书已留空，避免面板重启后 Tunnel 无法使用本机 HTTP 入口")
		}
	}
	for _, existing := range s.Bindings {
		if existing.Host == q.Host {
			return p, errors.New("面板、订阅与状态页须使用不同的域名")
		}
		if existing.Origin != origin {
			return p, errors.New("主控监听地址已改变，请先核对已有绑定")
		}
	}
	if q.Kind == "status" && (q.Host == requestHostname(r) || q.Host == tunnelHostname(a.st.GetSetting(panelBaseKey))) {
		return p, errors.New("不能将面板或当前管理入口设为状态页域名")
	}
	if q.Kind == "sub" {
		if q.Host == requestHostname(r) || q.Host == tunnelHostname(a.st.GetSetting(panelBaseKey)) {
			return p, errors.New("不能将面板或当前管理入口设为订阅专用域名")
		}
	} else if q.Host == a.st.GetSetting(subHostKey) || q.Host == tunnelHostname(a.st.GetSetting(subBaseKey)) {
		return p, errors.New("此域名已用于订阅，请选择独立面板域名")
	}
	p.Origin = origin
	p.After = "https://" + q.Host
	return p, nil
}

func (p tunnelPlan) next(s *tunnelSettings) *tunnelSettings {
	next := &tunnelSettings{Ref: s.Ref}
	for _, b := range s.Bindings {
		if b.Kind != p.Kind {
			next.Bindings = append(next.Bindings, b)
		}
	}
	if p.Action == "bind" {
		next.Bindings = append(next.Bindings, tunnelBinding{Kind: p.Kind, Host: p.Host, ZoneID: p.ZoneID, Origin: p.Origin, Previous: p.Current})
	}
	return next
}

func (a *API) hTunnelPlan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		tunnelChange
		Revision string `json:"revision"`
		Confirm  bool   `json:"confirm"`
		Replace  bool   `json:"replace"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	host, err := normalizeCertDomain(req.Host, false, false)
	if err != nil || strings.HasSuffix(host, tunnelSuffix) || !cfID.MatchString(req.ZoneID) ||
		req.Kind != "panel" && req.Kind != "sub" && req.Kind != "status" || req.Action != "bind" && req.Action != "unbind" {
		writeErr(w, 400, "请核对完整域名、区域、绑定用途和操作类型")
		return
	}
	req.Host = host
	apply := r.URL.Path == "/api/cf/tunnel/apply"
	if apply {
		if !req.Confirm || req.Revision == "" {
			writeErr(w, 400, "请先预览并确认本次 Tunnel 和 DNS 变更")
			return
		}
		cfWriteMu.Lock()
		defer cfWriteMu.Unlock()
		a.bindingsMu.Lock()
		defer a.bindingsMu.Unlock()
	}
	s := a.tunnel.Load()
	if s == nil {
		writeErr(w, 409, "请先创建专用 Tunnel")
		return
	}
	p, err := a.localPlan(req.tunnelChange, s, r)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	zone, ok := cfFindZone(w, ctx, token, req.ZoneID, host)
	if !ok {
		return
	}
	if req.Action == "bind" && (zone.Status != "active" || zone.Paused) {
		writeErr(w, 409, "请先激活该区域并恢复 Cloudflare 代理")
		return
	}
	account, err := tunnelAccount(ctx, token, req.ZoneID)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if account != s.Ref.AccountID {
		writeErr(w, 409, "该区域与专用 Tunnel 不在同一 Cloudflare 账户")
		return
	}
	status, err := tunnelState(ctx, token, s.Ref)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if req.Action == "bind" && status != "healthy" {
		writeErr(w, 409, "连接器尚未健康上线，请在主控机安装或检查 cloudflared 后刷新")
		return
	}
	cfg, version, err := readTunnelConfig(ctx, token, s.Ref)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	if !s.matchesConfig(cfg) {
		writeErr(w, 409, "Tunnel 路由与主控记录不一致，已停止写入。请先在 Cloudflare 核对其他服务和规则")
		return
	}
	observed, err := req.lookup(ctx, token)
	if observed != nil {
		p.Current = &observed.cfRecord
		p.metadata = observed.tunnelMetadata
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err = p.planDNS(s.binding(req.Kind)); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if req.Action == "bind" && strings.Contains(strings.TrimSuffix(host, "."+zone.Name), ".") && host != zone.Name {
		p.Warning += "多级子域名请先确认边缘证书覆盖该域名。"
	}
	if !apply {
		p.Revision = p.signature(token, s, version, time.Now().Unix())
		writeJSON(w, p)
		return
	}
	if !p.matches(token, s, version, req.Revision) || p.DNS == "replace" && !req.Replace {
		writeErr(w, 409, "预览已过期、配置已发生变化或未确认替换原解析，请重新预览")
		return
	}
	if err = a.applyTunnel(s, p, token); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	message := "已绑定域名，请验证公网访问和原入口"
	if p.Action == "unbind" {
		message = "已解绑并恢复原地址，专用 Tunnel 和连接器仍保留"
	}
	writeJSON(w, map[string]any{"ok": true, "message": message})
}
