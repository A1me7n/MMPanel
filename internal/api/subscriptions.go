package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/skip2/go-qrcode"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

const subBaseKey = "subscription_base_url"

func (a *API) hListSubs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	list, err := a.st.ListSubs()
	if err != nil {
		writeErr(w, 500, "读取订阅失败")
		return
	}
	// Older API clients expect the token. The UI lists metadata only and
	// requests one current link at a time when the user chooses to copy it.
	out := map[string]any{"ok": true, "data": list, "base_url": a.publishedURL("sub")}
	if r.URL.Query().Get("summary") == "1" {
		legacy := []int64{}
		for i := range list {
			if len(list[i].Token) < 48 {
				legacy = append(legacy, list[i].ID)
			}
			list[i].Token = ""
		}
		out["legacy_ids"] = legacy
	}
	writeJSON(w, out)
}

func (a *API) lookupSub(w http.ResponseWriter, r *http.Request) *store.Subscription {
	w.Header().Set("Cache-Control", "private, no-store")
	s, err := a.st.GetSub(idParam(r))
	if err != nil {
		writeErr(w, 500, "读取订阅失败")
		return nil
	}
	if s == nil {
		writeErr(w, 404, "订阅不存在")
	}
	return s
}

func (a *API) hCreateSub(w http.ResponseWriter, r *http.Request) {
	a.saveSubscription(w, r, &store.Subscription{InboundIDs: "[]"})
}

func (a *API) hUpdateSub(w http.ResponseWriter, r *http.Request) {
	if s := a.lookupSub(w, r); s != nil {
		a.saveSubscription(w, r, s)
	}
}

func (a *API) saveSubscription(w http.ResponseWriter, r *http.Request, s *store.Subscription) {
	w.Header().Set("Cache-Control", "private, no-store")
	var req struct {
		Name         *string `json:"name"`
		InboundIDs   []int64 `json:"inbound_ids"`
		ImportIDs    []int64 `json:"import_ids"`
		SourceIDs    []int64 `json:"source_ids"`
		ImportsOnly  *bool   `json:"imports_only"`
		TrafficLimit *int64  `json:"traffic_limit"`
		ExpireAt     *int64  `json:"expire_at"`
		DeployedOnly *bool   `json:"deployed_only"`
		TemplateID   *int64  `json:"template_id"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErr(w, 400, "订阅参数无效")
		return
	}
	if req.Name != nil {
		s.Name = strings.TrimSpace(*req.Name)
	}
	if s.Name == "" || strings.ContainsAny(s.Name, "\r\n") {
		writeErr(w, 400, "请填写单行订阅名称")
		return
	}
	if req.InboundIDs != nil {
		for _, id := range req.InboundIDs {
			if id <= 0 {
				writeErr(w, 400, "节点编号无效")
				return
			}
		}
		b, _ := json.Marshal(req.InboundIDs)
		s.InboundIDs = string(b)
	}
	for _, scope := range []struct {
		ids    []int64
		raw    *string
		limit  int
		source bool
		label  string
	}{
		{req.ImportIDs, &s.ImportIDs, 256, false, "外部节点"},
		{req.SourceIDs, &s.SourceIDs, 16, true, "订阅源"},
	} {
		if scope.ids == nil {
			continue
		}
		if len(scope.ids) > scope.limit {
			writeErr(w, 400, fmt.Sprintf("每条订阅最多选择 %d 个%s", scope.limit, scope.label))
			return
		}
		var old []int64
		_ = json.Unmarshal([]byte(*scope.raw), &old)
		allowed := map[int64]bool{}
		for _, id := range old {
			allowed[id] = true
		}
		seen := map[int64]bool{}
		for _, id := range scope.ids {
			if id <= 0 || seen[id] {
				writeErr(w, 400, scope.label+"编号无效或重复")
				return
			}
			if !allowed[id] {
				var present bool
				if scope.source {
					x, err := a.st.GetSource(id)
					present = err == nil && x != nil
				} else {
					x, err := a.st.GetImport(id)
					present = err == nil && x != nil
				}
				if !present {
					writeErr(w, 400, scope.label+"不存在，请刷新后重选")
					return
				}
			}
			seen[id] = true
		}
		b, _ := json.Marshal(scope.ids)
		*scope.raw = string(b)
	}
	if req.ImportsOnly != nil {
		s.ImportsOnly = *req.ImportsOnly
	}
	if s.ImportsOnly {
		var ids, sources []int64
		if (s.ImportIDs != "" && json.Unmarshal([]byte(s.ImportIDs), &ids) != nil) || (s.SourceIDs != "" && json.Unmarshal([]byte(s.SourceIDs), &sources) != nil) || len(ids)+len(sources) == 0 {
			writeErr(w, 400, "仅订阅外部节点时请至少选择一个外部节点或订阅源")
			return
		}
		s.InboundIDs = "[]"
	}
	if req.DeployedOnly != nil {
		s.DeployedOnly = *req.DeployedOnly
	}
	if req.TrafficLimit != nil {
		s.TrafficLimit = *req.TrafficLimit
	}
	if req.ExpireAt != nil {
		s.ExpireAt = *req.ExpireAt
	}
	if req.TemplateID != nil {
		s.TemplateID = *req.TemplateID
		if s.TemplateID != 0 {
			if t, err := a.st.GetTemplate(s.TemplateID); err != nil || t == nil {
				writeErr(w, 400, "所选模板不存在")
				return
			}
		}
	}
	if s.TrafficLimit < 0 || s.ExpireAt < 0 {
		writeErr(w, 400, "流量和到期时间不能小于零")
		return
	}
	var err error
	if s.ID == 0 {
		err = a.st.InsertSub(s)
	} else {
		err = a.st.UpdateSub(s)
	}
	if err != nil {
		writeErr(w, 500, "保存订阅失败")
		return
	}
	if r.URL.Query().Get("summary") == "1" {
		s.Token = ""
	}
	writeJSON(w, map[string]any{"ok": true, "data": s})
}

func (a *API) hDeleteSub(w http.ResponseWriter, r *http.Request) {
	if err := a.st.DeleteSub(idParam(r)); err != nil {
		if err == store.ErrDeviceConflict {
			writeErr(w, 409, "请先在设备与记录中撤销专属链接，再复核部署涉及的 VPS")
			return
		}
		writeErr(w, 500, "删除订阅失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hRotateSub(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	event := requestEvent(r, "subscription_rotated", fmt.Sprintf("订阅 %d", idParam(r)))
	s, err := a.st.RotateSubWithAudit(idParam(r), event)
	if err != nil {
		writeErr(w, 500, "轮换订阅链接失败")
		return
	}
	if s == nil {
		writeErr(w, 404, "订阅不存在")
		return
	}
	if r.URL.Query().Get("summary") == "1" {
		s.Token = ""
	}
	writeJSON(w, map[string]any{"ok": true, "data": s})
}

// This address is used only for rendering links. The panel never dials it.
func cleanSubBase(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	if len(raw) > 1024 || strings.ContainsAny(raw, "?#\\") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(u.Path, "\r\n\\") {
		return "", false
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", false
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return "", false
		}
	}
	return strings.TrimRight(u.String(), "/"), true
}

func (a *API) hGetSubBaseURL(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"ok": true, "base_url": a.publishedURL("sub")})
}

func (a *API) hSubBaseURL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BaseURL *string `json:"base_url"`
		Only    *bool   `json:"subscription_only"`
		Cert    string  `json:"subscription_tls_cert"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.BaseURL == nil {
		writeErr(w, 400, "缺少订阅基础地址")
		return
	}
	base, ok := cleanSubBase(*req.BaseURL)
	if !ok {
		writeErr(w, 400, "请填写 HTTP 或 HTTPS 地址，可带路径，不能包含账号、查询参数或片段")
		return
	}
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	if b := a.tunnel.Load().binding("status"); b != nil && tunnelHostname(base) == b.Host {
		writeErr(w, 409, "该域名已用于公开状态页")
		return
	}
	if a.tunnel.Load().binding("sub") != nil {
		writeErr(w, 409, "订阅域名由 Tunnel 管理，请先在 Tunnel 中解绑")
		return
	}
	if req.Only == nil && a.subscriptionHost.Load() != nil {
		writeErr(w, 409, "已启用订阅专用域名，请在域名管理中修改")
		return
	}
	only := req.Only != nil && *req.Only
	host, cert := "", ""
	if only {
		u, err := url.Parse(base)
		if err != nil || u.Scheme != "https" {
			writeErr(w, 400, "订阅专用域名需要独立的 HTTPS 地址")
			return
		}
		host, err = normalizeCertDomain(u.Hostname(), false, false)
		if b := a.tunnel.Load().binding("panel"); b != nil && host == b.Host {
			writeErr(w, 409, "该域名已用于 Tunnel 面板")
			return
		}
		panel, _ := url.Parse(a.st.GetSetting(panelBaseKey))
		if err != nil || (&subscriptionHost{name: host}).matches(r) || panel != nil && strings.EqualFold(strings.TrimSuffix(panel.Hostname(), "."), host) {
			writeErr(w, 400, "请选择与面板不同的订阅专用域名")
			return
		}
		cert = strings.TrimSpace(req.Cert)
		if cert != "" {
			if a.st.GetSetting("tls_cert_name") == "" {
				writeErr(w, 400, "独立订阅证书需要先启用主控 HTTPS。由反向代理管理证书时请留空")
				return
			}
			if err := a.validateServiceCert(cert, base); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
	}
	if err := a.st.SetSettings(map[string]string{subBaseKey: base, subHostKey: host, subCertKey: cert}); err != nil {
		writeErr(w, 500, "保存地址失败")
		return
	}
	a.loadSubscriptionHost()
	writeJSON(w, map[string]any{"ok": true, "base_url": base, "subscription_only": only, "subscription_tls_cert": cert})
}

func validSubFormat(f string) bool {
	switch f {
	case "clash", "mihomo", "clash-meta", "stash", "yaml", "singbox", "sing-box", "v2ray", "surge", "loon", "quantumultx", "qx":
		return true
	}
	return false
}

func (a *API) hSubShare(w http.ResponseWriter, r *http.Request) {
	s := a.lookupSub(w, r)
	if s == nil {
		return
	}
	base := a.publishedURL("sub")
	if base == "" {
		base = r.URL.Query().Get("origin")
	}
	if base == "" {
		base = a.masterURL(r)
	}
	base, ok := cleanSubBase(base)
	if !ok || base == "" {
		writeErr(w, 400, "请先设置正确的订阅基础地址")
		return
	}
	link := base + "/sub/" + url.PathEscape(s.Token)
	if r.URL.Query().Has("device") {
		device, err := strconv.ParseInt(r.URL.Query().Get("device"), 10, 64)
		if err != nil || device < 1 || vpsScheme(r) == "" {
			writeErr(w, 400, "请在 HTTPS 或本机核对设备编号")
			return
		}
		token, err := a.st.SubDeviceToken(s.ID, device)
		if err != nil || token == "" {
			writeErr(w, 404, "设备不存在或已撤销")
			return
		}
		link = base + "/sub/" + url.PathEscape(token)
	}
	if f := strings.ToLower(r.URL.Query().Get("format")); f != "" && f != "auto" {
		if !validSubFormat(f) {
			writeErr(w, 400, "订阅格式无效")
			return
		}
		link += "?format=" + f
	}
	if r.Method == http.MethodPost {
		writeJSON(w, map[string]any{"ok": true, "link": link})
		return
	}
	png, err := qrcode.Encode(link, qrcode.Medium, 384)
	if err != nil {
		writeErr(w, 400, "订阅地址过长，无法生成二维码")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

var singBoxClient = regexp.MustCompile(`\b(sfa|sfi|sfm)\b|sing[-_ ]?box`)

func sniffFormat(r *http.Request) string {
	if f := strings.ToLower(r.URL.Query().Get("format")); f != "" && f != "auto" {
		return f
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	switch {
	case strings.Contains(ua, "v2rayn"):
		// Some versions also advertise their bundled core.
		return "v2ray"
	case singBoxClient.MatchString(ua):
		return "singbox"
	case strings.Contains(ua, "clash"), strings.Contains(ua, "mihomo"), strings.Contains(ua, "stash"):
		return "clash"
	case strings.Contains(ua, "surge"):
		return "surge"
	case strings.Contains(ua, "loon"):
		return "loon"
	case strings.Contains(ua, "quantumult"):
		return "quantumultx"
	default:
		return "v2ray"
	}
}

func (a *API) renderSub(entries []sub.Entry, name, format string, templateID int64) ([]byte, string) {
	return a.renderWithStrategy(entries, name, format, templateID, "")
}

func (a *API) renderWithStrategy(entries []sub.Entry, name, format string, templateID int64, strategy string) ([]byte, string) {
	switch format {
	case "singbox", "sing-box":
		return sub.SingBoxStrategy(entries, name, strategy), "application/json; charset=utf-8"
	case "clash", "mihomo", "clash-meta", "stash", "yaml":
		if templateID == 0 {
			templateID, _ = strconv.ParseInt(a.st.GetSetting("clash_template_id"), 10, 64)
		}
		if templateID > 0 {
			if t, err := a.st.GetTemplate(templateID); err == nil && t != nil {
				return sub.ClashStrategy(entries, name, t.Content, strategy), "text/yaml; charset=utf-8"
			}
		}
		if strategy != "" {
			return sub.ClashStrategy(entries, name, "", strategy), "text/yaml; charset=utf-8"
		}
	}
	return sub.Render(entries, name, format)
}

func (a *API) writeSub(w http.ResponseWriter, format string, entries []sub.Entry, name string, used, limit, expire, templateID int64) {
	body, ct := a.renderSub(entries, name, format, templateID)
	writeSubscriptionHeaders(w, ct, used, limit, expire)
	_, _ = w.Write(body)
}

func writeSubscriptionHeaders(w http.ResponseWriter, ct string, used, limit, expire int64) {
	upd := ""
	if expire > 0 {
		upd = fmt.Sprintf("; expire=%d", expire)
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d%s", used, limit, upd))
	w.Header().Set("Content-Type", ct)
}

func (a *API) hSub(w http.ResponseWriter, r *http.Request) {
	s := readPublicSub(a, w, r, r.PathValue("token"), subTokenSyntax, a.lookupDelivery)
	if s == nil {
		return
	}
	if s.Paused {
		http.Error(w, "subscription paused", 403)
		return
	}
	if s.ExpireAt > 0 && time.Now().Unix() > s.ExpireAt {
		http.Error(w, "subscription expired", 403)
		return
	}
	format := sniffFormat(r)
	if !validSubFormat(format) {
		http.Error(w, "unsupported subscription format", 400)
		return
	}
	p, err := a.publishSub(s, format)
	if err != nil {
		http.Error(w, "subscription unavailable", 500)
		return
	}
	if s.TrafficLimit > 0 && p.Used >= s.TrafficLimit {
		http.Error(w, "quota exceeded", 403)
		return
	}
	if p.noCompatibleEntries(s, format) || s.Device != nil && len(p.Entries) == 0 {
		http.Error(w, "no compatible nodes for this format; try ?format=v2ray", http.StatusUnprocessableEntity)
		return
	}
	a.deliverSub(w, r, s, format, p)
}

// Do not replace a client's working list with a direct-only configuration
// when conversion could not represent any of its selected nodes.
func (p publication) noCompatibleEntries(s *store.Subscription, format string) bool {
	hasExternal := s.ImportsOnly || (s.SourceIDs != "" && s.SourceIDs != "[]") || (s.ImportIDs != "" && s.ImportIDs != "[]")
	return len(p.Entries) == 0 && (p.unsupported > 0 || format != "v2ray" && hasExternal)
}

func (a *API) hPreviewSub(w http.ResponseWriter, r *http.Request) {
	s := a.lookupSub(w, r)
	if s == nil {
		return
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" || format == "auto" {
		format = "clash"
	}
	if !validSubFormat(format) {
		writeErr(w, 400, "订阅格式无效")
		return
	}
	all, err := a.collectSubscription(s)
	if err != nil {
		writeErr(w, 500, "读取节点失败")
		return
	}
	p := all.forFormat(format)
	resp := map[string]any{"ok": true, "format": format, "nodes": p.Nodes, "used": p.Used}
	if r.URL.Query().Get("nodes_only") == "1" {
		resp["formats"] = all.counts(format, p)
	} else if !p.noCompatibleEntries(s, format) {
		content, _ := a.renderWithStrategy(p.Entries, s.Name, format, s.TemplateID, s.Strategy)
		resp["content"] = string(content)
	}
	writeJSON(w, resp)
}
