package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

const panelBaseKey = "panel_base_url"
const subCertKey = "subscription_tls_cert"
const subHostKey = "subscription_only_host"

type subscriptionHost struct{ name, cert string }

func (a *API) loadSubscriptionHost() {
	name := a.st.GetSetting(subHostKey)
	if name == "" {
		a.subscriptionHost.Store(nil)
		return
	}
	a.subscriptionHost.Store(&subscriptionHost{name: name, cert: a.st.GetSetting(subCertKey)})
}

func requestHostname(r *http.Request) string {
	return strings.ToLower(strings.TrimSuffix((&url.URL{Host: r.Host}).Hostname(), "."))
}

func (h *subscriptionHost) matches(r *http.Request) bool {
	return requestHostname(r) == h.name || r.TLS != nil && strings.EqualFold(strings.TrimSuffix(r.TLS.ServerName, "."), h.name)
}

// TLS selects a certificate before HTTP headers are available.
func (a *API) CertificateName(serverName, fallback string) string {
	if h := a.subscriptionHost.Load(); h != nil && h.cert != "" && strings.EqualFold(strings.TrimSuffix(serverName, "."), h.name) {
		return h.cert
	}
	if current := a.st.GetSetting("tls_cert_name"); current != "" {
		return current
	}
	return fallback
}

// The origin also appears in a quoted shell installation command. Only
// accept a validated authority and no path, userinfo, fragment or query.
func panelOrigin(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	s, ok := cleanSubBase(raw)
	u, err := url.Parse(s)
	if !ok || err != nil || u.Scheme != "https" || !installHost.MatchString(u.Host) || u.Path != "" {
		return "", errors.New("请填写完整的 HTTPS 面板地址，仅包含域名和可选端口")
	}
	if _, err = normalizeCertDomain(u.Hostname(), false, true); err != nil {
		return "", err
	}
	return strings.ToLower(s), nil
}

func (a *API) validatePanelCert(name, origin string) error {
	// Enforce these restrictions on save as well as on a web restart. A later
	// controller update or machine reboot also loads the saved configuration.
	if l := a.listener.Load(); l != nil && l.HTTPSAddress == "" {
		if t := a.tunnel.Load(); name != "" && t != nil && len(t.Bindings) > 0 {
			return errors.New("已绑定的 Cloudflare Tunnel 需要本机 HTTP 入口。请保留 HTTP，或先解除绑定")
		}
		if name == "" && l.TLS && !localAddress(l.Address) {
			return errors.New("不能将非回环监听切换为明文 HTTP，请先改用本机回环地址")
		}
	}
	if h := a.subscriptionHost.Load(); h != nil {
		if parsed, err := url.Parse(origin); err == nil && strings.EqualFold(strings.TrimSuffix(parsed.Hostname(), "."), h.name) {
			return errors.New("此域名已专用于订阅，请先取消订阅专用模式")
		}
		if name == "" && h.cert != "" {
			return errors.New("请先取消独立订阅证书，再关闭主控 HTTPS")
		}
	}
	return a.validateServiceCert(name, origin)
}

func (a *API) validateServiceCert(name, origin string) error {
	if name == "" {
		return nil
	}
	c, err := a.st.GetCertByName(name)
	if err != nil || c == nil {
		return errors.New("服务证书不存在，请刷新证书库")
	}
	leaf, err := checkCertificate(c)
	if err != nil {
		return err
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !certCovers(leaf, u.Hostname()) {
			return errors.New("所选证书未覆盖该域名")
		}
	}
	return nil
}

func (a *API) hDomainSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"ok": true, "listener": a.listener.Load(), "panel_url": a.publishedURL("panel"), "base_url": a.publishedURL("sub"), "subscription_only": a.subscriptionHost.Load() != nil || a.tunnel.Load().binding("sub") != nil, "subscription_tls_cert": a.st.GetSetting(subCertKey)})
}

func (a *API) hPanelDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL *string `json:"panel_url"`
		TLS *string `json:"tls_cert_name"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.URL == nil {
		writeErr(w, 400, "缺少面板地址")
		return
	}
	origin, err := panelOrigin(*body.URL)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	if a.tunnel.Load().binding("panel") != nil {
		writeErr(w, 409, "面板域名由 Tunnel 管理，请先在 Tunnel 中解绑")
		return
	}
	if b := a.tunnel.Load().binding("status"); b != nil && tunnelHostname(origin) == b.Host {
		writeErr(w, 409, "该域名已用于公开状态页")
		return
	}
	if b := a.tunnel.Load().binding("sub"); b != nil && tunnelHostname(origin) == b.Host {
		writeErr(w, 409, "该域名已用于 Tunnel 订阅")
		return
	}
	updates := map[string]string{panelBaseKey: origin}
	name := a.st.GetSetting("tls_cert_name")
	if body.TLS != nil {
		name = strings.TrimSpace(*body.TLS)
		updates["tls_cert_name"] = name
	}
	if err := a.validatePanelCert(name, origin); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := a.st.SetSettings(updates); err != nil {
		writeErr(w, 500, "保存面板地址失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "listener": a.listener.Load(), "panel_url": origin, "tls_cert_name": name})
}

func (a *API) hNodeDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain *string `json:"domain"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.Domain == nil {
		writeErr(w, 400, "缺少节点域名")
		return
	}
	domain := strings.TrimSpace(*body.Domain)
	if domain != "" {
		name, err := normalizeCertDomain(domain, false, false)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		domain = name
	}
	if err := a.st.SetNodeDomain(idParam(r), domain); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "服务器不存在")
			return
		}
		writeErr(w, 500, "保存节点域名失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "node_domain": domain})
}

func nodeSpec(in store.Inbound, addr string) xray.InboundSpec {
	spec := buildSpec(in)
	if spec.Security == "tls" && spec.SNI == "" && spec.ServerName == "" {
		spec.SNI = strings.Trim(addr, "[]")
	}
	// Pinning a resolved IP for a probe or using a CDN must not replace
	// the WebSocket Host. An explicit empty Host is rejected by some clients.
	if spec.Security == "tls" && spec.Transport == "ws" && spec.Host == "" {
		spec.Host = spec.SNI
		if spec.Host == "" {
			spec.Host = spec.ServerName
		}
	}
	return spec
}
