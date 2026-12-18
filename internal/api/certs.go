package api

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/namesilo"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"
	"github.com/go-acme/lego/v4/registration"

	"mmpanel/internal/store"
)

var acmeMu sync.Mutex

func (a *API) hListCerts(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListCerts()
	if err != nil {
		writeErr(w, 500, "读取证书列表失败")
		return
	}
	if list == nil {
		list = []store.Cert{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list, "tls_cert_name": a.st.GetSetting("tls_cert_name"), "subscription_tls_cert": a.st.GetSetting(subCertKey)})
}

func normalizeCertDomain(raw string, allowWildcard, allowIP bool) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	bad := errors.New("请输入有效的完整域名，国际化域名请使用 Punycode，不含协议、端口和路径")
	base := strings.TrimPrefix(domain, "*.")
	if base != domain && !allowWildcard {
		return "", errors.New("此验证方式不支持通配符，请改用 DNS-01")
	}
	if ip := net.ParseIP(base); ip != nil {
		if !allowIP || base != domain {
			return "", errors.New("IP 地址请使用节点 HTTP-01 验证")
		}
		return ip.String(), nil
	}
	if len(domain) > 253 || !strings.Contains(base, ".") || strings.Trim(base, "0123456789.") == "" {
		return "", bad
	}
	for _, part := range strings.Split(base, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", bad
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", bad
			}
		}
	}
	return domain, nil
}

func certAlias(name, domain string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.NewReplacer("*.", "wildcard-", ":", "-").Replace(domain)
	}
	if name == "" || len(name) > 240 || strings.HasPrefix(name, ".") {
		return "", errors.New("请填写简短的证书名称，名称不能以点开头")
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-_.", r) {
			return "", errors.New("证书名称仅支持文字、数字、点、下划线和短横线")
		}
	}
	return name, nil
}

func certCovers(leaf *x509.Certificate, domain string) bool {
	if strings.HasPrefix(domain, "*.") {
		for _, san := range leaf.DNSNames {
			if strings.EqualFold(san, domain) {
				return true
			}
		}
		return false
	}
	return leaf.VerifyHostname(domain) == nil
}

// All sources, including an agent's HTTP-01 response, use this validation.
// Parse every PEM block before distributing the chain as a world-readable file.
func checkCertificate(c *store.Cert) (*x509.Certificate, error) {
	c.CertPEM = strings.TrimSpace(c.CertPEM)
	c.KeyPEM = strings.TrimSpace(c.KeyPEM)
	rest := []byte(c.CertPEM)
	var leaf, child *x509.Certificate
	now := time.Now()
	for len(rest) > 0 {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 ||
			!bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("证书链仅可包含 PEM 证书，请勿混入私钥或其他内容")
		}
		item, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("无法解析证书链，请检查 PEM 格式")
		}
		if leaf == nil {
			leaf = item
		} else if !bytes.Equal(child.RawIssuer, item.RawSubject) || child.CheckSignatureFrom(item) != nil {
			return nil, errors.New("证书链顺序或签名不匹配，请将服务器证书放在最前面，后接签发它的中间证书")
		}
		if now.Before(item.NotBefore) || !now.Before(item.NotAfter) {
			return nil, errors.New("证书链尚未生效或已过期，请检查证书有效期和主控时间")
		}
		child = item
		rest = bytes.TrimSpace(tail)
	}
	if leaf == nil {
		return nil, errors.New("请提供 PEM 证书链")
	}
	if _, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM)); err != nil {
		return nil, errors.New("私钥无效或与证书不匹配，请提供对应的未加密 PEM 私钥，证书链以服务器证书开头")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, errors.New("该证书不能用于 TLS 服务器身份验证")
	}
	domain := strings.TrimSpace(c.Domain)
	if domain == "" {
		switch {
		case len(leaf.DNSNames) > 0:
			domain = leaf.DNSNames[0]
		case len(leaf.IPAddresses) > 0:
			domain = leaf.IPAddresses[0].String()
		default:
			return nil, errors.New("证书缺少 DNS 或 IP 类型的 SAN，请使用服务器证书")
		}
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if !certCovers(leaf, domain) {
		return nil, errors.New("证书的 SAN 不包含所填域名或 IP")
	}
	c.Domain = domain
	c.NotAfter = leaf.NotAfter.Unix()
	return leaf, nil
}

func (a *API) checkCertTarget(w http.ResponseWriter, c *store.Cert, replaceID int64) (*store.Cert, bool) {
	alias, err := certAlias(c.Name, c.Domain)
	if err != nil {
		writeErr(w, 400, err.Error())
		return nil, false
	}
	c.Name = alias
	prev, err := a.st.GetCertByName(alias)
	if err != nil {
		writeErr(w, 500, "查询同名证书失败")
		return nil, false
	}
	if prev == nil && replaceID != 0 || prev != nil && prev.ID != replaceID {
		writeErr(w, 409, "同名证书已存在或已变更，请刷新证书列表并确认替换")
		return nil, false
	}
	return prev, true
}

// A certificate alias may serve several SANs. Check them again under the
// binding lock when replacing a certificate, including after slow ACME calls.
func (a *API) saveBoundCert(c, prev *store.Cert, meta *store.ACMEMeta, leaf *x509.Certificate) error {
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	if prev != nil {
		if a.st.GetSetting("tls_cert_name") == c.Name {
			origin := a.st.GetSetting(panelBaseKey)
			if u, err := url.Parse(origin); origin != "" && (err != nil || !certCovers(leaf, u.Hostname())) {
				return errBoundCertificate
			}
		}
		if h := a.subscriptionHost.Load(); h != nil && h.cert == c.Name && !certCovers(leaf, h.name) {
			return errBoundCertificate
		}
	}
	return a.st.SaveCertificate(c, prev, meta)
}

var errBoundCertificate = errors.New("新证书未覆盖已绑定的服务域名，已保留原证书")

func (a *API) saveCheckedCert(w http.ResponseWriter, c, prev *store.Cert, meta *store.ACMEMeta) {
	leaf, err := checkCertificate(c)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if prev != nil && prev.Domain != "" && !certCovers(leaf, prev.Domain) {
		writeErr(w, 409, "新证书未覆盖原证书的域名，请改用新的证书名称")
		return
	}
	if err = a.saveBoundCert(c, prev, meta, leaf); err != nil {
		if errors.Is(err, store.ErrCertificateChanged) || errors.Is(err, errBoundCertificate) {
			writeErr(w, 409, err.Error())
		} else {
			writeErr(w, 500, "证书和续期信息保存失败，未覆盖原证书")
		}
		return
	}
	writeJSON(w, map[string]any{"ok": true, "name": c.Name, "domain": c.Domain, "not_after": c.NotAfter})
}

func (a *API) hUploadCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		CertPEM   string `json:"cert_pem"`
		KeyPEM    string `json:"key_pem"`
		Domain    string `json:"domain"`
		ReplaceID int64  `json:"replace_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil || strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "请填写证书名称并检查上传内容")
		return
	}
	c := &store.Cert{Name: req.Name, Domain: req.Domain, CertPEM: req.CertPEM, KeyPEM: req.KeyPEM, Source: "upload"}
	if prev, ok := a.checkCertTarget(w, c, req.ReplaceID); ok {
		a.saveCheckedCert(w, c, prev, nil)
	}
}

func (a *API) hDeleteCert(w http.ResponseWriter, r *http.Request) {
	a.bindingsMu.Lock()
	defer a.bindingsMu.Unlock()
	switch err := a.st.DeleteCert(idParam(r)); {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "证书不存在")
	case errors.Is(err, store.ErrCertificateInUse):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 500, "删除证书失败")
	default:
		writeJSON(w, map[string]any{"ok": true})
	}
}

// ---- ACME (DNS-01) ----
type acmeUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

func (a *API) acmeAccount(email string) (*acmeUser, error) {
	u := &acmeUser{Email: email}
	keyPEM, err := a.st.ReadSetting("acme_key_" + email)
	if err != nil {
		return nil, err
	}
	if keyPEM == "" {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		u.key = k
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		if err := a.st.SetSettings(map[string]string{"acme_key_" + email: keyPEM, "acme_reg_" + email: ""}); err != nil {
			return nil, err
		}
		return u, nil
	}
	blk, _ := pem.Decode([]byte(keyPEM))
	if blk == nil {
		return nil, errors.New("ACME 账号私钥损坏")
	}
	u.key, err = x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	regJSON, err := a.st.ReadSetting("acme_reg_" + email)
	if err != nil {
		return nil, err
	}
	if regJSON != "" {
		var reg registration.Resource
		if err := json.Unmarshal([]byte(regJSON), &reg); err != nil {
			return nil, err
		}
		u.Registration = &reg
	}
	return u, nil
}

// Construct isolated provider instances. Never mutate process-wide credentials
// or leak a previous zone's keys into the next request or a child process.
func dnsProvider(provider string, creds map[string]string) (challenge.Provider, error) {
	keys := map[string][]string{
		"cloudflare":   {"CLOUDFLARE_DNS_API_TOKEN", "CLOUDFLARE_ZONE_API_TOKEN", "CLOUDFLARE_EMAIL", "CLOUDFLARE_API_KEY"},
		"alidns":       {"ALICLOUD_ACCESS_KEY", "ALICLOUD_SECRET_KEY"},
		"tencentcloud": {"TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY"},
		"namesilo":     {"NAMESILO_API_KEY"},
	}[provider]
	if len(keys) == 0 {
		return nil, errors.New("不支持的 DNS 服务商")
	}
	missing := errors.New("DNS 凭据无效，请检查以下字段 " + strings.Join(keys, "、"))
	for k, v := range creds {
		if !slices.Contains(keys, k) || strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\r\n\x00") {
			return nil, missing
		}
	}
	var p challenge.Provider
	var err error
	switch provider {
	case "cloudflare":
		cfg := cloudflare.NewDefaultConfig()
		cfg.AuthToken, cfg.ZoneToken = creds["CLOUDFLARE_DNS_API_TOKEN"], creds["CLOUDFLARE_ZONE_API_TOKEN"]
		cfg.AuthEmail, cfg.AuthKey = creds["CLOUDFLARE_EMAIL"], creds["CLOUDFLARE_API_KEY"]
		byToken := cfg.AuthToken != "" && cfg.AuthKey == "" && cfg.AuthEmail == ""
		byKey := cfg.AuthEmail != "" && cfg.AuthKey != "" && cfg.AuthToken == "" && cfg.ZoneToken == ""
		if !byToken && !byKey {
			return nil, errors.New("Cloudflare 请输入 CLOUDFLARE_DNS_API_TOKEN，或同时提供 CLOUDFLARE_EMAIL 与 CLOUDFLARE_API_KEY")
		}
		p, err = cloudflare.NewDNSProviderConfig(cfg)
	case "alidns":
		cfg := alidns.NewDefaultConfig()
		cfg.APIKey, cfg.SecretKey = creds["ALICLOUD_ACCESS_KEY"], creds["ALICLOUD_SECRET_KEY"]
		if cfg.APIKey == "" || cfg.SecretKey == "" {
			return nil, missing
		}
		p, err = alidns.NewDNSProviderConfig(cfg)
	case "tencentcloud":
		cfg := tencentcloud.NewDefaultConfig()
		cfg.SecretID, cfg.SecretKey = creds["TENCENTCLOUD_SECRET_ID"], creds["TENCENTCLOUD_SECRET_KEY"]
		if cfg.SecretID == "" || cfg.SecretKey == "" {
			return nil, missing
		}
		p, err = tencentcloud.NewDNSProviderConfig(cfg)
	case "namesilo":
		cfg := namesilo.NewDefaultConfig()
		cfg.APIKey = creds["NAMESILO_API_KEY"]
		p, err = namesilo.NewDNSProviderConfig(cfg)
	}
	if err != nil {
		return nil, missing
	}
	return p, nil
}

func (a *API) issueDNS(c *store.Cert, email string, creds map[string]string) error {
	p, err := dnsProvider(c.Provider, creds)
	if err != nil {
		return err
	}
	acmeMu.Lock()
	defer acmeMu.Unlock()
	u, err := a.acmeAccount(email)
	if err != nil {
		return errors.New("无法加载 ACME 账号，请检查数据库及账号私钥")
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = lego.LEDirectoryProduction
	client, err := lego.NewClient(cfg)
	if err != nil {
		return errors.New("无法连接 ACME 服务，请检查主控网络和时间")
	}
	if client.Challenge.SetDNS01Provider(p) != nil {
		return errors.New("DNS 验证器初始化失败")
	}
	if u.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return errors.New("ACME 账号注册失败，请检查联系邮箱和注册频率")
		}
		u.Registration = reg
		b, err := json.Marshal(reg)
		if err != nil || a.st.SetSetting("acme_reg_"+email, string(b)) != nil {
			return errors.New("无法保存 ACME 账号信息")
		}
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{c.Domain}, Bundle: true})
	if err != nil {
		// Provider errors may contain private request URLs or query parameters.
		switch problem := strings.ToLower(err.Error()); {
		case strings.Contains(problem, "ratelimited"):
			return errors.New("CA 签发频率已达上限，请稍后再试")
		case strings.Contains(problem, "propagation"):
			return errors.New("DNS 验证记录尚未生效，请检查域名委派和 TXT 解析")
		case strings.Contains(problem, "caa"):
			return errors.New("请检查域名的 CAA 是否允许 Let's Encrypt 签发")
		default:
			return errors.New("DNS-01 签发失败，请检查域名、令牌和 DNS 记录编辑权限")
		}
	}
	c.CertPEM, c.KeyPEM = string(res.Certificate), string(res.PrivateKey)
	return nil
}

type issueRequest struct {
	Name      string            `json:"name"`
	Domain    string            `json:"domain"`
	Email     string            `json:"email"`
	ReplaceID int64             `json:"replace_id"`
	Provider  string            `json:"provider"`
	Creds     map[string]string `json:"creds"`
	ServerID  int64             `json:"server_id"`
}

func (a *API) hACMECert(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil || req.Provider == "http-01" {
		writeErr(w, 400, "请检查 DNS 服务商和验证参数")
		return
	}
	a.requestCert(w, req, false)
}

func (a *API) issueSavedCF(w http.ResponseWriter, name, domain, email string, replaceID int64, tok string) {
	if tok == "" || tok != a.st.GetSetting("cf_api_token") {
		writeErr(w, 409, "Cloudflare 令牌已变更，请刷新并重新选择域名")
		return
	}
	req := issueRequest{Name: name, Domain: domain, Email: email, Provider: "cloudflare", ReplaceID: replaceID,
		Creds: map[string]string{"CLOUDFLARE_DNS_API_TOKEN": tok}}
	a.requestCert(w, req, true)
}

func (a *API) hACMEHTTP(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil || req.ServerID < 1 {
		writeErr(w, 400, "请选择完整管理的在线节点")
		return
	}
	req.Provider = "http-01"
	a.requestCert(w, req, false)
}

func (a *API) issueHTTP(c *store.Cert, email string, serverID int64) error {
	conn := a.hub.Get(serverID)
	if conn == nil {
		return errors.New("该服务器不在线，请检查 Agent 连接")
	}
	if conn.readOnly() {
		return errors.New("仅监控节点不能签发证书，请选择完整管理节点")
	}
	res, err := conn.acmeHTTP(c.Domain, email)
	if err != nil || !res.OK {
		return errors.New("节点 HTTP-01 验证失败，请确认公网 80 端口可用、解析正确且请求能直达该节点")
	}
	c.CertPEM, c.KeyPEM = res.Cert, res.Key
	return nil
}

func (a *API) requestCert(w http.ResponseWriter, req issueRequest, savedCF bool) {
	viaAgent := req.Provider == "http-01"
	domain, err := normalizeCertDomain(req.Domain, !viaAgent, viaAgent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	email := strings.TrimSpace(req.Email)
	if email != "" || !savedCF {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email || len(email) > 254 {
			writeErr(w, 400, "请填写有效的联系邮箱")
			return
		}
	}
	c := &store.Cert{Name: req.Name, Domain: domain, Source: "acme", Provider: req.Provider}
	prev, ok := a.checkCertTarget(w, c, req.ReplaceID)
	if !ok {
		return
	}
	if prev != nil && prev.Domain != "" && !strings.EqualFold(prev.Domain, domain) {
		// Each ACME order here contains exactly one DNS name or IP address.
		if !certCovers(&x509.Certificate{DNSNames: []string{domain}}, prev.Domain) {
			writeErr(w, 409, "新的签发域名未覆盖原域名，请指定其他证书名称")
			return
		}
	}
	meta := &store.ACMEMeta{CertName: c.Name, Domain: domain, Provider: req.Provider, Email: email}
	if viaAgent {
		c.Source = "acme-http"
		meta.Creds = fmt.Sprintf(`{"server_id":%d}`, req.ServerID)
		err = a.issueHTTP(c, email, req.ServerID)
	} else {
		if savedCF {
			meta.Creds = store.SavedCloudflareCredentials
		} else {
			b, _ := json.Marshal(req.Creds)
			meta.Creds = string(b)
		}
		err = a.issueDNS(c, email, req.Creds)
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.saveCheckedCert(w, c, prev, meta)
}

func (a *API) acmeRenewLoop() {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for range t.C {
		a.renewCerts()
	}
}

func (a *API) renewalCredentials(meta *store.ACMEMeta) (map[string]string, error) {
	var creds map[string]string
	if err := json.Unmarshal([]byte(meta.Creds), &creds); err != nil {
		return nil, errors.New("凭据损坏，请重新配置签发方式")
	}
	if meta.Provider == "cloudflare" && creds["cf_saved"] == "1" {
		token, err := a.st.ReadSetting("cf_api_token")
		if err != nil || token == "" {
			return nil, errors.New("请重新绑定 Cloudflare 令牌")
		}
		return map[string]string{"CLOUDFLARE_DNS_API_TOKEN": token}, nil
	}
	return creds, nil
}

func (a *API) renewOne(item store.Cert) error {
	prev, err := a.st.GetCertByName(item.Name)
	if err != nil || prev == nil || prev.ID != item.ID || prev.NotAfter != item.NotAfter || prev.Source != item.Source {
		return store.ErrCertificateChanged
	}
	meta, err := a.st.GetACMEMeta(prev.Name)
	if err != nil || meta == nil || meta.Domain != prev.Domain || meta.Provider != prev.Provider {
		return errors.New("续签信息不完整，请重新签发")
	}
	c := *prev
	if c.Source == "acme-http" {
		var m struct {
			ServerID int64 `json:"server_id"`
		}
		if json.Unmarshal([]byte(meta.Creds), &m) != nil || m.ServerID < 1 {
			return errors.New("缺少 HTTP-01 节点信息")
		}
		err = a.issueHTTP(&c, meta.Email, m.ServerID)
	} else {
		creds, e := a.renewalCredentials(meta)
		if e != nil {
			return e
		}
		err = a.issueDNS(&c, meta.Email, creds)
	}
	if err != nil {
		return err
	}
	leaf, err := checkCertificate(&c)
	if err != nil {
		return err
	}
	// Preserve the spelling of older mixed-case names used by the ACME metadata.
	c.Domain = prev.Domain
	if c.NotAfter <= prev.NotAfter {
		return errors.New("新证书有效期未延长，保留原证书")
	}
	if err = a.saveBoundCert(&c, prev, nil, leaf); err != nil {
		return errors.New("续签结果保存失败，请重新核对证书库")
	}
	return nil
}

func (a *API) renewCerts() {
	list, err := a.st.ListCerts()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, c := range list {
		if c.NotAfter == 0 || c.Source != "acme" && c.Source != "acme-http" {
			continue
		}
		// Only the IP profile uses short-lived certificates.
		days := int64(15)
		if c.Source == "acme-http" && net.ParseIP(c.Domain) != nil {
			days = 2
		}
		if c.NotAfter-now > days*86400 {
			continue
		}
		if err := a.renewOne(c); err != nil {
			a.notify("⚠️ MMPanel: 证书 " + c.Name + " 自动续期失败，" + err.Error())
			continue
		}
		if !a.redeployCertUsers(c.Name) {
			a.notify("⚠️ MMPanel: 证书 " + c.Name + " 已续期，部分节点未同步，请复核并重新部署")
			continue
		}
		a.notify("🔁 MMPanel: 证书 " + c.Name + " 已自动续期")
	}
}

func (a *API) redeployCertUsers(certName string) bool {
	servers, err := a.st.ListServers()
	if err != nil {
		return false
	}
	ok := true
	for _, sv := range servers {
		// The current draft may no longer reference the certificate, but an
		// already deployed listener can still need it.
		deployed, err := a.st.GetDeployment(sv.ID)
		if err != nil {
			ok = false
			continue
		}
		if deployed == nil {
			continue
		}
		for _, in := range deployed.Inbounds {
			if in.Enabled && in.Security == "tls" && buildSpec(in).CertName == certName {
				if _, err := a.redeployApplied(sv.ID); err != nil {
					ok = false
				}
				break
			}
		}
	}
	return ok
}
