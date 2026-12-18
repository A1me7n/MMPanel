package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/namesilo"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"
	"github.com/go-acme/lego/v4/registration"

	"mmpanel/internal/store"
)

var acmeMu sync.Mutex

var allowedACMEEnv = map[string]bool{
	"CLOUDFLARE_EMAIL": true, "CLOUDFLARE_API_KEY": true,
	"CLOUDFLARE_DNS_API_TOKEN": true, "CLOUDFLARE_ZONE_API_TOKEN": true,
	"ALICLOUD_ACCESS_KEY": true, "ALICLOUD_SECRET_KEY": true,
	"TENCENTCLOUD_SECRET_ID": true, "TENCENTCLOUD_SECRET_KEY": true,
	"NAMESILO_API_KEY": true,
}

// certFiles 收集某台服务器需要下发的证书文件
func (a *API) certFiles(serverID int64) ([]fileSpec, error) {
	list, err := a.st.ListInbounds(serverID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var files []fileSpec
	for _, in := range list {
		if !in.Enabled || in.Security != "tls" {
			continue
		}
		name := buildSpec(in).CertName
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		c, err := a.st.GetCertByName(name)
		if err != nil || c == nil {
			continue
		}
		files = append(files,
			fileSpec{Path: "/usr/local/etc/xray/certs/" + c.Name + ".crt", Content: c.CertPEM, Mode: "644"},
			fileSpec{Path: "/usr/local/etc/xray/certs/" + c.Name + ".key", Content: c.KeyPEM, Mode: "600"},
		)
	}
	return files, nil
}

func (a *API) hListCerts(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListCerts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.Cert{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

func (a *API) hUploadCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		Domain  string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "请填证书名称")
		return
	}
	cert, key := strings.TrimSpace(req.CertPEM), strings.TrimSpace(req.KeyPEM)
	if !strings.Contains(cert, "BEGIN CERTIFICATE") || !strings.Contains(key, "PRIVATE KEY") {
		writeErr(w, 400, "证书或私钥格式不对（需要 PEM）")
		return
	}
	cb, _ := pem.Decode([]byte(cert))
	if cb == nil {
		writeErr(w, 400, "证书 PEM 解析失败")
		return
	}
	xc, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		writeErr(w, 400, "证书解析失败: "+err.Error())
		return
	}
	kb, _ := pem.Decode([]byte(key))
	if kb == nil {
		writeErr(w, 400, "私钥 PEM 解析失败")
		return
	}
	if _, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err != nil {
		if _, err2 := x509.ParsePKCS1PrivateKey(kb.Bytes); err2 != nil {
			if _, err3 := x509.ParseECPrivateKey(kb.Bytes); err3 != nil {
				writeErr(w, 400, "私钥解析失败: "+err.Error())
				return
			}
		}
	}
	domain := req.Domain
	if domain == "" {
		if len(xc.DNSNames) > 0 {
			domain = xc.DNSNames[0]
		} else {
			domain = xc.Subject.CommonName
		}
	}
	c := &store.Cert{Name: strings.TrimSpace(req.Name), Domain: domain, CertPEM: cert, KeyPEM: key,
		Source: "upload", NotAfter: xc.NotAfter.Unix(), CreatedAt: time.Now().Unix()}
	if err := a.st.UpsertCert(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "domain": domain, "not_after": xc.NotAfter.Unix()})
}

func (a *API) hDeleteCert(w http.ResponseWriter, r *http.Request) {
	_ = a.st.DeleteCert(idParam(r))
	writeJSON(w, map[string]any{"ok": true})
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
	keyPEM := a.st.GetSetting("acme_key_" + email)
	if keyPEM != "" {
		blk, _ := pem.Decode([]byte(keyPEM))
		if blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				u.key = k
			}
		}
	}
	if u.key == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		u.key = k
		der, _ := x509.MarshalECPrivateKey(k)
		_ = a.st.SetSetting("acme_key_"+email, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
	}
	regJSON := a.st.GetSetting("acme_reg_" + email)
	if regJSON != "" {
		var reg registration.Resource
		if err := json.Unmarshal([]byte(regJSON), &reg); err == nil {
			u.Registration = &reg
		}
	}
	return u, nil
}

func (a *API) issueCert(domain, email, provider string, creds map[string]string) (string, string, int64, error) {
	acmeMu.Lock()
	defer acmeMu.Unlock()

	for k, v := range creds {
		if allowedACMEEnv[k] && v != "" {
			_ = os.Setenv(k, v)
		}
	}
	u, err := a.acmeAccount(email)
	if err != nil {
		return "", "", 0, err
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = lego.LEDirectoryProduction
	client, err := lego.NewClient(cfg)
	if err != nil {
		return "", "", 0, fmt.Errorf("创建 acme 客户端失败: %v", err)
	}
	var pr challengeProvider
	switch provider {
	case "cloudflare":
		p, err := cloudflare.NewDNSProvider()
		if err != nil {
			return "", "", 0, fmt.Errorf("cloudflare 初始化失败: %v", err)
		}
		pr = p
	case "alidns":
		p, err := alidns.NewDNSProvider()
		if err != nil {
			return "", "", 0, fmt.Errorf("alidns 初始化失败: %v", err)
		}
		pr = p
	case "tencentcloud":
		p, err := tencentcloud.NewDNSProvider()
		if err != nil {
			return "", "", 0, fmt.Errorf("tencentcloud 初始化失败: %v", err)
		}
		pr = p
	case "namesilo":
		p, err := namesilo.NewDNSProvider()
		if err != nil {
			return "", "", 0, fmt.Errorf("namesilo 初始化失败: %v", err)
		}
		pr = p
	default:
		return "", "", 0, fmt.Errorf("不支持的 DNS 服务商: %s", provider)
	}
	if err := client.Challenge.SetDNS01Provider(pr); err != nil {
		return "", "", 0, err
	}
	if u.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return "", "", 0, fmt.Errorf("acme 账号注册失败: %v", err)
		}
		u.Registration = reg
		if b, err := json.Marshal(reg); err == nil {
			_ = a.st.SetSetting("acme_reg_"+email, string(b))
		}
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{domain}, Bundle: true})
	if err != nil {
		return "", "", 0, fmt.Errorf("申请证书失败: %v", err)
	}
	notAfter := time.Now().AddDate(0, 2, 0).Unix()
	if blk, _ := pem.Decode(res.Certificate); blk != nil {
		if xc, err := x509.ParseCertificate(blk.Bytes); err == nil {
			notAfter = xc.NotAfter.Unix()
		}
	}
	return string(res.Certificate), string(res.PrivateKey), notAfter, nil
}

func (a *API) hACMECert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain   string            `json:"domain"`
		Provider string            `json:"provider"`
		Email    string            `json:"email"`
		Name     string            `json:"name"`
		Creds    map[string]string `json:"creds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	req.Email = strings.TrimSpace(req.Email)
	if req.Domain == "" || req.Email == "" || req.Provider == "" {
		writeErr(w, 400, "domain / email / provider 必填")
		return
	}
	if req.Name == "" {
		req.Name = req.Domain
	}
	certPEM, keyPEM, notAfter, err := a.issueCert(req.Domain, req.Email, req.Provider, req.Creds)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c := &store.Cert{Name: req.Name, Domain: req.Domain, CertPEM: certPEM, KeyPEM: keyPEM,
		Source: "acme", Provider: req.Provider, NotAfter: notAfter, CreatedAt: time.Now().Unix()}
	if err := a.st.UpsertCert(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if b, _ := json.Marshal(req.Creds); b != nil {
		_ = a.st.SaveACMEMeta(&store.ACMEMeta{CertName: req.Name, Domain: req.Domain, Email: req.Email,
			Provider: req.Provider, Creds: string(b)})
	}
	writeJSON(w, map[string]any{"ok": true, "domain": req.Domain, "not_after": notAfter})
}

// acmeRenewLoop 每天检查一次 ACME 证书，到期前 15 天内自动续期并重新下发
func (a *API) acmeRenewLoop() {
	t := time.NewTicker(24 * time.Hour)
	for range t.C {
		a.renewCerts()
	}
}

func (a *API) renewCerts() {
	list, err := a.st.ListCerts()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, c := range list {
		if c.NotAfter == 0 {
			continue
		}
		// IP 证书（shortlived，约 6 天）提前 2 天续；DNS-01 证书提前 15 天续
		if c.Source == "acme-http" {
			if c.NotAfter-now > 2*86400 {
				continue
			}
			meta, err := a.st.GetACMEMeta(c.Name)
			if err != nil || meta == nil {
				continue
			}
			var m struct {
				ServerID int64 `json:"server_id"`
			}
			_ = json.Unmarshal([]byte(meta.Creds), &m)
			conn := a.hub.Get(m.ServerID)
			if conn == nil {
				a.notify("⚠️ MMPanel: 证书 " + c.Name + " 需续期但节点不在线")
				continue
			}
			res, err := conn.acmeHTTP(meta.Domain, meta.Email)
			if err != nil || !res.OK {
				msg := ""
				if err != nil {
					msg = err.Error()
				} else {
					msg = res.Msg
				}
				a.notify("⚠️ MMPanel: 证书 " + c.Name + " HTTP-01 续期失败: " + msg)
				continue
			}
			na := parseCertNotAfter(res.Cert)
			_ = a.st.UpsertCert(&store.Cert{Name: c.Name, Domain: c.Domain, CertPEM: res.Cert, KeyPEM: res.Key,
				Source: "acme-http", Provider: "http-01", NotAfter: na, CreatedAt: c.CreatedAt})
			a.redeployCertUsers(c.Name)
			a.notify("🔁 MMPanel: 证书 " + c.Name + " 已自动续期(HTTP-01)")
			continue
		}
		if c.Source != "acme" || c.NotAfter-now > 15*86400 {
			continue
		}
		meta, err := a.st.GetACMEMeta(c.Name)
		if err != nil || meta == nil {
			continue
		}
		creds := map[string]string{}
		_ = json.Unmarshal([]byte(meta.Creds), &creds)
		certPEM, keyPEM, notAfter, err := a.issueCert(meta.Domain, meta.Email, meta.Provider, creds)
		if err != nil {
			a.notify("⚠️ MMPanel: 证书 " + c.Name + " 自动续期失败: " + err.Error())
			continue
		}
		_ = a.st.UpsertCert(&store.Cert{Name: c.Name, Domain: c.Domain, CertPEM: certPEM, KeyPEM: keyPEM,
			Source: "acme", Provider: c.Provider, NotAfter: notAfter, CreatedAt: c.CreatedAt})
		a.redeployCertUsers(c.Name)
		a.notify("🔁 MMPanel: 证书 " + c.Name + " 已自动续期")
	}
}

func parseCertNotAfter(certPEM string) int64 {
	if blk, _ := pem.Decode([]byte(certPEM)); blk != nil {
		if xc, err := x509.ParseCertificate(blk.Bytes); err == nil {
			return xc.NotAfter.Unix()
		}
	}
	return time.Now().Add(6 * 24 * time.Hour).Unix()
}

// hACMEHTTP 让某台节点用 80 端口 HTTP-01 申请证书（支持 IP；LE shortlived 6 天有效）
func (a *API) hACMEHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain   string `json:"domain"`
		Email    string `json:"email"`
		ServerID int64  `json:"server_id"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	req.Email = strings.TrimSpace(req.Email)
	if req.Domain == "" || req.Email == "" || req.ServerID == 0 {
		writeErr(w, 400, "domain / email / server_id 必填")
		return
	}
	if req.Name == "" {
		req.Name = req.Domain
	}
	conn := a.hub.Get(req.ServerID)
	if conn == nil {
		writeErr(w, 400, "该服务器不在线（Agent 未连接）")
		return
	}
	res, err := conn.acmeHTTP(req.Domain, req.Email)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !res.OK {
		writeErr(w, 400, "申请失败: "+res.Msg)
		return
	}
	notAfter := parseCertNotAfter(res.Cert)
	c := &store.Cert{Name: req.Name, Domain: req.Domain, CertPEM: res.Cert, KeyPEM: res.Key,
		Source: "acme-http", Provider: "http-01", NotAfter: notAfter, CreatedAt: time.Now().Unix()}
	if err := a.st.UpsertCert(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	credsJSON, _ := json.Marshal(map[string]any{"server_id": req.ServerID})
	_ = a.st.SaveACMEMeta(&store.ACMEMeta{CertName: req.Name, Domain: req.Domain, Email: req.Email,
		Provider: "http-01", Creds: string(credsJSON)})
	a.redeployCertUsers(req.Name)
	writeJSON(w, map[string]any{"ok": true, "not_after": notAfter})
}

// redeployCertUsers 把引用该证书的 tls 入站所在服务器重新下发
func (a *API) redeployCertUsers(certName string) {
	servers, err := a.st.ListServers()
	if err != nil {
		return
	}
	for _, sv := range servers {
		ins, err := a.st.ListInbounds(sv.ID)
		if err != nil {
			continue
		}
		hit := false
		for _, in := range ins {
			if in.Enabled && in.Security == "tls" && buildSpec(in).CertName == certName {
				hit = true
				break
			}
		}
		if hit {
			_, _ = a.deployServer(sv.ID)
		}
	}
}

type challengeProvider interface {
	Present(domain, token, keyAuth string) error
	CleanUp(domain, token, keyAuth string) error
}

var _ = fmt.Sprintf
var _ = errors.New
