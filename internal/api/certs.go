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

	acmeMu.Lock()
	defer acmeMu.Unlock()

	for k, v := range req.Creds {
		if allowedACMEEnv[k] && v != "" {
			_ = os.Setenv(k, v)
		}
	}
	u, err := a.acmeAccount(req.Email)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = lego.LEDirectoryProduction
	client, err := lego.NewClient(cfg)
	if err != nil {
		writeErr(w, 500, "创建 acme 客户端失败: "+err.Error())
		return
	}
	var pr challengeProvider
	switch req.Provider {
	case "cloudflare":
		p, err := cloudflare.NewDNSProvider()
		if err != nil {
			writeErr(w, 400, "cloudflare 初始化失败: "+err.Error())
			return
		}
		pr = p
	case "alidns":
		p, err := alidns.NewDNSProvider()
		if err != nil {
			writeErr(w, 400, "alidns 初始化失败: "+err.Error())
			return
		}
		pr = p
	case "tencentcloud":
		p, err := tencentcloud.NewDNSProvider()
		if err != nil {
			writeErr(w, 400, "tencentcloud 初始化失败: "+err.Error())
			return
		}
		pr = p
	case "namesilo":
		p, err := namesilo.NewDNSProvider()
		if err != nil {
			writeErr(w, 400, "namesilo 初始化失败: "+err.Error())
			return
		}
		pr = p
	default:
		writeErr(w, 400, "不支持的 DNS 服务商: "+req.Provider)
		return
	}
	if err := client.Challenge.SetDNS01Provider(pr); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if u.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			writeErr(w, 400, "acme 账号注册失败: "+err.Error())
			return
		}
		u.Registration = reg
		if b, err := json.Marshal(reg); err == nil {
			_ = a.st.SetSetting("acme_reg_"+req.Email, string(b))
		}
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{req.Domain}, Bundle: true})
	if err != nil {
		writeErr(w, 400, "申请证书失败: "+err.Error())
		return
	}
	notAfter := time.Now().AddDate(0, 2, 0).Unix()
	if blk, _ := pem.Decode(res.Certificate); blk != nil {
		if xc, err := x509.ParseCertificate(blk.Bytes); err == nil {
			notAfter = xc.NotAfter.Unix()
		}
	}
	c := &store.Cert{Name: req.Name, Domain: req.Domain, CertPEM: string(res.Certificate),
		KeyPEM: string(res.PrivateKey), Source: "acme", Provider: req.Provider,
		NotAfter: notAfter, CreatedAt: time.Now().Unix()}
	if err := a.st.UpsertCert(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "domain": req.Domain, "not_after": notAfter})
}

type challengeProvider interface {
	Present(domain, token, keyAuth string) error
	CleanUp(domain, token, keyAuth string) error
}

var _ = fmt.Sprintf
var _ = errors.New
