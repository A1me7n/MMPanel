package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

type acmeKey struct {
	email string
	key   *ecdsa.PrivateKey
	reg   *registration.Resource
}

func (u *acmeKey) GetEmail() string                       { return u.email }
func (u *acmeKey) GetRegistration() *registration.Resource { return u.reg }
func (u *acmeKey) GetPrivateKey() crypto.PrivateKey       { return u.key }

// runACMEHTTP 在节点本机用 HTTP-01（占 80 端口）申请证书。
// 支持普通域名，也支持 IP 证书（Let's Encrypt shortlived profile，有效期约 6 天，需频繁续期）。
func runACMEHTTP(args []string) {
	fs := flag.NewFlagSet("acme-http", flag.ExitOnError)
	domain := fs.String("domain", "", "域名或 IP")
	email := fs.String("email", "", "ACME 账号邮箱")
	out := fs.String("out", "/tmp/mm-acme", "证书输出目录")
	_ = fs.Parse(args)
	if *domain == "" || *email == "" {
		log.Fatal("用法: mmpanel acme-http --domain <域名或IP> --email <邮箱> [--out 目录]")
	}
	u := &acmeKey{email: *email}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	u.key = k

	cfg := lego.NewConfig(u)
	cfg.CADirURL = lego.LEDirectoryProduction
	client, err := lego.NewClient(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if err := client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
		log.Fatal(err)
	}
	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		log.Fatalf("注册 ACME 账号失败: %v", err)
	}
	u.reg = reg

	isIP := net.ParseIP(*domain) != nil
	var res *certificate.Resource
	if isIP {
		// IP 证书：CSR 的 CommonName 不能是 IP（LE 会报 badCSR），IP 只能放 SAN
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		tpl := &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP(*domain)}}
		der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
		if err != nil {
			log.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			log.Fatal(err)
		}
		res, err = client.Certificate.ObtainForCSR(certificate.ObtainForCSRRequest{
			CSR: csr, PrivateKey: key, Bundle: true, Profile: "shortlived",
		})
		if err != nil {
			log.Fatalf("申请失败: %v", err)
		}
	} else {
		res, err = client.Certificate.Obtain(certificate.ObtainRequest{Domains: []string{*domain}, Bundle: true})
		if err != nil {
			log.Fatalf("申请失败: %v", err)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "cert.pem"), res.Certificate, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "key.pem"), res.PrivateKey, 0o600); err != nil {
		log.Fatal(err)
	}
	blk, _ := pem.Decode(res.Certificate)
	exp := time.Now()
	if blk != nil {
		if xc, err := x509.ParseCertificate(blk.Bytes); err == nil {
			exp = xc.NotAfter
		}
	}
	fmt.Printf("✅ 证书已签发\n域名/IP: %s\n到期: %s\ncert: %s\nkey: %s\n", *domain, exp.Format(time.RFC3339), filepath.Join(*out, "cert.pem"), filepath.Join(*out, "key.pem"))
}
