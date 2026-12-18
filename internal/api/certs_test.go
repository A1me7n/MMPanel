package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func localCertPair(t *testing.T, domain string, lifetime time.Duration) (string, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(lifetime)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key}))
}

func TestCertUploadAndReferences(t *testing.T) {
	c := newTestClient(t)
	c.request("POST", "/api/certs", nil, 401)
	c.login()
	st := c.app.st
	const domain = "app.example.test"
	leaf, key := localCertPair(t, "*.example.test", 24*time.Hour)
	second, secondKey := localCertPair(t, domain, time.Hour)
	expired, expiredKey := localCertPair(t, domain, -time.Hour)
	upload := func(alias, host, cert, priv string, replace int64, status int) {
		t.Helper()
		r := c.request("POST", "/api/certs", map[string]any{"name": alias, "domain": host, "cert_pem": cert, "key_pem": priv, "replace_id": replace}, status)
		if strings.Contains(r.Body.String(), "-----BEGIN") {
			t.Fatal("PEM disclosed in upload response")
		}
	}
	upload("../app", domain, leaf, key, 0, 400)
	upload("app", domain, leaf, secondKey, 0, 400)
	upload("app", domain, leaf+key, key, 0, 400)
	upload("app", domain, leaf+second, key, 0, 400)
	upload("app", domain, expired, expiredKey, 0, 400)
	upload("app", "example.test", leaf, key, 0, 400)
	upload("app", "x.y.example.test", leaf, key, 0, 400)
	upload("app", domain, leaf, key, 0, 200)
	item, err := st.GetCertByName("app")
	if err != nil || item == nil || item.Domain != domain {
		t.Fatal("failed to save valid wildcard certificate")
	}
	route := fmt.Sprintf("/api/certs/%d", item.ID)
	upload("app", domain, second, secondKey, 0, 409)
	upload("app", domain, second, secondKey, item.ID+1, 409)
	if err := st.SetSetting("tls_cert_name", item.Name); err != nil {
		t.Fatal(err)
	}
	c.request("DELETE", route, nil, 409)
	list := c.request("GET", "/api/certs", nil, 200).Body.String()
	if strings.Contains(list, "-----BEGIN") || !strings.Contains(list, `"tls_cert_name":"app"`) {
		t.Fatal("certificate listing did not preserve metadata privacy")
	}
	upload("app", domain, second, secondKey, item.ID, 200)
	if err := st.SetSetting("tls_cert_name", ""); err != nil {
		t.Fatal(err)
	}
	s, err := st.CreateServer("server", domain)
	if err != nil {
		t.Fatal(err)
	}
	in, err := st.CreateInbound(&store.Inbound{ServerID: s.ID, Enabled: true, Security: "tls", Protocol: "vless", Port: 8443, Params: `{"cert_name":"app"}`})
	if err != nil {
		t.Fatal(err)
	}
	c.request("DELETE", route, nil, 409)
	snap := &store.Deployment{Version: "test", AppliedAt: 100, Inbounds: []store.Inbound{*in}}
	if err := st.RecordDeployment(s.ID, store.DeploymentReceipt{OK: true, Version: "test", At: 100}, snap); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteInbound(in.ID); err != nil {
		t.Fatal(err)
	}
	c.request("DELETE", route, nil, 409)
	if err := st.DeleteServer(s.ID); err != nil {
		t.Fatal(err)
	}
	c.request("DELETE", route, nil, 200)
	c.request("DELETE", route, nil, 404)
}

func TestCertAgentResponseAndRenewal(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	server, err := st.CreateServer("edge", "node.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ws := mockDeploymentAgent(t, c, server)
	issue := func(cert, key string) <-chan error {
		received := make(chan error, 1)
		go func() {
			_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
			var m msgOut
			if err := ws.ReadJSON(&m); err != nil {
				received <- err
				return
			}
			if m.Type != "acme-http" || m.Domain != server.Address {
				received <- errors.New("unexpected ACME request")
				_ = ws.WriteJSON(msgIn{Type: "result", ID: m.ID})
				return
			}
			received <- ws.WriteJSON(msgIn{Type: "result", ID: m.ID, OK: true, Cert: cert, Key: key})
		}()
		return received
	}
	const path = "/api/certs/acme-http"
	req := map[string]any{"domain": "*.example.test", "server_id": server.ID, "email": "test@example.test", "name": "edge"}
	c.request("POST", path, req, 400)
	req["domain"] = "Node.Example.Test."
	first, key := localCertPair(t, server.Address, 24*time.Hour)
	second, otherKey := localCertPair(t, server.Address, 30*24*time.Hour)
	ack := issue(first, otherKey)
	c.request("POST", path, req, 400)
	if err := <-ack; err != nil {
		t.Fatal(err)
	}
	ack = issue(first, key)
	c.request("POST", path, req, 200)
	if err := <-ack; err != nil {
		t.Fatal(err)
	}
	cert, err := st.GetCertByName("edge")
	if err != nil || cert == nil || cert.Domain != server.Address {
		t.Fatal("invalid certificate metadata")
	}
	ack = issue(second, otherKey)
	if err := c.app.renewOne(*cert); err != nil {
		t.Fatal(err)
	}
	if err := <-ack; err != nil {
		t.Fatal(err)
	}
	current, err := st.GetCertByName("edge")
	if err != nil || current == nil || current.NotAfter <= cert.NotAfter {
		t.Fatal("renewal did not extend certificate")
	}
	c.request("POST", "/api/certs", map[string]any{"name": "edge", "cert_pem": first, "key_pem": key, "replace_id": current.ID}, 200)
	if _, err := st.GetACMEMeta("edge"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("upload retained old ACME credentials")
	}
}

func TestCloudflareRenewalCredentials(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	const env = "CLOUDFLARE_DNS_API_TOKEN"
	t.Setenv(env, "external")
	if err := st.SetCFToken("old", "1"); err != nil {
		t.Fatal(err)
	}
	for alias, creds := range map[string]string{
		"current": store.SavedCloudflareCredentials,
		"legacy":  `{"CLOUDFLARE_DNS_API_TOKEN":"old"}`,
		"other":   `{"CLOUDFLARE_DNS_API_TOKEN":"independent"}`,
	} {
		cert := &store.Cert{Name: alias, Source: "acme", Provider: "cloudflare", Domain: alias + ".example.test"}
		if err := st.SaveCertificate(cert, nil, &store.ACMEMeta{CertName: cert.Name, Domain: cert.Domain, Provider: cert.Provider, Creds: creds}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetCFToken("rotated", "2"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"current", "legacy", "other"} {
		meta, err := st.GetACMEMeta(name)
		if err != nil {
			t.Fatal(err)
		}
		creds, err := c.app.renewalCredentials(meta)
		if err != nil {
			t.Fatal(err)
		}
		if name == "other" {
			if creds[env] != "independent" {
				t.Fatal("overwrote independent account")
			}
		} else if meta.Creds != store.SavedCloudflareCredentials || creds[env] != "rotated" {
			t.Fatal("stale credential after rotation")
		}
		if _, err := dnsProvider("cloudflare", creds); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetCFToken("", ""); err != nil {
		t.Fatal(err)
	}
	meta, err := st.GetACMEMeta("legacy")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.app.renewalCredentials(meta); err == nil {
		t.Fatal("expected unlinked credentials to fail")
	}
	if _, err := dnsProvider("cloudflare", nil); err == nil || os.Getenv(env) != "external" {
		t.Fatal("DNS provider relied on process-wide secrets")
	}
	c.login()
	c.request("POST", "/api/certs/acme", map[string]any{"domain": "node.example.test", "provider": "cloudflare", "email": "admin@example.test", "creds": map[string]string{"CLOUDFLARE_DNS_API_TOKEN": "abc", "PATH": "abc"}}, 400)
}

func TestCertificateNames(t *testing.T) {
	for _, input := range []string{"https://example.test", "example.test:443", "one.example.test/../../abc", "a..b", "x.*.example.test", "256.256.0.0", "*.127.0.0.1", "*.::1", "example.test..", "-a.example.test", "内部.测试"} {
		if _, err := normalizeCertDomain(input, true, false); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	if d, err := normalizeCertDomain(" *.Example.Test. ", true, false); err != nil || d != "*.example.test" {
		t.Fatal("bad wildcard normalization")
	}
	if d, err := normalizeCertDomain("2001:db8::1", false, true); err != nil || d != "2001:db8::1" {
		t.Fatal("bad IP normalization")
	}
	if n, err := certAlias("", "*.example.test"); err != nil || n != "wildcard-example.test" {
		t.Fatal("bad wildcard alias")
	}
}
