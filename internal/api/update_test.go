package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUpdateWithoutGitHubToken(t *testing.T) {
	t.Setenv("MMPANEL_GITHUB_TOKEN", "")
	for _, body := range []string{`{}`, `{"token":""}`} {
		r := httptest.NewRequest(http.MethodPost, "/api/update/check", strings.NewReader(body))
		req, ok := readUpdate(httptest.NewRecorder(), r)
		if !ok || req.Token != "" {
			t.Fatalf("expected anonymous update for %s", body)
		}
	}
}

func TestControllerUpdateAccess(t *testing.T) {
	t.Setenv("MMPANEL_GITHUB_TOKEN", "read-only-example")
	t.Setenv("MMPANEL_ONLINE_UPDATE", "")
	c := newTestClient(t)
	c.request("GET", "/api/update", nil, 401)
	for _, path := range []string{"/api/update/check", "/api/update/apply"} {
		c.request("POST", path, nil, 401)
	}
	c.login()
	c.app.listener.Store(&listenerInfo{Address: "0.0.0.0:12889", SetupHTTPS: true})
	status := c.request("GET", "/api/update", nil, 200).Body.String()
	if !strings.Contains(status, `"setup_https":true`) || !strings.Contains(status, `"panel_port":"12889"`) {
		t.Fatal("missing local and HTTPS update entry information")
	}
	if !strings.Contains(status, Version) || !strings.Contains(status, `"configured":true`) || strings.Contains(status, "read-only-example") {
		t.Fatalf("unexpected configuration: %s", status)
	}
	for _, listener := range []*listenerInfo{
		{Address: "127.0.0.1:12889", TLS: true},
		{Address: "192.0.2.1:12889"},
	} {
		c.app.listener.Store(listener)
		if !strings.Contains(c.request("GET", "/api/update", nil, 200).Body.String(), `"panel_port":""`) {
			t.Fatal("offered an unavailable loopback HTTP endpoint")
		}
	}
	for _, path := range []string{"/api/update/check", "/api/update/apply"} {
		c.request(http.MethodPost, path, map[string]string{"url": "https://example.org/"}, 400)
		c.request(http.MethodPost, path, map[string]string{"token": "redacted\r\nxx"}, 400)
	}
	c.request(http.MethodPost, "/api/update/apply", map[string]string{}, 409)
	c.app.updating.Store(true)
	c.request("POST", "/api/backup/restore", map[string]any{}, 503)
	c.request("GET", "/api/update", nil, 200)
}

func TestTrialProbesPanel(t *testing.T) {
	c := newTestClient(t)
	c.login()
	host := "panel.example.test"
	cert, key := localCertPair(t, host, 2*time.Hour)
	c.request("POST", "/api/certs", map[string]string{"cert_pem": cert, "key_pem": key, "name": "edge"}, 200)
	c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": "https://" + host, "tls_cert_name": "edge"}, 200)
	server := httptest.NewServer(c.app)
	defer server.Close()
	if err := c.app.checkTrial(server.Listener.Addr(), "edge", true); err != nil {
		t.Fatal(err)
	}
	if err := c.app.checkTrial(server.Listener.Addr(), "bad", false); err == nil {
		t.Fatal("missing TLS key")
	}
	serverTLS := httptest.NewUnstartedServer(c.app)
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	serverTLS.StartTLS()
	defer serverTLS.Close()
	if err := c.app.checkTrial(serverTLS.Listener.Addr(), "edge", false); err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	if err := c.app.checkTrial(bad.Listener.Addr(), "", false); err == nil {
		t.Fatal("committed a failed trial")
	}
}
