package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

const restartPath = "/api/panel/restart"

func TestPanelRestartConfirmation(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", restartPath, nil, 401)
	c.request("POST", restartPath, nil, 401)
	c.login()
	var calls []string
	c.app.listener.Store(&listenerInfo{
		Address: "127.0.0.1:12889", Loopback: true,
		restart: func(name string) { calls = append(calls, name) },
	})
	req := map[string]string{"panel_url": "", "tls_cert_name": "", "password": c.password}
	c.request("POST", restartPath, req, 409)

	const host = "panel.example.test"
	const url = "https://" + host
	pem, key := localCertPair(t, host, time.Hour)
	c.request("POST", "/api/certs", map[string]string{"name": "web", "cert_pem": pem, "key_pem": key}, 200)
	c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": url, "tls_cert_name": "web"}, 200)
	c.request("POST", restartPath, map[string]string{"password": c.password}, 400)
	req["panel_url"] = url
	c.request("POST", restartPath, req, 409)
	req["tls_cert_name"], req["panel_url"] = "web", "https://old.example.test"
	c.request("POST", restartPath, req, 409)
	req["panel_url"], req["password"] = url, "incorrect"
	c.request("POST", restartPath, req, 403)

	secret := newTOTPSecret()
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	var status panelRestart
	if err := json.Unmarshal(c.request("GET", restartPath, nil, 200).Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.OK || !status.Required || !status.TOTP || status.Disabled != "" || status.Cert != "web" || status.URL != url {
		t.Fatalf("unexpected restart preview: %+v", status)
	}
	req["password"] = c.password
	c.request("POST", restartPath, req, 403)
	if len(calls) != 0 {
		t.Fatal("restarted without a matching preview and admin confirmation")
	}
	req["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	c.request("POST", restartPath, req, 200)
	c.request("POST", restartPath, req, 409)
	if len(calls) != 1 || calls[0] != "web" {
		t.Fatalf("unexpected restarts: %v", calls)
	}
}

func TestPanelRestartProtectsAccess(t *testing.T) {
	c := newTestClient(t)
	c.login()
	blocked := func(string) { t.Fatal("unsafe protocol change") }
	req := map[string]string{"panel_url": "", "tls_cert_name": "", "password": c.password}
	c.app.listener.Store(&listenerInfo{Address: "0.0.0.0:12889", TLS: true, restart: blocked})
	c.request("POST", restartPath, req, 409)
	c.request("POST", "/api/settings", map[string]string{"tls_cert_name": ""}, 400)

	pem, key := localCertPair(t, "panel.example.test", time.Hour)
	c.request("POST", "/api/certs", map[string]string{"name": "web", "cert_pem": pem, "key_pem": key}, 200)
	c.request("POST", "/api/settings", map[string]string{"tls_cert_name": "web"}, 200)
	req["tls_cert_name"] = "web"
	const addr = "127.0.0.1:12889"
	c.app.listener.Store(&listenerInfo{Address: addr, Loopback: true, HTTPSAddress: "0.0.0.0:2053", restart: blocked})
	c.request("POST", restartPath, req, 409)
	c.app.listener.Store(&listenerInfo{Address: addr, Loopback: true, restart: blocked})
	change := tunnelChange{Kind: "panel", Action: "bind", Host: "panel.example.test"}
	if _, err := c.app.localPlan(change, &tunnelSettings{}, httptest.NewRequest("GET", "/", nil)); err == nil {
		t.Fatal("allowed HTTP tunnel binding with a pending HTTPS switch")
	}
	c.app.tunnel.Store(&tunnelSettings{Bindings: []tunnelBinding{{Kind: "sub", Host: "sub.example.test", Origin: "http://" + addr}}})
	c.request("POST", restartPath, req, 409)
	c.request("POST", "/api/settings", map[string]string{"tls_cert_name": ""}, 200)
	c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": "https://panel.example.test", "tls_cert_name": "web"}, 400)
	if c.app.st.GetSetting("tls_cert_name") != "" {
		t.Fatal("conflicting certificate setting was persisted")
	}
}
