package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSetupPublicTransport(t *testing.T) {
	t.Setenv("MMPANEL_SETUP_HTTPS", "1")
	c := newTestClient(t)
	handler := c.app.setupHandler()
	for _, tc := range []struct {
		method, endpoint string
		want             int
	}{
		{"GET", "/", 307}, {"POST", "/api/login", 403}, {"POST", "/api/cf/token", 403}, {"GET", "/api/me", 403},
	} {
		r := httptest.NewRequest(tc.method, "http://192.0.2.1:12889"+tc.endpoint, nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Fatal(tc.endpoint, rec.Code)
		}
	}
	for _, route := range []string{"/install", "/finish"} {
		c.request("POST", tunnelAPI+route, nil, 401)
	}
	c.login()
	c.request("POST", tunnelAPI+"/install", map[string]bool{"confirm": false}, 400)
	c.request("POST", tunnelAPI+"/install", map[string]bool{"confirm": true}, 403)
	c.request("POST", tunnelAPI+"/install", map[string]any{"confirm": true, "command": "unexpected"}, 400)
	t.Setenv("MMPANEL_SETUP_HTTPS", "")
	rec := httptest.NewRecorder()
	c.app.setupHandler().ServeHTTP(rec, httptest.NewRequest("GET", "http://192.0.2.1:12889/", nil))
	if rec.Code != 307 || rec.Header().Get("Location") != "https://192.0.2.1:12889/" {
		t.Fatal("upgraded IP login not redirected to TLS")
	}
}

type setupTestConnector struct {
	managedStatus
	calls  int
	secret string
}

func (s *setupTestConnector) Status(path, id string) managedStatus { return s.managedStatus }

func (s *setupTestConnector) Install(ctx context.Context, path, id, secret string) error {
	s.calls++
	if _, ok := ctx.Deadline(); !ok || id != providerTunnelID || path == "" || secret != s.secret {
		return errors.New("wrong installation input")
	}
	s.Installed, s.Running = true, true
	return nil
}

func TestTunnelSetupAutomaticInstall(t *testing.T) {
	lab := newTunnelLab(t)
	lab.create()
	a := lab.client.app
	svc := &setupTestConnector{secret: providerToken("acct", providerTunnelID), managedStatus: managedStatus{Supported: true}}
	post := func(status int) {
		t.Helper()
		req := httptest.NewRequest("POST", "https://192.0.2.1:12889/api/cf/tunnel/install", strings.NewReader(`{"confirm":true}`))
		w := httptest.NewRecorder()
		a.installTunnel(w, req, svc)
		if w.Code != status || strings.Contains(w.Body.String(), svc.secret) || strings.Contains(w.Body.String(), "fake-test-secret") {
			t.Fatalf("unexpected install response status %d or credentials in response", w.Code)
		}
	}
	lab.status = "healthy"
	post(409) // Existing unmanaged connector.
	lab.status = "inactive"
	post(200)
	lab.status = "healthy"
	post(200) // Retrying a lost acknowledgement must not restart the connector.
	if svc.calls != 1 || !svc.Running || len(lab.records) != 0 {
		t.Fatal("unexpected connector or DNS changes")
	}
}

func TestTunnelSwitchRequiresVerifiedRoute(t *testing.T) {
	lab := newTunnelLab(t)
	c := lab.client
	a := c.app
	const host = "panel.example.test"
	// Model the public entry without opening any off-machine listener.
	ln, err := listenPanel("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	public := "0.0.0.0:" + port
	cfg, _, err := setupCertificate(a.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cfg.Certificates[0].Leaf)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots}}}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- a.serveMain(ctx, ln, listenerInfo{Address: public}, "") }()
	defer func() {
		cancel()
		select {
		case e := <-done:
			if !errors.Is(e, http.ErrServerClosed) {
				t.Error(e)
			}
		case <-time.After(5 * time.Second):
			t.Error("panel shutdown timeout")
		}
	}()
	res, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.TLS == nil {
		t.Fatal("missing bootstrap TLS")
	}
	lab.create()
	lab.status = "healthy"
	// The test listener uses a random port rather than the fixed lab port.
	change := map[string]any{"zone_id": "zone", "host": host, "kind": "panel", "action": "bind"}
	var p tunnelPlan
	if json.Unmarshal(c.request("POST", tunnelAPI+"/preview", change, 200).Body.Bytes(), &p) != nil || p.Origin != "http://"+addr {
		t.Fatal("incorrect loopback origin", p.Origin)
	}
	change["revision"], change["confirm"] = p.Revision, true
	c.request("POST", tunnelAPI+"/apply", change, 200)
	body := map[string]any{"host": host, "confirm": true}
	c.request("POST", tunnelAPI+"/finish", body, 403)
	v, _ := json.Marshal(body)
	request := func(want int) {
		r, _ := http.NewRequest("POST", "http://"+addr+tunnelAPI+"/finish", strings.NewReader(string(v)))
		r.Host = a.tunnel.Load().originHost("panel")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("CF-Connecting-IP", "192.0.2.23")
		r.Header.Set("Origin", "https://"+host)
		r.AddCookie(c.session)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		reply, err := io.ReadAll(resp.Body)
		if err != nil || !json.Valid(reply) || resp.StatusCode != want {
			t.Fatalf("finish %d: %s", resp.StatusCode, reply)
		}
	}
	lab.status = "down"
	request(409)
	lab.status = "healthy"
	record := lab.records["panel"]
	delete(lab.records, "panel")
	request(409)
	lab.records["panel"] = record
	if _, err = os.Lstat(a.loopbackMarker()); !os.IsNotExist(err) {
		t.Fatal("premature transition")
	}
	request(200)
	now := a.listener.Load()
	if !now.Loopback || now.Address != addr || now.SetupHTTPS || now.TLS {
		t.Fatal("failed to switch", now.Address)
	}
	if got, e := (&API{dbPath: a.dbPath}).effectiveAddress(public); e != nil || got != addr {
		t.Fatal("lost restriction on restart", got, e)
	}
	request(409)
	if resp, e := client.Get("https://" + addr + "/"); e == nil {
		resp.Body.Close()
		t.Fatal("bootstrap HTTPS still active")
	}
}
