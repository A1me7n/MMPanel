package api

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testOriginConn struct {
	net.Conn
	ip string
}

func (c testOriginConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 12233}
}

func TestOriginTLSAndHost(t *testing.T) {
	c := newTestClient(t)
	c.login()
	const host = "panel.example.test"
	const edge = "172.64.0.3"
	const other = "192.0.2.1"
	pem, key := localCertPair(t, host, time.Hour)
	c.request("POST", "/api/certs", map[string]string{"cert_pem": pem, "key_pem": key, "name": "edge"}, 200)
	c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": "https://" + host, "tls_cert_name": "edge"}, 200)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(pem)) {
		t.Fatal("test certificate")
	}
	handshake := func(peer, sni string) error {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		a.SetDeadline(time.Now().Add(3 * time.Second))
		b.SetDeadline(time.Now().Add(3 * time.Second))
		server := tls.Server(testOriginConn{a, peer}, &tls.Config{GetCertificate: c.app.originCert, SessionTicketsDisabled: true, MinVersion: tls.VersionTLS12})
		client := tls.Client(b, &tls.Config{RootCAs: roots, ServerName: sni})
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			return err
		}
		return <-done
	}
	if err := handshake(edge, host); err != nil {
		t.Fatal(err)
	}
	if handshake(other, host) == nil || handshake(edge, "not-bound.example.test") == nil {
		t.Fatal("untrusted TLS connection accepted")
	}
	call := func(peer, sni, httpHost, scheme string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", "https://"+httpHost+"/api/me", nil)
		r.RemoteAddr = peer + ":123"
		r.TLS.ServerName = sni
		r.Header.Set("X-Forwarded-Proto", scheme)
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.Header.Set("CF-Connecting-IP", "192.0.2.12")
		r.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.serveOrigin(rec, r)
		if rec.Code != status {
			t.Fatalf("unexpected HTTP %d", rec.Code)
		}
		if status == http.StatusOK && clientIP(r) != "192.0.2.12" {
			t.Fatal("unexpected client IP")
		}
		if status == 308 && rec.Header().Get("Location") != "https://"+host+"/api/me" {
			t.Fatal("unexpected redirect")
		}
	}
	call(edge, host, host, "https", 200)
	call(edge, host, host, "http", 308)
	call(other, host, host, "https", 404)
	call(edge, host, "other.example.test", "https", 404)
	call(edge, "other.example.test", host, "https", 404)
	c.request("PUT", "/api/domains/panel", map[string]string{"panel_url": "", "tls_cert_name": ""}, 200)
	call(edge, host, host, "https", 404)
	if handshake(edge, host) == nil {
		t.Fatal("removed host still active")
	}
	c.request("GET", "/api/me", nil, 200)
}

func TestOriginFailureKeepsPrivateAccess(t *testing.T) {
	c := newTestClient(t)
	c.login()
	if err := c.app.ServePanel("0.0.0.0:0", "127.0.0.1:0"); err == nil {
		t.Fatal("public plain HTTP permitted")
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	info := listenerInfo{Address: "127.0.0.1:12889", Loopback: true, HTTPSCloudflare: true, HTTPSAddress: busy.Addr().String()}
	if s := c.app.startOrigin(info); s != nil {
		s.Close()
		t.Fatal("origin should fail on busy port")
	}
	state := c.app.listener.Load()
	if state.HTTPSActive || state.HTTPSError == "" || state.TLS || !state.Loopback {
		t.Fatal("wrong listener status")
	}
	c.request("GET", "/api/domains", nil, 200)
	c.request("GET", "/api/settings", nil, 200)
}
