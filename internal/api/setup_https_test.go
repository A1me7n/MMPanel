package api

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSetupCertificate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".setup-https", "certificate.pem")
	db := filepath.Join(dir, "mmpanel.db")
	cfg, pin, err := setupCertificate(db)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(cfg.Certificates[0].Certificate[0])
	if pin != hex.EncodeToString(hash[:]) || cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal("unexpected setup fingerprint or TLS version")
	}
	if _, again, err := setupCertificate(db); err != nil || pin != again {
		t.Fatal("setup identity lost on restart", err)
	}
	if runtime.GOOS != "windows" {
		for file, mode := range map[string]os.FileMode{filepath.Dir(path): 0700, path: 0600} {
			if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != mode {
				t.Fatal("unexpected permissions", file, err)
			}
		}
	}
	expired, err := newSetupCertificate(path, time.Now().Add(-60*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if fresh, _, err := setupCertificate(db); err != nil || fresh.Certificates[0].Leaf.Equal(expired.Leaf) {
		t.Fatal("did not replace expired certificate", err)
	}
	if err := os.WriteFile(path, []byte("bad pem"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setupCertificate(db); err == nil {
		t.Fatal("silently replaced corrupt identity")
	}
}

// Like panelSocket, interrupt Accept but leave the socket available for the
// next server. This exercises the handoff without a real service or public IP.
type testSetupSocket struct{ *net.TCPListener }

func (l testSetupSocket) Close() error { return l.SetDeadline(time.Now()) }

func TestSetupListenerProtocolsAndHandoff(t *testing.T) {
	cfg, _, err := setupCertificate(filepath.Join(t.TempDir(), "mmpanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().String()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			io.WriteString(w, "http")
		} else {
			io.WriteString(w, "https")
		}
	})}
	ln := setupListener(testSetupSocket{tcp}, cfg)
	defer ln.Close()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	idle, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cfg.Certificates[0].Leaf)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	for _, scheme := range []string{"http", "https", "http"} {
		resp, err := client.Get(scheme + "://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != scheme {
			t.Fatal("wrong scheme", string(data), err)
		}
	}
	go srv.Close()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked by silent connection")
	}
	if err := tcp.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	next, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	c, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.RemoteAddr().String() != next.LocalAddr().String() {
		t.Fatal("old listener left a connection in the queue")
	}
}
