package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"mmpanel/internal/store"
)

func TestSourceHTTPSPolicy(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/sub", "file:///etc/hosts", "https://user:password@example.com/sub",
		"https://example.com/a#frag", "https://example.com:/a", "https://example.com:65536/a",
		"https://example.com/%0d%0a", "https://example.com\\@localhost/", "https://example.com/" + strings.Repeat("a", 4096),
		"https://127.1/", "https://0x7f.0.0.1/", "https://0x7f000001/", "https://2130706433/",
		"https://localhost/", "https://a.local/", "https://metadata.google.internal/",
		"https://[fe80::1%25eth0]/", "https://example.com./",
	} {
		if err := validateSourceURL(raw); err == nil {
			t.Errorf("accepted invalid test URL %q", raw)
		}
	}
	for _, ip := range []string{
		"0.0.0.0", "0.0.0.1", "10.0.0.1", "100.100.100.200", "127.1.2.3", "169.254.169.254",
		"168.63.129.16", "172.16.0.7", "192.0.0.8", "192.0.2.9", "192.88.99.1", "192.168.2.1",
		"198.18.0.8", "198.51.100.4", "203.0.113.3", "224.0.0.8", "240.0.0.9", "255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::10.0.0.1", "64:ff9b::c000:201", "64:ff9b:1::9",
		"100::1", "2001::1", "2001:db8::1", "2002::1", "3fff::1", "fd00:ec2::254", "ff00::1",
	} {
		if validateSourceURL("https://"+net.JoinHostPort(ip, "443")+"/") == nil {
			t.Errorf("accepted %s", ip)
		}
	}
	for _, raw := range []string{"https://example.com/sub?key=test%20key", "https://example.com:8443/", "https://[2606:4700:4700::1111]/"} {
		if err := validateSourceURL(raw); err != nil {
			t.Errorf("valid URL rejected: %v", err)
		}
	}
}

func TestSourceNetworkRejectsMixedAndSelf(t *testing.T) {
	var dials atomic.Int32
	public := netip.MustParseAddr("8.8.8.8")
	blocked := netip.MustParseAddr("10.0.0.1")
	n := sourceNetwork{
		lookup: func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{public, blocked}, nil },
		dial:   func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return nil, io.ErrClosedPipe },
		local:  map[netip.Addr]bool{public: true},
	}
	ctx := context.WithValue(t.Context(), sourceBlockedHosts{}, map[string]bool{"panel.example.com": true})
	for _, target := range []string{"https://8.8.8.8/token", "https://[::ffff:8.8.8.8]/token", "https://panel.example.com/token", "https://example.com/token"} {
		if _, _, err := n.fetch(ctx, target); !errors.Is(err, errSourceAddress) {
			t.Fatalf("wanted blocked, got %v", err)
		}
	}
	n.local = nil
	if _, _, err := n.fetch(ctx, "https://example.com/token"); !errors.Is(err, errSourceAddress) {
		t.Fatal("mixed DNS accepted")
	}
	if dials.Load() != 0 {
		t.Fatal("dialed blocked address")
	}
}

func TestSourceResponseLimits(t *testing.T) {
	for _, gzipped := range []bool{false, true} {
		h := make(http.Header)
		body := bytes.Repeat([]byte{'x'}, sourceBodyLimit+1)
		if gzipped {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			z.Write(body)
			z.Close()
			body = b.Bytes()
			h.Set("Content-Encoding", "gzip")
		}
		res := &http.Response{StatusCode: 200, ContentLength: -1, Header: h, Body: io.NopCloser(bytes.NewReader(body))}
		if _, err := readSourceResponse(res); err != errSourceSize {
			t.Fatalf("accepted oversize response gzip=%v", gzipped)
		}
	}
}

// Only the loopback TLS fixture is reachable, even with a proxy configured.
// The resolver and literal-address dialer are fakes. Never use a real source.
func TestSourceNetworkTLSAndRedirects(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	const node = "trojan://test@node.example.com:443?security=tls#demo"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" || r.Method != "GET" || r.UserAgent() != "v2rayN/7.0" || r.Referer() != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("unexpected request headers")
		}
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Subscription-Userinfo", "total=1")
			w.Header().Set("Set-Cookie", "secret=test")
			http.Redirect(w, r, "/sub", 302)
		case "/sub":
			w.Header().Set("Subscription-Userinfo", "upload=0; download=5; total=20; expire=2000000000")
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, node)
			z.Close()
		case "/private":
			http.Redirect(w, r, "https://127.0.0.1/credential", 301)
		case "/other":
			http.Redirect(w, r, "https://other.example.com/credential", 307)
		case "/downgrade":
			http.Redirect(w, r, "http://example.com/credential", 303)
		case "/loop":
			http.Redirect(w, r, "/loop", 308)
		default:
			http.Error(w, "secret response", 403)
		}
	}))
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	var dials, calls atomic.Int32
	var usage store.SourceUsage
	n := sourceNetwork{
		usage: &usage,
		roots: roots,
		lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			calls.Add(1)
			if network != "ip" || host != "example.com." {
				return nil, errors.New("secret dns error")
			}
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "8.8.8.8:443" || network != "tcp" {
				t.Error("unpinned dial")
			}
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", ts.Listener.Addr().String())
		},
	}
	ctx := t.Context()
	nodes, skipped, err := n.fetch(ctx, "https://example.com/start?session=test")
	if usage.Remaining == nil || *usage.Remaining != 15 || usage.CollectedAt == 0 || usage.Expire != 2000000000 {
		t.Fatal("missing usage from final successful response")
	}
	if err != nil || len(nodes) != 1 || nodes[0].URI != node || skipped != 0 || dials.Load() != 2 || calls.Load() != 2 {
		t.Fatalf("TLS request failed: %v", err)
	}
	for _, path := range []string{"/private", "/other", "/downgrade", "/loop"} {
		if _, _, err := n.fetch(ctx, "https://example.com"+path); err != errSourceRedirect {
			t.Fatalf("bad redirect: %v", err)
		}
	}
	if _, _, err := n.fetch(ctx, "https://example.com/wrong?token=private"); err != errSourceNetwork {
		t.Fatal("response error leak")
	}
	if _, _, err := n.fetch(ctx, "https://other.example.com/sub?token=private"); err != errSourceNetwork {
		t.Fatal("resolver error leak")
	}
	dials.Store(0)
	calls.Store(0)
	n.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, _, err := n.fetch(ctx, "https://example.com/start"); err != errSourceAddress || dials.Load() != 1 {
		t.Fatal("redirect DNS rebinding")
	}
	// The original hostname must still be verified against the origin's
	// certificate when connecting over a pinned IP.
	n.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	if _, _, err := n.fetch(ctx, "https://wrong.example.net/sub"); err != errSourceNetwork {
		t.Fatal("TLS hostname validation was bypassed")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := n.fetch(cancelled, "https://example.com/sub"); err != errSourceNetwork {
		t.Fatal("cancellation was ignored")
	}
}
