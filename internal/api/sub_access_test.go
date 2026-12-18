package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

func assertSubHeaders(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	h := rec.Header()
	if rec.Code != status || !strings.Contains(h.Get("Cache-Control"), "no-store") ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(h.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("expected protected response %d, got %d", status, rec.Code)
	}
	if status == http.StatusTooManyRequests {
		seconds, err := strconv.Atoi(h.Get("Retry-After"))
		if err != nil || seconds < 1 || seconds > int(subFailureWindow/time.Second) {
			t.Fatal("missing or invalid Retry-After")
		}
	}
}

func TestSubFailureBudget(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	s, err := st.CreateSub("phone", nil)
	if err != nil || len(s.Token) != 48 {
		t.Fatal("missing generated token")
	}
	user := &store.User{Name: "desk", UUID: xray.NewUUID(), Enabled: true}
	if err := st.CreateUser(user); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < subFailureLimit+1; i++ {
		for _, link := range []string{"/sub/" + s.Token, "/sub/u/" + user.UUID} {
			assertSubHeaders(t, c.request("GET", link, nil, 200), 200)
		}
	}
	if _, err := st.DB().Exec("UPDATE subscriptions SET expire_at=1 WHERE id=?", s.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DisableUser(user.ID); err != nil {
		t.Fatal(err)
	}
	assertSubHeaders(t, c.request("GET", "/sub/"+s.Token, nil, 403), 403)
	assertSubHeaders(t, c.request("GET", "/sub/u/"+user.UUID, nil, 403), 403)
	if len(c.app.subAccess.byIP) != 0 {
		t.Fatal("valid credentials used failure budget")
	}
	for _, old := range []string{strings.Repeat("a", 24), "old-token"} {
		if _, err := st.DB().Exec("UPDATE subscriptions SET expire_at=0,token=? WHERE id=?", old, s.ID); err != nil {
			t.Fatal(err)
		}
		assertSubHeaders(t, c.request("GET", "/sub/"+old, nil, 200), 200)
	}
	for i := 0; i <= subFailureLimit; i++ {
		link := fmt.Sprintf("/sub/%048x", i)
		if i%2 == 1 {
			link = "/sub/u/" + xray.NewUUID()
		}
		req := httptest.NewRequest("GET", link, nil)
		req.RemoteAddr = fmt.Sprintf("192.0.2.1:%d", 3000+i)
		if i%2 == 1 {
			req.RemoteAddr = "[::ffff:192.0.2.1]:3000"
		}
		req.Header.Set("CF-Connecting-IP", fmt.Sprintf("203.0.113.%d", i))
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, req)
		status := 404
		if i == subFailureLimit {
			status = 429
		}
		assertSubHeaders(t, rec, status)
		if strings.Contains(rec.Body.String(), link[5:]) {
			t.Fatal("returned a credential in an error")
		}
	}
	// A different peer is independent. Administration is unaffected.
	req := httptest.NewRequest("GET", "/sub/old-token", nil)
	req.RemoteAddr = "192.0.2.2:443"
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, req)
	assertSubHeaders(t, rec, 200)
	c.login()
	c.request("GET", "/api/subscriptions", nil, 200)
}

func TestSubAccessCloudflareOrigin(t *testing.T) {
	c := newTestClient(t)
	const host = "panel.example.test"
	if err := c.app.st.SetSetting(panelBaseKey, "https://"+host); err != nil {
		t.Fatal(err)
	}
	get := func(viaOrigin bool, visitor string, status int) {
		t.Helper()
		req := httptest.NewRequest("HEAD", "https://"+host+"/sub/u/invalid", nil)
		req.RemoteAddr = "172.64.0.3:123"
		req.TLS.ServerName = host
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("CF-Connecting-IP", visitor)
		rec := httptest.NewRecorder()
		if viaOrigin {
			c.app.serveOrigin(rec, req)
		} else {
			c.app.ServeHTTP(rec, req)
		}
		assertSubHeaders(t, rec, status)
	}
	for range subFailureLimit {
		get(true, "2001:db8::1", 404)
	}
	get(true, "2001:db8::1", 429)
	get(true, "2001:db8::2", 404)
	// A request on the normal listener cannot select an IP using a header.
	get(false, "2001:db8::1", 404)
	for i := 1; i < subFailureLimit; i++ {
		get(true, "bad-header", 404)
	}
	get(false, "2001:db8::2", 429)
}

func TestSubAccessRejectsInvalidInputBeforeLookup(t *testing.T) {
	app := &API{}
	calls := 0
	check := func(raw string, status int) {
		t.Helper()
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()
		readPublicSub(app, rec, req, raw, subTokenSyntax, func(token string) (*store.Subscription, error) {
			calls++
			return nil, errors.New("private store error: " + token)
		})
		assertSubHeaders(t, rec, status)
		if strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), raw) {
			t.Fatal("error leaked private data")
		}
	}
	for range subFailureLimit + 1 {
		check("unavailable-token", 503)
	}
	if calls != subFailureLimit+1 || len(app.subAccess.byIP) != 0 {
		t.Fatal("store failures consumed budget")
	}
	calls = 0
	for i := 0; i < subFailureLimit; i++ {
		check([]string{"short", "malformed?token", strings.Repeat("z", 129)}[i%3], 404)
	}
	check("valid-shape-token", 429)
	if calls != 0 {
		t.Fatal("invalid or blocked request hit the store")
	}
}

func TestSubAccessBoundedAndConcurrent(t *testing.T) {
	var l subFailureLimiter
	ip := netip.MustParseAddr("192.0.2.1")
	now := time.Now()
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for range 4 * subFailureLimit {
		wg.Go(func() {
			if slot, _ := l.reserve(ip, now); slot != nil {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != subFailureLimit {
		t.Fatal("parallel misses bypassed the limit")
	}
	if slot, wait := l.reserve(ip, now.Add(subFailureWindow-time.Second)); slot != nil || wait != time.Second {
		t.Fatal("rejections must not extend the window")
	}
	now = now.Add(subFailureWindow)
	first, wait := l.reserve(ip, now)
	if first == nil || wait != 0 {
		t.Fatal("window failed to reopen")
	}
	for i := range subSourceLimit {
		l.reserve(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), now)
	}
	if len(l.byIP) != subSourceLimit || l.windows.Len() != subSourceLimit || l.byIP[ip] != nil {
		t.Fatal("bounded eviction failed")
	}
	current, _ := l.reserve(ip, now)
	l.refund(first)
	if current.count != 1 || l.byIP[ip] == nil {
		t.Fatal("late refund affected a new window")
	}
	l.reserve(ip, now.Add(subFailureWindow))
	if len(l.byIP) != 1 || l.windows.Len() != 1 {
		t.Fatal("expired sources not removed")
	}
}
