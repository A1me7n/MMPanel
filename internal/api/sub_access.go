package api

import (
	"container/list"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	subFailureLimit  = 12
	subFailureWindow = time.Minute
	subSourceLimit   = 4096
)

// Preserve generated tokens (24 or 48 hex characters) and URL-safe tokens
// imported with older databases. User links have always used a UUID.
var (
	subTokenSyntax = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	subUUIDSyntax  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type verifiedCFClient struct{}

// Only serveOrigin may call this, after checking the Cloudflare peer, TLS,
// SNI and Host. A header alone cannot establish trust on other listeners.
func withVerifiedCFClient(r *http.Request) *http.Request {
	const header = "CF-Connecting-IP"
	ip, err := netip.ParseAddr(r.Header.Get(header))
	if err != nil || ip.Zone() != "" || len(r.Header.Values(header)) != 1 {
		r.Header.Del(header)
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), verifiedCFClient{}, ip.Unmap()))
}

func subSource(r *http.Request) netip.Addr {
	if ip, ok := r.Context().Value(verifiedCFClient{}).(netip.Addr); ok {
		return ip
	}
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return peer.Addr().WithZone("").Unmap()
	}
	ip, _ := netip.ParseAddr(r.RemoteAddr)
	return ip.WithZone("").Unmap()
}

type subWindow struct {
	ip    netip.Addr
	until time.Time
	count int
}

// Both subscription routes share a bounded per-process failure budget.
// No credential, URL or IP ban is persisted. Windows expire in FIFO order.
type subFailureLimiter struct {
	mu      sync.Mutex
	byIP    map[netip.Addr]*list.Element
	windows list.List
}

func (l *subFailureLimiter) remove(e *list.Element) {
	delete(l.byIP, e.Value.(*subWindow).ip)
	l.windows.Remove(e)
}

// Reserve before querying SQLite so concurrent misses also respect the limit.
// Rejections never extend the original window.
func (l *subFailureLimiter) reserve(ip netip.Addr, now time.Time) (*subWindow, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for e := l.windows.Front(); e != nil && !now.Before(e.Value.(*subWindow).until); e = l.windows.Front() {
		l.remove(e)
	}
	if e := l.byIP[ip]; e != nil {
		slot := e.Value.(*subWindow)
		if slot.count >= subFailureLimit {
			return nil, slot.until.Sub(now)
		}
		slot.count++
		return slot, 0
	}
	if l.byIP == nil {
		l.byIP = make(map[netip.Addr]*list.Element)
	}
	if len(l.byIP) >= subSourceLimit {
		l.remove(l.windows.Front())
	}
	slot := &subWindow{ip: ip, until: now.Add(subFailureWindow), count: 1}
	l.byIP[ip] = l.windows.PushBack(slot)
	return slot, 0
}

func (l *subFailureLimiter) refund(slot *subWindow) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.byIP[slot.ip]; e != nil && e.Value == slot {
		slot.count--
		if slot.count == 0 {
			l.remove(e)
		}
	}
}

func readPublicSub[T any](a *API, w http.ResponseWriter, r *http.Request, credential string, syntax *regexp.Regexp, lookup func(string) (*T, error)) *T {
	h := w.Header()
	h.Add("Vary", "User-Agent")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	slot, wait := a.subAccess.reserve(subSource(r), time.Now())
	if slot == nil {
		h.Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return nil
	}
	if len(credential) <= 128 && syntax.MatchString(credential) {
		item, err := lookup(credential)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			a.subAccess.refund(slot)
			http.Error(w, "subscription unavailable", http.StatusServiceUnavailable)
			return nil
		}
		if err == nil && item != nil {
			// Existing credentials never spend the failure budget, including
			// subscriptions subsequently rejected by expiry or quota policy.
			a.subAccess.refund(slot)
			return item
		}
	}
	http.Error(w, "subscription not found", http.StatusNotFound)
	return nil
}
