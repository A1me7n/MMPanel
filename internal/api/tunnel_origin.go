package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
)

// A private origin Host identifies the route even while DNS or a tunnel
// connector is catching up. A removed route always returns 404, including
// after a restart or rollback. It can never fall through to the public UI.
const tunnelSuffix = ".mmpanel-tunnel.invalid"

func (s *tunnelSettings) originHost(kind string) string {
	b := s.binding(kind)
	if b == nil {
		return ""
	}
	// A previous connector may still be serving a cached route after the
	// same slot is rebound to a different hostname.
	digest := sha256.Sum256([]byte(b.Host))
	return kind + "-" + hex.EncodeToString(digest[:10]) + "." + strings.ToLower(s.Ref.ID) + tunnelSuffix
}

type ingressRule struct {
	Hostname      string            `json:"hostname,omitempty"`
	Path          string            `json:"path,omitempty"`
	Service       string            `json:"service"`
	OriginRequest map[string]string `json:"originRequest,omitempty"`
}

func (s *tunnelSettings) rules() []ingressRule {
	var rules []ingressRule
	for _, kind := range []string{"panel", "sub", "status"} {
		b := s.binding(kind)
		if b == nil {
			continue
		}
		rule := ingressRule{Hostname: b.Host, Service: b.Origin, OriginRequest: map[string]string{"httpHostHeader": s.originHost(kind)}}
		if kind == "sub" {
			rule.Path = "^/sub/"
		} else if kind == "status" {
			rule.Path = "^/($|api/public/status$)"
		}
		rules = append(rules, rule)
	}
	return append(rules, ingressRule{Service: "http_status:404"})
}

func (s *tunnelSettings) ingress() json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"ingress": s.rules()})
	return raw
}

// The configuration PUT replaces all routes. Ignore only empty defaults
// returned by Cloudflare and refuse to overwrite unrelated settings.
func (s *tunnelSettings) matchesConfig(blob json.RawMessage) bool {
	var cfg struct {
		Ingress       []ingressRule  `json:"ingress"`
		OriginRequest map[string]any `json:"originRequest"`
		Warp          struct {
			Enabled bool `json:"enabled"`
		} `json:"warp-routing"`
	}
	d := json.NewDecoder(bytes.NewReader(blob))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || cfg.Warp.Enabled || len(cfg.OriginRequest) > 0 {
		return false
	}
	if len(cfg.Ingress) == 0 {
		return len(s.Bindings) == 0
	}
	got, _ := json.Marshal(map[string]any{"ingress": cfg.Ingress})
	return bytes.Equal(got, s.ingress())
}

type tunnelClient struct{}

func isTunnelRequest(r *http.Request) bool {
	return r.Context().Value(tunnelClient{}) == true
}

// Go's ServeMux can canonicalize paths and interpret escaped separators.
// Match only the subscription endpoints and their health check before the mux.
func validTunnelSubPath(r *http.Request) bool {
	if r.Method != "GET" && r.Method != "HEAD" || r.URL.RawPath != "" {
		return false
	}
	if r.URL.Path == "/sub/health" {
		return true
	}
	if token, ok := strings.CutPrefix(r.URL.Path, "/sub/u/"); ok {
		return subUUIDSyntax.MatchString(token)
	}
	token, ok := strings.CutPrefix(r.URL.Path, "/sub/")
	return ok && subTokenSyntax.MatchString(token)
}

func (a *API) tunnelRequest(w http.ResponseWriter, r *http.Request) *http.Request {
	w.Header().Set("Cache-Control", "private, no-store")
	s := a.tunnel.Load()
	origin, err := a.tunnelOrigin()
	if err != nil || s == nil || !localAddress(r.RemoteAddr) || r.TLS != nil {
		http.NotFound(w, r)
		return nil
	}
	host := requestHostname(r)
	var binding *tunnelBinding
	for _, kind := range []string{"panel", "sub", "status"} {
		if host == s.originHost(kind) {
			binding = s.binding(kind)
			break
		}
	}
	if binding == nil || origin != binding.Origin || binding.Kind == "sub" && !validTunnelSubPath(r) {
		http.NotFound(w, r)
		return nil
	}
	if original := r.Header.Values("X-Forwarded-Host"); len(original) > 0 && (len(original) != 1 || !strings.EqualFold(strings.TrimSuffix(original[0], ":443"), binding.Host)) {
		http.NotFound(w, r)
		return nil
	}
	if len(r.Header.Values("X-Forwarded-Proto")) != 1 || r.Header.Get("X-Forwarded-Proto") != "https" {
		if binding.Kind == "panel" && (r.Method == "GET" || r.Method == "HEAD") && r.Header.Get("X-Forwarded-Proto") == "http" {
			http.Redirect(w, r, "https://"+binding.Host+r.URL.RequestURI(), http.StatusPermanentRedirect)
		} else {
			http.Error(w, "HTTPS required", http.StatusForbidden)
		}
		return nil
	}
	r.Header.Del("X-Forwarded-For")
	r = withVerifiedCFClient(r)
	if _, ok := r.Context().Value(verifiedCFClient{}).(netip.Addr); !ok {
		http.Error(w, "Missing client address", http.StatusForbidden)
		return nil
	}
	r.Host = binding.Host
	if http.NewCrossOriginProtection().Check(r) != nil {
		http.Error(w, "Cross-origin request denied", http.StatusForbidden)
		return nil
	}
	return r.WithContext(context.WithValue(r.Context(), tunnelClient{}, true))
}
