package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// The only input to an Agent probe is its own --master WebSocket endpoint.
// Nothing in a controller message can choose the host, port, path or headers.
func ProbePanel(wsURL string) string {
	if !strings.HasPrefix(wsURL, "wss://") {
		return ""
	}
	u, err := sourceURL("https://" + strings.TrimPrefix(wsURL, "wss://"))
	if err != nil || u.Path != "/agent/ws" || u.RawQuery != "" || u.ForceQuery || u.Port() != "" && u.Port() != "443" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

type PanelTiming struct {
	TCP    int64  `json:"tcp_ms"`
	Total  int64  `json:"total_ms"`
	Status int    `json:"status"`
	Error  string `json:"error,omitempty"`
}

func MeasurePanel(ctx context.Context, wsURL string) PanelTiming {
	host := ProbePanel(wsURL)
	network, err := publicNetwork()
	if err != nil || host == "" {
		return PanelTiming{Error: "blocked"}
	}
	return network.measure(ctx, host)
}

func (n sourceNetwork) measure(parent context.Context, host string) PanelTiming {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, 7*time.Second)
	defer cancel()
	// publicRequest pins validated IPs, disables proxies, verifies TLS and
	// returns the first response without following redirects.
	var elapsed, attempts atomic.Int64
	var connected atomic.Bool
	dial := n.dial
	n.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if attempts.Add(1) > 2 {
			return nil, errSourceNetwork
		}
		start := time.Now()
		conn, err := dial(ctx, network, address)
		elapsed.Add(int64(time.Since(start)))
		if err == nil {
			connected.Store(true)
		}
		return conn, err
	}
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(host, "443"), Path: "/"}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return PanelTiming{Error: "blocked"}
	}
	req.Header.Set("User-Agent", "MMPanel-Quality")
	resp, err := n.publicRequest(req)
	result := PanelTiming{TCP: time.Duration(elapsed.Load()).Milliseconds(), Total: time.Since(start).Milliseconds()}
	switch {
	case err != nil && ctx.Err() != nil:
		result.Error = "timeout"
	case err == errSourceAddress:
		result.Error = "blocked"
	case err != nil && attempts.Load() == 0:
		result.Error = "dns"
	case err != nil && !connected.Load():
		result.Error = "tcp"
	case err != nil:
		result.Error = "https"
	default:
		resp.Body.Close()
		result.Status = resp.StatusCode
		if result.Status < 200 || result.Status >= 400 {
			result.Error = "http"
		}
	}
	return result
}
