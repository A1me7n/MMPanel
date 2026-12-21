package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

const sourceBodyLimit = 2 << 20

var (
	errSourceURL      = errors.New("请使用公网 HTTPS 订阅地址，不含登录信息、片段或特殊字符，最多 4096 字节")
	errSourceAddress  = errors.New("订阅源必须指向公网，不能使用本机、面板、内网或保留地址")
	errSourceNetwork  = errors.New("无法连接订阅源，请检查域名、证书、访问权限或稍后重试")
	errSourceRedirect = errors.New("订阅源存在跨站跳转或重定向过多，请填写最终 HTTPS 地址")
	errSourceSize     = errors.New("订阅内容超过 2 MiB，请缩小订阅范围")
	errSourceContent  = errors.New("订阅响应格式不受支持，请尝试 v2rayN 通用订阅格式")
)

type sourceBlockedHosts struct{}

// In addition to interface addresses, reject the configured management and
// subscription origins, even when reached via a CDN. Never send panel cookies.
func (a *API) sourceContext(ctx context.Context, extra ...string) context.Context {
	hosts := map[string]bool{}
	for _, kind := range []string{"panel", "sub"} {
		if b := a.tunnel.Load().binding(kind); b != nil {
			hosts[b.Host] = true
		}
	}
	for _, key := range []string{panelBaseKey, subBaseKey, subHostKey} {
		extra = append(extra, a.st.GetSetting(key))
	}
	for _, raw := range extra {
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw
		}
		if u, err := url.Parse(raw); err == nil {
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if ip, err := netip.ParseAddr(host); err == nil {
				host = ip.Unmap().String()
			}
			hosts[host] = true
		}
	}
	return context.WithValue(ctx, sourceBlockedHosts{}, hosts)
}

var sourceReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"), netip.MustParsePrefix("3fff::/20"),
}
var sourceIPv6 = netip.MustParsePrefix("2000::/3")

func sourcePublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !sourceIPv6.Contains(ip) {
		return false
	}
	for _, r := range sourceReserved {
		if r.Contains(ip) {
			return false
		}
	}
	return true
}

func validateSourceURL(rawURL string) error {
	_, err := sourceURL(rawURL)
	return err
}

func sourceURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 4096 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "#\\") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return nil, errSourceURL
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.ContainsFunc(decoded, unicode.IsControl) {
		return nil, errSourceURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return nil, errSourceURL
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || p != strconv.Itoa(n) {
			return nil, errSourceURL
		}
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !sourcePublic(ip) {
			return nil, errSourceAddress
		}
		if ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return nil, errSourceURL
		}
	} else {
		h, err := normalizeCertDomain(host, false, false)
		if err != nil || host != h || strings.HasPrefix(u.Host, "[") {
			return nil, errSourceURL
		}
		tld := host[strings.LastIndexByte(host, '.')+1:]
		if strings.Trim(tld, "0123456789") == "" || strings.HasPrefix(tld, "0x") {
			return nil, errSourceURL
		}
		switch tld {
		case "local", "localhost", "lan", "localdomain", "internal", "arpa", "home", "corp", "intranet", "onion", "alt", "test", "invalid", "example", "svc":
			return nil, errSourceAddress
		}
	}
	return u, nil
}

type sourceNetwork struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	roots  *x509.CertPool
	local  map[netip.Addr]bool
	usage  *store.SourceUsage
}

// Resolve each hop once. Reject the entire result on any forbidden address.
// The transport dials only these IP literals, leaving Host and SNI untouched.
func (n sourceNetwork) roundTrip(ctx context.Context, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errSourceURL
	}
	req.Header.Set("User-Agent", "v2rayN/7.0")
	req.Header.Set("Accept", "text/plain, application/octet-stream, application/json, application/yaml, */*")
	req.Header.Set("Accept-Encoding", "gzip")
	return n.publicRequest(req)
}

func (n sourceNetwork) publicRequest(req *http.Request) (*http.Response, error) {
	ctx, u := req.Context(), req.URL
	blocked, _ := ctx.Value(sourceBlockedHosts{}).(map[string]bool)
	host := strings.ToLower(u.Hostname())
	if blocked[host] {
		return nil, errSourceAddress
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = n.lookup(ctx, "ip", host+".")
		if err != nil || len(ips) == 0 || len(ips) > 32 {
			return nil, errSourceNetwork
		}
	}
	for _, ip := range ips {
		if !sourcePublic(ip) || n.local[ip.Unmap()] || blocked[ip.Unmap().String()] {
			return nil, errSourceAddress
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.roots},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		// net/http may detach its own dial context. Keep the outer deadline
		// across every address, including while switching between families.
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			for _, ip := range ips {
				if ctx.Err() != nil {
					break
				}
				c, err := n.dial(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
				if err == nil {
					return c, nil
				}
			}
			return nil, errSourceNetwork
		},
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, errSourceNetwork
	}
	return res, nil
}

func sourceBytes(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, sourceBodyLimit+1))
	if len(data) > sourceBodyLimit {
		return nil, errSourceSize
	}
	if err != nil {
		return nil, errSourceContent
	}
	return data, nil
}

func readSourceResponse(res *http.Response) ([]byte, error) {
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errSourceNetwork
	}
	if res.ContentLength > sourceBodyLimit {
		return nil, errSourceSize
	}
	b, err := sourceBytes(res.Body)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(res.Header.Get("Content-Encoding")) {
	case "", "identity":
		return b, nil
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, errSourceContent
		}
		defer zr.Close()
		return sourceBytes(zr)
	default:
		return nil, errSourceContent
	}
}

func (n sourceNetwork) fetch(ctx context.Context, raw string) ([]sub.Imported, int, error) {
	u, err := sourceURL(raw)
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for hops := 0; ; hops++ {
		res, err := n.roundTrip(ctx, u)
		if err != nil {
			return nil, 0, err
		}
		switch res.StatusCode {
		case 301, 302, 303, 307, 308:
			res.Body.Close()
			location := res.Header.Get("Location")
			if hops >= 3 || location == "" || len(location) > 4096 {
				return nil, 0, errSourceRedirect
			}
			next, err := u.Parse(location)
			if err != nil || !strings.EqualFold(next.Host, u.Host) {
				return nil, 0, errSourceRedirect
			}
			u, err = sourceURL(next.String())
			if err != nil {
				return nil, 0, errSourceRedirect
			}
		default:
			body, err := readSourceResponse(res)
			if err != nil {
				return nil, 0, err
			}
			nodes, skipped, err := sub.ParseSource(body)
			if err == nil && n.usage != nil {
				*n.usage = sourceUserinfo(res.Header.Values("Subscription-Userinfo"), time.Now().Unix())
			}
			return nodes, skipped, err
		}
	}
}

func fetchSource(ctx context.Context, rawURL string, usage *store.SourceUsage) ([]sub.Imported, int, error) {
	if err := validateSourceURL(rawURL); err != nil {
		return nil, 0, err
	}
	n, err := publicNetwork()
	if err != nil {
		return nil, 0, err
	}
	n.usage = usage
	return n.fetch(ctx, rawURL)
}

func publicNetwork() (sourceNetwork, error) {
	local, err := net.InterfaceAddrs()
	if err != nil {
		return sourceNetwork{}, errSourceAddress
	}
	n := sourceNetwork{
		lookup: net.DefaultResolver.LookupNetIP,
		dial:   (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		local:  make(map[netip.Addr]bool),
	}
	for _, addr := range local {
		if p, err := netip.ParsePrefix(addr.String()); err == nil {
			n.local[p.Addr().Unmap()] = true
		}
	}
	return n, nil
}
