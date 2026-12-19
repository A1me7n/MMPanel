package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The UI can narrow a wildcard listener to loopback, never widen it.
type listenerInfo struct {
	Address         string `json:"address"`
	Loopback        bool   `json:"loopback"`
	TLS             bool   `json:"tls"`
	HTTPSAddress    string `json:"https_address"`
	HTTPSActive     bool   `json:"https_active"`
	HTTPSLoopback   bool   `json:"https_loopback"`
	HTTPSCloudflare bool   `json:"https_cloudflare"`
	HTTPSError      string `json:"https_error"`
	SetupHTTPS      bool   `json:"setup_https,omitempty"`
	restart         func(string)
	restrict        func() error
}

func localAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func (a *API) keyPair(name string) (*tls.Certificate, error) {
	if name == "" {
		return nil, errors.New("未选择服务证书")
	}
	c, err := a.st.GetCertByName(name)
	if err != nil || c == nil {
		return nil, errors.New("无法读取服务证书")
	}
	cert, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func (a *API) originAllowed(host string) bool {
	if host == "" {
		return false
	}
	if sub := a.subscriptionHost.Load(); sub != nil && sub.name == host {
		return true
	}
	panel, err := url.Parse(a.st.GetSetting(panelBaseKey))
	return err == nil && panel.Scheme == "https" && strings.EqualFold(strings.TrimSuffix(panel.Hostname(), "."), host)
}

func (a *API) originCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.Conn == nil || !isCloudflarePeer(hello.Conn.RemoteAddr()) {
		return nil, errors.New("需要 Cloudflare 回源连接")
	}
	host := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	return a.originPair(host)
}

func (a *API) originPair(host string) (*tls.Certificate, error) {
	if !a.originAllowed(host) {
		return nil, errors.New("未绑定此回源域名")
	}
	cert, err := a.keyPair(a.CertificateName(host, ""))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if cert.Leaf == nil || now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) || cert.Leaf.VerifyHostname(host) != nil {
		return nil, errors.New("回源证书与域名不匹配或已过期")
	}
	return cert, nil
}

// Check each request as well as the handshake. A pooled connection or a
// resumed TLS session must not allow other hosts to reach the panel.
func (a *API) serveOrigin(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	host := requestHostname(r)
	if err != nil || !isCloudflareIP(ip) || r.TLS == nil || !strings.EqualFold(strings.TrimSuffix(r.TLS.ServerName, "."), host) || !a.originAllowed(host) {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("X-Forwarded-Proto") != "https" {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusPermanentRedirect)
		} else {
			http.Error(w, "HTTPS required", http.StatusForbidden)
		}
		return
	}
	// Do not take the first entry in a visitor-controlled X-Forwarded-For chain.
	r.Header.Del("X-Forwarded-For")
	r = withVerifiedCFClient(r)
	w.Header().Set("Cache-Control", "private, no-store")
	a.ServeHTTP(w, r)
}

func (a *API) startOrigin(info listenerInfo) *http.Server {
	ln, err := net.Listen("tcp", info.HTTPSAddress)
	if err != nil {
		info.HTTPSError = "回源端口监听失败，请检查端口占用及监听地址"
		a.listener.Store(&info)
		log.Printf("Cloudflare 回源入口启动失败，主控仍仅限本机访问: %v", err)
		return nil
	}
	info.HTTPSActive = true
	a.listener.Store(&info)
	srv := &http.Server{
		Addr:              info.HTTPSAddress,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		Handler:           http.NewCrossOriginProtection().Handler(http.HandlerFunc(a.serveOrigin)),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: a.originCert, SessionTicketsDisabled: true},
	}
	go func() {
		if e := srv.ServeTLS(ln, "", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
			log.Printf("Cloudflare 回源入口已停止: %v", e)
			stopped := info
			stopped.HTTPSActive = false
			stopped.HTTPSError = "回源服务已停止，请检查主控日志"
			a.listener.Store(&stopped)
		}
	}()
	log.Printf("Cloudflare HTTPS 回源入口已监听 %s", info.HTTPSAddress)
	return srv
}

// ServePanel keeps single-listener behavior unless the operator explicitly
// configures a Cloudflare origin. In that mode the local Agent and SSH tunnel
// keep their original loopback HTTP connection, including after a restart.
func (a *API) ServePanel(addr, origin string) error {
	addr, err := a.effectiveAddress(addr)
	if err != nil {
		return err
	}
	info := listenerInfo{Address: addr, Loopback: localAddress(addr), HTTPSAddress: origin, HTTPSCloudflare: origin != "", HTTPSLoopback: localAddress(origin)}
	if origin != "" && !info.Loopback {
		return errors.New("独立回源模式要求 -bind 使用 127.0.0.1 或 ::1，避免公开 HTTP 管理端口")
	}
	main, err := listenPanel(addr)
	if err != nil {
		return err
	}
	defer main.Close()
	certName, err := a.st.ReadSetting("tls_cert_name")
	if err != nil {
		return errors.New("无法读取面板证书设置")
	}
	if origin != "" {
		a.listener.Store(&info)
		if edge := a.startOrigin(info); edge != nil {
			defer edge.Close()
		} else if a.OnReady != nil {
			return errors.New("更新后无法绑定独立回源端口")
		}
	}
	if s := a.tunnel.Load(); s != nil {
		a.connector.Resume(a.dbPath, s.Ref.ID)
	}
	return a.serveMain(context.Background(), main, info, certName)
}

// Shutdown must wake Accept without giving up the port between HTTP and HTTPS.
// The outer serve loop owns the socket across protocol changes.
type panelSocket struct{ *net.TCPListener }

func (s panelSocket) Close() error { return s.SetDeadline(time.Now()) }

func (a *API) serveMain(ctx context.Context, main *net.TCPListener, initial listenerInfo, certName string) error {
	defer func() { main.Close() }()
	type change struct {
		cert   string
		result chan error
	}
	var temporary *tls.Config
	var reply chan error
	var switchErr error
	if setupLoopback(initial.Address) != "" && certName == "" {
		cfg, fingerprint, err := setupCertificate(a.dbPath)
		if err != nil {
			return err
		}
		temporary = cfg
		log.Printf("MMPanel setup HTTPS SHA256=%s", fingerprint)
	}
	for ready := a.OnReady; ; ready = nil {
		info := initial
		srv := &http.Server{Addr: info.Address, Handler: a, ReadHeaderTimeout: 20 * time.Second}
		var ln net.Listener = panelSocket{main}
		next := make(chan change, 1)
		if info.HTTPSAddress == "" {
			info.TLS = certName != ""
			switchWeb := func(c change) {
				next <- c
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					if err := srv.Shutdown(ctx); err != nil {
						_ = srv.Close()
					}
				}()
			}
			info.restart = func(name string) { switchWeb(change{cert: name}) }
			if !info.TLS && temporary != nil && !info.Loopback {
				info.SetupHTTPS = true
				srv.Handler = a.setupHandler()
				ln = setupListener(ln, temporary)
				info.restrict = func() error {
					result := make(chan error, 1)
					switchWeb(change{result: result})
					return <-result
				}
			}
			a.listener.Store(&info)
		}
		if reply != nil {
			reply <- switchErr
			reply = nil
		}
		stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
		err := a.serveWeb(srv, ln, info, certName, ready)
		stop()
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		select {
		case c := <-next:
			if c.result != nil {
				replacement, e := a.restrictListener(main, info.Address)
				if replacement == nil {
					c.result <- e
					return e
				}
				main = replacement
				if e == nil {
					initial = listenerInfo{Address: setupLoopback(info.Address), Loopback: true}
				}
				reply, switchErr = c.result, e
				continue
			}
			certName = c.cert
			if err := main.SetDeadline(time.Time{}); err != nil {
				return err
			}
		default:
			return err
		}
	}
}

func (a *API) serveWeb(srv *http.Server, main net.Listener, info listenerInfo, certName string, ready func() error) error {
	if info.TLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return a.keyPair(a.CertificateName(hello.ServerName, certName))
		}}
		log.Printf("MMPanel 主控已启动: https://%s", info.Address)
	} else if info.SetupHTTPS {
		log.Printf("MMPanel 临时 HTTPS 入口已启动: https://%s，Tunnel 使用本机 HTTP", info.Address)
	} else {
		log.Printf("MMPanel 主控已启动: http://%s", info.Address)
	}
	serve := func() error {
		if info.TLS {
			return srv.ServeTLS(main, "", "")
		}
		return srv.Serve(main)
	}
	if ready == nil {
		return serve()
	}
	// Test the real handler through the just-bound socket before committing a
	// trial. Never use a proxy, follow redirects, or dial a configured domain.
	done := make(chan error, 1)
	go func() { done <- serve() }()
	if err := a.checkTrial(main.Addr(), certName, info.HTTPSAddress != ""); err != nil {
		_ = srv.Close()
		return fmt.Errorf("更新后主控自检失败: %w", err)
	}
	if err := ready(); err != nil {
		_ = srv.Close()
		return err
	}
	return <-done
}

func (a *API) checkTrial(address net.Addr, certName string, edge bool) error {
	host, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
		if ip.To4() == nil {
			host = "::1"
		}
	}
	var domain string
	if u, e := url.Parse(a.st.GetSetting(panelBaseKey)); e == nil {
		domain = u.Hostname()
	}
	tr := &http.Transport{DisableKeepAlives: true}
	scheme := "http"
	if edge && domain != "" && certName != "" {
		if _, err := a.originPair(domain); err != nil {
			return err
		}
	}
	if !edge && certName != "" {
		pair, err := a.keyPair(certName)
		if err != nil || pair.Leaf == nil {
			return errors.New("无法加载主控证书")
		}
		leaf := pair.Leaf
		if domain == "" {
			if len(leaf.DNSNames) > 0 {
				domain = strings.Replace(leaf.DNSNames[0], "*.", "check.", 1)
			} else if len(leaf.IPAddresses) > 0 {
				domain = leaf.IPAddresses[0].String()
			}
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: domain}
		scheme = "https"
	}
	cl := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(scheme + "://" + net.JoinHostPort(host, port) + "/assets/mark.svg")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "image/svg+xml") {
		return errors.New("主控静态资源响应异常")
	}
	return nil
}
