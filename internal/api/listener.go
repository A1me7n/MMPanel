package api

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Configuration is supplied at startup, never by a request to the web UI.
// A selected certificate alone cannot expose a previously private listener.
type listenerInfo struct {
	Address         string `json:"address"`
	Loopback        bool   `json:"loopback"`
	TLS             bool   `json:"tls"`
	HTTPSAddress    string `json:"https_address"`
	HTTPSActive     bool   `json:"https_active"`
	HTTPSLoopback   bool   `json:"https_loopback"`
	HTTPSCloudflare bool   `json:"https_cloudflare"`
	HTTPSError      string `json:"https_error"`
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
	info := listenerInfo{Address: addr, Loopback: localAddress(addr), HTTPSAddress: origin, HTTPSCloudflare: origin != "", HTTPSLoopback: localAddress(origin)}
	if origin != "" && !info.Loopback {
		return errors.New("独立回源模式要求 -bind 使用 127.0.0.1 或 ::1，避免公开 HTTP 管理端口")
	}
	main, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer main.Close()
	srv := &http.Server{Addr: addr, Handler: a, ReadHeaderTimeout: 20 * time.Second}
	certName := a.st.GetSetting("tls_cert_name")
	info.TLS = origin == "" && certName != ""
	a.listener.Store(&info)
	if origin != "" {
		if edge := a.startOrigin(info); edge != nil {
			defer edge.Close()
		}
	}
	if info.TLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return a.keyPair(a.CertificateName(hello.ServerName, certName))
		}}
		log.Printf("MMPanel 主控已启动: https://%s", addr)
		return srv.ServeTLS(main, "", "")
	}
	log.Printf("MMPanel 主控已启动: http://%s", addr)
	return srv.Serve(main)
}
