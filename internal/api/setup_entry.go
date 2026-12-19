package api

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func listenPanel(addr string) (*net.TCPListener, error) {
	network := "tcp"
	if host, _, _ := net.SplitHostPort(addr); host == "0.0.0.0" {
		network = "tcp4"
	}
	tcp, err := net.ResolveTCPAddr(network, addr)
	if err != nil {
		return nil, err
	}
	return net.ListenTCP(network, tcp)
}

// Wildcard sockets already accept connections to the local interface. Never
// send the wildcard, a public IP or a browser-supplied address to Cloudflare.
func setupLoopback(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || port == "0" {
		return ""
	}
	switch host {
	case "0.0.0.0", "", "::":
		return net.JoinHostPort("127.0.0.1", port)
	}
	return ""
}

func (a *API) loopbackMarker() string {
	return filepath.Join(filepath.Dir(a.dbPath), ".tunnel-loopback")
}

// Keep the restriction outside SQLite so restoring an older database cannot
// silently publish the admin port. Only an operator with host access can undo it.
func (a *API) effectiveAddress(addr string) (string, error) {
	fi, err := os.Lstat(a.loopbackMarker())
	if os.IsNotExist(err) || localAddress(addr) {
		return addr, nil
	}
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("请检查主控数据目录中的 .tunnel-loopback 标记")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort("127.0.0.1", port), nil
}

// Called after the old HTTP server has stopped accepting connections. The
// authenticated Tunnel request is drained by Shutdown, not forcibly closed.
func (a *API) restrictListener(current *net.TCPListener, addr string) (*net.TCPListener, error) {
	local := setupLoopback(addr)
	if local == "" {
		return nil, errors.New("主控地址不支持自动切换")
	}
	current.Close()
	ln, err := listenPanel(local)
	if err == nil {
		var f *os.File
		f, err = os.OpenFile(a.loopbackMarker(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			err = f.Sync()
			closeErr := f.Close()
			if err == nil && closeErr == nil {
				return ln, nil
			}
			if err := os.Remove(a.loopbackMarker()); err != nil {
				ln.Close()
				return nil, errors.New("写入回环设置失败，请通过 SSH 检查数据目录")
			}
		}
		ln.Close()
	}
	prior, e := listenPanel(addr)
	if e != nil {
		return nil, errors.New("主控无法重新监听，请通过 SSH 检查端口与服务")
	}
	return prior, errors.New("无法保存回环设置或监听本机端口，已恢复原入口")
}

func (a *API) setupHandler() http.Handler {
	// Old installations keep their existing HTTP clients while moving to the
	// new HTTPS entry. Fresh installations never serve a public cleartext UI.
	strict := os.Getenv("MMPANEL_SETUP_HTTPS") == "1"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && !localAddress(r.RemoteAddr) {
			host, _, err := net.SplitHostPort(r.Host)
			direct := err == nil && net.ParseIP(host) != nil
			if direct && (r.Method == "GET" || r.Method == "HEAD") && r.URL.Path == "/" {
				http.Redirect(w, r, "https://"+r.Host+"/", http.StatusTemporaryRedirect)
				return
			}
			if strict || (direct && r.URL.Path == "/api/login") || (strings.HasPrefix(r.URL.Path, "/api/cf/") && r.Method != "GET") {
				writeErr(w, 403, "请使用临时 HTTPS 地址访问主控，核对安装时显示的证书指纹")
				return
			}
		}
		a.ServeHTTP(w, r)
	})
}
