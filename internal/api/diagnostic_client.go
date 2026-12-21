package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"mmpanel/internal/sb"
	"mmpanel/internal/xray"
)

// Only generate a client outbound from well-defined subscription fields.
// In particular never copy server-side keys, extra clients, files or raw JSON.
func probeOutbound(sp xray.InboundSpec, ip string) (string, map[string]any) {
	if sp.Protocol == "vless" && sp.Transport == "xhttp" && sp.Security == "reality" {
		name := sp.ServerName
		if name == "" {
			name = sp.SNI
		}
		mode := sp.Mode
		if mode == "" {
			mode = "auto"
		}
		user := map[string]string{"id": sp.UUID, "encryption": "none"}
		next := map[string]any{"address": ip, "port": sp.Port, "users": []any{user}}
		reality := map[string]string{"serverName": name, "fingerprint": "chrome", "publicKey": sp.PublicKey, "shortId": sp.ShortID}
		stream := map[string]any{"network": "xhttp", "security": "reality", "realitySettings": reality, "xhttpSettings": map[string]string{"path": sp.Path, "host": sp.Host, "mode": mode}}
		return "xray", map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{next}}, "streamSettings": stream}
	}
	switch sp.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks":
		if sp.Security == "none" && sp.Protocol == "vless" {
			return "", nil
		}
		return "sing-box", xray.SingBoxOutbound(sp, ip, "probe")
	case "hysteria2", "tuic", "anytls":
		return "sing-box", sb.SingBoxOutbound(sp, ip, "probe")
	}
	return "", nil
}

func clientConfig(core string, out map[string]any, port int, password string) ([]byte, error) {
	var in map[string]any
	if core == "xray" {
		account := map[string]string{"user": "check", "pass": password}
		in = map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": map[string]any{"auth": "password", "accounts": []any{account}}}
	} else {
		user := map[string]string{"username": "check", "password": password}
		in = map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": port, "users": []any{user}}
	}
	return json.Marshal(map[string]any{"inbounds": []any{in}, "outbounds": []any{out}})
}

// No shell, no inherited credentials, no management socket and no direct
// outbound. A short-lived loopback client has one random password per check.
func probeClient(parent context.Context, sp xray.InboundSpec, ip, target string) (string, string) {
	return timedProbeClient(parent, sp, ip, target, nil)
}

func timedProbeClient(parent context.Context, sp xray.InboundSpec, ip, target string, latency *int64) (string, string) {
	core, out := probeOutbound(sp, ip)
	if out == nil {
		return "unknown", "此组合未提供自动回测，请用对应客户端验证"
	}
	executable, err := exec.LookPath(core)
	if err != nil || !filepath.IsAbs(executable) {
		return "unknown", "主控缺少 " + core + "，请在主控安装对应客户端内核后重试"
	}
	if parent.Err() != nil {
		return "unknown", "本轮已超时，请单独体检"
	}
	dir, err := os.MkdirTemp("", "mmpanel-probe-")
	if err != nil {
		return "unknown", "无法创建私有临时目录"
	}
	defer os.RemoveAll(dir)
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "unknown", "无法分配本地临时端口"
	}
	defer reserve.Close()
	addr := reserve.Addr().String()
	password := rand.Text()
	cfg, err := clientConfig(core, out, reserve.Addr().(*net.TCPAddr).Port, password)
	if err != nil || os.WriteFile(filepath.Join(dir, "client.json"), cfg, 0600) != nil {
		return "unknown", "无法准备临时客户端配置"
	}
	ctx, cancel := context.WithTimeout(parent, 16*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "run", "-c", "client.json")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir}
	for _, key := range []string{"SYSTEMROOT", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+v)
		}
	}
	reserve.Close()
	if cmd.Start() != nil {
		return "unknown", "无法启动主控上的 " + core
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		select {
		case <-done:
			return "unknown", core + " 客户端启动失败，请检查内核版本及协议参数"
		case <-ctx.Done():
			return "unknown", "体检已超时或取消"
		case <-timer.C:
			return "unknown", "临时客户端启动超时"
		case <-tick.C:
			c, err := net.DialTimeout("tcp4", addr, 90*time.Millisecond)
			if err == nil {
				c.Close()
				break wait
			}
		}
	}
	// The sole request goes back to the controller's public asset through the
	// node. Do not follow redirects or send login credentials to the endpoint.
	proxy := &url.URL{Scheme: "socks5", Host: addr, User: url.UserPassword("check", password)}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "unknown", "未配置有效的 HTTPS 测试地址"
	}
	start := time.Now()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if parent.Err() != nil {
			return "unknown", "本轮超时，请单独体检"
		}
		return "fail", core + " 未通过节点完成 HTTPS 请求，请核对协议、证书和节点到面板的回程"
	}
	defer resp.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || resp.StatusCode != 200 || !bytes.HasPrefix(bytes.TrimSpace(buf), []byte("<svg")) {
		return "warn", "目标响应与面板图标不符（HTTP " + strconv.Itoa(resp.StatusCode) + "），请核对回源、访问限制和重定向"
	}
	ms := time.Since(start).Milliseconds()
	if latency != nil {
		*latency = ms
	}
	return "pass", fmt.Sprintf("%s 经节点请求面板图标成功 · HTTPS 200 · %d ms", core, ms)
}
