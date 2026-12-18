package sb

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"

	"mmpanel/internal/xray"
)

// IsSingBoxProto 判断某协议是否走 sing-box 核心
func IsSingBoxProto(p string) bool {
	return p == "hysteria2" || p == "anytls" || p == "wireguard" || p == "tuic"
}

// BuildConfig 生成 sing-box 服务端配置
func BuildConfig(specs []xray.InboundSpec) map[string]any {
	var ins []any
	var statsInbounds []string
	var statsUsers []string
	for _, s := range specs {
		ins = append(ins, buildInbound(s))
		statsInbounds = append(statsInbounds, "in-"+s.Name)
		for _, c := range s.Clients {
			statsUsers = append(statsUsers, c.Email)
		}
	}
	if ins == nil {
		ins = []any{}
	}
	doc := map[string]any{
		"log":       map[string]any{"level": "warn", "timestamp": true},
		"inbounds":  ins,
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
		"experimental": map[string]any{
			"clash_api": map[string]any{"external_controller": "127.0.0.1:9090"},
		},
	}
	_ = statsInbounds
	_ = statsUsers
	return doc
}

func certPath(certName string) (string, string) {
	if certName == "" {
		return "/usr/local/etc/xray/cert.crt", "/usr/local/etc/xray/cert.key"
	}
	return "/usr/local/etc/xray/certs/" + certName + ".crt", "/usr/local/etc/xray/certs/" + certName + ".key"
}

func buildInbound(s xray.InboundSpec) map[string]any {
	tag := "in-" + s.Name
	cp, kp := certPath(s.CertName)
	tls := map[string]any{
		"enabled":          true,
		"certificate_path": cp,
		"key_path":         kp,
		"server_name":      defaultStr(s.SNI, defaultStr(s.ServerName, s.Host)),
	}
	users := []any{map[string]any{"name": "default", "password": s.Password}}
	for _, c := range s.Clients {
		users = append(users, map[string]any{"name": c.Email, "password": defaultStr(c.Password, s.Password)})
	}
	switch s.Protocol {
	case "hysteria2":
		in := map[string]any{
			"type": "hysteria2", "tag": tag, "listen": "::", "listen_port": s.Port,
			"users": users, "tls": tls,
		}
		if s.Target != "" { // obfs
			in["obfs"] = map[string]any{"type": s.Target, "password": s.PublicKey}
		}
		return in
	case "anytls":
		return map[string]any{
			"type": "anytls", "tag": tag, "listen": "::", "listen_port": s.Port,
			"users": users, "tls": tls,
		}
	case "tuic":
		tu := []any{map[string]any{"uuid": s.UUID, "password": s.Password}}
		for _, c := range s.Clients {
			tu = append(tu, map[string]any{"uuid": c.UUID, "password": defaultStr(c.Password, s.Password)})
		}
		return map[string]any{
			"type": "tuic", "tag": tag, "listen": "::", "listen_port": s.Port,
			"users": tu, "congestion_control": "bbr",
			"tls": map[string]any{"enabled": true, "certificate_path": cp, "key_path": kp, "alpn": []string{"h3"}},
		}

	}
	return map[string]any{}
}

func defaultStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// WireGuardConf 生成内核 wg-quick 的配置文件（sing-box 1.14 已不支持 wireguard 入站）
func WireGuardConf(s xray.InboundSpec, iface string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("Address = 172.19.0.1/24\n")
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", s.Port))
	b.WriteString("PrivateKey = " + s.PrivateKey + "\n")
	b.WriteString("PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o $(ip route show default | awk '{print $5; exit}') -j MASQUERADE\n")
	b.WriteString("PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o $(ip route show default | awk '{print $5; exit}') -j MASQUERADE\n\n")
	b.WriteString("[Peer]\nPublicKey = " + s.PublicKey + "\n")
	if s.ShortID != "" {
		b.WriteString("PresharedKey = " + s.ShortID + "\n")
	}
	b.WriteString("AllowedIPs = " + defaultStr(s.Target, "172.19.0.2/32") + "\n")
	return b.String()
}

// RandomBase64Key 32 字节 base64（wireguard 私钥格式）
func RandomBase64Key() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// ShareLink 生成 sing-box 系的分享链接
func ShareLink(s xray.InboundSpec, addr, label string) string {
	if label == "" {
		label = s.Name
	}
	q := url.Values{}
	switch s.Protocol {
	case "hysteria2":
		q.Set("sni", defaultStr(s.SNI, defaultStr(s.ServerName, s.Host)))
		if s.Target != "" {
			q.Set("obfs", s.Target)
			q.Set("obfs-password", s.PublicKey)
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	case "anytls":
		q.Set("sni", defaultStr(s.SNI, defaultStr(s.ServerName, s.Host)))
		return fmt.Sprintf("anytls://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	case "tuic":
		q.Set("sni", defaultStr(s.SNI, defaultStr(s.ServerName, s.Host)))
		q.Set("congestion_control", "bbr")
		q.Set("alpn", "h3")
		q.Set("udp_relay_mode", "native")
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", s.UUID, url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	case "wireguard":
		q.Set("public-key", s.ServerPublicKey)
		q.Set("address", defaultStr(s.Target, "172.19.0.2/32"))
		if s.ShortID != "" {
			q.Set("preshared-key", s.ShortID)
		}
		return fmt.Sprintf("wireguard://%s@%s:%d?%s#%s", url.QueryEscape(s.ClientPrivateKey), addr, s.Port, q.Encode(), url.PathEscape(label))
	}
	return ""
}

// ClashProxy 生成 Clash(mihomo) proxies 项
func ClashProxy(s xray.InboundSpec, addr, label string) map[string]any {
	if label == "" {
		label = s.Name
	}
	sni := defaultStr(s.SNI, defaultStr(s.ServerName, s.Host))
	switch s.Protocol {
	case "hysteria2":
		p := map[string]any{"name": label, "type": "hysteria2", "server": addr, "port": s.Port, "password": s.Password, "sni": sni}
		if s.Target != "" {
			p["obfs"] = s.Target
			p["obfs-password"] = s.PublicKey
		}
		return p
	case "anytls":
		return map[string]any{"name": label, "type": "anytls", "server": addr, "port": s.Port, "password": s.Password, "sni": sni, "client-fingerprint": "chrome"}
	case "tuic":
		return map[string]any{"name": label, "type": "tuic", "server": addr, "port": s.Port, "uuid": s.UUID,
			"password": s.Password, "sni": sni, "alpn": []string{"h3"}, "congestion-controller": "bbr", "udp-relay-mode": "native"}
	case "wireguard":
		return map[string]any{"name": label, "type": "wireguard", "server": addr, "port": s.Port,
			"private-key": s.ClientPrivateKey, "public-key": s.ServerPublicKey, "ip": defaultStr(s.Target, "172.19.0.2/32"),
			"udp": true}
	}
	return nil
}

// SingBoxOutbound 生成 sing-box 客户端 outbounds 项
func SingBoxOutbound(s xray.InboundSpec, addr, label string) map[string]any {
	if label == "" {
		label = s.Name
	}
	sni := defaultStr(s.SNI, defaultStr(s.ServerName, s.Host))
	switch s.Protocol {
	case "hysteria2":
		o := map[string]any{"type": "hysteria2", "tag": label, "server": addr, "server_port": s.Port,
			"password": s.Password, "tls": map[string]any{"enabled": true, "server_name": sni}}
		if s.Target != "" {
			o["obfs"] = map[string]any{"type": s.Target, "password": s.PublicKey}
		}
		return o
	case "anytls":
		return map[string]any{"type": "anytls", "tag": label, "server": addr, "server_port": s.Port,
			"password": s.Password, "tls": map[string]any{"enabled": true, "server_name": sni}}
	case "tuic":
		return map[string]any{"type": "tuic", "tag": label, "server": addr, "server_port": s.Port,
			"uuid": s.UUID, "password": s.Password, "congestion_control": "bbr",
			"tls": map[string]any{"enabled": true, "server_name": sni, "alpn": []string{"h3"}}}
	case "wireguard":
		// Modern sing-box uses WireGuard endpoints with an explicit peer.
		peer := map[string]any{"address": addr, "port": s.Port, "public_key": s.ServerPublicKey,
			"allowed_ips": []string{"0.0.0.0/0"}}
		if s.ShortID != "" {
			peer["pre_shared_key"] = s.ShortID
		}
		return map[string]any{"type": "wireguard", "tag": label, "private_key": s.ClientPrivateKey,
			"address": []string{defaultStr(s.Target, "172.19.0.2/32")}, "peers": []any{peer}}
	}
	return nil
}

var _ = strings.TrimSpace
