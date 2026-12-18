package xray

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// Nodes without a managed TLS certificate rely on this local pair. Both
// renderers and the Agent's diagnostic use these exact, fixed paths.
const (
	DefaultCertPath = "/usr/local/etc/xray/cert.crt"
	DefaultKeyPath  = "/usr/local/etc/xray/cert.key"
)

// InboundSpec 是生成 xray 配置 / 分享链接用的统一入参
type InboundSpec struct {
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"` // vless / vmess / trojan / shadowsocks
	Port             int      `json:"port"`
	Transport        string   `json:"transport"` // tcp / ws
	Security         string   `json:"security"`  // none / tls / reality
	UUID             string   `json:"uuid,omitempty"`
	Flow             string   `json:"flow,omitempty"`
	Path             string   `json:"path,omitempty"`
	Host             string   `json:"host,omitempty"`
	SNI              string   `json:"sni,omitempty"`
	PrivateKey       string   `json:"private_key,omitempty"` // reality 私钥
	PublicKey        string   `json:"public_key,omitempty"`  // reality 公钥（下发给客户端）
	ShortID          string   `json:"short_id,omitempty"`
	ServerName       string   `json:"server_name,omitempty"`        // reality serverNames
	Target           string   `json:"target,omitempty"`             // reality target e.g. www.microsoft.com:443
	Password         string   `json:"password,omitempty"`           // trojan / ss
	Username         string   `json:"username,omitempty"`           // socks 用户名
	Method           string   `json:"method,omitempty"`             // ss 加密方式
	Mode             string   `json:"mode,omitempty"`               // xhttp mode
	CertName         string   `json:"cert_name,omitempty"`          // tls 用的证书名（证书库里）
	ClientPrivateKey string   `json:"client_private_key,omitempty"` // wireguard 客户端私钥
	ServerPublicKey  string   `json:"server_public_key,omitempty"`  // wireguard 服务端公钥
	Clients          []Client `json:"clients,omitempty"`            // 额外用户（多用户）
}

// Client 入站下的一个用户
type Client struct {
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Email    string `json:"email,omitempty"`
	Flow     string `json:"flow,omitempty"`
}

// BuildConfig 生成 xray 服务端配置
func BuildConfig(inbounds []InboundSpec) map[string]any {
	var ins []any
	for _, s := range inbounds {
		ins = append(ins, buildInbound(s))
	}
	ins = append(ins, map[string]any{
		"tag": "api", "listen": "127.0.0.1", "port": 10085,
		"protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1"},
	})
	return map[string]any{
		"log":   map[string]any{"loglevel": "warning"},
		"stats": map[string]any{},
		"api":   map[string]any{"tag": "api", "services": []string{"HandlerService", "StatsService"}},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds": ins,
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
				map[string]any{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "block"},
			},
		},
	}
}

func buildInbound(s InboundSpec) map[string]any {
	in := map[string]any{
		"tag":      fmt.Sprintf("in-%s", s.Name),
		"listen":   "0.0.0.0",
		"port":     s.Port,
		"protocol": s.Protocol,
		"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}},
	}

	switch s.Protocol {
	case "vless":
		clients := []any{}
		client := map[string]any{"id": s.UUID, "email": s.Name + "@mmpanel"}
		if s.Flow != "" {
			client["flow"] = s.Flow
		}
		clients = append(clients, client)
		for _, c := range s.Clients {
			cc := map[string]any{"id": defaultStr(c.UUID, s.UUID), "email": defaultStr(c.Email, s.Name+"@mmpanel")}
			if s.Flow != "" {
				cc["flow"] = s.Flow
			}
			clients = append(clients, cc)
		}
		in["settings"] = map[string]any{"clients": clients, "decryption": "none"}
	case "vmess":
		clients := []any{map[string]any{"id": s.UUID, "email": s.Name + "@mmpanel", "alterId": 0}}
		for _, c := range s.Clients {
			clients = append(clients, map[string]any{"id": defaultStr(c.UUID, s.UUID), "email": defaultStr(c.Email, s.Name+"@mmpanel"), "alterId": 0})
		}
		in["settings"] = map[string]any{"clients": clients}
	case "trojan":
		clients := []any{map[string]any{"password": s.Password, "email": s.Name + "@mmpanel"}}
		for _, c := range s.Clients {
			clients = append(clients, map[string]any{"password": defaultStr(c.Password, s.Password), "email": defaultStr(c.Email, s.Name+"@mmpanel")})
		}
		in["settings"] = map[string]any{"clients": clients}
	case "shadowsocks":
		in["settings"] = map[string]any{
			"method":   defaultStr(s.Method, "2022-blake3-aes-128-gcm"),
			"password": s.Password,
			"network":  "tcp,udp",
		}
	case "socks":
		accs := []any{}
		auth := "noauth"
		if s.Username != "" {
			auth = "password"
			accs = append(accs, map[string]any{"user": s.Username, "pass": s.Password})
		}
		in["settings"] = map[string]any{"auth": auth, "accounts": accs, "udp": true}
	}

	stream := map[string]any{"network": defaultStr(s.Transport, "tcp")}
	switch s.Security {
	case "reality":
		stream["security"] = "reality"
		rs := map[string]any{
			"show":        false,
			"dest":        defaultStr(s.Target, "www.microsoft.com:443"),
			"xver":        0,
			"serverNames": []string{defaultStr(s.ServerName, defaultStr(s.SNI, "www.microsoft.com"))},
			"privateKey":  s.PrivateKey,
			"shortIds":    []string{s.ShortID},
		}
		stream["realitySettings"] = rs
	case "tls":
		stream["security"] = "tls"
		certFile, keyFile := DefaultCertPath, DefaultKeyPath
		if s.CertName != "" {
			certFile = "/usr/local/etc/xray/certs/" + s.CertName + ".crt"
			keyFile = "/usr/local/etc/xray/certs/" + s.CertName + ".key"
		}
		stream["tlsSettings"] = map[string]any{
			"serverName": s.SNI,
			"certificates": []any{map[string]any{
				"certificateFile": certFile,
				"keyFile":         keyFile,
			}},
		}
	default:
		stream["security"] = "none"
	}
	if s.Transport == "ws" {
		stream["wsSettings"] = map[string]any{
			"path":    defaultStr(s.Path, "/"),
			"headers": map[string]any{"Host": s.Host},
		}
	}
	if s.Transport == "xhttp" {
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{
			"path": defaultStr(s.Path, "/"),
			"host": s.Host,
			"mode": defaultStr(s.Mode, "auto"),
		}
	}
	in["streamSettings"] = stream
	return in
}

func defaultStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ShareLink 生成 vless:// / vmess:// / trojan:// / ss:// 链接
func ShareLink(s InboundSpec, addr, label string) string {
	if label == "" {
		label = s.Name
	}
	q := url.Values{}
	switch s.Protocol {
	case "vless":
		q.Set("encryption", "none")
		q.Set("type", defaultStr(s.Transport, "tcp"))
		switch s.Security {
		case "reality":
			q.Set("security", "reality")
			q.Set("sni", defaultStr(s.ServerName, defaultStr(s.SNI, "www.microsoft.com")))
			q.Set("pbk", s.PublicKey)
			q.Set("sid", s.ShortID)
			q.Set("fp", "chrome")
			if s.Flow != "" {
				q.Set("flow", s.Flow)
			}
		case "tls":
			q.Set("security", "tls")
			q.Set("sni", s.SNI)
			if s.Flow != "" {
				q.Set("flow", s.Flow)
			}
		}
		if s.Transport == "ws" || s.Transport == "xhttp" {
			q.Set("path", defaultStr(s.Path, "/"))
			if s.Host != "" {
				q.Set("host", s.Host)
			}
			if s.Transport == "xhttp" {
				q.Set("mode", defaultStr(s.Mode, "auto"))
			}
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", s.UUID, addr, s.Port, q.Encode(), url.PathEscape(label))
	case "vmess":
		o := map[string]any{
			"v": "2", "ps": label, "add": addr, "port": fmt.Sprint(s.Port),
			"id": s.UUID, "aid": "0", "scy": "aes-128-gcm",
			"net": defaultStr(s.Transport, "tcp"), "type": "none",
			"host": s.Host, "path": defaultStr(s.Path, "/"),
			"tls": tlsFlag(s.Security), "sni": s.SNI,
		}
		b, _ := json.Marshal(o)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	case "trojan":
		q.Set("security", "tls")
		q.Set("sni", s.SNI)
		q.Set("type", defaultStr(s.Transport, "tcp"))
		if s.Transport == "ws" || s.Transport == "xhttp" {
			q.Set("path", defaultStr(s.Path, "/"))
			if s.Host != "" {
				q.Set("host", s.Host)
			}
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	case "shadowsocks":
		creds := base64.RawURLEncoding.EncodeToString([]byte(defaultStr(s.Method, "2022-blake3-aes-128-gcm") + ":" + s.Password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", creds, addr, s.Port, url.PathEscape(label))
	case "socks":
		cred := ""
		if s.Username != "" {
			cred = base64.RawURLEncoding.EncodeToString([]byte(s.Username+":"+s.Password)) + "@"
		}
		return fmt.Sprintf("socks://%s%s:%d#%s", cred, addr, s.Port, url.PathEscape(label))
	case "snell", "snell5":
		v := "4"
		if s.Protocol == "snell5" {
			v = "5"
		}
		q.Set("version", v)
		return fmt.Sprintf("snell://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	case "shadowtls":
		q.Set("version", "4")
		q.Set("shadow-tls-password", s.UUID)
		q.Set("shadow-tls-sni", defaultStr(s.SNI, "www.microsoft.com"))
		q.Set("shadow-tls-version", "3")
		return fmt.Sprintf("snell://%s@%s:%d?%s#%s", url.QueryEscape(s.Password), addr, s.Port, q.Encode(), url.PathEscape(label))
	}
	return ""
}

func tlsFlag(sec string) string {
	if sec == "tls" || sec == "reality" {
		return "tls"
	}
	return ""
}

// ClashProxy 生成 Clash(mihomo) proxies 项
func ClashProxy(s InboundSpec, addr, label string) map[string]any {
	if label == "" {
		label = s.Name
	}
	switch s.Protocol {
	case "vless":
		p := map[string]any{
			"name": label, "type": "vless", "server": addr, "port": s.Port,
			"uuid": s.UUID, "udp": true, "network": defaultStr(s.Transport, "tcp"),
		}
		if s.Flow != "" {
			p["flow"] = s.Flow
		}
		if s.Security == "reality" {
			p["tls"] = true
			p["servername"] = defaultStr(s.ServerName, defaultStr(s.SNI, "www.microsoft.com"))
			p["client-fingerprint"] = "chrome"
			p["reality-opts"] = map[string]any{"public-key": s.PublicKey, "short-id": s.ShortID}
		} else if s.Security == "tls" {
			p["tls"] = true
			p["servername"] = s.SNI
			p["client-fingerprint"] = "chrome"
		}
		if s.Transport == "ws" {
			p["ws-opts"] = map[string]any{"path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		if s.Transport == "xhttp" {
			p["network"] = "xhttp"
			p["xhttp-opts"] = map[string]any{"path": defaultStr(s.Path, "/"), "host": s.Host, "mode": defaultStr(s.Mode, "auto")}
		}
		return p
	case "vmess":
		p := map[string]any{
			"name": label, "type": "vmess", "server": addr, "port": s.Port,
			"uuid": s.UUID, "alterId": 0, "cipher": "aes-128-gcm", "udp": true,
			"network": defaultStr(s.Transport, "tcp"),
		}
		if s.Security == "tls" {
			p["tls"] = true
			p["servername"] = s.SNI
		}
		if s.Transport == "ws" {
			p["ws-opts"] = map[string]any{"path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		if s.Transport == "xhttp" {
			p["network"] = "xhttp"
			p["xhttp-opts"] = map[string]any{"path": defaultStr(s.Path, "/"), "host": s.Host, "mode": defaultStr(s.Mode, "auto")}
		}
		return p
	case "trojan":
		p := map[string]any{
			"name": label, "type": "trojan", "server": addr, "port": s.Port,
			"password": s.Password, "sni": s.SNI, "udp": true,
		}
		if s.Transport == "ws" {
			p["network"] = "ws"
			p["ws-opts"] = map[string]any{"path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		return p
	case "shadowsocks":
		return map[string]any{
			"name": label, "type": "ss", "server": addr, "port": s.Port,
			"cipher": defaultStr(s.Method, "2022-blake3-aes-128-gcm"), "password": s.Password, "udp": true,
		}
	case "socks":
		p := map[string]any{"name": label, "type": "socks5", "server": addr, "port": s.Port, "udp": true}
		if s.Username != "" {
			p["username"] = s.Username
			p["password"] = s.Password
		}
		return p
	case "snell", "snell5":
		v := 4
		if s.Protocol == "snell5" {
			v = 5
		}
		return map[string]any{"name": label, "type": "snell", "server": addr, "port": s.Port, "psk": s.Password, "version": v, "udp": true}
	case "shadowtls":
		return map[string]any{"name": label, "type": "snell", "server": addr, "port": s.Port, "psk": s.Password, "version": 4, "udp": true,
			"obfs-opts": map[string]any{"mode": "shadow-tls", "host": defaultStr(s.SNI, "www.microsoft.com"), "password": s.UUID, "version": 3}}
	}
	return nil
}

// SingBoxOutbound 生成 sing-box outbounds 项
func SingBoxOutbound(s InboundSpec, addr, label string) map[string]any {
	if s.Transport == "xhttp" {
		return nil
	}
	if label == "" {
		label = s.Name
	}
	switch s.Protocol {
	case "vless":
		o := map[string]any{
			"type": "vless", "tag": label, "server": addr, "server_port": s.Port, "uuid": s.UUID,
		}
		if s.Flow != "" {
			o["flow"] = s.Flow
		}
		tls := map[string]any{"enabled": s.Security != "none", "server_name": defaultStr(s.ServerName, s.SNI)}
		if s.Security == "reality" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			tls["reality"] = map[string]any{"enabled": true, "public_key": s.PublicKey, "short_id": s.ShortID}
		}
		if s.Security != "none" {
			o["tls"] = tls
		}
		if s.Transport == "ws" {
			o["transport"] = map[string]any{"type": "ws", "path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		return o
	case "vmess":
		o := map[string]any{"type": "vmess", "tag": label, "server": addr, "server_port": s.Port, "uuid": s.UUID, "security": "aes-128-gcm"}
		if s.Security == "tls" {
			o["tls"] = map[string]any{"enabled": true, "server_name": s.SNI}
		}
		if s.Transport == "ws" {
			o["transport"] = map[string]any{"type": "ws", "path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		return o
	case "trojan":
		o := map[string]any{"type": "trojan", "tag": label, "server": addr, "server_port": s.Port, "password": s.Password,
			"tls": map[string]any{"enabled": true, "server_name": s.SNI}}
		if s.Transport == "ws" {
			o["transport"] = map[string]any{"type": "ws", "path": defaultStr(s.Path, "/"), "headers": map[string]any{"Host": s.Host}}
		}
		return o
	case "shadowsocks":
		return map[string]any{"type": "shadowsocks", "tag": label, "server": addr, "server_port": s.Port,
			"method": defaultStr(s.Method, "2022-blake3-aes-128-gcm"), "password": s.Password}
	case "socks":
		o := map[string]any{"type": "socks", "tag": label, "server": addr, "server_port": s.Port, "version": "5"}
		if s.Username != "" {
			o["username"] = s.Username
			o["password"] = s.Password
		}
		return o
	}
	return nil
}

// ---------- 生成器辅助 ----------

func NewUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func RandomShortID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func ShadowsocksPassword(method string) string {
	var n int
	switch method {
	case "2022-blake3-aes-128-gcm":
		n = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		n = 32
	default:
		return RandomPassword()
	}
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.StdEncoding.EncodeToString(buf)
}

func RandomPassword() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var _ = strings.TrimSpace
