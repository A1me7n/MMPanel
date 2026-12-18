package sub

import (
	"fmt"
	"strings"

	"mmpanel/internal/xray"
)

func dstr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Surge 生成 Surge 配置片段
func Surge(entries []Entry) []byte {
	var lines []string
	lines = append(lines, "[Proxy]")
	var names []string
	for _, e := range entries {
		s := e.Spec
		host := e.Addr
		switch s.Protocol {
		case "vmess":
			l := fmt.Sprintf("%s = vmess, %s, %d, username=%s", e.Label, host, s.Port, s.UUID)
			if s.Security == "tls" {
				l += ", tls=true, sni=" + dstr(s.SNI, host)
			}
			if s.Transport == "ws" {
				l += ", ws=true, ws-path=" + dstr(s.Path, "/")
				if s.Host != "" {
					l += ", ws-headers=Host:" + s.Host
				}
			}
			lines = append(lines, l)
		case "vless":
			l := fmt.Sprintf("%s = vless, %s, %d, username=%s", e.Label, host, s.Port, s.UUID)
			if s.Security == "reality" {
				l += fmt.Sprintf(", tls=true, sni=%s, reality-opts=%s,%s", dstr(s.ServerName, dstr(s.SNI, host)), s.PublicKey, s.ShortID)
			} else if s.Security == "tls" {
				l += ", tls=true, sni=" + dstr(s.SNI, host)
			}
			if s.Transport == "ws" {
				l += ", ws=true, ws-path=" + dstr(s.Path, "/")
				if s.Host != "" {
					l += ", ws-headers=Host:" + s.Host
				}
			}
			lines = append(lines, l)
		case "trojan":
			lines = append(lines, fmt.Sprintf("%s = trojan, %s, %d, password=%s, sni=%s", e.Label, host, s.Port, s.Password, dstr(s.SNI, host)))
		case "shadowsocks":
			lines = append(lines, fmt.Sprintf("%s = ss, %s, %d, encrypt-method=%s, password=%s", e.Label, host, s.Port, dstr(s.Method, "2022-blake3-aes-128-gcm"), s.Password))
		default:
			continue
		}
		names = append(names, e.Label)
	}
	if len(names) == 0 {
		names = []string{"DIRECT"}
	}
	lines = append(lines, "", "[Proxy Group]", "🚀 节点选择 = select, "+strings.Join(names, ", ")+", DIRECT", "")
	lines = append(lines, "[Rule]", "GEOIP,CN,DIRECT", "FINAL,🚀 节点选择")
	return []byte(strings.Join(lines, "\n"))
}

// Loon 生成 Loon 配置片段
func Loon(entries []Entry) []byte {
	var lines []string
	lines = append(lines, "[Proxy]")
	var names []string
	for _, e := range entries {
		s := e.Spec
		host := e.Addr
		switch s.Protocol {
		case "vmess":
			l := fmt.Sprintf("%s = vmess, %s, %d, %s, transport=%s, ", e.Label, host, s.Port, s.UUID, dstr(s.Transport, "tcp"))
			l += "path=" + dstr(s.Path, "/") + ", "
			if s.Host != "" {
				l += "host=" + s.Host + ", "
			}
			if s.Security == "tls" {
				l += "over-tls=true, tls-name=" + dstr(s.SNI, host) + ", "
			}
			l += "skip-cert-verify=false"
			lines = append(lines, l)
		case "vless":
			l := fmt.Sprintf("%s = vless, %s, %d, %s, transport=%s, ", e.Label, host, s.Port, s.UUID, dstr(s.Transport, "tcp"))
			l += "path=" + dstr(s.Path, "/") + ", "
			if s.Host != "" {
				l += "host=" + s.Host + ", "
			}
			if s.Security == "reality" {
				l += fmt.Sprintf("over-tls=true, tls-name=%s, reality-opts=public-key:%s,short-id:%s, ", dstr(s.ServerName, dstr(s.SNI, host)), s.PublicKey, s.ShortID)
			} else if s.Security == "tls" {
				l += "over-tls=true, tls-name=" + dstr(s.SNI, host) + ", "
			}
			if s.Flow != "" {
				l += "flow=" + s.Flow + ", "
			}
			l += "skip-cert-verify=false"
			lines = append(lines, l)
		case "trojan":
			lines = append(lines, fmt.Sprintf("%s = trojan, %s, %d, %s, sni=%s, skip-cert-verify=false", e.Label, host, s.Port, s.Password, dstr(s.SNI, host)))
		case "shadowsocks":
			lines = append(lines, fmt.Sprintf("%s = Shadowsocks, %s, %d, %s, %s, udp=true", e.Label, host, s.Port, dstr(s.Method, "2022-blake3-aes-128-gcm"), s.Password))
		default:
			continue
		}
		names = append(names, e.Label)
	}
	if len(names) == 0 {
		names = []string{"DIRECT"}
	}
	lines = append(lines, "", "[Proxy Group]", "🚀 节点选择 = select, "+strings.Join(names, ", ")+", DIRECT", "")
	lines = append(lines, "[Rule]", "GEOIP,CN,DIRECT", "FINAL,🚀 节点选择")
	return []byte(strings.Join(lines, "\n"))
}

// QuantumultX 生成 Quantumult X 服务器列表
func QuantumultX(entries []Entry) []byte {
	var lines []string
	lines = append(lines, "[server_local]")
	for _, e := range entries {
		s := e.Spec
		host := e.Addr
		obfs := ""
		if s.Transport == "ws" {
			obfs = fmt.Sprintf(", obfs=wss, obfs-uri=%s, obfs-host=%s", dstr(s.Path, "/"), s.Host)
		}
		switch s.Protocol {
		case "vmess":
			lines = append(lines, fmt.Sprintf("vmess=%s:%d, method=chacha20-poly1305, password=%s, %s, tag=%s",
				host, s.Port, s.UUID, strings.TrimPrefix(obfs, ", "), e.Label))
		case "vless":
			l := fmt.Sprintf("vless=%s:%d, method=none, password=%s", host, s.Port, s.UUID)
			if s.Security == "tls" || s.Security == "reality" {
				l += ", tls-verification=true, tls-host=" + dstr(s.ServerName, dstr(s.SNI, host))
			}
			if s.Transport == "ws" {
				l += fmt.Sprintf(", obfs=wss, obfs-uri=%s, obfs-host=%s", dstr(s.Path, "/"), s.Host)
			}
			if s.Flow != "" {
				l += ", vless-flow=" + s.Flow
			}
			l += ", tag=" + e.Label
			lines = append(lines, l)
		case "trojan":
			lines = append(lines, fmt.Sprintf("trojan=%s:%d, password=%s, over-tls=true, tls-host=%s, tag=%s", host, s.Port, s.Password, dstr(s.SNI, host), e.Label))
		case "shadowsocks":
			lines = append(lines, fmt.Sprintf("shadowsocks=%s:%d, method=%s, password=%s, tag=%s", host, s.Port, dstr(s.Method, "2022-blake3-aes-128-gcm"), s.Password, e.Label))
		}
	}
	lines = append(lines, "", "[policy]", "static=🚀 节点选择: " + joinNames(entries))
	return []byte(strings.Join(lines, "\n"))
}

func joinNames(entries []Entry) string {
	var n []string
	for _, e := range entries {
		n = append(n, e.Label)
	}
	if len(n) == 0 {
		return "direct"
	}
	return strings.Join(n, ", ")
}

// Render 按 format 输出订阅内容与 Content-Type
func Render(entries []Entry, name, format string) ([]byte, string) {
	format = strings.ToLower(format)
	switch format {
	case "surge", "loon", "qx", "quantumultx":
		// Older per-user exports bypass the personal subscription preview.
		supported := make([]Entry, 0, len(entries))
		for _, e := range entries {
			if Supports(e, format) {
				supported = append(supported, e)
			}
		}
		entries = supported
	}
	switch format {
	case "clash", "mihomo", "clash-meta", "stash", "yaml":
		return Clash(entries, name), "text/yaml; charset=utf-8"
	case "singbox", "sing-box":
		return SingBox(entries, name), "application/json; charset=utf-8"
	case "surge":
		return Surge(entries), "text/plain; charset=utf-8"
	case "loon":
		return Loon(entries), "text/plain; charset=utf-8"
	case "quantumultx", "qx":
		return QuantumultX(entries), "text/plain; charset=utf-8"
	default:
		return V2Ray(entries), "text/plain; charset=utf-8"
	}
}

var _ = xray.InboundSpec{}
