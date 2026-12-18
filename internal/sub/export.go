package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"mmpanel/internal/sb"
	"mmpanel/internal/xray"
)

const (
	unsupportedTransport = "此客户端格式无法保留节点的传输设置，请使用原始 V2Ray 链接"
	unsupportedXHTTP     = "sing-box 不支持 XHTTP，请使用 V2Ray 或支持 XHTTP 的 Mihomo"
	unsupportedTLS       = "此格式无法完整保留 TLS 或 REALITY 参数，请使用原始 V2Ray 链接"
	unsupportedOptions   = "有重复、无效或无法转换的扩展参数，请使用原始 V2Ray 链接"
	unsupportedProtocol  = "此协议暂不支持所选格式，请使用 V2Ray"
)

// structured returns only complete outbound records. Managed nodes have
// their own server-backed defaults. Never apply those defaults to a URI.
func structured(e Entry, sing bool) (map[string]any, string) {
	if e.OriginalURI != "" {
		if e.imported == nil {
			in, err := ParseImport(e.OriginalURI)
			if err != nil {
				return nil, unsupportedOptions
			}
			e.imported = &in
		}
		return e.imported.convert(e.Label, sing)
	}
	s := e.Spec
	if s.Transport == "raw" {
		s.Transport = "tcp"
	}
	if s.Security == "" {
		s.Security = "none"
	}
	switch s.Transport {
	case "xhttp":
		if sing {
			return nil, unsupportedXHTTP
		}
		if s.Protocol != "vless" || !xhttpMode(s.Mode) {
			return nil, unsupportedTransport
		}
	case "ws":
		if s.Protocol != "vless" && s.Protocol != "vmess" && s.Protocol != "trojan" {
			return nil, unsupportedTransport
		}
	case "udp":
		if s.Protocol != "hysteria2" && s.Protocol != "tuic" && s.Protocol != "wireguard" {
			return nil, unsupportedTransport
		}
	case "", "tcp":
	default:
		return nil, unsupportedTransport
	}
	if s.Security == "reality" && s.Protocol != "vless" || s.Security == "tls" && (s.Protocol == "socks" || s.Protocol == "shadowsocks") {
		return nil, unsupportedTLS
	}
	if s.Flow != "" && (s.Protocol != "vless" || s.Transport != "" && s.Transport != "tcp") {
		return nil, unsupportedTransport
	}
	var p map[string]any
	if sing {
		p = xray.SingBoxOutbound(s, e.Addr, e.Label)
		if p == nil {
			p = sb.SingBoxOutbound(s, e.Addr, e.Label)
		}
	} else {
		p = xray.ClashProxy(s, e.Addr, e.Label)
		if p == nil {
			p = sb.ClashProxy(s, e.Addr, e.Label)
		}
	}
	if p == nil {
		return nil, unsupportedProtocol
	}
	return p, ""
}

// A query key must be consumed exactly once. Ambiguous aliases and unknown
// fields are rejected instead of being ignored by one of the renderers.
type exportOptions map[string]string

func (q exportOptions) take(keys ...string) string {
	for _, k := range keys {
		if value, ok := q[k]; ok {
			delete(q, k)
			return value
		}
	}
	return ""
}

func (q exportOptions) flag(keys ...string) (bool, bool) {
	switch strings.ToLower(q.take(keys...)) {
	case "1", "true":
		return true, true
	case "", "0", "false":
		return false, true
	}
	return false, false
}

func (in Imported) vmessOptions() (exportOptions, bool) {
	q := exportOptions{}
	for k, raw := range in.vmess {
		switch k {
		case "v", "ps", "add", "port", "id":
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			if k != "aid" && k != "allowInsecure" && k != "insecure" {
				return nil, false
			}
			s = string(raw)
		}
		if s == "" {
			continue
		}
		switch k {
		case "net":
			k = "type"
		case "type":
			k = "headerType"
		case "tls":
			k = "security"
		}
		if _, exists := q[k]; exists {
			return nil, false
		}
		q[k] = s
	}
	return q, true
}

func (in Imported) options() (exportOptions, string, string, bool) {
	if in.vmess != nil {
		q, ok := in.vmessOptions()
		return q, vmessField(in.vmess["id"]), "", ok
	}
	raw, _, _ := strings.Cut(in.URI, "#")
	if in.Protocol == "shadowsocks" && !strings.Contains(raw, "@") {
		_, encoded, _ := strings.Cut(raw, "://")
		creds := string(importBase64(encoded))
		split := strings.LastIndexByte(creds, '@')
		if split < 0 {
			return nil, "", "", false
		}
		method, pass, ok := strings.Cut(creds[:split], ":")
		return exportOptions{}, method, pass, ok
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path != "" && u.Path != "/" {
		return nil, "", "", false
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, "", "", false
	}
	q := exportOptions{}
	for k, v := range values {
		if k == "" || len(v) != 1 {
			return nil, "", "", false
		}
		q[k] = v[0]
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	switch in.Protocol {
	case "socks", "shadowsocks":
		if user != "" && !hasPass {
			decoded := string(importBase64(user))
			if !validImportText(decoded) {
				return nil, "", "", false
			}
			user, pass, hasPass = strings.Cut(decoded, ":")
			if !hasPass {
				return nil, "", "", false
			}
		}
	case "tuic":
	case "trojan", "hysteria2", "anytls":
		if hasPass {
			user += ":" + pass
			pass = ""
		}
	default:
		if hasPass {
			return nil, "", "", false
		}
	}
	return q, user, pass, true
}

func vmessField(raw json.RawMessage) string {
	var text string
	_ = json.Unmarshal(raw, &text)
	return text
}

type outbound struct {
	sing     bool
	protocol string
	data     map[string]any
}

func (o outbound) key(clash, sing string) string {
	if o.sing {
		return sing
	}
	return clash
}

func (in Imported) convert(label string, sing bool) (map[string]any, string) {
	if label == "" {
		label = in.Name
	}
	if sing && in.Transport == "xhttp" {
		return nil, unsupportedXHTTP
	}
	q, user, pass, ok := in.options()
	if !ok {
		return nil, unsupportedOptions
	}
	p := map[string]any{"type": in.Protocol, "server": in.Address}
	o := outbound{sing, in.Protocol, p}
	p[o.key("name", "tag")] = label
	p[o.key("port", "server_port")] = in.Port
	switch in.Protocol {
	case "socks":
		if sing {
			p["version"] = "5"
		} else {
			p["type"] = "socks5"
			p["udp"] = true
		}
		if (user == "") != (pass == "") {
			return nil, unsupportedOptions
		}
		if user != "" {
			p["username"], p["password"] = user, pass
		}
	case "shadowsocks":
		if !sing {
			p["type"] = "ss"
			p["udp"] = true
		}
		if q["plugin"] != "" {
			return nil, "暂不转换带插件的 Shadowsocks 节点，请使用原始链接"
		}
		if !ssMethod(user, pass) {
			return nil, "Shadowsocks 加密方式或密钥不适用于此客户端"
		}
		p[o.key("cipher", "method")], p["password"] = user, pass
	case "vless", "vmess", "trojan", "hysteria2", "tuic", "anytls":
		if reason := o.configure(q, user, pass); reason != "" {
			return nil, reason
		}
	default:
		return nil, unsupportedProtocol
	}
	if len(q) != 0 {
		return nil, unsupportedOptions
	}
	return p, ""
}

func ssMethod(method, pass string) bool {
	switch method {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
		return pass != ""
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		size := 32
		if method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		for key := range strings.SplitSeq(pass, ":") {
			data, err := base64.StdEncoding.DecodeString(key)
			if err != nil || len(data) != size {
				return false
			}
		}
		return true
	}
	return false
}

// Some clients accept Xray's short custom IDs, others reject the entire
// profile. Keep those IDs intact in URI feeds and avoid guessing a UUID.
func shareUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

func (o outbound) configure(q exportOptions, user, pass string) string {
	p := o.data
	if (o.protocol == "vless" || o.protocol == "vmess" || o.protocol == "tuic") && !shareUUID(user) {
		return "用户 ID 不是标准 UUID，请使用原始 V2Ray 链接"
	}
	sec := q.take("security")
	network := q.take("type")
	if o.protocol == "tuic" || o.protocol == "hysteria2" {
		if network != "" && network != "udp" {
			return unsupportedTransport
		}
		network = "udp"
	}
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if o.protocol != "vless" && o.protocol != "vmess" {
		if sec == "" {
			sec = "tls"
		}
		if sec != "tls" {
			return unsupportedTLS
		}
	}
	switch o.protocol {
	case "vless":
		enc := q.take("encryption")
		if enc != "" && enc != "none" {
			return "此格式暂不转换 VLESS 扩展加密，请使用原始链接"
		}
		p["uuid"] = user
		if flow := q.take("flow"); flow != "" {
			if flow != "xtls-rprx-vision" || network != "tcp" || (sec != "tls" && sec != "reality") {
				return unsupportedTransport
			}
			p["flow"] = flow
		}
	case "vmess":
		p["uuid"] = user
		cipher := q.take("scy", "encryption")
		switch cipher {
		case "":
			cipher = "auto"
		case "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
		default:
			return unsupportedOptions
		}
		p[o.key("cipher", "security")] = cipher
		aid := 0
		if s := q.take("aid", "alterId"); s != "" {
			var err error
			aid, err = strconv.Atoi(s)
			if err != nil || aid < 0 || aid > 65535 {
				return unsupportedOptions
			}
		}
		p[o.key("alterId", "alter_id")] = aid
	case "trojan", "anytls":
		p["password"] = user
	case "hysteria2":
		p["password"] = user
		method, secret := q.take("obfs"), q.take("obfs-password")
		if method != "" || secret != "" {
			if method != "salamander" || secret == "" {
				return unsupportedOptions
			}
			if o.sing {
				p["obfs"] = map[string]any{"type": method, "password": secret}
			} else {
				p["obfs"], p["obfs-password"] = method, secret
			}
		}
	case "tuic":
		p["uuid"], p["password"] = user, pass
		if cc := q.take("congestion_control", "congestion-controller"); cc != "" {
			if cc != "bbr" && cc != "cubic" && cc != "new_reno" {
				return unsupportedOptions
			}
			p[o.key("congestion-controller", "congestion_control")] = cc
		}
		if relay := q.take("udp_relay_mode", "udp-relay-mode"); relay != "" {
			if relay != "native" && relay != "quic" {
				return unsupportedOptions
			}
			p[o.key("udp-relay-mode", "udp_relay_mode")] = relay
		}
	}
	if !o.tls(q, sec) {
		return unsupportedTLS
	}
	switch o.protocol {
	case "vless", "vmess", "trojan":
		if !o.sing {
			p["udp"] = true
		}
		if !o.transport(q, network) {
			return unsupportedTransport
		}
	case "anytls":
		if network != "tcp" {
			return unsupportedTransport
		}
	}
	return ""
}

func (o outbound) tls(q exportOptions, sec string) bool {
	if sec == "" || sec == "none" {
		return true
	}
	reality := sec == "reality"
	if sec != "tls" && !(reality && o.protocol == "vless") {
		return false
	}
	tls := o.data
	if o.sing {
		tls = map[string]any{"enabled": true}
		o.data["tls"] = tls
	} else if o.protocol == "vmess" || o.protocol == "vless" {
		tls["tls"] = true
	}
	sni := q.take("sni", "servername", "peer")
	if sni != "" {
		key := "sni"
		if o.protocol == "vless" || o.protocol == "vmess" {
			key = "servername"
		}
		tls[o.key(key, "server_name")] = sni
	}
	insecure, ok := q.flag("allowInsecure", "insecure", "skip-cert-verify")
	if !ok || reality && insecure {
		return false
	}
	if insecure {
		tls[o.key("skip-cert-verify", "insecure")] = true
	}
	if alpn := q.take("alpn"); alpn != "" {
		values := strings.Split(alpn, ",")
		for _, value := range values {
			if value == "" || strings.TrimSpace(value) != value || len(value) > 255 {
				return false
			}
		}
		tls["alpn"] = values
	}
	fp := q.take("fp", "client-fingerprint")
	if fp == "" && reality {
		fp = "chrome"
	}
	if fp != "" {
		if o.protocol == "tuic" || o.protocol == "hysteria2" {
			return false
		}
		switch fp {
		case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random":
		default:
			return false
		}
		if o.sing {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		} else {
			tls["client-fingerprint"] = fp
		}
	}
	if reality {
		pbk, sid := q.take("pbk"), q.take("sid")
		if sni == "" || len(importBase64(pbk)) != 32 {
			return false
		}
		opts := map[string]any{o.key("public-key", "public_key"): pbk, o.key("short-id", "short_id"): sid}
		if o.sing {
			opts["enabled"] = true
		}
		tls[o.key("reality-opts", "reality")] = opts
	}
	return true
}

func xhttpMode(mode string) bool {
	switch mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
		return true
	}
	return false
}

func (o outbound) transport(q exportOptions, network string) bool {
	if hdr := q.take("headerType"); hdr != "" && hdr != "none" && !(network == "grpc" && hdr == "gun") {
		return false
	}
	if !o.sing {
		o.data["network"] = network
	}
	path, host := q.take("path"), q.take("host")
	switch network {
	case "tcp":
		return (path == "" || path == "/") && host == ""
	case "ws", "httpupgrade":
		if path == "" {
			path = "/"
		}
		opts := map[string]any{"path": path}
		if host != "" {
			if network == "httpupgrade" && o.sing {
				opts["host"] = host
			} else {
				opts["headers"] = map[string]any{"Host": host}
			}
		}
		if o.sing {
			opts["type"] = network
			o.data["transport"] = opts
		} else {
			if network == "httpupgrade" {
				o.data["network"] = "ws"
				opts["v2ray-http-upgrade"] = true
			}
			o.data["ws-opts"] = opts
		}
	case "grpc":
		if host != "" {
			return false
		}
		service := q.take("serviceName")
		if path != "" {
			if service != "" || o.protocol != "vmess" {
				return false
			}
			service = path
		}
		if mode := q.take("mode"); mode != "" && mode != "gun" {
			return false
		}
		if o.sing {
			o.data["transport"] = map[string]any{"type": "grpc", "service_name": service}
		} else {
			o.data["grpc-opts"] = map[string]any{"grpc-service-name": service}
		}
	case "xhttp":
		mode := q.take("mode")
		if o.sing || o.protocol != "vless" || !xhttpMode(mode) {
			return false
		}
		if extra := q.take("extra"); extra != "" && extra != "{}" {
			return false
		}
		if path == "" {
			path = "/"
		}
		if mode == "" {
			mode = "auto"
		}
		o.data["xhttp-opts"] = map[string]any{"path": path, "host": host, "mode": mode}
	default:
		return false
	}
	return true
}
