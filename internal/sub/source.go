package sub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const maxSourceNodes = 256

var clashSourceKey = regexp.MustCompile(`(?m)^[\t ]*(?:proxies|"proxies"|'proxies')[\t ]*:`)

var (
	ErrSourceEmpty  = errors.New("订阅中没有可导入的节点，请尝试 v2rayN 通用订阅格式")
	ErrSourceCount  = errors.New("单个订阅源最多支持 256 条节点，请在上游筛选后再试")
	ErrSourceFormat = errors.New("订阅内容无效，请检查订阅格式或切换到 v2rayN 通用格式")
)

type sourceList struct {
	nodes   []Imported
	seen    map[string]bool
	skipped int
}

func (s *sourceList) add(raw string) error {
	if len(s.nodes)+s.skipped >= maxSourceNodes {
		return ErrSourceCount
	}
	in, err := ParseImport(strings.Clone(raw))
	if err != nil {
		s.skipped++
		return nil
	}
	key := in.Fingerprint()
	if s.seen[key] {
		s.skipped++
		return nil
	}
	s.seen[key] = true
	s.nodes = append(s.nodes, in)
	return nil
}

// ParseSource never fetches providers, follows links or returns parser errors
// containing content. Unrepresentable entries are counted rather than guessed.
func ParseSource(data []byte) ([]Imported, int, error) {
	if len(data) > 2<<20 {
		return nil, 0, ErrSourceFormat
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if !bytes.ContainsRune(data, ':') {
		text := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\n', '\r':
				return -1
			}
			return r
		}, string(data))
		data = bytes.TrimSpace(bytes.TrimPrefix(importBase64(text), []byte("\xef\xbb\xbf")))
	}
	if len(data) == 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, 0, ErrSourceFormat
	}
	s := sourceList{seen: map[string]bool{}}
	if data[0] == '{' || clashSourceKey.Match(data) {
		if err := s.parseDocument(data); err != nil {
			return nil, 0, err
		}
	} else {
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			if err := s.add(line); err != nil {
				return nil, 0, err
			}
		}
	}
	if len(s.nodes) == 0 {
		return nil, s.skipped, ErrSourceEmpty
	}
	return s.nodes, s.skipped, nil
}

// Decode into the syntax tree. Never expand YAML aliases, merge keys or
// recursively unmarshal untrusted objects into arbitrary Go values.
func (s *sourceList) parseDocument(data []byte) error {
	tokens := 0
	for _, c := range data {
		switch c {
		case '{', '}', '[', ']', ',', ':', '\n':
			tokens++
		}
		if tokens > 100000 {
			return ErrSourceFormat
		}
	}
	var doc yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(&doc) != nil || len(doc.Content) != 1 || decoder.Decode(&yaml.Node{}) != io.EOF {
		return ErrSourceFormat
	}
	root := sourceMap(doc.Content[0])
	if root.bad {
		return ErrSourceFormat
	}
	list := root.take("proxies")
	outs := root.take("outbounds")
	sing := outs != nil
	if sing {
		if list != nil || !json.Valid(data) {
			return ErrSourceFormat
		}
		list = outs
	}
	if list == nil || list.Kind != yaml.SequenceNode || list.ShortTag() != "!!seq" {
		return ErrSourceFormat
	}
	for _, item := range list.Content {
		proxy := sourceMap(item)
		if sing && proxy.v["type"] != nil {
			switch proxy.v["type"].Value {
			case "direct", "block", "selector", "dns", "urltest":
				continue
			}
		}
		if err := s.add(proxy.link(sing)); err != nil {
			return err
		}
	}
	return nil
}

// Consume only fields that have a direct representation in the target URI.
// Any unknown extension, conflicting alias, duplicate or malformed field
// invalidates its node, including unsupported certificate verification modes.
type sourceFields struct {
	v        map[string]*yaml.Node
	children []*sourceFields
	bad      bool
}

func sourceMap(node *yaml.Node) *sourceFields {
	f := &sourceFields{v: map[string]*yaml.Node{}}
	if node == nil {
		return f
	}
	if node.Kind != yaml.MappingNode || node.ShortTag() != "!!map" {
		f.bad = true
		return f
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || f.v[key.Value] != nil {
			f.bad = true
			return f
		}
		f.v[key.Value] = node.Content[i+1]
	}
	return f
}
func (f *sourceFields) done() bool {
	if f.bad || len(f.v) > 0 {
		return false
	}
	for _, child := range f.children {
		if !child.done() {
			return false
		}
	}
	return true
}
func (f *sourceFields) take(k string) *yaml.Node {
	n := f.v[k]
	delete(f.v, k)
	return n
}
func (f *sourceFields) child(k string) *sourceFields {
	c := sourceMap(f.take(k))
	f.children = append(f.children, c)
	return c
}
func (f *sourceFields) text(k string) string {
	n := f.take(k)
	if n == nil {
		return ""
	}
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" || !validImportText(n.Value) {
		f.bad = true
		return ""
	}
	return n.Value
}
func (f *sourceFields) number(k string) int {
	n := f.take(k)
	if n == nil {
		return 0
	}
	v, err := strconv.Atoi(n.Value)
	if n.Kind != yaml.ScalarNode || (n.ShortTag() != "!!int" && n.ShortTag() != "!!str") || err != nil || strconv.Itoa(v) != n.Value || v < 0 || v > 65535 {
		f.bad = true
		return 0
	}
	return v
}
func (f *sourceFields) flag(k string, fallback bool) bool {
	n := f.take(k)
	if n == nil {
		return fallback
	}
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!bool" || !(strings.EqualFold(n.Value, "true") || strings.EqualFold(n.Value, "false")) {
		f.bad = true
		return false
	}
	return strings.EqualFold(n.Value, "true")
}
func (f *sourceFields) alpn() string {
	n := f.take("alpn")
	if n == nil {
		return ""
	}
	if n.Kind != yaml.SequenceNode || n.ShortTag() != "!!seq" {
		f.bad = true
		return ""
	}
	var parts []string
	for _, p := range n.Content {
		if p.Kind != yaml.ScalarNode || p.ShortTag() != "!!str" || p.Value == "" || strings.Contains(p.Value, ",") || !validImportText(p.Value) {
			f.bad = true
			return ""
		}
		parts = append(parts, p.Value)
	}
	return strings.Join(parts, ",")
}

func (f *sourceFields) link(sing bool) string {
	key := func(yamlName, jsonName string) string {
		if sing {
			return jsonName
		}
		return yamlName
	}
	kind := f.text("type")
	name, host, port := f.text(key("name", "tag")), f.text("server"), f.number(key("port", "server_port"))
	if !validImportHost(host) || port == 0 || !sing && !f.flag("udp", true) {
		return ""
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	if kind == key("ss", "shadowsocks") {
		method, pass := f.text(key("cipher", "method")), f.text("password")
		if !f.done() || method == "" || strings.Contains(method, ":") || pass == "" {
			return ""
		}
		return "ss://" + base64.RawURLEncoding.EncodeToString([]byte(method+":"+pass)) + "@" + address + "#" + url.PathEscape(name)
	}
	if kind == key("socks5", "socks") {
		if sing && f.number("version") != 5 {
			return ""
		}
		user, pass := f.text("username"), f.text("password")
		if !f.done() || (user == "") != (pass == "") {
			return ""
		}
		u := &url.URL{Scheme: "socks5", Host: address, Fragment: name}
		if user != "" {
			u.User = url.UserPassword(user, pass)
		}
		return u.String()
	}
	var user, password string
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	switch kind {
	case "vless", "vmess":
		user = f.text("uuid")
		if kind == "vless" {
			q.Set("encryption", "none")
			set("flow", f.text("flow"))
		}
	case "trojan", "hysteria2", "anytls":
		user = f.text("password")
	case "tuic":
		user, password = f.text("uuid"), f.text("password")
		if password == "" {
			return ""
		}
		set("congestion_control", f.text(key("congestion-controller", "congestion_control")))
		set("udp_relay_mode", f.text(key("udp-relay-mode", "udp_relay_mode")))
	default:
		return ""
	}
	if user == "" {
		return ""
	}
	tlsRequired := kind == "trojan" || kind == "hysteria2" || kind == "tuic" || kind == "anytls"
	tls := tlsRequired
	if sing {
		t := f.child("tls")
		tls = t.flag("enabled", false)
		if t.flag("insecure", false) {
			return ""
		}
		set("sni", t.text("server_name"))
		set("alpn", t.alpn())
		if t.v["utls"] != nil {
			u := t.child("utls")
			fp := u.text("fingerprint")
			if !u.flag("enabled", false) || fp == "" {
				return ""
			}
			q.Set("fp", fp)
		}
		if kind == "vless" && t.v["reality"] != nil {
			r := t.child("reality")
			if !r.flag("enabled", false) || !tls {
				return ""
			}
			q.Set("security", "reality")
			set("pbk", r.text("public_key"))
			set("sid", r.text("short_id"))
		}
	} else {
		tls = f.flag("tls", tlsRequired)
		if f.flag("skip-cert-verify", false) {
			return ""
		}
		if f.v["sni"] != nil {
			set("sni", f.text("sni"))
		} else {
			set("sni", f.text("servername"))
		}
		set("fp", f.text("client-fingerprint"))
		set("alpn", f.alpn())
		if kind == "vless" && f.v["reality-opts"] != nil {
			r := f.child("reality-opts")
			if !tls {
				return ""
			}
			q.Set("security", "reality")
			set("pbk", r.text("public-key"))
			set("sid", r.text("short-id"))
		}
	}
	if !tls && (tlsRequired || q.Has("sni") || q.Has("fp") || q.Has("alpn")) {
		return ""
	}
	switch kind {
	case "tuic", "anytls":
		if kind == "tuic" && q.Has("fp") {
			return ""
		}
	case "hysteria2":
		if q.Has("fp") {
			return ""
		}
		if sing {
			ob := f.child("obfs")
			set("obfs", ob.text("type"))
			set("obfs-password", ob.text("password"))
		} else {
			set("obfs", f.text("obfs"))
			set("obfs-password", f.text("obfs-password"))
		}
		if q.Has("obfs") != q.Has("obfs-password") {
			return ""
		}
	default:
		if !q.Has("security") {
			if tls {
				q.Set("security", "tls")
			} else {
				q.Set("security", "none")
			}
		}
		transport := f
		if sing {
			transport = f.child("transport")
		}
		network := transport.text(key("network", "type"))
		if network == "" {
			network = "tcp"
		}
		q.Set("type", network)
		switch network {
		case "tcp":
		case "ws":
			ws := transport
			if !sing {
				ws = f.child("ws-opts")
			}
			set("path", ws.text("path"))
			headers := ws.child("headers")
			if headers.v["Host"] != nil {
				set("host", headers.text("Host"))
			} else {
				set("host", headers.text("host"))
			}
		case "xhttp":
			if sing || kind != "vless" {
				return ""
			}
			x := f.child("xhttp-opts")
			set("host", x.text("host"))
			set("path", x.text("path"))
			set("mode", x.text("mode"))
		case "grpc":
			if kind == "vmess" {
				return ""
			}
			g := transport
			if !sing {
				g = f.child("grpc-opts")
			}
			set("serviceName", g.text(key("grpc-service-name", "service_name")))
		default:
			return ""
		}
		if kind == "vmess" {
			cipher := f.text(key("cipher", "security"))
			aid := f.number(key("alterId", "alter_id"))
			if !f.done() || cipher == "" || q.Has("fp") || q.Has("alpn") {
				return ""
			}
			flag := ""
			if tls {
				flag = "tls"
			}
			data, _ := json.Marshal(map[string]any{"v": "2", "ps": name, "add": host, "port": strconv.Itoa(port), "id": user, "aid": strconv.Itoa(aid), "scy": cipher, "net": network, "type": "none", "host": q.Get("host"), "path": q.Get("path"), "tls": flag, "sni": q.Get("sni")})
			return "vmess://" + base64.StdEncoding.EncodeToString(data)
		}
	}
	if !f.done() {
		return ""
	}
	u := &url.URL{Scheme: kind, User: url.User(user), Host: address, RawQuery: q.Encode(), Fragment: name}
	if kind == "tuic" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}
