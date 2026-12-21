package sub

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"gopkg.in/yaml.v3"
	"mmpanel/internal/sb"
	"mmpanel/internal/xray"
)

type Entry struct {
	Spec        xray.InboundSpec `json:"spec"`
	Addr        string           `json:"addr"`
	Label       string           `json:"label"`
	OriginalURI string           `json:"-"`
	imported    *Imported
}

// Entry keeps imported credentials private. Only the subscription renderer
// needs access to them, never an API node list or a deployment plan.
func (in Imported) Entry(label string) Entry {
	if label == "" {
		label = in.Name
	}
	return Entry{
		Spec: xray.InboundSpec{Name: label, Protocol: in.Protocol, Port: in.Port, Transport: in.Transport, Security: in.Security},
		Addr: in.Address, Label: label, OriginalURI: in.Link(label), imported: &in,
	}
}

// Supports reports whether the selected renderer can emit a proxy for e.
func Supports(e Entry, format string) bool {
	return UnsupportedReason(e, format) == ""
}

// UnsupportedReason and the actual renderers use the same conversion. Never
// replace an unsupported protocol, transport or TLS policy with a default.
func UnsupportedReason(e Entry, format string) string {
	format = strings.ToLower(format)
	switch format {
	case "clash", "mihomo", "clash-meta", "stash", "yaml":
		_, why := structured(e, false)
		return why
	case "singbox", "sing-box":
		_, why := structured(e, true)
		return why
	}
	if e.OriginalURI != "" {
		if format == "v2ray" && validImportText(e.OriginalURI) {
			return ""
		}
		return "此格式暂不支持外部节点，请选 V2Ray、Mihomo 或 sing-box"
	}
	const incomplete = "所选格式无法完整导出此节点"
	switch format {
	case "surge", "loon", "qx", "quantumultx":
		// Dropping XHTTP parameters or the REALITY key produces a different,
		// unusable transport, even when the protocol name is supported.
		if e.Spec.Transport == "xhttp" || (e.Spec.Security == "reality" && (format == "qx" || format == "quantumultx")) {
			return incomplete
		}
		if format == "surge" && e.Spec.Flow != "" {
			return incomplete
		}
		switch e.Spec.Protocol {
		case "vless", "vmess", "shadowsocks", "trojan":
			return ""
		}
		return incomplete
	default:
		if xray.ShareLink(e.Spec, e.Addr, e.Label) != "" || sb.ShareLink(e.Spec, e.Addr, e.Label) != "" {
			return ""
		}
	}
	return incomplete
}

// Clash 生成 Clash(mihomo) 订阅 YAML
func Clash(entries []Entry, subName string) []byte {
	b, err := yaml.Marshal(ClashDoc(entries, subName))
	if err != nil {
		return []byte("")
	}
	return b
}

// ClashDoc 生成 Clash 文档结构（供模板渲染复用）
func ClashDoc(entries []Entry, subName string) map[string]any {
	var proxies []any
	var names []string
	for _, e := range entries {
		p, _ := structured(e, false)
		if p == nil {
			continue
		}
		proxies = append(proxies, p)
		names = append(names, p["name"].(string))
	}
	if len(proxies) == 0 {
		// Mihomo already defines DIRECT. Defining it as another outbound
		// rejects the entire document when all nodes were filtered out.
		names = []string{"DIRECT"}
		proxies = []any{}
	}
	sel := []any{"♻️ 自动选择"}
	for _, n := range names {
		sel = append(sel, n)
	}
	return map[string]any{
		"mixed-port": 7890,
		"allow-lan":  false,
		"mode":       "rule",
		"log-level":  "info",
		"proxies":    proxies,
		"proxy-groups": []any{
			map[string]any{"name": "🚀 节点选择", "type": "select", "proxies": sel},
			map[string]any{"name": "♻️ 自动选择", "type": "url-test", "url": "http://www.gstatic.com/generate_204",
				"interval": 300, "proxies": names},
			map[string]any{"name": "🐟 漏网之鱼", "type": "select", "proxies": []any{"DIRECT", "🚀 节点选择"}},
		},
		"rules": []any{
			"GEOIP,LAN,DIRECT",
			"GEOIP,CN,DIRECT",
			"MATCH,🚀 节点选择",
		},
	}
}

func indentBlock(v any, pad string) string {
	b, err := yaml.Marshal(v)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i, l := range lines {
		lines[i] = pad + l
	}
	return strings.Join(lines, "\n")
}

// ClashTemplate 用用户模板渲染（{{proxies}} / {{proxy-groups}} / {{rules}} / {{name}}）
func ClashTemplate(entries []Entry, subName, tmpl string) []byte {
	return ClashStrategy(entries, subName, tmpl, "")
}

// Explicit policy affects only the standard groups. A custom template
// omitting {{proxy-groups}} retains complete control of its own routing.
func ClashStrategy(entries []Entry, subName, tmpl, strategy string) []byte {
	doc := ClashDoc(entries, subName)
	if len(entries) > 1 && strategy == "fallback" {
		groups := doc["proxy-groups"].([]any)
		auto := groups[1].(map[string]any)
		names := auto["proxies"].([]string)
		sel := groups[0].(map[string]any)
		sel["proxies"] = append([]any{"🛟 故障切换"}, sel["proxies"].([]any)...)
		doc["proxy-groups"] = append(groups, map[string]any{"name": "🛟 故障切换", "type": "fallback", "url": "https://www.gstatic.com/generate_204", "interval": 300, "proxies": names})
	}
	if tmpl == "" {
		out, _ := yaml.Marshal(doc)
		return out
	}
	out := strings.NewReplacer(
		"{{proxies}}", indentBlock(doc["proxies"], "  "),
		"{{proxy-groups}}", indentBlock(doc["proxy-groups"], "  "),
		"{{rules}}", indentBlock(doc["rules"], "  "),
		"{{name}}", subName,
	).Replace(tmpl)
	return []byte(out)
}

// V2Ray 生成 base64 的分享链接列表
func V2Ray(entries []Entry) []byte {
	var lines []string
	for _, e := range entries {
		if e.OriginalURI != "" {
			link := e.OriginalURI
			if e.imported != nil {
				link = e.imported.Link(e.Label)
			}
			if validImportText(link) {
				lines = append(lines, link)
			}
			continue
		}
		l := xray.ShareLink(e.Spec, e.Addr, e.Label)
		if l == "" {
			l = sb.ShareLink(e.Spec, e.Addr, e.Label)
		}
		if l != "" {
			lines = append(lines, l)
		}
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n"))))
}

// SingBox 生成 sing-box 配置 JSON
func SingBox(entries []Entry, subName string) []byte {
	return SingBoxStrategy(entries, subName, "")
}

func SingBoxStrategy(entries []Entry, subName, strategy string) []byte {
	var outs []any
	var endpoints []any
	var tags []string
	imported := false
	final := "direct"
	for _, e := range entries {
		o, _ := structured(e, true)
		if o == nil {
			continue
		}
		tags = append(tags, o["tag"].(string))
		imported = imported || e.OriginalURI != ""
		if e.Spec.Protocol == "wireguard" {
			endpoints = append(endpoints, o)
		} else {
			outs = append(outs, o)
		}
	}
	if len(tags) > 0 {
		final = tags[0]
	}
	// Keep managed-only feeds compatible with existing outbound consumers.
	// For a merged feed, allow capable clients to select any exported node
	// without enabling a listening control API on the client.
	if strategy != "" && len(tags) > 1 {
		final = "🚀 节点选择"
		choices := append([]string{"♻️ 自动选择"}, tags...)
		outs = append(outs, map[string]any{"type": "urltest", "tag": "♻️ 自动选择", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "5m"},
			map[string]any{"type": "selector", "tag": final, "outbounds": choices, "default": choices[0]})
	} else if imported && len(tags) > 1 {
		final = "🚀 节点选择"
		outs = append(outs, map[string]any{"type": "selector", "tag": final, "outbounds": tags, "default": tags[0]})
	}
	outs = append(outs, map[string]any{"type": "direct", "tag": "direct"})
	doc := map[string]any{
		"outbounds": outs,
		"route":     map[string]any{"final": final},
	}
	if len(endpoints) > 0 {
		doc["endpoints"] = endpoints
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}
