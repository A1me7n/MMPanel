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
	Spec  xray.InboundSpec `json:"spec"`
	Addr  string           `json:"addr"`
	Label string           `json:"label"`
}

// Clash 生成 Clash(mihomo) 订阅 YAML
func Clash(entries []Entry, subName string) []byte {
	var proxies []any
	var names []string
	for _, e := range entries {
		p := xray.ClashProxy(e.Spec, e.Addr, e.Label)
		if p == nil {
			p = sb.ClashProxy(e.Spec, e.Addr, e.Label)
		}
		if p == nil {
			continue
		}
		proxies = append(proxies, p)
		names = append(names, e.Label)
	}
	if len(proxies) == 0 {
		names = []string{"DIRECT"}
		proxies = []any{map[string]any{"name": "DIRECT", "type": "direct"}}
	}
	sel := []any{"♻️ 自动选择"}
	for _, n := range names {
		sel = append(sel, n)
	}
	doc := map[string]any{
		"mixed-port":         7890,
		"allow-lan":          false,
		"mode":               "rule",
		"log-level":          "info",
		"proxies":            proxies,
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
	b, err := yaml.Marshal(doc)
	if err != nil {
		return []byte("")
	}
	return b
}

// V2Ray 生成 base64 的分享链接列表
func V2Ray(entries []Entry) []byte {
	var lines []string
	for _, e := range entries {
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
	var outs []any
	for _, e := range entries {
		o := xray.SingBoxOutbound(e.Spec, e.Addr, e.Label)
		if o == nil {
			o = sb.SingBoxOutbound(e.Spec, e.Addr, e.Label)
		}
		if o == nil {
			continue
		}
		outs = append(outs, o)
	}
	outs = append(outs, map[string]any{"type": "direct", "tag": "direct"})
	doc := map[string]any{
		"outbounds": outs,
		"route":     map[string]any{"final": "direct"},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return b
}
