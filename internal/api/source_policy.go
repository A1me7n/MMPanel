package api

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

// Region is a display hint inferred only from the upstream label. No address
// lookups, provider requests or external geolocation databases are involved.
type sourceRegion struct {
	code    string
	title   string
	aliases string
}

var sourceRegions = []sourceRegion{
	{"HK", "香港", "香港|港区|港區|🇭🇰|HONG KONG|HONGKONG"},
	{"TW", "台湾", "台湾|台灣|臺灣|台北|臺北|🇹🇼|TAIWAN|TAIPEI"},
	{"MO", "澳门", "澳门|澳門|🇲🇴|MACAU|MACAO"},
	{"JP", "日本", "日本|东京|東京|大阪|🇯🇵|JAPAN|TOKYO|OSAKA"},
	{"KR", "韩国", "韩国|韓國|首尔|首爾|🇰🇷|KOREA|SEOUL"},
	{"SG", "新加坡", "新加坡|狮城|獅城|🇸🇬|SINGAPORE"},
	{"US", "美国", "美国|美國|洛杉矶|洛杉磯|西雅图|纽约|紐約|🇺🇸|UNITED STATES|USA|LOS ANGELES|SEATTLE|NEW YORK"},
	{"GB", "英国", "英国|英國|伦敦|倫敦|🇬🇧|UNITED KINGDOM|LONDON|UK"},
	{"CA", "加拿大", "加拿大|温哥华|多伦多|🇨🇦|CANADA|VANCOUVER|TORONTO"},
	{"AU", "澳大利亚", "澳大利亚|澳洲|悉尼|雪梨|🇦🇺|AUSTRALIA|SYDNEY"},
	{"DE", "德国", "德国|德國|法兰克福|🇩🇪|GERMANY|FRANKFURT"},
	{"FR", "法国", "法国|法國|巴黎|🇫🇷|FRANCE|PARIS"},
	{"NL", "荷兰", "荷兰|荷蘭|阿姆斯特丹|🇳🇱|NETHERLANDS|AMSTERDAM"},
	{"RU", "俄罗斯", "俄罗斯|俄羅斯|莫斯科|🇷🇺|RUSSIA|MOSCOW"},
	{"IN", "印度", "印度|孟买|🇮🇳|INDIA|MUMBAI"},
	{"MY", "马来西亚", "马来西亚|馬來西亞|吉隆坡|🇲🇾|MALAYSIA"},
	{"TH", "泰国", "泰国|泰國|曼谷|🇹🇭|THAILAND|BANGKOK"},
	{"VN", "越南", "越南|🇻🇳|VIETNAM"},
	{"TR", "土耳其", "土耳其|🇹🇷|TURKEY"},
	{"BR", "巴西", "巴西|🇧🇷|BRAZIL"},
	{"CN", "中国大陆", "中国大陆|中國大陸|北京|上海|广州|深圳|🇨🇳|CHINA"},
}

var otherRegion = sourceRegion{"ZZ", "其他", ""}
var sourceProtocols = []string{"shadowsocks", "hysteria2", "socks", "vless", "vmess", "trojan", "hysteria", "tuic", "anytls", "wireguard"}

func regionOf(label string) sourceRegion {
	upper := strings.ToUpper(label)
	words := strings.FieldsFunc(upper, func(r rune) bool { return r < 'A' || r > 'Z' })
	for _, region := range sourceRegions {
		for alias := range strings.SplitSeq(region.aliases, "|") {
			if alias == "UK" || alias == "USA" {
				if slices.Contains(words, alias) {
					return region
				}
			} else if strings.Contains(upper, alias) {
				return region
			}
		}
	}
	for _, region := range sourceRegions {
		if slices.Contains(words, region.code) {
			return region
		}
	}
	return otherRegion
}

func normalizeSourcePolicy(p *store.SourcePolicy) error {
	valid := func(s string) bool {
		return sub.ValidImportName(s) && utf8.RuneCountInString(s) <= 64 && !strings.Contains(s, "://")
	}
	for _, s := range []string{p.Prefix, p.Suffix, p.Replace, p.With} {
		if s != "" && !valid(s) {
			return errors.New("重命名参数应为 64 字以内的单行文本，不能含链接")
		}
	}
	if p.With != "" && p.Replace == "" {
		return errors.New("请填写要替换的原文")
	}
	if !slices.Contains([]string{"", "region", "protocol"}, p.Group) || !slices.Contains([]string{"", "name", "name_desc", "port", "protocol", "region"}, p.Sort) {
		return errors.New("分组或排序方式无效")
	}
	for _, list := range []*[]string{&p.Include, &p.Exclude, &p.Regions, &p.Protocols} {
		if len(*list) > 32 {
			return errors.New("每项筛选最多填写 32 个条件")
		}
		for i, raw := range *list {
			s := strings.TrimSpace(raw)
			if !valid(s) {
				return errors.New("筛选条件应为 1 至 64 字的单行文本，不能含链接")
			}
			switch list {
			case &p.Regions:
				r := regionOf(s)
				if r == otherRegion && !strings.EqualFold(s, "zz") && s != "其他" {
					return errors.New("地区无法识别，请使用支持的地区代码")
				}
				s = r.code
			case &p.Protocols:
				s = strings.ToLower(s)
				switch s {
				case "ss":
					s = "shadowsocks"
				case "hy2":
					s = "hysteria2"
				case "socks5":
					s = "socks"
				}
				if !slices.Contains(sourceProtocols, s) {
					return errors.New("不支持该外部节点协议")
				}
			}
			(*list)[i] = s
		}
	}
	return nil
}

type sourceLabel struct {
	id   int64
	name string
}

type sourceDecision struct {
	parsed sub.Imported
	reason string
	group  string
	region sourceRegion
}

func sourceFilter(p *store.SourcePolicy, name, protocol, region string) string {
	lower := strings.ToLower(name)
	matches := func(words []string) bool {
		for _, w := range words {
			if strings.Contains(lower, strings.ToLower(w)) {
				return true
			}
		}
		return false
	}
	switch {
	case len(p.Include) > 0 && !matches(p.Include):
		return "未命中订阅源保留关键词"
	case matches(p.Exclude):
		return "命中订阅源排除关键词"
	case len(p.Regions) > 0 && !slices.Contains(p.Regions, region):
		return "已按订阅源地区筛除"
	case len(p.Protocols) > 0 && !slices.Contains(p.Protocols, protocol):
		return "已按订阅源协议筛除"
	}
	return ""
}

// Work on the publication copy only. The underlying node name, URI, selection
// ID, enable flag and provider order stay intact when rules are cleared.
func sourceDecisions(rows []store.ImportedNode) map[int64]sourceDecision {
	out := make(map[int64]sourceDecision, len(rows))
	for i := range rows {
		x := &rows[i]
		in, err := sub.ParseImport(x.Link)
		d := sourceDecision{parsed: in}
		if err != nil || !sub.ValidImportName(x.Name) {
			d.reason = "链接或名称无效，请更新"
		} else if p := x.SourcePolicy; p != nil {
			d.region = regionOf(x.Name)
			d.reason = sourceFilter(p, x.Name, in.Protocol, d.region.code)
			switch p.Group {
			case "region":
				d.group = d.region.title
			case "protocol":
				d.group = strings.ToUpper(in.Protocol)
			}
			if d.reason == "" {
				name := x.Name
				if p.Replace != "" {
					name = strings.ReplaceAll(name, p.Replace, p.With)
				}
				name = strings.TrimSpace(p.Prefix + name + p.Suffix)
				if d.group != "" && name != "" {
					name = "[" + d.group + "] " + name
				}
				if !sub.ValidImportName(name) {
					d.reason = "重命名结果为空或超过 128 字"
				} else {
					x.Name = name
				}
			}
		}
		out[x.ID] = d
	}
	slices.SortStableFunc(rows, func(a, b store.ImportedNode) int {
		if a.SourceID != b.SourceID {
			return cmp.Compare(a.SourceID, b.SourceID)
		}
		if a.SourcePolicy == nil {
			return 0
		}
		x, y := out[a.ID], out[b.ID]
		if x.group != y.group {
			return strings.Compare(x.group, y.group)
		}
		switch a.SourcePolicy.Sort {
		case "name":
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		case "name_desc":
			return strings.Compare(strings.ToLower(b.Name), strings.ToLower(a.Name))
		case "port":
			return cmp.Compare(x.parsed.Port, y.parsed.Port)
		case "protocol":
			return strings.Compare(x.parsed.Protocol, y.parsed.Protocol)
		case "region":
			return strings.Compare(x.region.title, y.region.title)
		}
		return 0
	})
	return out
}

func (a *API) hPreviewSourceRules(w http.ResponseWriter, r *http.Request) {
	req := readSource(w, r)
	if req == nil {
		return
	}
	if req.Policy == nil {
		writeErr(w, 400, "请提供发布规则")
		return
	}
	if err := normalizeSourcePolicy(req.Policy); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	x := a.startSource(w, r)
	if x == nil {
		return
	}
	defer a.sources.end(x.ID)
	rows, err := a.st.SourceImports(x.ID)
	if err != nil {
		writeErr(w, 500, "读取订阅源节点失败")
		return
	}
	for i := range rows {
		rows[i].SourcePolicy = req.Policy
	}
	all := collectImported(subscriptionInputs{}, rows, nil, []int64{x.ID})
	p := all.forFormat("v2ray")
	writeJSON(w, map[string]any{"ok": true, "nodes": p.Nodes, "formats": all.counts("v2ray", p), "revision": x.Revision})
}
