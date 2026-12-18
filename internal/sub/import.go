package sub

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Imported is a client configuration. Its URI is never used to build a server
// configuration, fetch resources or dial a host. Keep credentials out of JSON.
type Imported struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	URI       string `json:"-"`
	vmess     map[string]json.RawMessage
}

func (in Imported) Link(label string) string {
	if label == "" || label == in.Name {
		return in.URI
	}
	if in.vmess != nil {
		data := make(map[string]json.RawMessage, len(in.vmess)+1)
		for k, v := range in.vmess {
			data[k] = v
		}
		data["ps"], _ = json.Marshal(label)
		b, _ := json.Marshal(data)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	}
	base, _, _ := strings.Cut(in.URI, "#")
	return base + "#" + url.PathEscape(label)
}

// Ignore cosmetic labels in duplicate detection, retain all connection options.
func (in Imported) Fingerprint() string {
	core, _, _ := strings.Cut(in.URI, "#")
	if in.vmess != nil {
		data := make(map[string]json.RawMessage, len(in.vmess))
		for k, v := range in.vmess {
			if k != "ps" {
				data[k] = v
			}
		}
		b, _ := json.Marshal(data)
		core = "vmess://" + string(b)
	}
	sum := sha256.Sum256([]byte(core))
	return hex.EncodeToString(sum[:])
}

func importBase64(s string) []byte {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func validImportText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r)
	})
}

func ValidImportName(s string) bool {
	return s != "" && validImportText(s) && utf8.RuneCountInString(s) <= 128
}

func validImportHost(s string) bool {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Zone() == ""
	}
	if s == "" || len(s) > 254 {
		return false
	}
	for part := range strings.SplitSeq(strings.TrimSuffix(s, "."), ".") {
		if part == "" || len(part) > 63 || strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
		for _, r := range part {
			if r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
	}
	return true
}

func (in *Imported) parseVMess(encoded string) error {
	b := importBase64(encoded)
	if !utf8.Valid(b) || json.Unmarshal(b, &in.vmess) != nil {
		return errors.New("VMess 需要 Base64 编码的节点 JSON")
	}
	// Check even extension fields, which are otherwise kept verbatim.
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if value, ok := token.(string); err != nil || ok && !validImportText(value) {
			return errors.New("VMess 参数不能含控制字符")
		}
	}
	field := func(key string) string {
		var s string
		_ = json.Unmarshal(in.vmess[key], &s)
		return s
	}
	if strings.TrimSpace(field("id")) == "" || !validImportText(field("id")) {
		return errors.New("VMess 缺少有效的用户 ID")
	}
	in.Name = field("ps")
	in.Address = field("add")
	in.Transport = field("net")
	in.Security = field("tls")
	in.Port, _ = strconv.Atoi(strings.Trim(string(in.vmess["port"]), `"`))
	return nil
}

func (in *Imported) parseSS(encoded string) error {
	// Legacy Shadowsocks encodes method:password@host:port as a single value.
	payload := string(importBase64(encoded))
	at := strings.LastIndexByte(payload, '@')
	if at < 0 || !validSSClient(payload[:at]) {
		return errors.New("Shadowsocks 凭据或地址无效")
	}
	host, port, err := net.SplitHostPort(payload[at+1:])
	if err != nil {
		return errors.New("Shadowsocks 地址或端口无效")
	}
	in.Address = host
	in.Port, _ = strconv.Atoi(port)
	return nil
}

func validSSClient(creds string) bool {
	method, password, ok := strings.Cut(creds, ":")
	return ok && method != "" && password != "" && validImportText(creds)
}

func (in *Imported) parseURL(base string) error {
	decoded, err := url.PathUnescape(base)
	if err != nil || !validImportText(decoded) {
		return errors.New("请检查链接编码，参数不能包含换行或控制字符")
	}
	u, err := url.Parse(base)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return errors.New("节点链接无效，请核对地址和端口")
	}
	in.Address = u.Hostname()
	if strings.Contains(in.Address, ":") && !strings.HasPrefix(u.Host, "[") {
		return errors.New("IPv6 地址需要方括号")
	}
	in.Port, _ = strconv.Atoi(u.Port())
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if !validImportText(user+pass) || strings.TrimSpace(user) == "" && in.Protocol != "socks" && in.Protocol != "hysteria" {
		return errors.New("节点缺少有效的登录凭据")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return errors.New("链接参数编码无效")
	}
	in.Transport, in.Security = q.Get("type"), q.Get("security")
	switch in.Protocol {
	case "tuic":
		if !hasPass || pass == "" {
			return errors.New("TUIC 需要用户 ID 和密码")
		}
	case "shadowsocks":
		if !hasPass {
			if !validSSClient(string(importBase64(user))) {
				return errors.New("Shadowsocks 凭据无效")
			}
		} else if pass == "" {
			return errors.New("Shadowsocks 缺少密码")
		}
	case "vless":
		if hasPass {
			return errors.New("VLESS 用户 ID 格式错误")
		}
		if strings.EqualFold(in.Security, "reality") {
			if len(importBase64(q.Get("pbk"))) != 32 || q.Get("sni") == "" {
				return errors.New("REALITY 需要有效的公钥 pbk 和服务名 sni")
			}
			if sid := q.Get("sid"); sid != "" {
				if _, err := hex.DecodeString(sid); err != nil || len(sid) > 16 {
					return errors.New("REALITY 短 ID 必须为不超过 16 位的偶数位十六进制字符串")
				}
			}
		}
	}
	return nil
}

// ParseImport returns only fixed error messages. url.Parse errors may include
// passwords and must never be propagated to the API, metrics or logs.
func ParseImport(raw string) (Imported, error) {
	var in Imported
	raw = strings.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > 8192 || !validImportText(raw) {
		return in, errors.New("请粘贴一条完整的节点链接，上限 8 KiB")
	}
	raw = strings.NewReplacer(`\:`, ":", `\.`, ".", `\/`, "/", `\#`, "#", `\_`, "_", `\-`, "-").Replace(raw)
	base, fragment, _ := strings.Cut(raw, "#")
	scheme, rest, ok := strings.Cut(base, "://")
	if !ok || rest == "" || strings.Contains(raw, `\`) || strings.ContainsFunc(base, unicode.IsSpace) {
		return in, errors.New("请检查协议前缀、空格或转义字符")
	}
	name, err := url.PathUnescape(fragment)
	if err != nil {
		return in, errors.New("节点名称编码无效")
	}
	in.URI, in.Name, in.Protocol = raw, name, strings.ToLower(scheme)
	switch in.Protocol {
	case "ss":
		in.Protocol = "shadowsocks"
	case "hy2":
		in.Protocol = "hysteria2"
	case "socks5":
		in.Protocol = "socks"
	case "vless", "vmess", "trojan", "hysteria2", "hysteria", "tuic", "anytls", "socks", "wireguard":
	default:
		return Imported{}, errors.New("暂不支持此协议，请提供节点分享链接，不能使用订阅地址")
	}
	switch {
	case in.Protocol == "vmess" && !strings.Contains(rest, "@"):
		err = in.parseVMess(rest)
	case in.Protocol == "shadowsocks" && !strings.Contains(rest, "@"):
		err = in.parseSS(rest)
	default:
		err = in.parseURL(base)
	}
	if err != nil {
		return Imported{}, err
	}
	if !validImportHost(in.Address) || in.Port < 1 || in.Port > 65535 {
		return Imported{}, errors.New("地址或端口无效，IPv6 请用方括号包裹")
	}
	if !validImportText(in.Transport+in.Security) || len(in.Transport)+len(in.Security) > 80 {
		return Imported{}, errors.New("传输或安全参数无效")
	}
	if !validImportText(in.Name) {
		return Imported{}, errors.New("节点名称不能包含换行或控制字符")
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = in.Protocol + "-" + strconv.Itoa(in.Port)
	}
	if !ValidImportName(in.Name) {
		return Imported{}, errors.New("节点名称应为不超过 128 字的单行文本")
	}
	switch in.Protocol {
	case "hysteria2", "hysteria", "tuic":
		in.Transport, in.Security = "udp", "tls"
	case "wireguard":
		in.Transport = "udp"
	case "trojan", "anytls":
		if in.Security == "" {
			in.Security = "tls"
		}
	}
	if in.Transport == "" {
		in.Transport = "tcp"
	}
	return in, nil
}
