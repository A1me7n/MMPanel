package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"mmpanel/internal/store"
)

const maxBatchItems = 16

var batchProfiles = map[string]inboundReq{
	"vision": {Protocol: "vless", Transport: "tcp", Security: "reality"},
	"xhttp":  {Protocol: "vless", Transport: "xhttp", Security: "reality"},
	"ws":     {Protocol: "vless", Transport: "ws", Security: "tls"},
	"trojan": {Protocol: "trojan", Transport: "tcp", Security: "tls"},
	"hy2":    {Protocol: "hysteria2", Transport: "tcp", Security: "tls"},
}

// Mirror the single-node editor. Credentials and the core are always selected
// by newInbound, never supplied by the batch client.
var customBatchModes = map[string]struct {
	web      bool // Also supports WebSocket and XHTTP.
	security []string
}{
	"vless":       {true, []string{"reality", "tls", "none"}},
	"vmess":       {true, []string{"tls", "none"}},
	"trojan":      {true, []string{"tls"}},
	"shadowsocks": {true, []string{"none", "tls"}},
	"socks":       {true, []string{"none", "tls"}},
	"hysteria2":   {false, []string{"tls"}},
	"anytls":      {false, []string{"tls"}},
	"tuic":        {false, []string{"tls"}},
	"wireguard":   {false, []string{"none"}},
	"snell":       {false, []string{"none"}},
	"snell5":      {false, []string{"none"}},
	"shadowtls":   {false, []string{"tls"}},
}

type batchItem struct {
	Profile     string `json:"profile"`
	Name        string `json:"name"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Transport   string `json:"transport"`
	Security    string `json:"security"`
	Path        string `json:"path"`
	Host        string `json:"host"`
	CertName    string `json:"cert_name"`
	DefaultCert bool   `json:"default_cert"`
	SNI         string `json:"sni"`
}

func (item batchItem) settings() (inboundReq, error) {
	if item.Profile != "custom" {
		req, ok := batchProfiles[item.Profile]
		if !ok || item.Protocol != "" || item.Transport != "" || item.Security != "" || item.Path != "" || item.Host != "" {
			return inboundReq{}, errors.New("请选择有效方案，修改协议或传输参数请使用自定义方案")
		}
		return req, nil
	}
	mode, ok := customBatchModes[item.Protocol]
	if !ok || !slices.Contains(mode.security, item.Security) {
		return inboundReq{}, errors.New("自定义协议或安全层无效")
	}
	web := item.Transport == "ws" || item.Transport == "xhttp"
	if item.Transport != "tcp" && !(web && mode.web) {
		return inboundReq{}, errors.New("协议不支持所选传输方式")
	}
	if !web && (item.Path != "" || item.Host != "") {
		return inboundReq{}, errors.New("仅 WebSocket 和 XHTTP 可设置请求路径和 Host")
	}
	req := inboundReq{Protocol: item.Protocol, Transport: item.Transport, Security: item.Security, Params: map[string]any{}}
	if item.Path != "" {
		plain, err := url.PathUnescape(item.Path)
		if err != nil || len(item.Path) > 1024 || !strings.HasPrefix(item.Path, "/") ||
			strings.ContainsAny(item.Path, "\\#") || strings.IndexFunc(item.Path, unicode.IsSpace) >= 0 ||
			strings.IndexFunc(plain, unicode.IsControl) >= 0 {
			return inboundReq{}, errors.New("请求路径需以 / 开头，不超过 1024 字节，不能包含空白、控制字符、反斜杠、# 或错误转义")
		}
		req.Params["path"] = item.Path
	}
	if item.Host != "" {
		host, err := normalizeCertDomain(item.Host, false, true)
		if err != nil {
			return inboundReq{}, errors.New("Host 请填写完整域名或 IP，不含协议、端口和路径")
		}
		req.Params["host"] = host
	}
	return req, nil
}

// External names enter both the service unit name and its unquoted config path.
var batchUnitUnsafe = regexp.MustCompile(`[^A-Za-z0-9-]`)

func (a *API) batchNode(id int64, address string, item batchItem) (*store.Inbound, error) {
	req, err := item.settings()
	if err != nil {
		return nil, err
	}
	if item.Port < 1 || item.Port > 65535 {
		return nil, errors.New("端口范围为 1–65535")
	}
	req.ServerID, req.Port, req.Name = id, item.Port, strings.TrimSpace(item.Name)
	if req.Name == "" || len(req.Name) > 256 || strings.ContainsAny(req.Name, "\r\n\x00") {
		return nil, errors.New("请填写简短、有效的节点名称")
	}
	switch req.Protocol {
	case "snell", "snell5", "shadowtls":
		if len(req.Name) > 80 || batchUnitUnsafe.MatchString(req.Name) {
			return nil, errors.New("Snell 和 ShadowTLS 节点名称仅支持 1 至 80 个英文字母、数字和短横线")
		}
	}
	if req.Security == "tls" && req.Protocol != "shadowtls" {
		if (item.CertName != "") == item.DefaultCert {
			return nil, errors.New("请选择证书或明确使用节点默认路径")
		}
		if req.Params == nil {
			req.Params = map[string]any{}
		}
		host := strings.Trim(address, "[]")
		if item.SNI != "" {
			host, err = normalizeCertDomain(item.SNI, false, true)
			if err != nil {
				return nil, err
			}
			req.Params["sni"] = host
		}
		if !item.DefaultCert {
			cert, err := a.st.GetCertByName(item.CertName)
			if err != nil || cert == nil || strings.ContainsAny(item.CertName, "/\\\x00") {
				return nil, errors.New("证书不存在或名称无效")
			}
			leaf, err := checkCertificate(cert)
			if err != nil {
				return nil, err
			}
			if !certCovers(leaf, host) {
				return nil, fmt.Errorf("所选证书未覆盖 %s，请核对域名或 SNI", host)
			}
			req.Params["cert_name"] = item.CertName
		}
	} else if item.CertName != "" || item.DefaultCert || item.SNI != "" {
		return nil, errors.New("该方案不能指定证书或 SNI")
	}
	return newInbound(req), nil
}

// Mirror cmd/mmpanel's unitName for older drafts, including the extra Snell
// backend. WireGuard uses a fixed subnet and peer address on each VPS.
func batchServices(in store.Inbound) []string {
	switch in.Protocol {
	case "wireguard":
		return []string{"wg-quick"}
	case "snell", "snell5", "shadowtls":
		unit := "mmpanel-ext-" + batchUnitUnsafe.ReplaceAllString(in.Name, "-")
		if in.Protocol == "shadowtls" {
			return []string{unit, unit + "-snell"}
		}
		return []string{unit}
	}
	return nil
}

// Save one VPS atomically. Applying it always requires a separate, reviewed
// deployment request with the new draft version.
func (a *API) hBatchInbounds(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	var body struct {
		Version string      `json:"version"`
		Items   []batchItem `json:"items"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(body.Items) == 0 || len(body.Items) > maxBatchItems || body.Version == "" {
		writeErr(w, 400, fmt.Sprintf("请检查草稿版本和线路参数，每台 VPS 每批可添加 1 至 %d 条线路", maxBatchItems))
		return
	}
	if c := a.hub.Get(id); c != nil && c.readOnly() {
		writeErr(w, 409, "该 VPS 仅提供监控")
		return
	}
	plan, err := a.serverConfig(id)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	d := plan.snapshot
	if body.Version != d.Version {
		writeDeploymentError(w, errDraftChanged)
		return
	}
	if strings.TrimSpace(d.Address) == "" {
		writeErr(w, 400, "请先配置 VPS 地址或节点域名")
		return
	}
	names, seen := map[string]bool{}, map[string]bool{}
	services := map[string]bool{}
	for _, in := range d.Inbounds {
		names[in.Name] = true
		for _, service := range batchServices(in) {
			services[service] = true
		}
	}
	items := make([]store.Inbound, 0, len(body.Items))
	for i, item := range body.Items {
		x, err := a.batchNode(id, d.Address, item)
		if err != nil {
			writeErr(w, 400, fmt.Sprintf("第 %d 条线路：%s", i+1, err))
			return
		}
		if names[x.Name] || (item.Profile != "custom" && seen[item.Profile]) {
			writeErr(w, 409, "推荐方案或节点名称重复")
			return
		}
		for _, service := range batchServices(*x) {
			if services[service] {
				if x.Protocol == "wireguard" {
					writeErr(w, 409, "WireGuard 使用固定子网，每台 VPS 仅可启用一条")
				} else {
					writeErr(w, 409, fmt.Sprintf("第 %d 条线路的 Snell 或 ShadowTLS 服务名冲突，请修改节点名称", i+1))
				}
				return
			}
			services[service] = true
		}
		seen[item.Profile], names[x.Name] = true, true
		items = append(items, *x)
	}
	if reason := portConflict(append(d.Inbounds, items...)); reason != "" {
		writeErr(w, 409, reason)
		return
	}
	ids, err := a.st.CreateBatchInbounds(id, items, func(address string, existing []store.Inbound) bool {
		return revision(address, existing) == plan.draftHash
	})
	switch {
	case errors.Is(err, store.ErrBatchChanged), errors.Is(err, sql.ErrNoRows):
		writeErr(w, 409, "服务器或草稿已变化，请关闭向导并重新核对")
	case err != nil:
		writeErr(w, 500, "本台 VPS 的草稿保存失败")
	default:
		writeJSON(w, map[string]any{"ok": true, "ids": ids})
	}
}
