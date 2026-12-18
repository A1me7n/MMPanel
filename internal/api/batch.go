package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"mmpanel/internal/store"
)

// A batch accepts preset choices, never client-supplied keys or core options.
var batchProfiles = map[string]inboundReq{
	"vision": {Protocol: "vless", Transport: "tcp", Security: "reality"},
	"xhttp":  {Protocol: "vless", Transport: "xhttp", Security: "reality"},
	"ws":     {Protocol: "vless", Transport: "ws", Security: "tls"},
	"trojan": {Protocol: "trojan", Transport: "tcp", Security: "tls"},
	"hy2":    {Protocol: "hysteria2", Transport: "tcp", Security: "tls"},
}

type batchItem struct {
	Profile     string `json:"profile"`
	Name        string `json:"name"`
	Port        int    `json:"port"`
	CertName    string `json:"cert_name"`
	DefaultCert bool   `json:"default_cert"`
	SNI         string `json:"sni"`
}

func (a *API) batchNode(id int64, address string, item batchItem) (*store.Inbound, error) {
	req, ok := batchProfiles[item.Profile]
	if !ok || item.Port < 1 || item.Port > 65535 {
		return nil, errors.New("请选择推荐方案和有效端口")
	}
	req.ServerID, req.Port, req.Name = id, item.Port, strings.TrimSpace(item.Name)
	if req.Name == "" || len(req.Name) > 256 || strings.ContainsAny(req.Name, "\r\n\x00") {
		return nil, errors.New("请填写简短、有效的节点名称")
	}
	if req.Security == "tls" {
		if (item.CertName != "") == item.DefaultCert {
			return nil, errors.New("请选择证书或明确使用节点默认路径")
		}
		req.Params = map[string]any{}
		host := strings.Trim(address, "[]")
		if item.SNI != "" {
			var err error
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
		return nil, errors.New("REALITY 方案无需指定证书或 SNI")
	}
	return newInbound(req), nil
}

// Save one VPS atomically. Applying it always requires a separate, reviewed
// deployment request with the new draft version.
func (a *API) hBatchInbounds(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	var body struct {
		Version string      `json:"version"`
		Items   []batchItem `json:"items"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(body.Items) == 0 || len(body.Items) > len(batchProfiles) || body.Version == "" {
		writeErr(w, 400, "请指定草稿版本并选择推荐方案")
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
	for _, in := range d.Inbounds {
		names[in.Name] = true
	}
	items := make([]store.Inbound, 0, len(body.Items))
	for i, item := range body.Items {
		x, err := a.batchNode(id, d.Address, item)
		if err != nil {
			writeErr(w, 400, fmt.Sprintf("第 %d 条线路：%s", i+1, err))
			return
		}
		if seen[item.Profile] || names[x.Name] {
			writeErr(w, 409, "本批方案或节点名称重复")
			return
		}
		seen[item.Profile], names[x.Name] = true, true
		items = append(items, *x)
	}
	if reason := portConflict(append(d.Inbounds, items...)); reason != "" {
		writeErr(w, 409, reason)
		return
	}
	ids, err := a.st.CreateBatchInbounds(id, items, func(address string, existing []store.Inbound) bool {
		return revision(address, existing) == d.SourceHash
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
