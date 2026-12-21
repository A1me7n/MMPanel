package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// VPSLog is an event classification. The Agent never forwards journal text,
// addresses, user identifiers, command lines or environment variables.
type VPSLog struct {
	At       int64  `json:"at"`
	Priority int    `json:"priority"`
	Event    string `json:"event"`
}

var journalEvents = map[string]string{
	"starting": "正在启动", "started": "启动完成", "stopping": "正在停止", "stopped": "已停止",
	"exit": "进程退出", "failed": "服务失败", "restart": "正在重新启动",
	"config": "配置无效或加载失败", "bind": "端口被占用", "permission": "权限不足",
	"certificate": "证书或密钥异常", "timeout": "连接超时", "dns": "域名解析失败",
	"refused": "连接被拒绝", "accepted": "接受连接", "rejected": "拒绝连接",
	"other": "其他服务事件",
}

func (r VPSRequest) ValidService() bool {
	if r.Mode != "service" || (r.Service != "xray" && r.Service != "sing-box") || r.Nonce != "" || r.Address != "" || len(r.Nodes) != 0 {
		return false
	}
	switch r.Action {
	case "logs", "start", "stop", "restart":
		return true
	}
	return false
}

// A public HTTP listener cannot become trusted through a forwarding header.
// Local tunnels must have both a loopback peer and a loopback Host.
func vpsScheme(r *http.Request) string {
	if r.TLS != nil || isTunnelRequest(r) {
		return "https"
	}
	host := requestHostname(r)
	if localAddress(r.RemoteAddr) && (host == "localhost" || net.ParseIP(host).IsLoopback()) {
		return "http"
	}
	return ""
}

func vpsOrigin(r *http.Request) bool {
	scheme := vpsScheme(r)
	return scheme != "" && len(r.Header.Values("Origin")) == 1 &&
		strings.EqualFold(r.Header.Get("Origin"), scheme+"://"+r.Host) &&
		r.URL.RawQuery == "" && http.NewCrossOriginProtection().Check(r) == nil
}

func (a *API) hService(w http.ResponseWriter, r *http.Request, c *agentConn, allowControl bool) {
	if !vpsOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址在面板内操作")
		return
	}
	var req struct{ Service, Action, Password, Code string }
	if !decodeVPS(w, r, &req) {
		return
	}
	op := VPSRequest{Mode: "service", Service: req.Service, Action: req.Action}
	if !op.ValidService() {
		writeErr(w, 400, "请选择 Xray 或 sing-box 的服务操作")
		return
	}
	if op.Action != "logs" && !allowControl {
		writeErr(w, 403, "此 VPS 已关闭服务启停权限，仍可查看分类日志")
		return
	}
	server, err := a.st.GetServer(c.srvID)
	if err != nil || server == nil || c != a.hub.Get(c.srvID) || c.readOnly() {
		writeErr(w, 409, "服务器连接已变化，请刷新")
		return
	}
	if op.Action == "logs" {
		info, msg := c.requestVPS(r.Context(), op)
		if msg != "" {
			writeErr(w, 502, msg)
			return
		}
		if len(info.Logs) > 40 {
			writeErr(w, 502, "服务日志超出范围")
			return
		}
		for i, item := range info.Logs {
			text, ok := journalEvents[item.Event]
			if !ok || item.Priority < 0 || item.Priority > 7 || item.At <= 0 || item.At > time.Now().Add(24*time.Hour).Unix() {
				writeErr(w, 502, "服务日志格式无效")
				return
			}
			info.Logs[i].Event = text
		}
		writeJSON(w, map[string]any{"ok": true, "logs": info.Logs})
		return
	}
	user, ok := a.confirmAdmin(w, r, req.Password, req.Code, "vps_service")
	if !ok {
		return
	}
	if c != a.hub.Get(c.srvID) || c.readOnly() || r.Context().Err() != nil {
		writeErr(w, 409, "服务器连接已变化，请刷新")
		return
	}
	detail := fmt.Sprintf("VPS %d · %s · %s", c.srvID, op.Service, op.Action)
	ip := clientIP(r)
	a.st.AddSecurityEvent(ip, "vps_service_requested", user, detail)
	c.firewallPlan = nil
	info, msg := c.requestVPS(context.Background(), op)
	if msg == "" {
		state := info.Xray
		if op.Service == "sing-box" {
			state = info.SingBox
		}
		if (op.Action == "stop" && state != "inactive") || (op.Action != "stop" && state != "active") {
			msg = "服务状态未达预期，请刷新并核对服务日志"
		}
	}
	if msg != "" {
		a.st.AddSecurityEvent(ip, "vps_service_unconfirmed", user, detail)
		writeErr(w, 409, msg)
		return
	}
	a.st.AddSecurityEvent(ip, "vps_service_verified", user, detail)
	writeJSON(w, map[string]any{"ok": true, "message": "已核对服务状态"})
}
