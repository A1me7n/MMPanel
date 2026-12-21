package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"

	"mmpanel/internal/update"
)

type ComponentStatus struct {
	OpenRC         bool   `json:"openrc,omitempty"`
	Musl           bool   `json:"musl,omitempty"`
	Name           string `json:"name"`
	Arch           string `json:"arch"`
	Version        string `json:"version"`
	Digest         string `json:"digest"`
	Service        string `json:"service"`
	Config         string `json:"config"`
	Reason         string `json:"reason"`
	Previous       string `json:"previous"`
	PreviousDigest string `json:"previous_digest"`
}

type ComponentRequest struct {
	Name   string                `json:"name"`
	Mode   string                `json:"mode"`
	Before ComponentStatus       `json:"before"`
	Image  update.ComponentImage `json:"image"`
}

func (req ComponentRequest) Valid() bool {
	if req.Name != "xray" && req.Name != "sing-box" {
		return false
	}
	if req.Mode == "status" {
		return req.Before == (ComponentStatus{}) && req.Image == (update.ComponentImage{})
	}
	if !req.Before.valid(req.Name) || req.Before.Reason != "" {
		return false
	}
	switch req.Mode {
	case "upgrade":
		return req.Image.Name == req.Name && req.Image.Arch == req.Before.Arch && req.Image.Musl == req.Before.Musl && req.Image.UpgradeFrom(req.Before.Version)
	case "rollback":
		return req.Image == (update.ComponentImage{}) && req.Before.Previous != "" && req.Before.Version != "" && req.Before.PreviousDigest != req.Before.Digest
	}
	return false
}

var componentHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var coreVersion = regexp.MustCompile(`^[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$`)

func (s ComponentStatus) valid(name string) bool {
	if s.Name != name || s.Musl && name != "sing-box" || !platformWord.MatchString(s.Arch) ||
		!slices.Contains([]string{"missing", "inactive", "active", "failed", "unknown"}, s.Service) ||
		!slices.Contains([]string{"valid", "invalid", "missing", "unchecked"}, s.Config) ||
		!slices.Contains([]string{"", "platform", "custom", "unsafe", "version", "service", "config", "backup"}, s.Reason) {
		return false
	}
	if s.Reason == "" && (s.Arch != "amd64" && s.Arch != "arm64" || s.Service == "unknown" || s.Service == "active" && (s.Config != "valid" || s.Version == "")) {
		return false
	}
	for _, pair := range [][2]string{{s.Version, s.Digest}, {s.Previous, s.PreviousDigest}} {
		if pair[0] == "" && pair[1] == "" {
			continue
		}
		if !coreVersion.MatchString(pair[0]) || !componentHash.MatchString(pair[1]) {
			return false
		}
	}
	return true
}

type componentPlan struct {
	id, revision string
	session      [32]byte
	expires      time.Time
	request      ComponentRequest
}

func (a *API) registerComponents(m *http.ServeMux) {
	for _, action := range []string{"status", "check", "apply"} {
		m.HandleFunc("POST /api/servers/{id}/components/"+action, a.auth(func(w http.ResponseWriter, r *http.Request) {
			a.hComponent(w, r, action)
		}))
	}
}

func (a *API) hComponent(w http.ResponseWriter, r *http.Request, action string) {
	if !terminalOrigin(r) || !a.allowlistRequestAllowed(r) {
		writeErr(w, 403, "请从允许的地址，通过 HTTPS 或本机回环地址登录面板操作")
		return
	}
	id := idParam(r)
	c := a.hub.Get(id)
	if c == nil || c.readOnly() || !c.canComponents {
		writeErr(w, 409, "请连接支持组件管理的完整管理 Agent")
		return
	}
	item, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := item.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "此 VPS 正在执行其他操作，请稍后重试")
		return
	}
	defer lock.Unlock()
	p, ok := a.readAgentPermissions(w, id)
	if !ok {
		return
	}
	writable := p.Components && c.canChangeComponents
	if action == "apply" {
		if !writable {
			writeErr(w, 403, "请先启用该 VPS 和 Agent 的组件变更权限")
			return
		}
		a.applyComponent(w, r, c, p.Revision)
		return
	}
	var body struct {
		Name     string
		Rollback bool
	}
	if !readAgentRequest(w, r, &body) {
		return
	}
	req := ComponentRequest{Name: body.Name, Mode: "status"}
	if !req.Valid() || action == "status" && body.Rollback {
		writeErr(w, 400, "请选择 Xray 或 sing-box")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res, ok := c.requestOperation(ctx, msgOut{Type: "component", Component: &req})
	if !ok || !res.OK || res.Component == nil || !res.Component.valid(body.Name) || a.hub.Get(id) != c {
		writeErr(w, 502, "未收到有效组件状态，请检查 Agent 连接")
		return
	}
	before := *res.Component
	out := map[string]any{"ok": true, "data": before, "allowed": p.Components, "agent_write": c.canChangeComponents, "totp": a.totpEnabled()}
	if action == "check" {
		c.componentPlan = nil
		req.Before = before
		req.Mode = "rollback"
		if !body.Rollback {
			req.Mode = "upgrade"
			image, err := a.hub.ops.source.LatestComponent(r.Context(), body.Name, before.Arch, before.Musl)
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			req.Image = image
			out["image"] = image
		}
		out["available"] = req.Valid()
		if writable && req.Valid() && a.hub.Get(id) == c {
			c.componentPlan = &componentPlan{id: rand.Text(), session: firewallSession(r), revision: p.Revision, expires: time.Now().Add(3 * time.Minute), request: req}
			out["id"] = c.componentPlan.id
		}
	}
	writeJSON(w, out)
}

func (a *API) applyComponent(w http.ResponseWriter, r *http.Request, c *agentConn, revision string) {
	var body struct {
		ID, Password, Code string
		Confirm            bool
	}
	if !readAgentRequest(w, r, &body) {
		return
	}
	plan := c.componentPlan
	if !body.Confirm || plan == nil || plan.id != body.ID || plan.session != firewallSession(r) || plan.revision != revision || !time.Now().Before(plan.expires) || !plan.request.Valid() {
		writeErr(w, 409, "组件变更确认已过期，请重新检查版本")
		return
	}
	id := c.srvID
	who, ok := a.confirmAdmin(w, r, body.Password, body.Code, "component")
	if !ok {
		return
	}
	p, ok := a.readAgentPermissions(w, id)
	if !ok {
		return
	}
	inputs, err := a.st.DeploymentInputs(id)
	if err != nil || inputs.Task != nil || !p.Components || p.Revision != revision || a.hub.Get(id) != c || c.readOnly() || !a.allowlistRequestAllowed(r) || r.Context().Err() != nil || a.updating.Load() || time.Now().After(plan.expires) {
		writeErr(w, 409, "有部署待核对，或连接及权限已变化，请重新检查")
		return
	}
	c.componentPlan = nil
	req := plan.request
	target := req.Image.Version
	if req.Mode == "rollback" {
		target = req.Before.Previous
	}
	detail := fmt.Sprintf("VPS %d · %s · %s · %s → %s", id, req.Name, req.Mode, req.Before.Version, target)
	ip := clientIP(r)
	a.st.AddSecurityEvent(ip, "component_requested", who, detail)
	// Keep the per-server lock across validation and rollback, even on browser disconnect.
	ctx, cancel := context.WithTimeout(context.Background(), 210*time.Second)
	defer cancel()
	res, received := c.requestOperation(ctx, msgOut{Type: "component", Component: &req})
	s := res.Component
	if !received || !res.OK || s == nil || !s.valid(req.Name) || s.Reason != "" || s.Arch != req.Before.Arch || s.OpenRC != req.Before.OpenRC ||
		s.Musl != req.Before.Musl || req.Before.Service == "missing" && s.Service != "inactive" ||
		s.Version != target || s.Config == "invalid" || s.Digest == "" || s.PreviousDigest != req.Before.Digest ||
		req.Mode == "rollback" && s.Digest != req.Before.PreviousDigest ||
		req.Before.Service == "active" && s.Service != "active" || a.hub.Get(id) != c {
		kind, message := "component_unconfirmed", "未收到可核对的结果，请刷新组件与服务状态，勿重复提交"
		if received && !res.OK {
			if explanation, ok := map[string]string{
				"stale":    "组件、服务或本机权限已变化，请重新检查",
				"package":  "下载、架构、版本或摘要校验失败，未替换当前程序",
				"config":   "候选版本未通过本机配置检查，未替换当前程序",
				"write":    "无法准备安全备份或新程序，未替换当前程序",
				"restored": "未通过服务复核，已恢复原文件及服务状态",
				"recovery": "未能确认恢复成功，请在 VPS 上立即检查组件和服务",
			}[res.Msg]; ok {
				kind, message = "component_"+res.Msg, explanation
			}
		}
		a.st.AddSecurityEvent(ip, kind, who, detail)
		writeErr(w, 409, message)
		return
	}
	a.st.AddSecurityEvent(ip, "component_verified", who, detail)
	writeJSON(w, map[string]any{"ok": true, "data": s})
}
