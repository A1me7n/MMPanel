package api

import (
	"database/sql"
	"errors"
	"net/http"
	"sync"

	"mmpanel/internal/store"
)

func (a *API) readAgentPermissions(w http.ResponseWriter, id int64) (store.AgentPermissions, bool) {
	p, err := a.st.AgentPermissions(id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "服务器不存在，请刷新")
	case err != nil:
		writeErr(w, 503, "无法核对 Agent 权限，已停止操作")
	}
	return p, err == nil
}

func (a *API) hAgentPermissions(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		p, ok := a.readAgentPermissions(w, id)
		if !ok {
			return
		}
		s, err := a.st.GetServer(id)
		if err != nil || s == nil {
			writeErr(w, 409, "服务器已变化，请刷新")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "permissions": p, "name": s.Name, "address": s.Address, "secure": vpsScheme(r) != "", "totp": a.totpEnabled()})
		return
	}
	// Changes are local to this controller and do not require a live Agent.
	if r.Method != http.MethodPut || !terminalOrigin(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址登录面板后修改 Agent 权限")
		return
	}
	var req struct {
		Terminal, Upgrade, Service, Firewall *bool
		Files, Components                    *bool
		Revision, Password, Code             string
		Confirm                              bool
	}
	if !decodeVPS(w, r, &req) {
		return
	}
	if !req.Confirm || req.Revision == "" || req.Terminal == nil || req.Upgrade == nil || req.Service == nil || req.Firewall == nil {
		writeErr(w, 400, "请核对并确认这台 VPS 的管理权限")
		return
	}
	who, ok := a.confirmAdmin(w, r, req.Password, req.Code, "agent_permissions")
	if !ok {
		return
	}
	// No operation may pass a policy check before revocation and then queue
	// a VPS write afterwards. Upgrade and VPS handlers share this lock.
	key, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := key.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "这台服务器正在执行操作，请完成后再修改权限")
		return
	}
	defer lock.Unlock()
	want := store.AgentPermissions{Terminal: *req.Terminal, Upgrade: *req.Upgrade, Service: *req.Service, Firewall: *req.Firewall, Revision: req.Revision}
	if req.Files != nil && req.Components != nil {
		want.Files, want.Components = *req.Files, *req.Components
	} else {
		current, err := a.st.AgentPermissions(id)
		if err != nil || current.Files || current.Components || req.Files != nil || req.Components != nil {
			writeErr(w, 409, "请刷新后核对文件和组件权限")
			return
		}
	}
	err := a.st.SetAgentPermissions(id, want, clientIP(r), who)
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, store.ErrAgentPermissionsChanged):
		writeErr(w, 409, "服务器或权限已变化，请重新读取并核对")
		return
	case err != nil:
		writeErr(w, 500, "权限及审计记录保存失败，请重新读取后核对")
		return
	}
	if !want.Terminal {
		if c := a.hub.Get(id); c != nil {
			c.terminal.Stop()
		}
	}
	writeJSON(w, map[string]any{"ok": true, "message": "已保存此 VPS 的 Agent 权限"})
}
