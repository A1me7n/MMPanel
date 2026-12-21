package api

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/update"
)

type agentUpdatePlan struct {
	id                 string
	permissionRevision string
	session            [32]byte
	expires            time.Time
	want               update.Image
}

type agentJob struct {
	Version string `json:"version,omitempty"`
	State   string `json:"state,omitempty"`
	At      int64  `json:"at,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func (j agentJob) running() bool {
	switch j.State {
	case "connecting", "downloading", "uploading", "restarting", "rolling_back":
		return true
	}
	return false
}

func (rt *agentOpsRuntime) job(id int64) agentJob {
	rt.jobsMu.Lock()
	defer rt.jobsMu.Unlock()
	return rt.jobs[id]
}

func (rt *agentOpsRuntime) record(id int64, version, state string) {
	rt.recordResult(id, version, state, "")
}

func (rt *agentOpsRuntime) recordResult(id int64, version, state, reason string) {
	rt.jobsMu.Lock()
	defer rt.jobsMu.Unlock()
	if rt.jobs == nil {
		rt.jobs = make(map[int64]agentJob)
	}
	rt.jobs[id] = agentJob{Version: version, State: state, At: time.Now().Unix(), Reason: reason}
}

func (a *API) hAgentUpdate(w http.ResponseWriter, r *http.Request) {
	check := strings.HasSuffix(r.URL.Path, "/check")
	secure := vpsOrigin(r)
	if !check && !secure {
		writeErr(w, 403, "请通过 HTTPS 或本机回环地址在面板内确认 Agent 升级")
		return
	}
	id := idParam(r)
	c := a.hub.Get(id)
	if c == nil || c.readOnly() || !c.ops.Upgrade {
		writeErr(w, 409, "需要支持在线升级的 Linux 完整管理 Agent 和安全连接")
		return
	}
	permissions, ok := a.readAgentPermissions(w, id)
	if !ok {
		return
	}
	if !permissions.Upgrade {
		writeErr(w, 403, "此 VPS 已关闭 Agent 升级权限")
		return
	}
	if !c.upgradeMu.TryLock() {
		writeErr(w, 409, "正在检查此 Agent，请稍候")
		return
	}
	defer c.upgradeMu.Unlock()
	if a.hub.ops.job(id).running() {
		writeErr(w, 409, "正在更新此 Agent，请勿重复提交")
		return
	}
	if check {
		if !readAgentRequest(w, r, &struct{}{}) {
			return
		}
		c.upgradePlan = nil
		rel, err := a.hub.ops.source.LatestForArch(r.Context(), c.ops.Arch)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		if !rel.NewerThan(c.version) {
			writeJSON(w, map[string]any{"ok": true, "available": false, "version": rel.Version})
			return
		}
		want := update.Image{Version: rel.Version, Digest: rel.Digest}
		reply := map[string]any{"ok": true, "available": true, "image": want, "arch": c.ops.Arch, "current": c.version}
		if secure {
			c.upgradePlan = &agentUpdatePlan{id: rand.Text(), session: firewallSession(r), expires: time.Now().Add(3 * time.Minute), want: want, permissionRevision: permissions.Revision}
			reply["id"], reply["totp"] = c.upgradePlan.id, a.totpEnabled()
		}
		writeJSON(w, reply)
		return
	}
	var req struct{ ID, Password, Code string }
	if !readAgentRequest(w, r, &req) {
		return
	}
	plan := c.upgradePlan
	if plan == nil || plan.permissionRevision != permissions.Revision || plan.id != req.ID || plan.session != firewallSession(r) || time.Now().After(plan.expires) {
		writeErr(w, 409, "版本确认已过期，请重新检查此 Agent")
		return
	}
	who, ok := a.confirmAdmin(w, r, req.Password, req.Code, "agent_update")
	if !ok {
		return
	}
	a.queueAgentUpdate(w, r, c, plan.permissionRevision, who, plan.want.Version, c.ops.Arch, "downloading", func() (string, string) {
		return a.executeAgentUpdate(c, plan.want), ""
	})
}

// Called with c.upgradeMu held. Both update paths must serialize with deployments
// and controller updates, even if the administrator closes the browser tab.
func (a *API) queueAgentUpdate(w http.ResponseWriter, r *http.Request, c *agentConn, permissionRevision, who, version, method, initial string, run func() (string, string)) {
	id := c.srvID
	key, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := key.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "正在部署或管理这台服务器，完成后再试")
		return
	}
	p, ok := a.readAgentPermissions(w, id)
	if !ok {
		lock.Unlock()
		return
	}
	if !p.Upgrade || p.Revision != permissionRevision {
		lock.Unlock()
		writeErr(w, 409, "Agent 权限已变化，请重新检查")
		return
	}
	if a.hub.Get(id) != c || r.Context().Err() != nil || !a.writes.TryRLock() {
		lock.Unlock()
		writeErr(w, 409, "连接已变化，请重新检查")
		return
	}
	c.upgradePlan = nil
	c.bootstrapPlan = nil
	ip := clientIP(r)
	detail := fmt.Sprintf("VPS %d · %s → %s · %s", id, c.version, version, method)
	a.st.AddSecurityEvent(ip, "agent_update_requested", who, detail)
	a.hub.ops.record(id, version, initial)
	go func() {
		defer a.writes.RUnlock()
		defer lock.Unlock()
		state, reason := run()
		if reason != "" {
			detail += " · " + reason
		}
		a.st.AddSecurityEvent(ip, "agent_update_"+state, who, detail)
		a.hub.ops.recordResult(id, version, state, reason)
	}()
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) executeAgentUpdate(c *agentConn, im update.Image) string {
	if a.hub.Get(c.srvID) != c {
		return "unconfirmed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 115*time.Second)
	defer cancel()
	m, ok := c.requestOperation(ctx, msgOut{Type: "agent-upgrade", Upgrade: &im})
	if !ok {
		return "unconfirmed"
	}
	if !m.OK {
		return "rejected"
	}
	a.hub.ops.record(c.srvID, im.Version, "restarting")
	return a.waitAgentReconnect(c, im.Version, 70*time.Second)
}

func (a *API) waitAgentReconnect(c *agentConn, version string, timeout time.Duration) string {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	end := time.NewTimer(timeout)
	defer end.Stop()
	for {
		select {
		case <-end.C:
			return "unconfirmed"
		case <-ticker.C:
			next := a.hub.Get(c.srvID)
			if next == nil || next == c || next.readOnly() {
				continue
			}
			// The candidate reads commands only after saving its ready
			// state. This checks both a fresh hello and a real response.
			ping, err := next.sendStatus()
			if err != nil || !ping.OK || ping.Type != "status" || a.hub.Get(c.srvID) != next {
				continue
			}
			switch next.version {
			case version:
				return "verified"
			case c.version:
				return "previous"
			default:
				return "unconfirmed"
			}
		}
	}
}
