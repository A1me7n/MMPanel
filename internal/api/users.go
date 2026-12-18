package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
	"mmpanel/internal/xray"
)

func validUserName(n string) bool {
	if n == "" || len(n) > 32 {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (a *API) hListUsers(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListUsers()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.User{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

type userReq struct {
	Name         string  `json:"name"`
	TrafficLimit int64   `json:"traffic_limit"`
	ExpireAt     int64   `json:"expire_at"`
	Enabled      *bool   `json:"enabled"`
	Note         string  `json:"note"`
	CycleDays    int64   `json:"cycle_days"`
	InboundIDs   []int64 `json:"inbound_ids"`
}

func (a *API) hCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validUserName(req.Name) {
		writeErr(w, 400, "用户名只能是字母/数字/-/_，最长 32 位")
		return
	}
	u := &store.User{Name: req.Name, UUID: xray.NewUUID(), Password: xray.RandomPassword(),
		TrafficLimit: req.TrafficLimit, ExpireAt: req.ExpireAt, Enabled: true, Note: req.Note,
		CycleDays: req.CycleDays, LastResetAt: time.Now().Unix(), InboundIDs: req.InboundIDs}
	if err := a.st.CreateUser(u); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": u})
}

func (a *API) hUpdateUser(w http.ResponseWriter, r *http.Request) {
	u, err := a.st.GetUser(idParam(r))
	if err != nil || u == nil {
		writeErr(w, 404, "用户不存在")
		return
	}
	var req userReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Name != "" && req.Name != u.Name {
		if !validUserName(req.Name) {
			writeErr(w, 400, "用户名不合法")
			return
		}
		u.Name = req.Name
	}
	if req.TrafficLimit >= 0 {
		u.TrafficLimit = req.TrafficLimit
	}
	if req.ExpireAt >= 0 {
		u.ExpireAt = req.ExpireAt
	}
	if req.Enabled != nil {
		u.Enabled = *req.Enabled
	}
	u.Note = req.Note
	if req.CycleDays >= 0 {
		u.CycleDays = req.CycleDays
	}
	if req.InboundIDs != nil {
		u.InboundIDs = req.InboundIDs
	}
	if err := a.st.UpdateUser(u); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": u})
}

func (a *API) hDeleteUser(w http.ResponseWriter, r *http.Request) {
	_ = a.st.DeleteUser(idParam(r))
	writeJSON(w, map[string]any{"ok": true})
}

// deployUserInbounds 把用户所属的入站所在服务器都重新下发
func (a *API) deployUserInbounds(u *store.User) {
	seen := map[int64]bool{}
	ids, _ := a.st.UserInbounds(u.ID)
	for _, iid := range ids {
		in, err := a.st.GetInbound(iid)
		if err != nil || in == nil || seen[in.ServerID] {
			continue
		}
		seen[in.ServerID] = true
		_, _ = a.deployServer(in.ServerID)
	}
}

func (a *API) hDeployUser(w http.ResponseWriter, r *http.Request) {
	u, err := a.st.GetUser(idParam(r))
	if err != nil || u == nil {
		writeErr(w, 404, "用户不存在")
		return
	}
	a.deployUserInbounds(u)
	writeJSON(w, map[string]any{"ok": true, "message": "已下发给所属入站的服务器"})
}

// userConfig 生成该用户在各入站上的配置（含其凭据）
func (a *API) userEntries(u *store.User) ([]sub.Entry, error) {
	ids, _ := a.st.UserInbounds(u.ID)
	var out []sub.Entry
	for _, iid := range ids {
		in, err := a.st.GetInbound(iid)
		if err != nil || in == nil || !in.Enabled {
			continue
		}
		srv, err := a.st.GetServer(in.ServerID)
		if err != nil || srv == nil {
			continue
		}
		sp := buildSpec(*in)
		sp.UUID = u.UUID
		sp.Password = u.Password
		sp.Clients = nil
		addr := srv.Address
		if addr == "" {
			addr = "YOUR_SERVER_IP"
		}
		out = append(out, sub.Entry{Spec: sp, Addr: addr, Label: in.Name})
	}
	return out, nil
}

// hUserSub 用户专属订阅 /sub/u/<uuid>
func (a *API) hUserSub(w http.ResponseWriter, r *http.Request) {
	u, err := a.st.GetUserByUUID(r.PathValue("uuid"))
	if err != nil || u == nil {
		http.Error(w, "subscription not found", 404)
		return
	}
	if !u.Enabled {
		http.Error(w, "user disabled", 403)
		return
	}
	now := time.Now().Unix()
	if u.ExpireAt > 0 && now > u.ExpireAt {
		http.Error(w, "expired", 403)
		return
	}
	if u.TrafficLimit > 0 && u.Used >= u.TrafficLimit {
		http.Error(w, "quota exceeded", 403)
		return
	}
	entries, err := a.userEntries(u)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.writeSub(w, r, entries, u.Name, u.Used, u.TrafficLimit, u.ExpireAt)
}

// enforceUsers 到期/超额的自动停用，并下发变更
func (a *API) enforceUsers() {
	list, err := a.st.ListUsers()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for i := range list {
		u := &list[i]
		// 周期重置：按 cycle_days 清空用量并恢复启用
		if u.CycleDays > 0 && u.LastResetAt > 0 && now-u.LastResetAt >= u.CycleDays*86400 {
			_ = a.st.ResetUserCycle(u.ID, now)
			a.notify("🔄 MMPanel: 用户「" + u.Name + "」流量周期重置")
			a.deployUserInbounds(u)
			continue
		}
		if !u.Enabled {
			continue
		}
		reason := ""
		if u.ExpireAt > 0 && now > u.ExpireAt {
			reason = "已到期"
		} else if u.TrafficLimit > 0 && u.Used >= u.TrafficLimit {
			reason = "流量已用尽"
		}
		if reason == "" {
			continue
		}
		_ = a.st.DisableUser(u.ID)
		a.notify("⛔ MMPanel: 用户「" + u.Name + "」" + reason + "，已自动停用")
		a.deployUserInbounds(u)
	}
}
