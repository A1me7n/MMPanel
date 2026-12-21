package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

func (a *API) registerDelivery(m *http.ServeMux) {
	m.HandleFunc("GET /api/subscriptions/{id}/activity", a.auth(a.hSubscriptionActivity))
	m.HandleFunc("POST /api/subscriptions/{id}/activity", a.auth(a.hChangeAccess))
}

func (a *API) lookupDelivery(token string) (*store.Subscription, error) {
	s, err := a.st.SubByToken(token)
	if err != nil || s != nil {
		return s, err
	}
	dev, err := a.st.DeviceByToken(token)
	if err != nil || dev == nil {
		return nil, err
	}
	parent, err := a.st.GetSub(dev.SubID)
	if err != nil || parent == nil {
		return nil, err
	}
	parent.Device = dev
	parent.DeployedOnly = true
	return parent, nil
}

func deliveryClient(r *http.Request) string {
	ua := strings.ToLower(r.UserAgent())
	for _, client := range []string{"v2rayNG", "v2rayN", "Mihomo", "Clash", "Stash", "sing-box", "Loon", "Surge", "Quantumult"} {
		if strings.Contains(ua, strings.ToLower(client)) {
			return client
		}
	}
	if singBoxClient.MatchString(ua) {
		return "sing-box"
	}
	if strings.Contains(ua, "mozilla/") {
		return "浏览器"
	}
	return "其他客户端"
}

func (a *API) deliverSub(w http.ResponseWriter, r *http.Request, s *store.Subscription, format string, p publication) {
	body, ct := a.renderWithStrategy(p.Entries, s.Name, format, s.TemplateID, s.Strategy)
	writeSubscriptionHeaders(w, ct, p.Used, s.TrafficLimit, s.ExpireAt)
	n, err := w.Write(body)
	if err != nil || n != len(body) || n == 0 || r.Method != "GET" {
		return
	}
	d := store.Delivery{At: time.Now().Unix(), Client: deliveryClient(r), Format: format, Version: revision(body), Nodes: len(p.Entries)}
	if s.Device != nil {
		d.DeviceID = s.Device.ID
	}
	if ip := subSource(r); ip.IsValid() {
		bits := 48
		if ip.Is4() {
			bits = 24
		}
		if pre, err := ip.Prefix(bits); err == nil {
			d.Network = pre.Masked().String()
		}
	}
	if send, err := a.st.NoteDelivery(s.ID, d); send && err == nil {
		go a.notify(fmt.Sprintf("MMPanel 订阅提醒\n订阅 #%d 的%s在一小时内从至少三个不同网段获取过配置。请在我的订阅中检查访问记录。", s.ID, deviceTitle(d.DeviceID)))
	}
}

func deviceTitle(id int64) string {
	if id == 0 {
		return "主链接"
	}
	return fmt.Sprintf("设备 #%d", id)
}

type deviceServer struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Ready   int    `json:"ready"`
	Pending int    `json:"pending"`
	Remove  int    `json:"remove"`
}

// A revoked link immediately loses download access. Last-known remote
// access is tracked separately until the replacement plan is acknowledged.
func (a *API) deviceSummary(s *store.Subscription, devices []store.SubDevice) ([]deviceServer, int, error) {
	servers, err := a.st.ListServers()
	if err != nil {
		return nil, 0, err
	}
	list := []deviceServer{}
	owned := map[int64]bool{}
	for _, dev := range devices {
		owned[dev.ID] = true
	}
	eligible := 0
	for _, srv := range servers {
		input, err := a.st.DeploymentInputs(srv.ID)
		if err != nil {
			return nil, 0, err
		}
		row := deviceServer{ID: srv.ID, Name: srv.Name}
		applied := map[int64][]int64{}
		if input.Applied != nil {
			applied = input.Applied.DeviceIDs
		}
		for _, in := range input.Inbounds {
			if store.SupportsSubDevice(in) && s.IncludesManaged(in.ID) {
				eligible++
			}
		}
		for iid, set := range input.Devices {
			for _, dev := range set {
				if !owned[dev.ID] {
					continue
				}
				if slices.Contains(applied[iid], dev.ID) {
					row.Ready++
				} else {
					row.Pending++
				}
			}
		}
		for iid, ids := range applied {
			for _, id := range ids {
				if owned[id] && !slices.ContainsFunc(input.Devices[iid], func(d store.SubDevice) bool { return d.ID == id }) {
					row.Remove++
				}
			}
		}
		if row.Ready+row.Pending+row.Remove > 0 {
			list = append(list, row)
		}
	}
	return list, eligible, nil
}

func (a *API) hSubscriptionActivity(w http.ResponseWriter, r *http.Request) {
	s := a.lookupSub(w, r)
	if s == nil {
		return
	}
	devices, err := a.st.SubDevices(s.ID)
	if err != nil {
		writeErr(w, 500, "无法读取设备")
		return
	}
	rows, err := a.st.Deliveries(s.ID)
	if err != nil {
		writeErr(w, 500, "无法读取下发记录")
		return
	}
	servers, eligible, err := a.deviceSummary(s, devices)
	if err != nil {
		writeErr(w, 500, "无法核对已部署设备")
		return
	}
	current := ""
	for _, d := range rows {
		if d.DeviceID != 0 || !validSubFormat(d.Format) {
			continue
		}
		if p, err := a.publishSub(s, d.Format); err == nil {
			b, _ := a.renderWithStrategy(p.Entries, s.Name, d.Format, s.TemplateID, s.Strategy)
			current = revision(b)
		}
		break
	}
	writeJSON(w, map[string]any{"ok": true, "paused": s.Paused, "alerts": s.Alerts, "strategy": s.Strategy,
		"devices": devices, "rows": rows, "servers": servers, "eligible": eligible, "current": current, "totp": a.totpEnabled(), "secure": vpsScheme(r) != ""})
}

func (a *API) hChangeAccess(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "通过 HTTPS 或本机回环地址操作")
		return
	}
	s := a.lookupSub(w, r)
	if s == nil {
		return
	}
	var q struct {
		Action, Name, Password, Code, Strategy string
		Confirm                                bool
		Paused, Alerts                         *bool
		Device                                 int64
	}
	if !decodeVPS(w, r, &q) {
		return
	}
	if !q.Confirm {
		writeErr(w, 400, "请核对后确认")
		return
	}
	if _, ok := a.confirmAdmin(w, r, q.Password, q.Code, "subscription_access"); !ok {
		return
	}
	var err error
	switch q.Action {
	case "add":
		name := strings.TrimSpace(q.Name)
		if name == "" || utf8.RuneCountInString(name) > 40 || strings.ContainsAny(name, "\r\n\t") || s.ImportsOnly {
			writeErr(w, 400, "请为自建节点填写有效的设备名称")
			return
		}
		_, eligible, e := a.deviceSummary(s, nil)
		if e != nil || eligible == 0 {
			writeErr(w, 409, "请先添加支持独立凭据的自建节点")
			return
		}
		d := store.SubDevice{SubID: s.ID, Name: name, UUID: xray.NewUUID(), Password: xray.RandomPassword()}
		err = a.st.AddSubDevice(&d, requestEvent(r, "device_added", ""))
	case "revoke":
		err = a.st.RevokeSubDevice(s.ID, q.Device, requestEvent(r, "device_revoked", ""))
	case "settings":
		if q.Alerts == nil || q.Paused == nil || !slices.Contains([]string{"", "auto", "fallback"}, q.Strategy) {
			writeErr(w, 400, "请核对订阅策略和开关状态")
			return
		}
		action := "允许下载"
		if *q.Paused {
			action = "暂停下载"
		}
		err = a.st.UpdateSubAccess(s.ID, *q.Paused, *q.Alerts, q.Strategy, requestEvent(r, "subscription_access", fmt.Sprintf("订阅 %d · %s", s.ID, action)))
	default:
		writeErr(w, 400, "未知订阅操作")
		return
	}
	if err != nil {
		if err == store.ErrDeviceConflict {
			writeErr(w, 409, "设备重名、数量已达 32 台上限或订阅已变化")
			return
		}
		writeErr(w, 500, "保存失败，请刷新后重试")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
