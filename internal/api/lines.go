package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

type lineRuntime struct {
	mu          sync.Mutex
	busy        bool
	total, done int
	problem     string
	last        time.Time
}

type linePlan struct {
	Minutes int               `json:"minutes"`
	Targets map[string]string `json:"targets"`
}

type lineView struct {
	Key       string             `json:"key"`
	Stamp     string             `json:"stamp"`
	Name      string             `json:"name"`
	Protocol  string             `json:"protocol"`
	Origin    string             `json:"origin"`
	Region    string             `json:"region"`
	Reason    string             `json:"reason"`
	Role      string             `json:"role"`
	ServerID  int64              `json:"server_id"`
	History   []store.LineSample `json:"history,omitempty"`
	inboundID int64
	host      string
	port      int
}

func lineKey(external bool, id int64) string {
	prefix := "n"
	if external {
		prefix = "e"
	}
	return prefix + strconv.FormatInt(id, 10)
}

func managedLineStamp(in store.Inbound, address string) string {
	return revision(lineKey(false, in.ID), in.Protocol, in.Port, address, in.Transport, in.Security, in.Params)
}

func (a *API) lines() ([]lineView, error) {
	all, err := a.st.ListInbounds(0)
	if err != nil {
		return nil, err
	}
	imported, err := a.st.ListImports()
	if err != nil {
		return nil, err
	}
	meta, err := a.st.ListServerMeta()
	if err != nil {
		return nil, err
	}
	servers, err := a.st.ListServers()
	if err != nil {
		return nil, err
	}
	names := map[int64]string{}
	live := map[int64]store.Inbound{}
	addresses := map[int64]string{}
	for _, s := range servers {
		names[s.ID] = s.Name
		deploy, err := a.st.GetDeployment(s.ID)
		if err != nil {
			return nil, err
		}
		if deploy == nil {
			continue
		}
		addresses[s.ID] = deploy.Address
		for _, in := range deploy.Inbounds {
			if in.Enabled && in.ServerID == s.ID {
				live[in.ID] = in
			}
		}
	}
	out := make([]lineView, 0, len(all)+len(imported))
	for _, in := range all {
		deployed, exists := live[in.ID]
		l := lineView{Key: lineKey(false, in.ID), Name: in.Name, Origin: names[in.ServerID], Protocol: in.Protocol, ServerID: in.ServerID, inboundID: in.ID}
		l.Region = regionOf(in.Name + " " + meta[in.ServerID].Group + " " + l.Origin).title
		switch {
		case !in.Enabled:
			l.Reason = "节点已停用"
		case !exists || deployed.ServerID != in.ServerID:
			l.Reason = "尚未部署"
		case meta[in.ServerID].LastMonitorOnly:
			l.Reason = "仅监控模式"
		default:
			l.Name, l.Protocol = deployed.Name, deployed.Protocol
			l.Stamp = managedLineStamp(deployed, addresses[in.ServerID])
		}
		out = append(out, l)
	}
	for _, x := range imported {
		node, err := sub.ParseImport(x.Link)
		l := lineView{Key: lineKey(true, x.ID), Name: x.Name, Origin: x.SourceName, Protocol: node.Protocol, host: node.Address, port: node.Port, Region: regionOf(x.Name).title}
		if l.Origin == "" {
			l.Origin = "外部节点"
		}
		switch {
		case !x.Enabled || !x.SourceEnabled:
			l.Reason = "节点或来源已停用"
		case err != nil || node.Port <= 0 || node.Port > 65535:
			l.Reason = "无法确认节点地址"
		case !slices.Contains(listenerNetworks(node.Protocol), "TCP") || node.Transport == "quic":
			l.Reason = "UDP 线路请在客户端验证"
		default:
			l.Stamp = revision(l.Key, node.Address, node.Port, node.Protocol)
		}
		out = append(out, l)
	}
	roles, err := a.st.LineRoles()
	if err != nil {
		return nil, err
	}
	stamps := map[string]string{}
	for _, l := range out {
		stamps[l.Key] = l.Stamp
	}
	history, err := a.st.LineSamples(stamps)
	if err != nil {
		return nil, err
	}
	for i := range out {
		l := &out[i]
		l.Role = roles[l.Key]
		l.History = history[l.Key]
	}
	return out, nil
}

func (a *API) linePlan() (linePlan, error) {
	raw, err := a.st.ReadSetting(store.LineScheduleKey)
	p := linePlan{Targets: map[string]string{}}
	if err != nil {
		return p, err
	}
	if raw != "" && (json.Unmarshal([]byte(raw), &p) != nil || len(p.Targets) > 24 || !slices.Contains([]int{0, 5, 15, 30, 60}, p.Minutes)) {
		return linePlan{}, errors.New("无效的线路测试计划")
	}
	return p, nil
}

func (a *API) registerLines(m *http.ServeMux) {
	m.HandleFunc("GET /api/lines", a.auth(a.hLines))
	m.HandleFunc("POST /api/lines", a.auth(a.hLineCommand))
}

func (a *API) hLines(w http.ResponseWriter, r *http.Request) {
	list, err := a.lines()
	plan, e := a.linePlan()
	if err != nil || e != nil {
		writeErr(w, 500, "读取线路或定时测试设置失败")
		return
	}
	q := &a.line
	q.mu.Lock()
	result := map[string]any{"ok": true, "data": list, "busy": q.busy, "total": q.total, "done": q.done, "problem": q.problem, "schedule": plan, "secure": vpsScheme(r) != ""}
	q.mu.Unlock()
	writeJSON(w, result)
}

func selectLines(list []lineView, want map[string]string, now time.Time, interval time.Duration) []lineView {
	var out []lineView
	for _, l := range list {
		if l.Stamp == "" || l.Reason != "" || want[l.Key] != l.Stamp || l.Role == "off" {
			continue
		}
		if len(l.History) > 0 && now.Sub(time.Unix(l.History[0].At, 0)) < interval {
			continue
		}
		out = append(out, l)
	}
	return out
}

func (a *API) hLineCommand(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请使用 HTTPS 或本机入口")
		return
	}
	var req struct {
		Action  string
		Minutes int
		Targets map[string]string
		Confirm bool
		Role    string
		Key     string
	}
	if !decodeVPS(w, r, &req) {
		return
	}
	q := &a.line
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.busy {
		writeErr(w, 409, "正在测试，请稍后再试")
		return
	}
	list, err := a.lines()
	if err != nil {
		writeErr(w, 500, "无法读取线路")
		return
	}
	if req.Action == "role" {
		if !slices.Contains([]string{"", "main", "backup", "off"}, req.Role) || !slices.ContainsFunc(list, func(l lineView) bool { return l.Key == req.Key }) {
			writeErr(w, 400, "无效线路或标记")
			return
		}
		roles, err := a.st.LineRoles()
		if err != nil {
			writeErr(w, 500, "无法读取标记")
			return
		}
		if req.Role == "" {
			delete(roles, req.Key)
		} else {
			roles[req.Key] = req.Role
		}
		raw, _ := json.Marshal(roles)
		if a.st.SetSettingsWithAudit(map[string]string{store.LineRoleKey: string(raw)}, requestEvent(r, "quality_config", "调整线路标记 "+req.Key)) != nil {
			writeErr(w, 500, "保存标记失败")
			return
		}
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	if !req.Confirm || len(req.Targets) > 24 || !slices.Contains([]int{0, 5, 15, 30, 60}, req.Minutes) || len(req.Targets) == 0 && (req.Action != "schedule" || req.Minutes != 0) {
		writeErr(w, 400, "请确认要测试的线路，每次最多 24 条")
		return
	}
	now := time.Now()
	valid := selectLines(list, req.Targets, now, 0)
	if len(valid) != len(req.Targets) {
		writeErr(w, 409, "选中的线路已变化或不可用，请刷新后重新选择")
		return
	}
	switch req.Action {
	case "schedule":
		if req.Minutes == 0 {
			req.Targets = map[string]string{}
		}
		raw, _ := json.Marshal(linePlan{Minutes: req.Minutes, Targets: req.Targets})
		if a.st.SetSettingsWithAudit(map[string]string{store.LineScheduleKey: string(raw)}, requestEvent(r, "quality_config", fmt.Sprintf("定时测试 %d 条线路", len(req.Targets)))) != nil {
			writeErr(w, 500, "保存计划失败")
			return
		}
	case "run":
		ready := selectLines(valid, req.Targets, now, time.Minute)
		if len(ready) == 0 || now.Sub(q.last) < 10*time.Second {
			writeErr(w, 429, "同一线路每分钟测试一次，批次间至少间隔 10 秒")
			return
		}
		a.audit(r, "quality_run", fmt.Sprintf("手动测试 %d 条线路", len(ready)))
		a.startLines(ready)
	default:
		writeErr(w, 400, "不支持的操作")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "total": q.total})
}

func (a *API) lineLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		if a.updating.Load() {
			continue
		}
		func() {
			q := &a.line
			q.mu.Lock()
			defer q.mu.Unlock()
			if q.busy {
				return
			}
			plan, err := a.linePlan()
			if err != nil || plan.Minutes == 0 {
				return
			}
			list, err := a.lines()
			if err != nil {
				q.problem = "定时任务读取线路失败"
				return
			}
			targets := selectLines(list, plan.Targets, now, time.Duration(plan.Minutes)*time.Minute)
			if len(targets) > 0 {
				a.startLines(targets)
			}
		}()
	}
}

// Called with line.mu held. Jobs on one VPS are serialized so the normal
// diagnosis guard and manual health checks can continue to share the backend.
func (a *API) startLines(list []lineView) {
	q := &a.line
	q.busy, q.total, q.done, q.problem, q.last = true, len(list), 0, "", time.Now()
	go func() {
		defer func() { q.mu.Lock(); q.busy = false; q.mu.Unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		ctx = a.sourceContext(ctx)
		network, netErr := publicNetwork()
		var wg sync.WaitGroup
		// Share the limit imposed by diagnosticGate for simultaneous VPS checks.
		sem := make(chan struct{}, 2)
		groups := map[int64][]lineView{}
		for i, l := range list {
			key := l.ServerID
			if key == 0 {
				key = -int64(i + 1)
			}
			groups[key] = append(groups[key], l)
		}
		for _, group := range groups {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for _, l := range group {
					sem <- struct{}{}
					var point store.LineSample
					switch {
					case a.updating.Load() || ctx.Err() != nil:
						point = unknownLine("本轮测试已中止")
					case l.ServerID != 0:
						point = a.managedLine(ctx, l)
					case netErr != nil:
						point = unknownLine("无法核对主控网络")
					case !a.externalLineCurrent(l):
						point = unknownLine("节点或来源已变化，请重新选择")
					default:
						point = externalLine(ctx, l, network)
					}
					<-sem
					point.At = time.Now().Unix()
					err := a.st.SaveLineSample(l.Key, l.Stamp, point)
					q.mu.Lock()
					if err != nil {
						q.problem = "部分结果未能写入数据库"
					}
					q.done++
					q.mu.Unlock()
				}
			}()
		}
		wg.Wait()
	}()
}

func unknownLine(why string) store.LineSample {
	return store.LineSample{TCP: -1, Latency: -1, Result: "unknown", Detail: why}
}
func (a *API) managedLine(ctx context.Context, l lineView) store.LineSample {
	result, _, reason := a.diagnoseRevision(ctx, l.ServerID, l.inboundID, l.Stamp)
	if reason != "" {
		return unknownLine(reason)
	}
	rows, _ := result["data"].([]nodeCheck)
	if len(rows) != 1 {
		return unknownLine("无有效回执")
	}
	row := rows[0]
	p := unknownLine("协议状态未确认")
	if row.TCPMs != nil {
		p.TCP = *row.TCPMs
	}
	if row.ProbeMs != nil {
		p.Latency = *row.ProbeMs
	}
	for _, check := range row.Checks {
		if check.Label == "TCP 连接" && check.State == "fail" {
			p.Result = "fail"
			p.Detail = check.Detail
			return p
		}
		if check.Label == "实际连接" {
			p.Detail = check.Detail
			switch check.State {
			case "pass", "fail":
				p.Result = check.State
			default:
				if p.TCP >= 0 {
					p.Result = "tcp"
				}
			}
		}
	}
	return p
}

func (a *API) externalLineCurrent(l lineView) bool {
	id, err := strconv.ParseInt(strings.TrimPrefix(l.Key, "e"), 10, 64)
	if err != nil || id <= 0 {
		return false
	}
	x, err := a.st.GetImport(id)
	if err != nil || x == nil || !x.Enabled || !x.SourceEnabled {
		return false
	}
	node, err := sub.ParseImport(x.Link)
	return err == nil && node.Transport != "quic" && node.Address == l.host && node.Port == l.port && node.Protocol == l.Protocol && revision(l.Key, node.Address, node.Port, node.Protocol) == l.Stamp
}

// External lines are opt-in. Only check the registered public service socket
// after confirming the target revision. Never launch a client from imported
// data or transmit credentials. A TCP observation is not a protocol test.
func externalLine(parent context.Context, l lineView, n sourceNetwork) store.LineSample {
	ctx, stop := context.WithTimeout(parent, 5*time.Second)
	defer stop()
	host := strings.TrimSuffix(strings.ToLower(strings.Trim(l.host, "[]")), ".")
	blocked, _ := ctx.Value(sourceBlockedHosts{}).(map[string]bool)
	denied := unknownLine("受限地址，已跳过")
	if host == "" || blocked[host] || l.port < 1 || l.port > 65535 {
		return denied
	}
	var ips []netip.Addr
	if addr, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{addr}
	} else {
		v, err := n.lookup(ctx, "ip", host+".")
		if err != nil || len(v) == 0 || len(v) > 32 {
			return unknownLine("无法确认公网地址")
		}
		ips = v
	}
	for _, ip := range ips {
		if !sourcePublic(ip) || n.local[ip.Unmap()] || blocked[ip.Unmap().String()] {
			return denied
		}
	}
	start := time.Now()
	conn, err := n.dial(ctx, "tcp", net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(l.port)))
	if err != nil {
		return store.LineSample{TCP: -1, Latency: -1, Result: "fail", Detail: "TCP 未连通，未验证代理协议"}
	}
	defer conn.Close()
	return store.LineSample{TCP: time.Since(start).Milliseconds(), Latency: -1, Result: "tcp", Detail: "仅 TCP 建连成功，需在客户端验证协议"}
}
