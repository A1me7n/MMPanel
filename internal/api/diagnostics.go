package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
)

// DiagnosticPort describes one listener from an authenticated server deployment.
// This RPC intentionally has no host, path or executable parameter.
type DiagnosticPort struct {
	Port    int    `json:"port"`
	Network string `json:"network"`
}

type ListenerCheck struct {
	Port           int    `json:"port"`
	Network        string `json:"network"`
	Listening      string `json:"listening"`
	ListenDetail   string `json:"listen_detail"`
	Firewall       string `json:"firewall"`
	FirewallDetail string `json:"firewall_detail"`
}

type diagnosticGate struct {
	mu   sync.Mutex
	busy map[int64]bool
}

func (g *diagnosticGate) start(id int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[id] || len(g.busy) >= 2 {
		return false
	}
	if g.busy == nil {
		g.busy = map[int64]bool{}
	}
	g.busy[id] = true
	return true
}

func (g *diagnosticGate) end(id int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.busy, id)
}

type diagnosticItem struct {
	Label  string `json:"label"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}
type nodeCheck struct {
	TCPMs    *int64           `json:"tcp_ms,omitempty"`
	ProbeMs  *int64           `json:"probe_ms,omitempty"`
	ID       int64            `json:"id"`
	Name     string           `json:"name"`
	Protocol string           `json:"protocol"`
	Port     int              `json:"port"`
	State    string           `json:"state"`
	Checks   []diagnosticItem `json:"checks"`
}

func (n *nodeCheck) add(label, state, detail string) {
	switch state {
	case "fail":
		n.State = "fail"
	case "skip", "pass":
	case "warn", "unknown":
		if n.State != "fail" {
			n.State = "warn"
		}
	default:
		state = "unknown"
		detail = "无法判断"
		if n.State != "fail" {
			n.State = "warn"
		}
	}
	n.Checks = append(n.Checks, diagnosticItem{label, state, detail})
}

func (c *agentConn) diagnostics(ctx context.Context, ports []DiagnosticPort) (map[DiagnosticPort]ListenerCheck, string) {
	switch {
	case len(ports) == 0:
		return nil, ""
	case c == nil:
		return nil, "Agent 离线，无法读取主机状态"
	case c.readOnly():
		return nil, "仅监控 Agent 不接受节点检查"
	case !c.canDiagnose:
		return nil, "请升级完整管理 Agent 至 0.14.0 或更新版本"
	}
	id := randID()
	reply := make(chan msgIn, 1)
	c.mu.Lock()
	c.pending[id] = reply
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }()
	if err := c.write(msgOut{Type: "diagnostics", ID: id, Ports: ports}); err != nil {
		return nil, "Agent 连接已中断"
	}
	select {
	case <-ctx.Done():
		return nil, "Agent 检查超时"
	case msg := <-reply:
		if msg.Type != "diagnostics" || !msg.OK || len(msg.Checks) > len(ports) {
			return nil, "Agent 未返回有效体检结果"
		}
		result := map[DiagnosticPort]ListenerCheck{}
		for _, ch := range msg.Checks {
			key := DiagnosticPort{Port: ch.Port, Network: ch.Network}
			if slices.Contains(ports, key) && len(ch.ListenDetail) <= 512 && len(ch.FirewallDetail) <= 512 {
				result[key] = ch
			}
		}
		return result, "Agent 未返回该端口的结果"
	}
}

func (a *API) hDiagnose(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	var wanted int64
	if r.URL.Query().Has("inbound_id") {
		var err error
		wanted, err = strconv.ParseInt(r.URL.Query().Get("inbound_id"), 10, 64)
		if err != nil || wanted < 1 {
			writeErr(w, 400, "节点编号无效")
			return
		}
	}
	result, code, reason := a.diagnoseNodes(r.Context(), id, wanted)
	if reason != "" {
		writeErr(w, code, reason)
		return
	}
	writeJSON(w, result)
}

func (a *API) diagnoseNodes(parent context.Context, id, wanted int64) (map[string]any, int, string) {
	return a.diagnoseRevision(parent, id, wanted, "")
}

func (a *API) diagnoseRevision(parent context.Context, id, wanted int64, stamp string) (map[string]any, int, string) {
	if !a.diagnostics.start(id) {
		return nil, 429, "已有体检正在进行，请稍后重试"
	}
	defer a.diagnostics.end(id)
	srv, err := a.st.GetServer(id)
	if err != nil || srv == nil {
		return nil, 404, "服务器不存在"
	}
	plan, err := a.serverConfig(id)
	if err != nil {
		return nil, 500, "无法读取部署记录"
	}
	c := a.hub.Get(id)
	if c != nil && c.readOnly() {
		return nil, 409, "仅监控模式不支持节点体检"
	}
	var address, version string
	var at int64
	nodes := []store.Inbound{}
	byID := map[int64]store.Inbound{}
	draft := map[int64]store.Inbound{}
	for _, in := range plan.snapshot.Inbounds {
		if wanted != 0 && wanted != in.ID {
			continue
		}
		draft[in.ID] = in
		nodes = append(nodes, in)
	}
	if plan.applied != nil {
		address = plan.applied.Address
		version = plan.applied.Version
		at = plan.applied.AppliedAt
		for _, in := range plan.applied.Inbounds {
			if in.ServerID != id || !in.Enabled || (wanted != 0 && wanted != in.ID) {
				continue
			}
			byID[in.ID] = in
			if _, ok := draft[in.ID]; !ok {
				nodes = append(nodes, in)
			}
		}
	}
	if stamp != "" {
		in, exists := byID[wanted]
		if !exists || !draft[wanted].Enabled || managedLineStamp(in, address) != stamp {
			return nil, 409, "已部署的线路发生变化，请重新选择"
		}
	}
	if len(nodes) == 0 && wanted != 0 {
		return nil, 404, "该 VPS 没有此启用或已部署的节点"
	}
	if len(nodes) > 32 {
		return nil, 400, "一次最多检查 32 个节点，请在节点行点击单项体检"
	}
	// The client never specifies a destination. Probe only the exact endpoint
	// from a successful receipt, and never exercise revoked credentials.
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	started := time.Now()
	rows := make([]nodeCheck, len(nodes))
	ports := []DiagnosticPort{}
	for i, n := range nodes {
		in, ok := byID[n.ID]
		if !ok {
			in = n
		}
		row := nodeCheck{ID: in.ID, Name: in.Name, Protocol: in.Protocol, Port: in.Port, State: "pass"}
		_, enabled := draft[n.ID]
		switch {
		case !ok:
			row.add("部署", "warn", "尚无成功部署记录，未向草稿地址发起连接")
		case !enabled:
			row.add("部署", "warn", "已从草稿停用或删除，远端可能仍在运行，请复核部署撤销")
		case in.Port < 1 || in.Port > 65535:
			row.add("部署", "fail", "部署记录的端口无效")
		default:
			if len(plan.history) > 0 && !plan.history[0].OK {
				row.add("部署", "warn", "最近一次下发失败，按上次成功版本检查")
			} else if n.Port != in.Port || n.Params != in.Params || n.Protocol != in.Protocol || n.Transport != in.Transport || n.Security != in.Security || plan.snapshot.Address != address {
				row.add("部署", "warn", "草稿有变动，检查上次部署的版本")
			} else {
				row.add("部署", "pass", "已取得成功部署记录")
			}
			for _, network := range listenerNetworks(in.Protocol) {
				ports = append(ports, DiagnosticPort{Port: in.Port, Network: strings.ToLower(network)})
			}
		}
		rows[i] = row
	}
	var remote map[DiagnosticPort]ListenerCheck
	var note string
	var route endpointInfo
	if len(ports) > 0 {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			child, stop := context.WithTimeout(ctx, 7*time.Second)
			defer stop()
			remote, note = c.diagnostics(child, ports)
		}()
		route = resolveEndpoint(ctx, address, srv.Address)
		wg.Wait()
	}
	target := a.probeTarget()
	var workers sync.WaitGroup
	permits := make(chan struct{}, 3)
	for i, n := range nodes {
		in, ok := byID[n.ID]
		if _, active := draft[n.ID]; !ok || !active || in.Port < 1 || in.Port > 65535 {
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case permits <- struct{}{}:
				defer func() { <-permits }()
			case <-ctx.Done():
				rows[i].add("检查", "unknown", "本轮超时，请单独体检")
				return
			}
			a.checkNode(ctx, &rows[i], in, remote, note, route, target)
		}()
	}
	workers.Wait()
	return map[string]any{"ok": true, "data": rows, "server": srv.Name, "address": address, "version": version, "applied_at": at, "duration_ms": time.Since(started).Milliseconds(), "target": target, "agent": srv.AgentVer, "online": c != nil}, 200, ""
}

type endpointInfo struct {
	host          string
	ips           []netip.Addr
	state, detail string
}

func eligibleEndpoint(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("198.18.0.0/15").Contains(ip) &&
		!netip.MustParsePrefix("64:ff9b::/96").Contains(ip) && !netip.MustParsePrefix("2002::/16").Contains(ip)
}

func resolveEndpoint(ctx context.Context, addr, server string) endpointInfo {
	host, err := normalizeCertDomain(strings.Trim(strings.TrimSpace(addr), "[]"), false, true)
	e := endpointInfo{host: host, state: "fail", detail: "上次部署未记录有效地址，请检查节点域名和 VPS 地址"}
	if err != nil || host == "" {
		return e
	}
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else {
		lookup, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ips, err = net.DefaultResolver.LookupNetIP(lookup, "ip", host)
		if err != nil || len(ips) == 0 {
			e.detail = "节点域名解析失败，请核对 DNS 记录"
			return e
		}
	}
	var names []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if eligibleEndpoint(ip) && !slices.Contains(e.ips, ip) {
			e.ips = append(e.ips, ip)
			names = append(names, ip.String())
		}
	}
	if len(e.ips) == 0 {
		e.state = "unknown"
		e.detail = "地址仅指向内网、回环或保留地址，已跳过主控外连"
		return e
	}
	if len(names) > 4 {
		names = append(names[:4], "…")
	}
	e.state = "pass"
	e.detail = strings.Join(names, "、")
	if raw, err := netip.ParseAddr(host); err == nil && raw.IsValid() {
		e.detail = "使用 IP 直连，无需域名解析"
	} else if ip, err := netip.ParseAddr(strings.Trim(server, "[]")); err == nil && !slices.Contains(e.ips, ip.Unmap()) {
		e.state = "warn"
		e.detail += "，与 VPS 地址不同。使用 CDN 或转发时请核对回源"
	}
	return e
}

// Use a fixed public resource without cookies, tokens or redirects. An admin
// can set a dedicated test origin in the controller service environment.
func (a *API) probeTarget() string {
	base := a.publishedURL("panel")
	if override := os.Getenv("MMPANEL_PROBE_ORIGIN"); override != "" {
		base = override
	}
	valid, err := panelOrigin(base)
	if err != nil || valid == "" {
		return ""
	}
	return valid + "/assets/mark.svg"
}

func (a *API) checkNode(ctx context.Context, row *nodeCheck, in store.Inbound, local map[DiagnosticPort]ListenerCheck, note string, route endpointInfo, target string) {
	sp := nodeSpec(in, route.host)
	for _, network := range listenerNetworks(in.Protocol) {
		entry, ok := local[DiagnosticPort{Port: in.Port, Network: strings.ToLower(network)}]
		if !ok {
			entry = ListenerCheck{Listening: "unknown", ListenDetail: note, Firewall: "unknown", FirewallDetail: note}
		}
		row.add(network+" 监听", entry.Listening, entry.ListenDetail)
		row.add(network+" 防火墙", entry.Firewall, entry.FirewallDetail)
	}
	row.add("地址解析", route.state, route.detail)
	name := sp.SNI
	if sp.ServerName != "" && sp.Protocol == "vless" {
		name = sp.ServerName
	}
	if name == "" {
		name = route.host
	}
	if sp.Security == "tls" && sp.CertName != "" {
		cert, err := a.st.GetCertByName(sp.CertName)
		if err != nil || cert == nil {
			row.add("证书库", "warn", "已部署证书未在当前证书库中找到")
		} else if leaf, err := checkCertificate(cert); err != nil || !certCovers(leaf, name) {
			row.add("证书库", "fail", "证书已失效、密钥不匹配或未覆盖 SNI，请核对证书并重新部署")
		} else {
			state := "pass"
			detail := "名称匹配，有效期至 " + leaf.NotAfter.Format("2006-01-02")
			if time.Until(leaf.NotAfter) < 7*24*time.Hour {
				state = "warn"
				detail += "，请检查续期"
			}
			row.add("证书库", state, detail)
		}
	}
	if len(route.ips) == 0 {
		row.add("实际连接", "unknown", "没有可用的公网目标地址")
		return
	}
	ip := route.ips[0]
	if slices.Contains(listenerNetworks(in.Protocol), "TCP") {
		t0 := time.Now()
		conn, chosen, err := dialDeployment(ctx, route.ips, in.Port)
		if err != nil {
			hint := "连接失败，请核对监听地址、端口映射和安全组"
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
				hint = "连接超时，请核对 UFW、云安全组、端口映射及网络线路"
			}
			row.add("TCP 连接", "fail", hint)
			row.add("实际连接", "skip", "TCP 未连通，已跳过协议测试")
			return
		}
		ip = chosen
		elapsed := time.Since(t0).Milliseconds()
		row.TCPMs = &elapsed
		row.add("TCP 连接", "pass", fmt.Sprintf("%s · %d ms", net.JoinHostPort(ip.String(), strconv.Itoa(in.Port)), time.Since(t0).Milliseconds()))
		if sp.Security == "tls" {
			leaf, err := probeTLS(ctx, conn, name)
			if err != nil {
				row.add("线上证书", "fail", "TLS 握手或信任校验失败，请核对 SNI、有效期和完整证书链")
			} else {
				state := "pass"
				if time.Until(leaf) < 7*24*time.Hour {
					state = "warn"
				}
				row.add("线上证书", state, "已验证 "+name+"，有效期至 "+leaf.Format("2006-01-02"))
			}
		} else if sp.Security == "reality" {
			row.add("线上证书", "skip", "REALITY 通过客户端握手验证，无需自备证书")
		}
		conn.Close()
	} else {
		row.add("传输层", "skip", "UDP 链路使用协议客户端验证，未执行 TCP 测速")
	}
	if target == "" {
		row.add("实际连接", "unknown", "请先在域名管理中配置可达的 HTTPS 面板域名")
		return
	}
	var duration int64
	state, detail := timedProbeClient(ctx, sp, ip.String(), target, &duration)
	if state == "pass" {
		row.ProbeMs = &duration
	}
	row.add("实际连接", state, detail)
}

// Pin the resolved IP for both the TCP connection and the temporary client.
func dialDeployment(ctx context.Context, ips []netip.Addr, port int) (net.Conn, netip.Addr, error) {
	var err error
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, ip := range ips {
		if !eligibleEndpoint(ip) {
			continue
		}
		d := net.Dialer{Timeout: 2500 * time.Millisecond}
		var conn net.Conn
		conn, err = d.DialContext(deadline, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, ip, nil
		}
		if deadline.Err() != nil {
			break
		}
	}
	if err == nil {
		err = errors.New("没有可用地址")
	}
	return nil, netip.Addr{}, err
}

func probeTLS(ctx context.Context, conn net.Conn, name string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	client := tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
	if err := client.HandshakeContext(ctx); err != nil {
		return time.Time{}, err
	}
	return client.ConnectionState().PeerCertificates[0].NotAfter, nil
}
