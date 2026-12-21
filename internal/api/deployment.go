package api

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

// A plan is never serialized to the browser or database. Only a successful
// result may advance snapshot; extra clients and certificate keys stay here.
type deploymentPlan struct {
	draftHash  string
	serverID   int64
	snapshot   store.Deployment
	applied    *store.Deployment
	history    []store.DeploymentReceipt
	task       *store.DeploymentTask
	versions   []store.DeploymentVersion
	config     map[string]any
	singbox    map[string]any
	wireguard  map[string]string
	external   []extProc
	files      []fileSpec
	certsAdded map[string]bool
	blocked    string
	warning    string
}

func listenerNetworks(protocol string) []string {
	switch protocol {
	case "tuic", "hysteria", "hysteria2", "wireguard":
		return []string{"UDP"}
	case "socks", "shadowsocks":
		return []string{"TCP", "UDP"}
	default:
		return []string{"TCP"}
	}
}

// Check the same enabled snapshot that will be sent to the Agent, even
// when two editors saved drafts at the same time. TCP and UDP may coexist.
func portConflict(inbounds []store.Inbound) string {
	type listener struct {
		network string
		port    int
	}
	owners := make(map[listener]string)
	for _, in := range inbounds {
		if in.Protocol == "shadowtls" && in.Port >= 65535 {
			return "ShadowTLS 还需要下一个端口，主端口最大为 65534"
		}
		for _, network := range listenerNetworks(in.Protocol) {
			ports := []int{in.Port}
			if in.Protocol == "shadowtls" {
				ports = append(ports, in.Port+1)
			}
			for _, port := range ports {
				key := listener{network, port}
				if first, ok := owners[key]; ok {
					return fmt.Sprintf("节点「%s」与「%s」同时使用 %s %d，请修改端口或停用其中一个", first, in.Name, network, port)
				}
				owners[key] = in.Name
			}
		}
	}
	return ""
}

func newDeploymentPlan(id int64, inputs *store.DeploymentInputs) *deploymentPlan {
	draftHash := revision(inputs.Address, inputs.Inbounds)
	return &deploymentPlan{
		draftHash: draftHash,
		serverID:  id, applied: inputs.Applied, history: inputs.History,
		task: inputs.Task, versions: inputs.Versions,
		snapshot: store.Deployment{
			Address: inputs.Address, Inbounds: []store.Inbound{}, Fingerprints: map[int64]string{},
			// Include legacy inline clients in the comparison without persisting them.
			SourceHash: draftHash,
		},
		wireguard: map[string]string{}, certsAdded: map[string]bool{},
	}
}

// Inputs are JSON-native values, ordered by server and inbound ID. Go's JSON
// encoder sorts map keys, so identical plans have identical short revisions.
func revision(values ...any) string {
	data, _ := json.Marshal(values)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

func (p *deploymentPlan) addInbound(in store.Inbound, sp xray.InboundSpec, certs map[string]store.Cert) {
	// Preserve the original client-facing parameters. Legacy drafts can also
	// contain an inline list of clients that must not enter a subscription.
	if in.Params != "" {
		var params map[string]json.RawMessage
		if err := json.Unmarshal([]byte(in.Params), &params); err != nil {
			p.blocked = "入站参数格式错误，请核对后重新部署"
		}
		for key := range params {
			if strings.EqualFold(key, "clients") {
				delete(params, key)
			}
		}
		raw, _ := json.Marshal(params)
		in.Params = string(raw)
	}
	var cert store.Cert
	if name := sp.CertName; in.Security == "tls" && name != "" {
		cert = certs[name]
		if strings.ContainsAny(name, "/\\\x00") || cert.CertPEM == "" || cert.KeyPEM == "" {
			p.blocked = "入站引用的证书无效或不存在，请核对证书库"
		} else if leaf, err := checkCertificate(&cert); err != nil {
			p.blocked = "节点证书无效：" + err.Error()
		} else if sp.SNI != "" && !certCovers(leaf, sp.SNI) {
			p.blocked = "节点「" + in.Name + "」的证书未覆盖 " + sp.SNI + "，请检查域名或 SNI"
		} else if !p.certsAdded[name] {
			base := "/usr/local/etc/xray/certs/" + name
			p.files = append(p.files,
				fileSpec{Path: base + ".crt", Content: cert.CertPEM, Mode: "644"},
				fileSpec{Path: base + ".key", Content: cert.KeyPEM, Mode: "600"})
			p.certsAdded[name] = true
		}
	}
	p.snapshot.Inbounds = append(p.snapshot.Inbounds, in)
	p.snapshot.Fingerprints[in.ID] = revision(in, sp.Clients, cert.CertPEM, cert.KeyPEM)
}

func (p *deploymentPlan) finalize() {
	d := &p.snapshot
	d.Version = revision(d.Address, d.Inbounds, d.Fingerprints, p.config, p.singbox, p.wireguard, p.external, p.files)
	if p.applied == nil {
		return
	}
	// Legacy agents replace Xray and sing-box configs but cannot confirm
	// removal of a WireGuard interface or an independent systemd unit.
	check := map[string]bool{}
	for _, name := range p.applied.ManualCheck {
		check[name] = true
	}
	for _, x := range p.applied.Inbounds {
		if x.Protocol == "wireguard" || x.Core == "ext" {
			check[x.Protocol+"/"+x.Name] = true
		}
	}
	for _, x := range d.Inbounds {
		delete(check, x.Protocol+"/"+x.Name)
	}
	for name := range check {
		d.ManualCheck = append(d.ManualCheck, name)
	}
	if len(d.ManualCheck) > 0 {
		slices.Sort(d.ManualCheck)
		p.warning = "Agent 无法确认以下旧服务已撤销，请在节点手动核对：" + strings.Join(d.ManualCheck, "、")
	}
}

type deploymentChange struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Details []string `json:"details"`
}

// Explain changes using only public node fields. Do not put parameter values,
// client identities or certificate material into a status response.
func compareNode(old, next store.Inbound, kind string, addressChanged bool) deploymentChange {
	in := next
	if kind == "removed" {
		in = old
	}
	c := deploymentChange{ID: in.ID, Name: in.Name, Kind: kind}
	if kind != "changed" {
		transport := strings.ToUpper(in.Transport)
		if transport == "TCP" || transport == "" {
			transport = strings.Join(listenerNetworks(in.Protocol), " + ")
		}
		c.Details = []string{fmt.Sprintf("%s · %s · %d", strings.ToUpper(in.Protocol), transport, in.Port)}
		return c
	}
	field := func(label string, before, after any) {
		if before != after {
			c.Details = append(c.Details, fmt.Sprintf("%s %v → %v", label, before, after))
		}
	}
	field("名称", old.Name, next.Name)
	field("端口", old.Port, next.Port)
	field("协议", old.Protocol, next.Protocol)
	field("传输", old.Transport, next.Transport)
	field("安全层", old.Security, next.Security)
	field("内核", old.Core, next.Core)
	if old.Params != next.Params {
		c.Details = append(c.Details, "节点参数已更改")
	}
	if addressChanged {
		c.Details = append(c.Details, "服务器地址已更改")
	}
	if len(c.Details) == 0 {
		c.Details = []string{"关联用户或证书已更改"}
	}
	return c
}

type deploymentState struct {
	Task           *store.DeploymentTask     `json:"task,omitempty"`
	Versions       []store.DeploymentVersion `json:"versions,omitempty"`
	ServerID       int64                     `json:"server_id"`
	EnabledCount   int                       `json:"enabled_count"`
	AppliedCount   int                       `json:"applied_count"`
	Status         string                    `json:"status"`
	DraftVersion   string                    `json:"draft_version"`
	AppliedVersion string                    `json:"applied_version"`
	AppliedAt      int64                     `json:"applied_at"`
	Error          string                    `json:"error"`
	Warning        string                    `json:"warning,omitempty"`
	Blocked        bool                      `json:"blocked"`
	Changes        []deploymentChange        `json:"changes"`
	History        []store.DeploymentReceipt `json:"history"`
}

func (a *API) deploymentState(p *deploymentPlan) deploymentState {
	d := &p.snapshot
	prev := p.applied
	state := deploymentState{
		ServerID: p.serverID, EnabledCount: len(d.Inbounds), DraftVersion: d.Version, Status: "unverified",
		Changes: []deploymentChange{}, History: p.history, Warning: p.warning,
		Task: p.task, Versions: p.versions,
	}
	previous := make(map[int64]store.Inbound)
	if prev != nil {
		for _, x := range prev.Inbounds {
			previous[x.ID] = x
		}
		state.AppliedVersion, state.AppliedAt = prev.Version, prev.AppliedAt
		state.AppliedCount = len(prev.Inbounds)
		state.Status = "pending"
		if prev.Version == d.Version {
			state.Status = "synced"
		}
	}
	for _, in := range d.Inbounds {
		kind := "added"
		if prev != nil && prev.Fingerprints[in.ID] != "" {
			if prev.Fingerprints[in.ID] == d.Fingerprints[in.ID] && prev.Address == d.Address {
				continue
			}
			kind = "changed"
		}
		state.Changes = append(state.Changes, compareNode(previous[in.ID], in, kind, prev != nil && prev.Address != d.Address))
	}
	if prev != nil {
		for _, in := range prev.Inbounds {
			if _, exists := d.Fingerprints[in.ID]; !exists {
				state.Changes = append(state.Changes, compareNode(in, store.Inbound{}, "removed", false))
			}
		}
	}
	if p.blocked != "" {
		state.Blocked = true
		state.Warning = strings.TrimSpace(p.blocked + " " + state.Warning)
	}
	if len(p.history) > 0 && !p.history[0].OK {
		state.Status, state.Error = "failed", p.failureDetail(p.history[0])
	}
	if p.task != nil {
		state.Status, state.Error, state.Blocked = "unconfirmed", "", true
	}
	if item, ok := a.deployments.Load(p.serverID); ok {
		lock := item.(*sync.Mutex)
		if lock.TryLock() {
			lock.Unlock()
		} else {
			state.Status = "deploying"
		}
	}
	return state
}

func (a *API) hDeployments(w http.ResponseWriter, r *http.Request) {
	servers, err := a.st.ListServers()
	if err != nil {
		writeErr(w, 500, "无法读取服务器列表")
		return
	}
	states := make([]deploymentState, 0, len(servers))
	for _, srv := range servers {
		p, err := a.serverConfig(srv.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue // concurrent deletion
		}
		if err != nil {
			writeErr(w, 500, "读取部署状态失败")
			return
		}
		states = append(states, a.deploymentState(p))
	}
	writeJSON(w, map[string]any{"ok": true, "data": states})
}

var errDraftChanged = errors.New("草稿版本已变化，请重新预览并确认")

func writeDeploymentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "服务器不存在")
	case errors.Is(err, errDraftChanged), errors.Is(err, errDeploymentPending), errors.Is(err, store.ErrDeploymentChanged):
		writeErr(w, 409, err.Error())
	default:
		writeErr(w, 500, err.Error())
	}
}

func (a *API) respondDeploy(w http.ResponseWriter, r *http.Request, serverID int64) {
	query := r.URL.Query()
	if query.Has("version") && query.Get("version") == "" {
		writeDeploymentError(w, errDraftChanged)
		return
	}
	taskID := deploymentPrefix + rand.Text()
	message, version, err := a.runDeployment(r, serverID, query.Get("version"), false, taskID)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": message, "version": version, "task_id": taskID})
}

func (a *API) redeployApplied(serverID int64) (string, error) {
	message, _, err := a.deployVersion(nil, serverID, "", true)
	return message, err
}

func (a *API) deployVersion(r *http.Request, serverID int64, expected string, automatic bool) (msg, version string, resultErr error) {
	return a.runDeployment(r, serverID, expected, automatic, deploymentPrefix+rand.Text())
}

func (a *API) runDeployment(r *http.Request, serverID int64, expected string, automatic bool, taskID string) (msg, version string, resultErr error) {
	ip, actor := "local", "系统任务"
	if r != nil {
		ip = clientIP(r)
		actor, _ = r.Context().Value(actorKey{}).(string)
		if r.URL.Path == "/mcp" {
			actor = "MCP"
		}
	}
	detail := fmt.Sprintf("VPS %d · %s", serverID, taskID)
	a.st.AddSecurityEvent(ip, "deploy_requested", actor, detail)
	defer func() {
		kind := "deploy_verified"
		if errors.Is(resultErr, errDeploymentPending) {
			kind = "deploy_unconfirmed"
		} else if resultErr != nil {
			kind = "deploy_failed"
		}
		a.st.AddSecurityEvent(ip, kind, actor, detail)
	}()
	item, _ := a.deployments.LoadOrStore(serverID, &sync.Mutex{})
	lock := item.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()

	p, err := a.serverConfig(serverID)
	if err != nil {
		return "", "", err
	}
	d := &p.snapshot
	if p.task != nil {
		return "", "", fmt.Errorf("%w · %s", errDeploymentPending, p.task.ID)
	}
	if expected != "" && d.Version != expected {
		return "", "", errDraftChanged
	}
	// Renewals and quota enforcement may change a certificate or extra
	// clients. They must never publish unreviewed inbound/address edits.
	if automatic && (p.applied == nil || d.SourceHash != p.applied.SourceHash ||
		(len(p.history) > 0 && !p.history[0].OK)) {
		return "", "", errors.New("未自动部署，请在面板核对服务器草稿和上次部署结果")
	}
	c := a.hub.Get(serverID)
	err = p.checkBeforeSend(c)
	receipt := store.DeploymentReceipt{Version: d.Version}
	if err == nil {
		if a.hub.Get(serverID) != c || (r != nil && r.Context().Err() != nil) {
			return "", "", errors.New("连接已变化，请重新复核")
		}
		task := store.DeploymentTask{ID: taskID, Version: d.Version, StartedAt: time.Now().Unix()}
		if err := a.st.StartDeployment(serverID, task, d); err != nil {
			return "", "", errors.New("无法保存部署任务，已取消下发")
		}
		receipt.TaskID = task.ID
		res, sendErr := c.apply(msgOut{Type: "apply", ID: task.ID, Version: task.Version, Config: p.config, SingBox: p.singbox, WireGuard: p.wireguard, Ext: p.external, Files: p.files}, 60*time.Second)
		if sendErr != nil || res.Type != "result" || (c.canPreflight && res.Version != task.Version) {
			return "", d.Version, fmt.Errorf("%w · %s", errDeploymentPending, task.ID)
		}
		err = deploymentResultError(d, res.OK, res.Msg)
	}
	receipt.At, receipt.OK = time.Now().Unix(), err == nil
	if err == nil {
		d.AppliedAt = receipt.At
	} else {
		receipt.Error = err.Error()
		if automatic {
			receipt.Error += "，请手动核对后重新部署"
		}
	}
	if saveErr := a.st.RecordDeployment(serverID, receipt, d); saveErr != nil {
		return "", "", errors.New("无法保存部署回执，请核对节点实际配置")
	}
	if err != nil && !automatic {
		// Give the submitting client the same targeted help as the status
		// page. Keep only the sanitized failure category in history.
		if detail := p.failureDetail(receipt); detail != receipt.Error {
			err = errors.New(detail)
		}
	}
	return "配置已写入并重启相关服务", d.Version, err
}

func deploymentResultError(d *store.Deployment, ok bool, msg string) error {
	if !ok {
		// Raw agent output may contain credentials. Persist only known failure categories.
		for _, core := range []string{"xray", "sing-box"} {
			if msg == core+MissingLocalTLS {
				return errors.New(core + MissingLocalTLS)
			}
		}
		for _, reason := range []string{"恢复原配置失败", "未安装 xray", "未安装 sing-box", "未安装 wireguard-tools", "配置文件写入失败", "WireGuard 启动失败", "独立服务部署失败", "写入证书文件失败", "xray 配置校验失败", "sing-box 配置校验失败", "xray 重启失败", "sing-box 重启失败", "配置 JSON 解析失败"} {
			if strings.Contains(msg, reason) {
				return errors.New(reason + "，请检查节点日志")
			}
		}
		return errors.New("Agent 执行失败，请检查节点服务和日志")
	}
	if strings.Contains(msg, "未安装 wireguard-tools") {
		for _, in := range d.Inbounds {
			if in.Protocol == "wireguard" {
				return errors.New("节点未安装 wireguard-tools，WireGuard 配置未生效")
			}
		}
	}
	return nil
}
