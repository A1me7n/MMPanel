package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"mmpanel/internal/update"
)

// Old Agents do not implement agent-upgrade. Their first migration is an
// explicit, pinned SSH operation on an already connected managed server.
type agentBootstrapPlan struct {
	permissionRevision string
	id, address        string
	ip                 netip.Addr
	session            [32]byte
	expires            time.Time
}

type bootstrapRuntime struct {
	dial  func(context.Context, string, string) (net.Conn, error)
	image func(context.Context, string, string, string) (*update.BootstrapFile, error)
}

func (c *agentConn) canBootstrap() bool {
	return c != nil && !c.readOnly() && c.ops == (AgentCapabilities{}) && update.IsLegacyAgent(c.version)
}

// Bind to one literal address at preview. Never accept a destination, command
// or image from the browser. Reject mixed public/private DNS answers.
func (n sourceNetwork) bootstrapTarget(ctx context.Context, address string) netip.Addr {
	host, err := normalizeCertDomain(strings.Trim(address, "[]"), false, true)
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(host)
	ips := []netip.Addr{ip}
	if err != nil {
		if _, err := sourceURL("https://" + host); err != nil {
			return netip.Addr{}
		}
		ips, err = n.lookup(ctx, "ip", host+".")
		if err != nil || len(ips) > 32 {
			return netip.Addr{}
		}
	}
	var target netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !sourcePublic(ip) || n.local[ip] {
			return netip.Addr{}
		}
		if !target.IsValid() || target.Is6() && ip.Is4() {
			target = ip
		}
	}
	return target
}

type bootstrapRequest struct {
	ID          string `json:"id"`
	Confirm     bool   `json:"confirm"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	Password    string `json:"password"`
	Code        string `json:"code"`
	SSHPassword string `json:"ssh_password"`
	PrivateKey  string `json:"private_key"`
	Passphrase  string `json:"passphrase"`
}

func (a *API) hBootstrapAgent(w http.ResponseWriter, r *http.Request) {
	if !terminalOrigin(r) {
		writeErr(w, 403, "请通过主控 HTTPS、托管 Tunnel 或本机回环地址登录面板后操作")
		return
	}
	id := idParam(r)
	c := a.hub.Get(id)
	if !c.canBootstrap() {
		writeErr(w, 409, "首次升级仅适用于在线、完整管理且低于 0.21.0 的旧版 Agent")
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
		writeErr(w, 409, "正在核对此 Agent，请稍候")
		return
	}
	defer c.upgradeMu.Unlock()
	if a.hub.ops.job(id).running() {
		writeErr(w, 409, "这台 VPS 正在更新，请勿重复提交")
		return
	}
	s, err := a.st.GetServer(id)
	if err != nil || s == nil || a.hub.Get(id) != c {
		writeErr(w, 409, "连接已变化，请刷新")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/check") {
		if !readAgentRequest(w, r, &struct{}{}) {
			return
		}
		c.bootstrapPlan = nil
		network, err := publicNetwork()
		if err != nil {
			writeErr(w, 503, "无法核对本机网卡地址")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		ip := network.bootstrapTarget(ctx, s.Address)
		if !ip.IsValid() {
			writeErr(w, 409, "请先为 VPS 登记直连公网 IP 或域名，不能使用内网、本机或含非公网解析的地址")
			return
		}
		plan := &agentBootstrapPlan{id: rand.Text(), address: s.Address, ip: ip, session: firewallSession(r), expires: time.Now().Add(3 * time.Minute), permissionRevision: permissions.Revision}
		c.bootstrapPlan = plan
		arch := ""
		if runtime.GOOS == "linux" {
			arch = runtime.GOARCH
		}
		writeJSON(w, map[string]any{"ok": true, "id": plan.id, "address": plan.address, "ip": ip.String(), "current": c.version, "version": Version, "controller_arch": arch, "totp": a.totpEnabled()})
		return
	}
	var q bootstrapRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !q.Confirm {
		writeErr(w, 400, "请检查 SSH 参数并确认仅升级此 Agent")
		return
	}
	plan := c.bootstrapPlan
	if plan == nil || plan.permissionRevision != permissions.Revision || q.ID != plan.id || plan.session != firewallSession(r) || time.Now().After(plan.expires) || plan.address != s.Address {
		writeErr(w, 409, "升级预览已过期或地址发生变化，请重新检查")
		return
	}
	endpoint := VPSTerminal{Port: q.Port, Fingerprint: strings.TrimSpace(q.Fingerprint)}
	if !endpoint.valid() {
		writeErr(w, 400, "请核对 SSH 端口及 Ed25519 主机的 SHA256 指纹")
		return
	}
	who, ok := a.confirmAdmin(w, r, q.Password, q.Code, "agent_update")
	if !ok {
		return
	}
	auth := sshCredential(q.SSHPassword, q.PrivateKey, q.Passphrase)
	if auth == nil {
		writeErr(w, 400, "请填写 SSH 密码，或选择有效的 OpenSSH 私钥并核对口令")
		return
	}
	// A fresh challenge binds the installed process to the server's existing
	// Agent token. The token itself never appears on the SSH command line.
	var seed [16]byte
	rand.Read(seed[:])
	nonce := fmt.Sprintf("%x", seed)
	task := bootstrapTask{before: c, address: s.Address, target: netip.AddrPortFrom(plan.ip, uint16(endpoint.Port)), fingerprint: endpoint.Fingerprint,
		nonce: nonce, proof: bootstrapProof(nonce, s.Token)}
	a.queueAgentUpdate(w, r, c, plan.permissionRevision, who, Version, "SSH 首次升级", "connecting", func() (string, string) {
		return a.executeBootstrap(task, auth)
	})
}

func bootstrapProof(nonce, token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(nonce+token)))
}

type bootstrapTask struct {
	before                             *agentConn
	address, fingerprint, nonce, proof string
	target                             netip.AddrPort
}

func (a *API) bootstrapUnchanged(t bootstrapTask) bool {
	s, err := a.st.GetServer(t.before.srvID)
	return err == nil && s != nil && s.Address == t.address && bootstrapProof(t.nonce, s.Token) == t.proof
}

func (a *API) executeBootstrap(t bootstrapTask, auth ssh.AuthMethod) (string, string) {
	const changed = "VPS 地址、Agent 凭据或连接已变化，请重新检查"
	id := t.before.srvID
	if a.hub.Get(id) != t.before || !a.bootstrapUnchanged(t) {
		return "rejected", changed
	}
	ops := &a.hub.ops
	remote, reason := ops.bootstrap.connect(t, auth)
	if reason != "" {
		return "rejected", reason
	}
	defer remote.Close()
	arch, pid, reason := remote.check()
	if reason != "" {
		return "rejected", reason
	}
	ops.record(id, Version, "downloading")
	get := ops.bootstrap.image
	if get == nil {
		get = ops.source.BootstrapImage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	image, err := get(ctx, arch, Version, t.before.version)
	if err != nil {
		return "rejected", err.Error()
	}
	defer image.Close()
	if image.Version != Version || image.Size <= 0 || image.Size > 96<<20 || !bootstrapDigest.MatchString(image.Digest) {
		return "rejected", "候选程序未通过校验"
	}
	if a.hub.Get(id) != t.before || !a.bootstrapUnchanged(t) {
		return "rejected", changed
	}
	ops.record(id, Version, "uploading")
	installed, reason := remote.install(arch, pid, image)
	if !installed && reason != "" {
		return "rejected", reason
	}
	if installed {
		ops.record(id, Version, "restarting")
		if a.waitAgentReconnect(t.before, Version, 42*time.Second) == "verified" && a.bootstrapUnchanged(t) {
			current := a.hub.Get(id)
			if current != nil && current.version == Version && !current.readOnly() && current.ops.Arch == arch &&
				remote.finish(true, image.Digest) {
				return "verified", ""
			}
		}
	}
	// Timeout, a lost SSH reply, or a failed confirmation must not silently
	// disarm the VPS-side watchdog. Only this transaction may be rolled back.
	ops.record(id, Version, "rolling_back")
	if remote.finish(false, image.Digest) && a.waitAgentReconnect(t.before, Version, 30*time.Second) == "previous" {
		return "previous", "未能确认新版，已恢复并验证旧版 Agent"
	}
	return "unconfirmed", "未能确认切换结果，VPS 端已设回退保护，请核对 Agent 版本和服务日志"
}
