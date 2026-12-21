package api

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/monitor"
	"mmpanel/internal/update"
)

// ---- 主控 ⇄ Agent 消息 ----

type msgIn struct {
	CanFiles       bool                        `json:"can_files,omitempty"`
	FileReport     *FileReport                 `json:"file_report,omitempty"`
	Components     bool                        `json:"components,omitempty"`
	ComponentWrite bool                        `json:"component_write,omitempty"`
	Component      *ComponentStatus            `json:"component,omitempty"`
	CanPreflight   bool                        `json:"deployment_checks,omitempty"`
	Preflight      *PreflightReport            `json:"preflight,omitempty"`
	LastTask       *AgentDeploymentResult      `json:"last_task,omitempty"`
	Terminal       *TerminalFrame              `json:"terminal,omitempty"`
	AgentOps       *AgentCapabilities          `json:"agent_ops,omitempty"`
	Timing         *PanelTiming                `json:"timing,omitempty"`
	VPSManagement  bool                        `json:"vps_management,omitempty"`
	VPS            *VPSReport                  `json:"vps,omitempty"`
	Diagnostics    bool                        `json:"diagnostics,omitempty"`
	Checks         []ListenerCheck             `json:"checks,omitempty"`
	MonitorOnly    bool                        `json:"monitor_only"`
	Sample         *monitor.Sample             `json:"sample"`
	Type           string                      `json:"type"` // hello / result / status / traffic
	ID             string                      `json:"id"`
	Version        string                      `json:"version"`
	OK             bool                        `json:"ok"`
	Msg            string                      `json:"msg"`
	XrayRunning    bool                        `json:"xray_running"`
	Traffic        map[string]map[string]int64 `json:"traffic"`
	Cert           string                      `json:"cert"`
	Key            string                      `json:"key"`
	Raw            json.RawMessage             `json:"-"`
}

type fileSpec struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode,omitempty"`
}

type msgOut struct {
	FileRequest *FileRequest      `json:"file_request,omitempty"`
	Component   *ComponentRequest `json:"component,omitempty"`
	Version     string            `json:"version,omitempty"`
	TaskID      string            `json:"task_id,omitempty"`
	Preflight   *PreflightRequest `json:"preflight,omitempty"`
	Terminal    *TerminalFrame    `json:"terminal,omitempty"`
	Upgrade     *update.Image     `json:"upgrade,omitempty"`
	VPS         *VPSRequest       `json:"vps,omitempty"`
	Ports       []DiagnosticPort  `json:"ports,omitempty"`
	Type        string            `json:"type"` // apply / status / traffic / acme-http
	ID          string            `json:"id"`
	Domain      string            `json:"domain,omitempty"`
	Email       string            `json:"email,omitempty"`
	Config      any               `json:"config,omitempty"`
	SingBox     any               `json:"singbox,omitempty"`
	WireGuard   map[string]string `json:"wireguard,omitempty"`
	Ext         []extProc         `json:"ext,omitempty"`
	Files       []fileSpec        `json:"files,omitempty"`
}

type agentConn struct {
	files                              bool
	canComponents, canChangeComponents bool
	componentPlan                      *componentPlan // protected by the VPS deployment mutex
	canPreflight                       bool
	closed                             chan struct{}
	ops                                AgentCapabilities
	version                            string
	upgradeMu                          sync.Mutex
	upgradePlan                        *agentUpdatePlan
	bootstrapPlan                      *agentBootstrapPlan // protected by upgradeMu, never holds credentials
	canManageVPS                       bool
	vpsMu                              sync.Mutex
	firewallPlan                       *firewallPlan   // protected by vpsMu, scoped to this connection
	terminalTicket                     *terminalTicket // one use, protected by vpsMu
	terminalRef                        string
	terminal                           TerminalSlot
	canDiagnose                        bool
	srvID                              int64
	conn                               *websocket.Conn
	writeMu                            sync.Mutex
	mu                                 sync.Mutex
	pending                            map[string]chan msgIn
	monitorOnly                        bool
	rtt                                time.Duration
	pongAt                             time.Time
	sentPing                           time.Time
	samples                            []monitor.Sample
}

func (a *agentConn) write(v any) error {
	if a.readOnly() {
		return fmt.Errorf("节点处于仅监控模式")
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_ = a.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return a.conn.WriteJSON(v)
}

func (a *agentConn) sendStatus() (msgIn, error) {
	id := randID()
	ch := make(chan msgIn, 1)
	a.mu.Lock()
	a.pending[id] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, id)
		a.mu.Unlock()
	}()
	if err := a.write(msgOut{Type: "status", ID: id}); err != nil {
		return msgIn{}, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-time.After(15 * time.Second):
		return msgIn{}, errTimeout
	}
}

// acmeHTTP 让节点用自己的 80 端口跑 HTTP-01 申请证书
func (a *agentConn) acmeHTTP(domain, email string) (msgIn, error) {
	id := randID()
	ch := make(chan msgIn, 1)
	a.mu.Lock()
	a.pending[id] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, id)
		a.mu.Unlock()
	}()
	if err := a.write(msgOut{Type: "acme-http", ID: id, Domain: domain, Email: email}); err != nil {
		return msgIn{}, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-time.After(180 * time.Second):
		return msgIn{}, errTimeout
	}
}

func (a *agentConn) traffic() (msgIn, error) {
	id := randID()
	ch := make(chan msgIn, 1)
	a.mu.Lock()
	a.pending[id] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, id)
		a.mu.Unlock()
	}()
	if err := a.write(msgOut{Type: "traffic", ID: id}); err != nil {
		return msgIn{}, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-time.After(20 * time.Second):
		return msgIn{}, errTimeout
	}
}

func (a *agentConn) apply(req msgOut, wait time.Duration) (reply msgIn, err error) {
	id := req.ID
	ch := make(chan msgIn, 1)
	a.mu.Lock()
	a.pending[id] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, id)
		// A result and a dropped connection (or timer) may be ready together.
		// Drain before releasing the lock. Any later result uses reconciliation.
		if err != nil {
			select {
			case reply = <-ch:
				err = nil
			default:
			}
		}
		a.mu.Unlock()
	}()
	if err := a.write(req); err != nil {
		return msgIn{}, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-a.closed:
		return msgIn{}, errTimeout
	case <-time.After(wait):
		return msgIn{}, errTimeout
	}
}

func (a *agentConn) dispatch(m msgIn) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ch := a.pending[m.ID]
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
		return true
	}
	return false
}

// Hub 管理所有在线 Agent 连接
type Hub struct {
	ops   agentOpsRuntime
	mu    sync.Mutex
	conns map[int64]*agentConn
}

func NewHub() *Hub { return &Hub{conns: map[int64]*agentConn{}} }

func (h *Hub) Set(c *agentConn) {
	h.mu.Lock()
	old := h.conns[c.srvID]
	h.conns[c.srvID] = c
	h.mu.Unlock()
	if old != nil && old != c {
		_ = old.conn.Close()
	}
}

func (h *Hub) Del(srvID int64, c *agentConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.conns[srvID]; ok && cur == c {
		delete(h.conns, srvID)
		return true
	}
	return false
}

func (h *Hub) Get(srvID int64) *agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[srvID]
}

func (h *Hub) snapshot() map[int64]*agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := make(map[int64]*agentConn, len(h.conns))
	for k, v := range h.conns {
		m[k] = v
	}
	return m
}

func (h *Hub) OnlineIDs() map[int64]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := make(map[int64]bool, len(h.conns))
	for id := range h.conns {
		m[id] = true
	}
	return m
}
