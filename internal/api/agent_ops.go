package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/update"
)

type AgentCapabilities struct {
	TerminalUser string `json:"terminal_user,omitempty"`
	Arch         string `json:"arch"`
	Panel        string `json:"panel,omitempty"`
	Upgrade      bool   `json:"upgrade"`
	Trial        bool   `json:"trial,omitempty"`
}

type agentOpsRuntime struct {
	qualityMu sync.Mutex
	jobsMu    sync.Mutex
	jobs      map[int64]agentJob
	source    update.Source
	bootstrap bootstrapRuntime
}

func (c *agentConn) acceptAgentOps(hello msgIn) bool {
	c.version = hello.Version
	if hello.AgentOps == nil || c.readOnly() {
		return true
	}
	c.ops = *hello.AgentOps
	if c.ops.Arch != "arm64" && c.ops.Arch != "amd64" {
		c.ops.Arch = ""
		c.ops.Upgrade = false
	}
	if host := c.ops.Panel; host != "" && (len(host) > 253 || ProbePanel("wss://"+net.JoinHostPort(host, "443")+"/agent/ws") != host) {
		c.ops.Panel = ""
	}
	// Only a candidate asks for an acknowledgement. Older Agents keep the
	// original protocol, and monitor-only connections never receive commands.
	return !c.ops.Trial || c.write(msgOut{Type: "agent-ready"}) == nil
}

func (a *API) registerAgentOps(m *http.ServeMux) {
	m.HandleFunc("GET /api/agent-ops", a.auth(a.hAgentOps))
	protect := http.NewCrossOriginProtection()
	for path, h := range map[string]http.HandlerFunc{
		"PUT /api/agent-ops/quality":                          a.hAgentQuality,
		"POST /api/agent-ops/quality/run":                     a.hAgentQuality,
		"POST /api/servers/{id}/agent-update/check":           a.hAgentUpdate,
		"POST /api/servers/{id}/agent-update/apply":           a.hAgentUpdate,
		"POST /api/servers/{id}/agent-update/bootstrap/check": a.hBootstrapAgent,
		"POST /api/servers/{id}/agent-update/bootstrap/apply": a.hBootstrapAgent,
	} {
		m.HandleFunc(path, a.auth(protect.Handler(h).ServeHTTP))
	}
}

func readAgentRequest(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "请检查 Agent 请求格式")
		return false
	}
	return true
}

func (c *agentConn) requestOperation(ctx context.Context, req msgOut) (msgIn, bool) {
	req.ID = rand.Text()
	ch := make(chan msgIn, 1)
	c.mu.Lock()
	c.pending[req.ID] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, req.ID); c.mu.Unlock() }()
	if c.write(req) != nil {
		return msgIn{}, false
	}
	select {
	case m := <-ch:
		return m, m.Type == "result"
	case <-ctx.Done():
		return msgIn{}, false
	}
}

func (a *API) hAgentOps(w http.ResponseWriter, r *http.Request) {
	servers, err := a.st.ListAgentAccess()
	quality, qerr := a.readAgentQuality(time.Now())
	if err != nil || qerr != nil {
		writeErr(w, 500, "无法读取 Agent 记录")
		return
	}
	type row struct {
		ID              int64  `json:"id"`
		Version         string `json:"version"`
		Online          bool   `json:"online"`
		Watch           bool   `json:"watch"`
		Bootstrap       bool   `json:"bootstrap"`
		UpgradeDisabled bool   `json:"upgrade_disabled,omitempty"`
		AgentCapabilities
		Quality *agentQuality `json:"quality,omitempty"`
		Job     agentJob      `json:"job"`
	}
	out := make([]row, 0, len(servers))
	for _, s := range servers {
		entry := row{ID: s.ID, Version: s.Version, Quality: quality[s.ID], Job: a.hub.ops.job(s.ID), UpgradeDisabled: !s.Permissions.Upgrade}
		if c := a.hub.Get(s.ID); c != nil {
			entry.Online, entry.Watch, entry.Version = true, c.readOnly(), c.version
			if !entry.Watch {
				entry.AgentCapabilities = c.ops
				entry.Bootstrap = c.canBootstrap()
				if entry.UpgradeDisabled {
					entry.Upgrade, entry.Bootstrap = false, false
				}
				if !s.Permissions.Terminal {
					entry.TerminalUser = ""
				}
			}
		}
		out = append(out, entry)
	}
	writeJSON(w, map[string]any{"ok": true, "data": out, "secure": vpsScheme(r) != ""})
}
