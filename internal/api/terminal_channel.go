package api

import (
	"context"
	"crypto/rand"
	"io"
	"regexp"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

// TerminalFrame is carried only inside the authenticated Agent WebSocket.
// It cannot specify a destination, command, login or authentication material.
type TerminalFrame struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Data []byte `json:"data,omitempty"`
}

func (f TerminalFrame) valid() bool {
	switch f.Kind {
	case "open", "resize":
		return len(f.Data) == 0 && (terminalSize{f.Cols, f.Rows}).valid()
	case "input", "output":
		limit := 16 << 10
		if f.Kind == "output" {
			limit = 32 << 10
		}
		return f.Cols == 0 && f.Rows == 0 && len(f.Data) > 0 && len(f.Data) <= limit
	case "close", "closed", "ready", "keepalive", "denied":
		return f.Cols == 0 && f.Rows == 0 && len(f.Data) == 0
	}
	return false
}

// One slot per authenticated Agent connection. Neither a busy terminal nor a
// stale frame may block the socket reader for monitoring and other operations.
type TerminalSlot struct {
	mu     sync.Mutex
	active *terminalStream
}

type terminalStream struct {
	id     string
	in     chan TerminalFrame
	ctx    context.Context
	cancel context.CancelFunc
}

var terminalStreamID = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)

func (s *TerminalSlot) claim(id string) *terminalStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil || !terminalStreamID.MatchString(id) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	s.active = &terminalStream{id: id, in: make(chan TerminalFrame, 64), ctx: ctx, cancel: cancel}
	return s.active
}

func (s *TerminalSlot) release(p *terminalStream) {
	p.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == s.active {
		s.active = nil
	}
}

func (s *TerminalSlot) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		s.active.cancel()
	}
}

func (s *TerminalSlot) Deliver(f *TerminalFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.active
	if p == nil || f == nil || f.ID != p.id || p.ctx.Err() != nil {
		return
	}
	if !f.valid() || f.Kind == "close" {
		p.cancel()
		return
	}
	select {
	case p.in <- *f:
	default:
		// Never silently discard interactive keystrokes or clipped output.
		p.cancel()
	}
}

func (c *agentConn) serveAgentTerminal(ws *websocket.Conn, t *terminalTicket, valid func() bool, opened func()) string {
	var hello struct {
		Ticket string
		terminalSize
	}
	ws.SetReadLimit(512)
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, raw, err := ws.ReadMessage()
	defer clear(raw)
	if err != nil || kind != websocket.TextMessage || !terminalJSON(raw, &hello) || hello.Ticket != t.id || !hello.valid() || !time.Now().Before(t.expires) || t.agentUser == "" || c.ops.TerminalUser != t.agentUser || !valid() {
		return "终端授权已失效，请重新验证"
	}
	p := c.terminal.claim(rand.Text())
	if p == nil {
		return "该 Agent 终端正在使用中"
	}
	defer c.terminal.release(p)
	send := func(f TerminalFrame) error {
		if p.ctx.Err() != nil {
			return io.ErrClosedPipe
		}
		f.ID = p.id
		return c.write(msgOut{Type: "terminal", Terminal: &f})
	}
	if send(TerminalFrame{Kind: "open", Cols: hello.Cols, Rows: hello.Rows}) != nil {
		return "无法联系 Agent，请刷新重试"
	}
	defer func() {
		p.cancel()
		_ = c.write(msgOut{Type: "terminal", Terminal: &TerminalFrame{ID: p.id, Kind: "close"}})
	}()
	select {
	case <-p.ctx.Done():
		return "Agent 连接已断开"
	case <-time.After(20 * time.Second):
		return "等待 Agent 连接本机 SSH 超时"
	case f := <-p.in:
		if f.Kind != "ready" {
			return "Agent 无法打开终端，请检查本机 SSH 监听、Ed25519 主机公钥和普通账户的公钥授权"
		}
	}
	return relayTerminal(ws, valid, opened, send, p.in, p.ctx.Done())
}

// Handle runs on the Agent. Only the locally approved OpenSSH helper may
// supply a client. Never use values from a frame as SSH connection options.
func (s *TerminalSlot) Handle(f *TerminalFrame, user string, login func(context.Context, string) (*ssh.Client, error), send func(TerminalFrame) error) {
	if f == nil || !agentLoginName.MatchString(user) || user == "root" {
		return
	}
	if f.Kind != "open" {
		s.Deliver(f)
		return
	}
	if !f.valid() || !terminalStreamID.MatchString(f.ID) {
		return
	}
	p := s.claim(f.ID)
	if p == nil {
		_ = send(TerminalFrame{ID: f.ID, Kind: "denied"})
		return
	}
	size := terminalSize{f.Cols, f.Rows}
	go func() {
		defer s.release(p)
		last := "denied"
		defer func() { _ = send(TerminalFrame{ID: p.id, Kind: last}) }()
		client, err := login(p.ctx, user)
		if err != nil {
			return
		}
		defer client.Close()
		stop := context.AfterFunc(p.ctx, func() { _ = client.Close() })
		defer stop()
		startup := time.AfterFunc(8*time.Second, p.cancel)
		pty, msg := startSSHSession(client, size)
		startup.Stop()
		if msg != "" {
			return
		}
		defer close(pty.out.done)
		if p.ctx.Err() != nil || send(TerminalFrame{ID: p.id, Kind: "ready"}) != nil {
			return
		}
		last = "closed"
		p.run(pty, send)
	}()
}

func (p *terminalStream) run(pty *sshTerminal, send func(TerminalFrame) error) {
	// These limits also close the local session if the controller disappears
	// without sending a close frame or the SSH peer stops reading input.
	lease := time.AfterFunc(50*time.Second, p.cancel)
	idle := time.AfterFunc(10*time.Minute, p.cancel)
	defer lease.Stop()
	defer idle.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case f := <-p.in:
			if p.ctx.Err() != nil {
				return
			}
			switch f.Kind {
			case "keepalive":
				lease.Reset(50 * time.Second)
			case "input", "resize":
				if f.Kind == "input" {
					idle.Reset(10 * time.Minute)
				}
				if pty.input(f) != nil {
					return
				}
			default:
				return
			}
		case f, ok := <-pty.out.data:
			if !ok || p.ctx.Err() != nil {
				return
			}
			f.ID = p.id
			if send(f) != nil {
				return
			}
		}
	}
}
