package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func TestAgentTerminalGates(t *testing.T) {
	for _, tc := range []struct {
		user                            string
		secure, manager, watch, allowed bool
	}{
		{"ops", true, true, false, true},
		{"ops", false, true, false, false},
		{"ops", true, false, false, false},
		{"ops", true, true, true, false},
		{"root", true, true, false, false},
		{"", true, true, false, false},
		{"ops\nother", true, true, false, false},
	} {
		c := &agentConn{ops: AgentCapabilities{TerminalUser: tc.user}, canManageVPS: tc.manager, monitorOnly: tc.watch}
		c.initTerminal(tc.secure)
		if (c.terminalRef != "") != tc.allowed || (c.ops.TerminalUser != "") != tc.allowed {
			t.Fatalf("capability gate: %+v", tc)
		}
	}
	for _, f := range []TerminalFrame{
		{Kind: "exec"}, {Kind: "open", Rows: 5, Cols: 999}, {Kind: "resize", Rows: -1, Cols: 40},
		{Kind: "input", Data: make([]byte, 16385)}, {Kind: "output", Data: make([]byte, 32769)},
		{Kind: "ready", Data: []byte("x")}, {Kind: "close", Cols: 1},
	} {
		if f.valid() {
			t.Fatalf("accepted invalid %s", f.Kind)
		}
	}
	var slot TerminalSlot
	p := slot.claim(rand.Text())
	if p == nil || slot.claim(rand.Text()) != nil {
		t.Fatal("concurrent terminal per Agent")
	}
	defer slot.release(p)
	slot.Deliver(&TerminalFrame{ID: rand.Text(), Kind: "close"})
	if p.ctx.Err() != nil {
		t.Fatal("stale close")
	}
	for i := 0; i <= cap(p.in); i++ {
		slot.Deliver(&TerminalFrame{ID: p.id, Kind: "output", Data: []byte("x")})
	}
	if p.ctx.Err() == nil {
		t.Fatal("terminal queue overflow did not disconnect")
	}
}

func TestAgentTerminalCancelDuringLogin(t *testing.T) {
	var slot TerminalSlot
	id := rand.Text()
	end := make(chan string, 1)
	opened := make(chan struct{})
	slot.Handle(&TerminalFrame{ID: id, Kind: "open", Rows: 24, Cols: 80}, "ops", func(ctx context.Context, user string) (*ssh.Client, error) {
		close(opened)
		<-ctx.Done()
		return nil, ctx.Err()
	}, func(f TerminalFrame) error { end <- f.Kind; return nil })
	select {
	case <-opened:
	case <-time.After(2 * time.Second):
		t.Fatal("no login")
	}
	slot.Stop()
	select {
	case k := <-end:
		if k != "denied" {
			t.Fatal("unexpected login")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("login not canceled")
	}
}

// Two real TLS WebSockets, a disposable controller database and an in-process
// public-key-authenticated SSH echo service. No OS shell or live VPS.
func TestAgentTerminalRoundTrip(t *testing.T) {
	c := newTestClient(t)
	c.login()
	server, err := c.app.st.CreateServer("test", "10.12.13.14")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(c.app)
	defer ts.Close()
	dial := websocket.Dialer{TLSClientConfig: ts.Client().Transport.(*http.Transport).TLSClientConfig}
	base := "wss" + strings.TrimPrefix(ts.URL, "https")
	agent, _, err := dial.Dial(base+"/agent/ws", http.Header{"Authorization": {"Bearer " + server.Token}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		agent.Close()
		end := time.Now().Add(3 * time.Second)
		for c.app.hub.Get(server.ID) != nil && time.Now().Before(end) {
			time.Sleep(time.Millisecond)
		}
	}()
	if err = agent.WriteJSON(msgIn{Type: "hello", VPSManagement: true, AgentOps: &AgentCapabilities{TerminalUser: "ops", Arch: "amd64"}}); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(3 * time.Second)
	for c.app.hub.Get(server.ID) == nil {
		if time.Now().After(end) {
			t.Fatal("agent not connected")
		}
		time.Sleep(time.Millisecond)
	}

	newKey := func() ssh.Signer {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host, identity := newKey(), newKey()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "ops" || !bytes.Equal(key.Marshal(), identity.PublicKey().Marshal()) {
			return nil, fmt.Errorf("identity rejected")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	listener, resized := echoTerminalSSH(t, cfg)
	defer listener.Close()
	var attempts atomic.Int32
	login := func(ctx context.Context, user string) (*ssh.Client, error) {
		attempts.Add(1)
		return ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(identity)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 2 * time.Second})
	}
	released := make(chan struct{}, 1)
	go func() {
		var slot TerminalSlot
		defer slot.Stop()
		for {
			var msg msgOut
			if agent.ReadJSON(&msg) != nil {
				return
			}
			switch msg.Type {
			case "vps":
				if msg.VPS == nil || msg.VPS.Mode != "inspect" {
					return
				}
				_ = agent.WriteJSON(msgIn{Type: "vps", ID: msg.ID, OK: true, VPS: &VPSReport{AgentTerminalUser: "root", AgentTerminalRef: "spoof"}})
			case "terminal":
				slot.Handle(msg.Terminal, "ops", login, func(f TerminalFrame) error {
					err := agent.WriteJSON(msgIn{Type: "terminal", Terminal: &f})
					if f.Kind == "closed" {
						released <- struct{}{}
					}
					return err
				})
			}
		}
	}()

	path := fmt.Sprintf("/api/servers/%d/vps", server.ID)
	var view struct{ Status VPSReport }
	if json.Unmarshal(c.request("GET", path, nil, 200).Body.Bytes(), &view) != nil || view.Status.AgentTerminalUser != "ops" || view.Status.AgentTerminalRef == "spoof" || view.Status.AgentTerminalRef == "" {
		t.Fatal("invalid Agent view")
	}
	path += "/terminal"
	post := func(body any, status int) string {
		t.Helper()
		buf, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", ts.URL+path, bytes.NewReader(buf))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", ts.URL)
		r.AddCookie(c.session)
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("POST status %d, want %d", w.Code, status)
		}
		var res struct{ Ticket string }
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		return res.Ticket
	}
	body := map[string]any{"mode": "agent", "ref": "stale", "confirm": true, "password": c.password}
	post(body, 409)
	body["ref"] = view.Status.AgentTerminalRef
	body["username"] = "root"
	post(body, 400)
	delete(body, "username")
	body["confirm"] = false
	post(body, 400)
	body["confirm"] = true
	body["password"] = "wrong"
	post(body, 403)
	body["password"] = c.password
	wsDial := func(status int) *websocket.Conn {
		t.Helper()
		ws, resp, err := dial.Dial(base+path, http.Header{"Origin": {ts.URL}, "Cookie": {"mmp_s=" + c.session.Value}})
		if resp == nil || resp.StatusCode != status || (status == 101 && err != nil) {
			t.Fatalf("WS handshake %v %v", resp, err)
		}
		if ws != nil {
			ws.SetReadDeadline(time.Now().Add(9 * time.Second))
		}
		return ws
	}
	var res struct {
		Ready  bool
		Closed string
	}
	ticket := post(body, 200)
	invalid := wsDial(101)
	defer invalid.Close()
	if invalid.WriteJSON(map[string]any{"ticket": ticket, "cols": 80, "rows": 24, "username": "root"}) != nil || invalid.ReadJSON(&res) != nil || res.Closed == "" || attempts.Load() != 0 {
		t.Fatal("login override")
	}
	_, _, _ = invalid.ReadMessage()
	wsDial(403)

	ticket = post(body, 200)
	ws := wsDial(101)
	defer ws.Close()
	if ticket == "" || ws.WriteJSON(map[string]any{"ticket": ticket, "cols": 80, "rows": 24}) != nil || ws.ReadJSON(&res) != nil || !res.Ready || attempts.Load() != 1 {
		t.Fatal("Agent session not ready")
	}
	if ws.WriteJSON(map[string]int{"cols": 100, "rows": 25}) != nil {
		t.Fatal("resize")
	}
	select {
	case <-resized:
	case <-time.After(2 * time.Second):
		t.Fatal("missing resize")
	}
	data := []byte("terminal: 你好\r")
	if ws.WriteMessage(websocket.BinaryMessage, data) != nil {
		t.Fatal("input")
	}
	kind, reply, err := ws.ReadMessage()
	if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(reply, data) {
		t.Fatal("output")
	}
	c.app.st.DeleteSession(c.session.Value)
	if ws.ReadJSON(&res) != nil || !strings.Contains(res.Closed, "授权") {
		t.Fatal("logout did not revoke terminal")
	}
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("Agent did not close")
	}
	events, err := c.app.st.ListSecurityEvents(30)
	raw, _ := json.Marshal(events)
	if err != nil || !bytes.Contains(raw, []byte("terminal_opened")) || !bytes.Contains(raw, []byte("terminal_closed")) || !bytes.Contains(raw, []byte("Agent SSH · ops")) {
		t.Fatal("audit missing")
	}
	for _, v := range []string{c.password, server.Token, ticket, view.Status.AgentTerminalRef, "terminal: 你好"} {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatal("sensitive audit data")
		}
	}
}
