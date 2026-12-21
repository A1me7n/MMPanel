package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func TestTerminalTrust(t *testing.T) {
	req := httptest.NewRequest("GET", "https://panel.local/api/servers/1/vps/terminal", nil)
	req.AddCookie(&http.Cookie{Name: "mmp_s", Value: rand.Text()})
	c := &agentConn{terminalTicket: &terminalTicket{session: firewallSession(req), expires: time.Now().Add(-time.Second)}}
	if c.takeTerminalTicket(req) != nil {
		t.Fatal("expired terminal ticket was accepted")
	}
	c.terminalTicket.expires = time.Now().Add(time.Second)
	if c.takeTerminalTicket(req) == nil || c.takeTerminalTicket(req) != nil {
		t.Fatal("ticket was not single-use")
	}
	var gate diagnosticGate
	if !gate.start(1) || gate.start(1) || !gate.start(2) || gate.start(3) {
		t.Fatal("terminal concurrency limit")
	}
	for _, tc := range []struct {
		url, peer, origin string
		secure            bool
	}{
		{"http://panel.local", "127.0.0.1:1", "http://panel.local", false},
		{"http://127.0.0.1", "192.0.2.12:1", "http://127.0.0.1", false},
		{"http://127.0.0.1", "127.0.0.1:1", "http://127.0.0.1", true},
		{"https://panel.local", "192.0.2.12:1", "https://panel.local", true},
		{"https://panel.local", "192.0.2.12:1", "https://wrong.local", false},
		{"https://panel.local", "192.0.2.12:1", "", false},
		{"https://panel.local", "192.0.2.12:1", "http://panel.local", false},
	} {
		r := httptest.NewRequest("POST", tc.url, nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-Forwarded-Proto", "https")
		if vpsOrigin(r) != tc.secure {
			t.Fatalf("unexpected origin decision for %v", tc)
		}
	}
	info := &VPSTerminal{Port: 2222, Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	for _, s := range []string{"127.0.0.1", "192.168.1.1", "::1", "100.64.3.2", "169.254.169.254", "192.0.2.2", "::ffff:10.0.0.1", "fc00::2"} {
		info.Addresses = []string{s}
		if info.target([]netip.Addr{netip.MustParseAddr(s)}).IsValid() {
			t.Fatalf("non-public target %s", s)
		}
	}
	// Synthetic public addresses are only compared in memory, never contacted.
	ips := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	if info.target(ips).IsValid() {
		t.Fatal("unrelated target accepted")
	}
	info.Addresses = []string{"1.1.1.1"}
	if info.target(ips).Port() != 2222 {
		t.Fatal("expected agent port")
	}
	info.Fingerprint = "bad"
	if info.target(ips).IsValid() {
		t.Fatal("invalid pin accepted")
	}
	if terminalJSON([]byte(`{"username":"a","target":"override"}`), &terminalLogin{}) {
		t.Fatal("accepted target override")
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(key, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	login := terminalLogin{Username: "alice", PrivateKey: string(pem.EncodeToMemory(block)), terminalSize: terminalSize{80, 24}}
	if login.auth() == nil {
		t.Fatal("valid SSH key rejected")
	}
	login.Password = "unrelated"
	if login.auth() != nil {
		t.Fatal("ambiguous login")
	}
}

// The entire handler including MFA and audit runs against a test database
// and a loopback Agent. An invalid WS ticket deliberately stops before dial.
func TestVPSOperationsAPI(t *testing.T) {
	c := newTestClient(t)
	st := c.app.st
	server, err := st.CreateServer("test", "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/servers/%d/vps/", server.ID)
	c.request("POST", base+"service", nil, 401)
	c.request("GET", base+"terminal", nil, 401)
	c.request("POST", base+"terminal", nil, 401)
	c.login()
	c.app.hub.Set(&agentConn{srvID: server.ID, monitorOnly: true, canManageVPS: true})
	c.request("POST", base+"service", nil, 409)
	c.request("POST", base+"terminal", nil, 409)
	c.app.hub.Del(server.ID, c.app.hub.Get(server.ID))
	ts := httptest.NewServer(c.app)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	agent, _, err := websocket.DefaultDialer.Dial(wsURL+"/agent/ws", http.Header{"Authorization": {"Bearer " + server.Token}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		agent.Close()
		end := time.Now().Add(2 * time.Second)
		for c.app.hub.Get(server.ID) != nil && time.Now().Before(end) {
			time.Sleep(time.Millisecond)
		}
	}()
	if err := agent.WriteJSON(msgIn{Type: "hello", VPSManagement: true}); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(3 * time.Second)
	for c.app.hub.Get(server.ID) == nil {
		if time.Now().After(end) {
			t.Fatal("agent timeout")
		}
		time.Sleep(time.Millisecond)
	}
	pin := "SHA256:" + strings.Repeat("A", 43)
	requests := make(chan VPSRequest, 8)
	go func() {
		for {
			var out msgOut
			if agent.ReadJSON(&out) != nil || out.VPS == nil {
				return
			}
			requests <- *out.VPS
			report := VPSReport{Xray: "active"}
			if out.VPS.Mode == "terminal" {
				report.Terminal = &VPSTerminal{Port: 22, Fingerprint: pin, Addresses: []string{"1.1.1.1"}}
			} else if out.VPS.Action == "logs" {
				event := "failed"
				if out.VPS.Service == "sing-box" {
					event = "secret-journal"
				}
				report.Logs = []VPSLog{{At: time.Now().Unix(), Priority: 3, Event: event}}
			}
			if agent.WriteJSON(msgIn{Type: "vps", ID: out.ID, OK: true, VPS: &report}) != nil {
				return
			}
		}
	}()
	post := func(path string, body any, status int) string {
		t.Helper()
		buf, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "https://panel.example"+base+path, bytes.NewReader(buf))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://panel.example")
		req.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s status %d, want %d: %s", path, rec.Code, status, rec.Body.String())
		}
		return rec.Body.String()
	}
	post("service", map[string]string{"service": "sshd", "action": "restart"}, 400)
	post("terminal", map[string]string{"target": "1.2.3.4"}, 400)
	op := map[string]string{"service": "xray", "action": "restart", "password": "wrong"}
	post("service", op, 403)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if st.SetSetting("totp_secret", secret) != nil {
		t.Fatal("setting TOTP")
	}
	login := map[string]any{"password": c.password, "fingerprint": pin, "port": 22}
	post("terminal", login, 403)
	if len(requests) != 0 {
		t.Fatal("unauthorized call reached Agent")
	}
	code := totpCode(secret, uint64(time.Now().Unix()/30))
	op["password"], op["code"] = c.password, code
	post("service", op, 200)
	if req := <-requests; !req.ValidService() || req.Action != "restart" {
		t.Fatal("wrong service action")
	}
	if !strings.Contains(post("service", map[string]string{"service": "xray", "action": "logs"}, 200), "服务失败") {
		t.Fatal("missing safe log")
	}
	if strings.Contains(post("service", map[string]string{"service": "sing-box", "action": "logs"}, 502), "secret-journal") {
		t.Fatal("agent text leaked")
	}
	<-requests
	<-requests
	login["code"] = code
	login["port"] = 2222
	post("terminal", login, 409)
	<-requests
	login["port"] = 22
	var payload struct{ Ticket string }
	if json.Unmarshal([]byte(post("terminal", login, 200)), &payload) != nil || payload.Ticket == "" {
		t.Fatal("no ticket")
	}
	req := <-requests
	if req.Mode != "terminal" || req.Address != "" || req.Action != "" || len(req.Nodes) > 0 || req.Service != "" || req.Nonce != "" {
		t.Fatal("unsafe Agent request")
	}
	dial := func(origin string, status int) *websocket.Conn {
		t.Helper()
		ws, resp, err := websocket.DefaultDialer.Dial(wsURL+base+"terminal", http.Header{"Origin": {origin}, "Cookie": {"mmp_s=" + c.session.Value}})
		if resp == nil || resp.StatusCode != status || (err != nil && status == 101) {
			t.Fatalf("unexpected terminal handshake: %v %v", resp, err)
		}
		return ws
	}
	dial("https://wrong.example", 403)
	initial := c.session
	other, err := st.CreateSession(st.AdminIDBySession(initial.Value))
	if err != nil {
		t.Fatal(err)
	}
	c.session = &http.Cookie{Name: "mmp_s", Value: other}
	dial(ts.URL, 403)
	c.session = initial
	ws := dial(ts.URL, 101)
	defer ws.Close()
	dial(ts.URL, 429)
	ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	if ws.WriteJSON(map[string]string{"ticket": "bad", "password": "private-value"}) != nil {
		t.Fatal("invalid ticket send failed")
	}
	var result struct{ Closed string }
	if ws.ReadJSON(&result) != nil || result.Closed == "" {
		t.Fatal("missing rejection")
	}
	_, _, _ = ws.ReadMessage()
	dial(ts.URL, 403)
	events, err := st.ListSecurityEvents(30)
	raw, _ := json.Marshal(events)
	if err != nil || !strings.Contains(string(raw), "terminal_failed") || !strings.Contains(string(raw), "vps_service_verified") {
		t.Fatal("missing audit")
	}
	for _, value := range []string{payload.Ticket, c.password, "private-value", server.Token, "secret-journal", secret} {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatal("sensitive audit data")
		}
	}
}

// Only acts as a PTY echo fixture, never starts a process.
func echoTerminalSSH(t *testing.T, cfg *ssh.ServerConfig) (net.Listener, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resized := make(chan struct{}, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(15 * time.Second))
		srv, chans, reqs, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer srv.Close()
		go ssh.DiscardRequests(reqs)
		in, ok := <-chans
		if !ok || in.ChannelType() != "session" {
			return
		}
		ch, requests, err := in.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for request := range requests {
			switch request.Type {
			case "pty-req":
				request.Reply(true, nil)
			case "shell":
				request.Reply(true, nil)
				go func() { _, _ = io.Copy(ch, ch) }()
			case "window-change":
				resized <- struct{}{}
			}
		}
	}()
	return listener, resized
}

// Run a real SSH handshake and PTY exchange with an in-process echo service.
// No OS account, command, shell, public endpoint or system service is used.
func TestTerminalPTY(t *testing.T) {
	for _, badPin := range []bool{false, true} {
		t.Run(fmt.Sprintf("badPin=%t", badPin), func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			var receivedAuth, opened atomic.Bool
			cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				receivedAuth.Store(true)
				if meta.User() != "alice" || string(password) != "test-only" {
					return nil, fmt.Errorf("invalid test login")
				}
				return nil, nil
			}}
			cfg.AddHostKey(signer)
			listener, resized := echoTerminalSSH(t, cfg)
			defer listener.Close()
			ticket := &terminalTicket{id: rand.Text(), expires: time.Now().Add(time.Minute), target: netip.MustParseAddrPort(listener.Addr().String()), fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
			if badPin {
				ticket.fingerprint = "SHA256:" + strings.Repeat("A", 43)
			}
			var valid atomic.Bool
			valid.Store(true)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				up := websocket.Upgrader{}
				ws, err := up.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer ws.Close()
				reason := serveTerminal(ws, ticket, valid.Load, func() { opened.Store(true) }, func() (net.Conn, error) {
					return net.DialTimeout("tcp", listener.Addr().String(), time.Second)
				})
				_ = ws.WriteJSON(map[string]string{"closed": reason})
			}))
			defer ts.Close()
			ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			ws.SetReadDeadline(time.Now().Add(7 * time.Second))
			if err := ws.WriteJSON(map[string]any{"ticket": ticket.id, "username": "alice", "password": "test-only", "cols": 80, "rows": 24}); err != nil {
				t.Fatal(err)
			}
			var response struct {
				Ready  bool
				Closed string
			}
			if err := ws.ReadJSON(&response); err != nil {
				t.Fatal(err)
			}
			if badPin {
				if !strings.Contains(response.Closed, "指纹") || receivedAuth.Load() || opened.Load() {
					t.Fatal("host key did not stop authentication")
				}
				return
			}
			if !response.Ready || !receivedAuth.Load() || !opened.Load() {
				t.Fatalf("SSH login failed: %s", response.Closed)
			}
			if ws.WriteJSON(map[string]int{"cols": 99, "rows": 43}) != nil {
				t.Fatal("resize")
			}
			select {
			case <-resized:
			case <-time.After(2 * time.Second):
				t.Fatal("resize not delivered")
			}
			text := []byte("echo fixture 终端\r")
			if ws.WriteMessage(websocket.BinaryMessage, text) != nil {
				t.Fatal("send")
			}
			kind, reply, err := ws.ReadMessage()
			if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(reply, text) {
				t.Fatal("PTY exchange failed")
			}
			valid.Store(false)
			if ws.ReadJSON(&response) != nil || !strings.Contains(response.Closed, "授权") {
				t.Fatal("session revocation did not close terminal")
			}
		})
	}
}
