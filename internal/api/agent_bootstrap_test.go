package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"mmpanel/internal/update"
)

func TestBootstrapTarget(t *testing.T) {
	ip := netip.MustParseAddr("8.8.8.8")
	ips := []netip.Addr{ip}
	n := sourceNetwork{local: map[netip.Addr]bool{}, lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host != "edge.example.com." {
			return nil, errors.New("unregistered")
		}
		return ips, nil
	}}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.2", "[::1]", "192.0.2.5", "localhost", "https://edge.example.com", "edge.example.com:22", "edge.example.com/test", "user@edge.example.com"} {
		if n.bootstrapTarget(t.Context(), host).IsValid() {
			t.Fatalf("unsafe target %q", host)
		}
	}
	if n.bootstrapTarget(t.Context(), "edge.example.com") != ip {
		t.Fatal("missing pin")
	}
	ips = append(ips, netip.MustParseAddr("192.168.1.1"))
	if n.bootstrapTarget(t.Context(), "edge.example.com").IsValid() {
		t.Fatal("mixed answer accepted")
	}
	n.local[ip] = true
	if n.bootstrapTarget(t.Context(), ip.String()).IsValid() {
		t.Fatal("local target accepted")
	}
}

func bootstrapPost(t *testing.T, c *testClient, action string, body any, expected int) string {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://panel.example"
	req := httptest.NewRequest("POST", origin+"/api/servers/1/agent-update/bootstrap/"+action, bytes.NewReader(raw))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(c.session)
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, req)
	if w.Code != expected {
		t.Fatalf("bootstrap %s got %d want %d: %s", action, w.Code, expected, w.Body)
	}
	var out struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.ID
}

func TestBootstrapRequiresAdminAndCurrentPreview(t *testing.T) {
	c := newTestClient(t)
	server, err := c.app.st.CreateServer("legacy", "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	const check = "/api/servers/1/agent-update/bootstrap/check"
	c.request("POST", check, nil, 401)
	c.login()
	c.request("POST", check, nil, 403)
	bootstrapPost(t, c, "check", struct{}{}, 409)
	ts := httptest.NewServer(c.app)
	defer ts.Close()
	var dialed atomic.Bool
	c.app.hub.ops.bootstrap.dial = func(context.Context, string, string) (net.Conn, error) {
		dialed.Store(true)
		return nil, io.ErrClosedPipe
	}
	for _, m := range []msgIn{{Version: "0.18.1", MonitorOnly: true}, {Version: "0.21.0"}, {Version: "0.22.0"}, {Version: "not-a-version"}} {
		agentOpsConnect(t, c, ts.URL, server.Token, 1, m)
		bootstrapPost(t, c, "check", struct{}{}, 409)
	}
	agentOpsConnect(t, c, ts.URL, server.Token, 1, msgIn{Version: "0.18.1"})
	if !strings.Contains(c.request("GET", "/api/agent-ops", nil, 200).Body.String(), `"bootstrap":true`) {
		t.Fatal("bootstrap not offered")
	}
	bootstrapPost(t, c, "check", map[string]string{"host": "other.example.com"}, 400)
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if c.app.st.SetSetting("totp_secret", secret) != nil {
		t.Fatal("TOTP setup")
	}
	id := bootstrapPost(t, c, "check", struct{}{}, 200)
	q := bootstrapRequest{ID: id, Port: 22, Fingerprint: "SHA256:" + strings.Repeat("A", 43), Password: c.password, SSHPassword: "test-only"}
	bootstrapPost(t, c, "apply", q, 400)
	q.Confirm = true
	bootstrapPost(t, c, "apply", q, 403)
	q.Code = totpCode(secret, uint64(time.Now().Unix()/30))
	q.Password = "wrong"
	bootstrapPost(t, c, "apply", q, 403)
	q.Password = c.password
	q.PrivateKey = "not-an-ssh-key"
	bootstrapPost(t, c, "apply", q, 400)
	q.PrivateKey = ""
	previous := c.session
	other, err := c.app.st.CreateSession(c.app.st.AdminIDBySession(previous.Value))
	if err != nil || other == previous.Value {
		t.Fatal("cannot create a separate test session")
	}
	cookie := *previous
	cookie.Value = other
	c.session = &cookie
	bootstrapPost(t, c, "apply", q, 409)
	c.session = previous
	if err := c.app.st.UpdateServer(1, "legacy", "8.8.4.4"); err != nil {
		t.Fatal(err)
	}
	bootstrapPost(t, c, "apply", q, 409)
	q.ID = bootstrapPost(t, c, "check", struct{}{}, 200)
	agentOpsConnect(t, c, ts.URL, server.Token, 1, msgIn{Version: "0.18.1"})
	bootstrapPost(t, c, "apply", q, 409)
	if dialed.Load() {
		t.Fatal("SSH attempted before authorization")
	}
}

const bootstrapFixture = "sample Linux test program\n\x00\x7f"

type bootstrapLab struct {
	pin       string
	listener  net.Listener
	auth      atomic.Bool
	installed chan struct{}
	closed    chan struct{}
	actions   chan string
	token     string
}

func newBootstrapLab(t *testing.T, token string) *bootstrapLab {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	lab := &bootstrapLab{pin: ssh.FingerprintSHA256(signer.PublicKey()), listener: l, token: token, installed: make(chan struct{}), closed: make(chan struct{}), actions: make(chan string, 8)}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		lab.auth.Store(true)
		if meta.User() != "root" || string(p) != "test-ssh-password" {
			return nil, errors.New("test login")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	go func() {
		defer close(lab.closed)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		srv, chans, reqs, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer srv.Close()
		go ssh.DiscardRequests(reqs)
		for next := range chans {
			if next.ChannelType() != "session" {
				t.Error("unexpected SSH channel")
				return
			}
			channel, requests, err := next.Accept()
			if err != nil {
				return
			}
			lab.respond(t, channel, requests)
		}
	}()
	return lab
}

// This SSH peer interprets the fixed protocol in memory. No OS account,
// command or external target is used.
func (l *bootstrapLab) respond(t *testing.T, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	req := <-reqs
	var cmd struct{ Command string }
	if req == nil || req.Type != "exec" || ssh.Unmarshal(req.Payload, &cmd) != nil || !strings.HasPrefix(cmd.Command, "/bin/bash --noprofile --norc -c '") || strings.Contains(cmd.Command, l.token) || strings.Contains(cmd.Command, "test-ssh-password") {
		t.Error("unexpected SSH request or secret")
		return
	}
	_, args, ok := strings.Cut(cmd.Command, "' mmpanel ")
	fields := strings.Fields(args)
	if !ok || !bootstrapArguments.MatchString(args) || fields[2] != bootstrapProof(fields[1], l.token) {
		t.Error("invalid fixed arguments or identity challenge")
		return
	}
	req.Reply(true, nil)
	l.actions <- fields[0]
	switch fields[0] {
	case "check":
		fmt.Fprintln(ch, "amd64 234")
	case "install":
		raw, err := io.ReadAll(ch)
		if err != nil || string(raw) != bootstrapFixture || len(fields) != 7 || fields[4] != "234" || fields[5] != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			t.Error("incorrect upload")
			return
		}
		fmt.Fprintln(ch, "installed")
		close(l.installed)
	case "confirm":
		fmt.Fprintln(ch, "confirmed")
	case "rollback":
		fmt.Fprintln(ch, "rolledback")
	default:
		t.Error("unexpected operation")
	}
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
}

func TestBootstrapSSHAndReconnect(t *testing.T) {
	for _, outcome := range []string{"verified", "previous", "bad-pin"} {
		t.Run(outcome, func(t *testing.T) {
			c := newTestClient(t)
			c.login()
			server, err := c.app.st.CreateServer("legacy", "8.8.8.8")
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(c.app)
			defer ts.Close()
			agentOpsConnect(t, c, ts.URL, server.Token, 1, msgIn{Version: "0.18.1"})
			lab := newBootstrapLab(t, server.Token)
			rt := &c.app.hub.ops
			dir := t.TempDir()
			rt.bootstrap.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != "8.8.8.8:2222" {
					return nil, errors.New("incorrect pinned endpoint")
				}
				return (&net.Dialer{}).DialContext(ctx, network, lab.listener.Addr().String())
			}
			rt.bootstrap.image = func(ctx context.Context, arch, version, current string) (*update.BootstrapFile, error) {
				if arch != "amd64" || version != Version || current != "0.18.1" {
					return nil, errors.New("incorrect image request")
				}
				f, err := os.CreateTemp(dir, "test-binary")
				if err != nil {
					return nil, err
				}
				if _, err = f.WriteString(bootstrapFixture); err != nil {
					return nil, err
				}
				if _, err = f.Seek(0, 0); err != nil {
					return nil, err
				}
				return &update.BootstrapFile{File: f, Version: Version, Size: int64(len(bootstrapFixture)), Digest: fmt.Sprintf("%x", sha256.Sum256([]byte(bootstrapFixture)))}, nil
			}
			id := bootstrapPost(t, c, "check", struct{}{}, 200)
			pin := lab.pin
			if outcome == "bad-pin" {
				pin = "SHA256:" + strings.Repeat("A", 43)
			}
			q := bootstrapRequest{ID: id, Confirm: true, Port: 2222, Fingerprint: pin, Password: c.password, SSHPassword: "test-ssh-password"}
			bootstrapPost(t, c, "apply", q, 200)
			bootstrapPost(t, c, "apply", q, 409)
			if outcome != "bad-pin" {
				select {
				case <-lab.installed:
				case <-time.After(5 * time.Second):
					t.Fatal("missing install", rt.job(1))
				}
				hello := msgIn{Version: Version, AgentOps: &AgentCapabilities{Arch: "amd64", Upgrade: true}}
				if outcome == "previous" {
					hello = msgIn{Version: "0.18.1"}
				}
				ws := agentOpsConnect(t, c, ts.URL, server.Token, 1, hello)
				go func() {
					for {
						var out msgOut
						if ws.ReadJSON(&out) != nil {
							return
						}
						if out.Type != "status" || ws.WriteJSON(msgIn{Type: "status", ID: out.ID, OK: true}) != nil {
							return
						}
					}
				}()
			}
			deadline := time.Now().Add(6 * time.Second)
			for rt.job(1).running() && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			job := rt.job(1)
			select {
			case <-lab.closed:
			case <-time.After(time.Second):
				t.Fatal("leaked SSH connection", job)
			}
			if outcome == "bad-pin" {
				if lab.auth.Load() || job.State != "rejected" || !strings.Contains(job.Reason, "指纹") {
					t.Fatal("credential sent to wrong host or missing rejection", job)
				}
			} else {
				if job.State != outcome || len(lab.actions) != 3 {
					t.Fatal("wrong final state", job)
				}
				a, b, last := <-lab.actions, <-lab.actions, <-lab.actions
				if a != "check" || b != "install" || outcome == "verified" && last != "confirm" || outcome == "previous" && last != "rollback" {
					t.Fatal(a, b, last)
				}
			}
			events, err := c.app.st.ListSecurityEvents(40)
			audit, _ := json.Marshal(events)
			if err != nil || !strings.Contains(string(audit), "agent_update_"+job.State) {
				t.Fatal("missing audit")
			}
			for _, secret := range []string{q.SSHPassword, c.password, server.Token, id} {
				if strings.Contains(string(audit), secret) {
					t.Fatal("secret in audit")
				}
			}
		})
	}
}
