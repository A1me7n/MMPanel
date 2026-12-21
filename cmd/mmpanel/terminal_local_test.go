package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os/user"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func localAgentKeyFixture(t *testing.T) ([]byte, ssh.Signer) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block), signer
}

func TestLocalAgentConfiguration(t *testing.T) {
	for _, u := range []user.User{
		{Username: "root", Uid: "1000"}, {Username: "other", Uid: "0"},
		{Username: "system", Uid: "999"}, {Username: "nobody", Uid: "65534"},
		{Username: "test", Uid: "-1"}, {Username: "test", Uid: "4294967295"},
		{Username: "test\nroot", Uid: "1000"}, {Username: "-i", Uid: "1000"},
	} {
		if validLocalAgentUser(u.Username, u.Uid) {
			t.Errorf("accepted %q uid %s", u.Username, u.Uid)
		}
	}
	u := &user.User{Username: "ops-team", Uid: "1000"}
	identity, client := localAgentKeyFixture(t)
	_, host := localAgentKeyFixture(t)
	pub := ssh.MarshalAuthorizedKey(host.PublicKey())
	if login := parseLocalAgentSSH(u, "", identity, pub); login == nil || login.name != u.Username || login.port != 22 {
		t.Fatal("valid local configuration rejected")
	}
	for _, port := range []string{"0", "-1", "65536", "other.host:22"} {
		if parseLocalAgentSSH(u, port, identity, pub) != nil {
			t.Errorf("accepted port %q", port)
		}
	}
	for _, pin := range [][]byte{nil, []byte("invalid"), append(bytes.Clone(pub), pub...), ssh.MarshalAuthorizedKey(client.PublicKey())} {
		if parseLocalAgentSSH(u, "", identity, pin) != nil {
			t.Error("accepted invalid, duplicate or reused host key")
		}
	}
	if parseLocalAgentSSH(u, "", pub, pub) != nil {
		t.Error("accepted public key as identity")
	}
}

func TestLocalAgentExplicitDisable(t *testing.T) {
	for _, value := range []string{"", "0"} {
		t.Setenv("MMPANEL_AGENT_TERMINAL_USER", value)
		if localAgentTerminalUser() != "" {
			t.Fatal("advertised disabled terminal")
		}
		if c, err := openLocalAgentTerminal(t.Context(), "ops"); c != nil || !errors.Is(err, errLocalTerminalDisabled) {
			t.Fatalf("disabled terminal returned %v", err)
		}
	}
}

func localAgentMockListener(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := l.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		handle(raw)
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func TestLocalAgentHandshake(t *testing.T) {
	identity, clientKey := localAgentKeyFixture(t)
	_, hostKey := localAgentKeyFixture(t)
	_, wrongKey := localAgentKeyFixture(t)
	for _, tc := range []struct {
		name, expectedUser     string
		host                   ssh.Signer
		none, reject, wantAuth bool
		wantErr                error
	}{
		{"pinned", "ops", hostKey, false, false, true, nil},
		{"changed user", "old-account", hostKey, false, false, false, errLocalTerminalDisabled},
		{"wrong host", "ops", wrongKey, false, false, false, errLocalHostKey},
		{"no authentication", "ops", hostKey, true, false, false, errLocalSSH},
		{"key denied", "ops", hostKey, false, true, true, errLocalSSH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var offered atomic.Bool
			cfg := &ssh.ServerConfig{
				NoClientAuth: tc.none,
				PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					offered.Store(true)
					if tc.reject || c.User() != "ops" || !bytes.Equal(key.Marshal(), clientKey.PublicKey().Marshal()) {
						return nil, errors.New("denied")
					}
					return nil, nil
				},
			}
			cfg.AddHostKey(tc.host)
			port := localAgentMockListener(t, func(raw net.Conn) {
				server, _, requests, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer server.Close()
				if req := <-requests; req != nil {
					_ = req.Reply(req.Type == "ping", nil)
				}
			})
			login := parseLocalAgentSSH(&user.User{Username: "ops", Uid: "1000"}, port, identity, ssh.MarshalAuthorizedKey(hostKey.PublicKey()))
			if login == nil {
				t.Fatal("configuration rejected")
			}
			client, err := login.connect(t.Context(), tc.expectedUser)
			if client != nil {
				defer client.Close()
			}
			if !errors.Is(err, tc.wantErr) || offered.Load() != tc.wantAuth || (client == nil) != (err != nil) {
				t.Fatalf("handshake error %v, public key offered %v", err, offered.Load())
			}
			if client != nil {
				if ok, _, err := client.SendRequest("ping", true, nil); !ok || err != nil {
					t.Fatalf("client closed after handshake: %v", err)
				}
			}
		})
	}
}

func TestLocalAgentHandshakeCancellation(t *testing.T) {
	identity, _ := localAgentKeyFixture(t)
	_, host := localAgentKeyFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	port := localAgentMockListener(t, func(raw net.Conn) {
		var b [1]byte
		if _, err := raw.Read(b[:]); err == nil {
			cancel()
		}
		for {
			if _, err := raw.Read(b[:]); err != nil {
				break
			}
		}
	})
	login := parseLocalAgentSSH(&user.User{Username: "ops", Uid: "1000"}, port, identity, ssh.MarshalAuthorizedKey(host.PublicKey()))
	if _, err := login.connect(ctx, "ops"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled handshake, got %v", err)
	}
}
