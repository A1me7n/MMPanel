package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os/user"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

const localAgentTerminalDir = "/etc/mmpanel-agent-terminal"

var (
	localAgentUsername       = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)
	errLocalTerminalDisabled = errors.New("本机终端未授权或配置已改变，请核对 VPS 本地配置")
	errLocalHostKey          = errors.New("本机 SSH 主机密钥不匹配，请检查 sshd 和 Ed25519 公钥")
	errLocalSSH              = errors.New("本机 SSH 登录失败，请检查 sshd 监听与终端账户的公钥授权")
)

func validLocalAgentUser(name, uid string) bool {
	n, err := strconv.ParseUint(uid, 10, 32)
	return localAgentUsername.MatchString(name) && name != "root" && err == nil &&
		n >= 1000 && n != 65534 && n != 0xffffffff
}

type localAgentSSH struct {
	name string
	port int
	key  ed25519.PrivateKey
	host ssh.PublicKey
}

func parseAgentTerminalIdentity(identity []byte) (ed25519.PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(identity)
	if err != nil {
		return nil, errLocalTerminalDisabled
	}
	var key ed25519.PrivateKey
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		key = *k
	case ed25519.PrivateKey:
		key = k
	default:
		return nil, errLocalTerminalDisabled
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errLocalTerminalDisabled
	}
	derived := ed25519.NewKeyFromSeed(key.Seed())
	defer clear(derived)
	if !derived.Equal(key) {
		clear(key)
		return nil, errLocalTerminalDisabled
	}
	return key, nil
}

// These values all come from local, administrator-controlled files or the
// service environment. The browser cannot supply login credentials or a port.
func parseLocalAgentSSH(u *user.User, port string, identity, host []byte) *localAgentSSH {
	if u == nil || !validLocalAgentUser(u.Username, u.Uid) {
		return nil
	}
	if port == "" {
		port = "22"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil
	}
	host = bytes.TrimSpace(host)
	pub, _, opts, rest, err := ssh.ParseAuthorizedKey(host)
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || len(opts) != 0 || len(rest) != 0 || bytes.ContainsAny(host, "\r\n") {
		return nil
	}
	key, err := parseAgentTerminalIdentity(identity)
	if err != nil {
		return nil
	}
	// Do not accidentally use the machine's own host identity as a login key.
	identityPub, err := ssh.NewPublicKey(key.Public())
	if err != nil || bytes.Equal(pub.Marshal(), identityPub.Marshal()) {
		clear(key)
		return nil
	}
	return &localAgentSSH{name: u.Username, port: n, key: key, host: pub}
}

func localAgentTerminalUser() string {
	login := loadLocalAgentSSH()
	if login == nil {
		return ""
	}
	clear(login.key)
	return login.name
}

// Re-read authorization on each connection. The advertised account is only a
// consistency check; a change between approval and use invalidates approval.
func openLocalAgentTerminal(ctx context.Context, expectedUser string) (*ssh.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	login := loadLocalAgentSSH()
	if login == nil {
		return nil, errLocalTerminalDisabled
	}
	return login.connect(ctx, expectedUser)
}

func (login *localAgentSSH) connect(parent context.Context, expectedUser string) (*ssh.Client, error) {
	defer clear(login.key)
	if login.name == "" || login.name != expectedUser {
		return nil, errLocalTerminalDisabled
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	signer, err := ssh.NewSignerFromKey(login.key)
	if err != nil {
		return nil, errLocalTerminalDisabled
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(login.port))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, errLocalSSH
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	// ssh.NewClientConn tries "none" before configured methods. Refuse peers
	// that never ask for public-key authentication even if they grant access.
	offered := false
	pin := ssh.FixedHostKey(login.host)
	cfg := &ssh.ClientConfig{
		User:              login.name,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(host string, addr net.Addr, key ssh.PublicKey) error {
			if pin(host, addr, key) != nil {
				return errLocalHostKey
			}
			return nil
		},
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			offered = true
			return []ssh.Signer{signer}, nil
		})},
	}
	conn, channels, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if !stop() || ctx.Err() != nil || err != nil || !offered {
		_ = raw.Close()
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		if errors.Is(err, errLocalHostKey) {
			return nil, errLocalHostKey
		}
		return nil, errLocalSSH
	}
	return ssh.NewClient(conn, channels, reqs), nil
}
