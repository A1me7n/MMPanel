package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"regexp"
	"slices"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

type terminalSize struct{ Cols, Rows int }

func (s terminalSize) valid() bool {
	return s.Cols >= 2 && s.Cols <= 500 && s.Rows >= 1 && s.Rows <= 200
}

type terminalLogin struct {
	Ticket, Username, Password, PrivateKey, Passphrase string
	terminalSize
}

var terminalUsername = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

func (l terminalLogin) auth() ssh.AuthMethod {
	if !terminalUsername.MatchString(l.Username) || !l.valid() {
		return nil
	}
	return sshCredential(l.Password, l.PrivateKey, l.Passphrase)
}

func sshCredential(password, privateKey, passphrase string) ssh.AuthMethod {
	if len(password) > 1024 || len(passphrase) > 1024 || len(privateKey) > 16<<10 {
		return nil
	}
	if password != "" && privateKey == "" && passphrase == "" {
		return ssh.Password(password)
	}
	if privateKey == "" || password != "" {
		return nil
	}
	var key ssh.Signer
	var err error
	if passphrase != "" {
		key, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
	} else {
		key, err = ssh.ParsePrivateKey([]byte(privateKey))
	}
	if err != nil {
		return nil
	}
	return ssh.PublicKeys(key)
}

func terminalJSON(data []byte, value any) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

var errTerminalPin = errors.New("SSH host key mismatch")

func pinnedSSHConfig(user, fingerprint string, auth ssh.AuthMethod) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{auth}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(key) != fingerprint {
				return errTerminalPin
			}
			return nil
		},
	}
}

type terminalClient struct {
	*ssh.Client
	raw net.Conn
	terminalSize
}

// No shell process, forwarding or command execution on the controller or
// Agent. Only sshd may grant this user an interactive login on the VPS.
func connectTerminal(ws *websocket.Conn, t *terminalTicket, valid func() bool, dial func() (net.Conn, error)) (*terminalClient, string) {
	var login terminalLogin
	ws.SetReadLimit(32 << 10)
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	kind, raw, err := ws.ReadMessage()
	defer clear(raw)
	if err != nil || kind != websocket.TextMessage || !terminalJSON(raw, &login) || login.Ticket != t.id || time.Now().After(t.expires) || !valid() {
		return nil, "终端授权已失效，请重新验证"
	}
	auth := login.auth()
	if auth == nil {
		return nil, "请检查 SSH 用户名、密码或私钥格式与口令"
	}
	cfg := pinnedSSHConfig(login.Username, t.fingerprint, auth)
	if time.Now().After(t.expires) || !valid() {
		return nil, "终端授权已失效，请重新验证"
	}
	conn, err := dial()
	if err != nil {
		return nil, "主控无法连接此 VPS 的 SSH 端口，请核对监听和安全组"
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	client, chans, reqs, err := ssh.NewClientConn(conn, t.target.String(), cfg)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, errTerminalPin) {
			return nil, "主机指纹不匹配，已在发送 SSH 登录凭据前断开。请通过 VPS 控制台核对"
		}
		return nil, "SSH 握手或登录失败，请核对 Ed25519 主机密钥、用户名和凭据"
	}
	return &terminalClient{ssh.NewClient(client, chans, reqs), conn, login.terminalSize}, ""
}

// A bounded queue applies back-pressure to the SSH streams while a single
// WebSocket writer handles all terminal output and control notifications.
type terminalOutput struct {
	data chan TerminalFrame
	done chan struct{}
}

func (out terminalOutput) Write(b []byte) (int, error) {
	select {
	case <-out.done:
		return 0, io.ErrClosedPipe
	case out.data <- TerminalFrame{Kind: "output", Data: slices.Clone(b)}:
		return len(b), nil
	}
}

func terminalInput(ws *websocket.Conn, send func(TerminalFrame) error) string {
	const idle = 10 * time.Minute
	ws.SetReadLimit(16 << 10)
	_ = ws.SetReadDeadline(time.Now().Add(idle))
	for {
		kind, buf, err := ws.ReadMessage()
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				return "连续 10 分钟无输入，连接已关闭"
			}
			return "终端连接已断开"
		}
		if kind == websocket.BinaryMessage && len(buf) > 0 {
			_ = ws.SetReadDeadline(time.Now().Add(idle))
			if err := send(TerminalFrame{Kind: "input", Data: buf}); err != nil {
				return "SSH 输入已关闭"
			}
			continue
		}
		var size terminalSize
		if kind != websocket.TextMessage || len(buf) > 128 || !terminalJSON(buf, &size) || !size.valid() || send(TerminalFrame{Kind: "resize", Rows: size.Rows, Cols: size.Cols}) != nil {
			return "终端窗口参数无效"
		}
	}
}

func serveTerminal(ws *websocket.Conn, t *terminalTicket, valid func() bool, opened func(), dial func() (net.Conn, error)) string {
	client, msg := connectTerminal(ws, t, valid, dial)
	if msg != "" {
		return msg
	}
	defer client.Close()
	if !valid() {
		return "面板授权或 Agent 连接已变化"
	}
	pty, msg := startSSHSession(client.Client, client.terminalSize)
	if msg != "" {
		return msg
	}
	defer close(pty.out.done)
	_ = client.raw.SetDeadline(time.Time{})
	return relayTerminal(ws, valid, opened, pty.input, pty.out.data, nil)
}

type sshTerminal struct {
	session *ssh.Session
	stdin   io.Writer
	out     terminalOutput
}

func (p *sshTerminal) input(f TerminalFrame) error {
	switch f.Kind {
	case "resize":
		return p.session.WindowChange(f.Rows, f.Cols)
	case "input":
		_, err := p.stdin.Write(f.Data)
		return err
	}
	return io.ErrUnexpectedEOF
}

func startSSHSession(client *ssh.Client, size terminalSize) (*sshTerminal, string) {
	session, err := client.NewSession()
	if err != nil {
		return nil, "SSH 服务器拒绝创建会话"
	}
	out := terminalOutput{data: make(chan TerminalFrame, 8), done: make(chan struct{})}
	session.Stdout = out
	session.Stderr = out
	stdin, err := session.StdinPipe()
	if err != nil || session.RequestPty("xterm-256color", size.Rows, size.Cols, ssh.TerminalModes{ssh.ECHO: 1}) != nil || session.Shell() != nil {
		close(out.done)
		return nil, "SSH 服务器拒绝打开交互终端"
	}
	go func() {
		_ = session.Wait()
		close(out.data)
	}()
	return &sshTerminal{session, stdin, out}, ""
}

func relayTerminal(ws *websocket.Conn, valid func() bool, opened func(), send func(TerminalFrame) error, output <-chan TerminalFrame, stopped <-chan struct{}) string {
	if !valid() {
		return "面板授权或 Agent 连接已变化"
	}
	opened()
	_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if ws.WriteJSON(map[string]bool{"ready": true}) != nil {
		return "浏览器连接已断开"
	}
	inputDone := make(chan string, 1)
	go func() { inputDone <- terminalInput(ws, send) }()

	check := time.NewTicker(3 * time.Second)
	ping := time.NewTicker(20 * time.Second)
	lifetime := time.NewTimer(time.Hour)
	defer check.Stop()
	defer ping.Stop()
	defer lifetime.Stop()
	for {
		select {
		case <-check.C:
			if !valid() {
				return "面板授权或 Agent 连接已变化"
			}
		case <-ping.C:
			if ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)) != nil {
				return "浏览器连接已断开"
			}
			if stopped != nil && send(TerminalFrame{Kind: "keepalive"}) != nil {
				return "Agent 连接已断开"
			}
		case <-lifetime.C:
			return "终端已连接 60 分钟，请重新验证"
		case reason := <-inputDone:
			return reason
		case <-stopped:
			return "Agent 已断开或终端接收过慢，请重新连接"
		case frame, ok := <-output:
			if !ok || frame.Kind == "closed" {
				return "SSH 会话已结束"
			}
			if frame.Kind != "output" {
				return "Agent 终端响应异常"
			}
			_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if ws.WriteMessage(websocket.BinaryMessage, frame.Data) != nil {
				return "浏览器连接已断开"
			}
		}
	}
}
