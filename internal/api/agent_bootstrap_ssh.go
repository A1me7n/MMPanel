package api

import (
	"context"
	_ "embed"
	"errors"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"mmpanel/internal/update"
)

//go:embed agent_bootstrap.sh
var agentBootstrapScript string

var (
	bootstrapDigest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bootstrapAgentInfo = regexp.MustCompile(`^(amd64|arm64) ([1-9][0-9]{0,9})$`)
	bootstrapArguments = regexp.MustCompile(`^(check|install|confirm|rollback) [a-f0-9]{32} [a-f0-9]{64}( (amd64|arm64) [1-9][0-9]{0,9})?( [a-f0-9]{64})?( [1-9][0-9]{0,8})?$`)
)

type bootstrapSSH struct {
	*ssh.Client
	conn      net.Conn
	challenge string
}

func (rt bootstrapRuntime) connect(t bootstrapTask, auth ssh.AuthMethod) (*bootstrapSSH, string) {
	dial := rt.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", t.target.String())
	if err != nil {
		return nil, "SSH 连接失败，请核对 VPS 地址、端口和安全组"
	}
	cfg := pinnedSSHConfig("root", t.fingerprint, auth)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	client, chans, reqs, err := ssh.NewClientConn(conn, t.target.String(), cfg)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, errTerminalPin) {
			return nil, "主机指纹不匹配，已在发送 SSH 凭据前断开，请通过 VPS 控制台重新核对"
		}
		return nil, "SSH 握手或登录失败，请检查 Ed25519 主机密钥和 root 登录凭据"
	}
	_ = conn.SetDeadline(time.Time{})
	return &bootstrapSSH{Client: ssh.NewClient(client, chans, reqs), conn: conn, challenge: t.nonce + " " + t.proof}, ""
}

// Do not forward sshd output to users or logs. Read only a bounded acknowledgement
// and the helper's fixed stage codes. No SSH shell, PTY, SFTP or forwarding.
type bootstrapOutput struct {
	data [128]byte
	n    int
}

func (b *bootstrapOutput) Write(p []byte) (int, error) {
	b.n += copy(b.data[b.n:], p)
	return len(p), nil
}
func (b *bootstrapOutput) line() string {
	if b.n == len(b.data) {
		return ""
	}
	return strings.TrimSpace(string(b.data[:b.n]))
}

func (s *bootstrapSSH) step(args string, input io.Reader, timeout time.Duration) (string, string) {
	if !bootstrapArguments.MatchString(args) {
		return "", "args"
	}
	_ = s.conn.SetDeadline(time.Now().Add(timeout))
	defer s.conn.SetDeadline(time.Time{})
	session, err := s.NewSession()
	if err != nil {
		return "", "connection"
	}
	defer session.Close()
	var out, stage bootstrapOutput
	session.Stdout, session.Stderr = &out, &stage
	session.Stdin = input
	// Only the compile-time helper is shell-quoted. Every argument is a fixed
	// action, a challenge, an architecture, an integer or a SHA-256 digest.
	script := strings.ReplaceAll(strings.ReplaceAll(agentBootstrapScript, "\r\n", "\n"), "'", "'\\''")
	if err := session.Run("/bin/bash --noprofile --norc -c '" + script + "' mmpanel " + args); err != nil {
		return "", stage.line()
	}
	return out.line(), ""
}

func bootstrapFailure(stage string) string {
	switch stage {
	case "preflight", "args":
		return "未通过标准安装检查，请核对 Linux 架构、systemd 服务、HTTPS 主控地址、环境文件及安装目录权限"
	case "identity":
		return "该机器的 Agent 凭据与已登记的 VPS 不一致，已停止"
	case "disabled":
		return "此 VPS 已明确禁用 Agent 在线升级"
	case "busy":
		return "已有升级未结束，请核对 VPS 上次升级结果"
	case "upload":
		return "上传或文件完整性校验失败，原 Agent 已保留"
	case "backup":
		return "无法完成现有 Agent 备份，已停止"
	case "guard":
		return "无法启用 systemd 定时回退保护，已停止"
	}
	return ""
}

func (s *bootstrapSSH) check() (arch, pid, reason string) {
	reply, stage := s.step("check "+s.challenge, nil, 15*time.Second)
	fields := bootstrapAgentInfo.FindStringSubmatch(reply)
	if fields == nil {
		reason = bootstrapFailure(stage)
		if reason == "" {
			reason = "SSH 预检失败，请核对 SSH 权限和标准 systemd 安装"
		}
		return "", "", reason
	}
	return fields[1], fields[2], ""
}

func (s *bootstrapSSH) install(arch, pid string, image *update.BootstrapFile) (bool, string) {
	args := strings.Join([]string{"install", s.challenge, arch, pid, image.Digest, strconv.FormatInt(image.Size, 10)}, " ")
	reply, stage := s.step(args, io.LimitReader(image.File, image.Size), 165*time.Second)
	// An ambiguous result after the swap needs rollback, unlike a rejection
	// before the binary was replaced.
	return reply == "installed", bootstrapFailure(stage)
}

func (s *bootstrapSSH) finish(confirm bool, digest string) bool {
	op, expected, timeout := "rollback", "rolledback", 40*time.Second
	if confirm {
		op, expected, timeout = "confirm", "confirmed", 12*time.Second
	}
	reply, _ := s.step(op+" "+s.challenge+" "+digest, nil, timeout)
	return reply == expected
}
