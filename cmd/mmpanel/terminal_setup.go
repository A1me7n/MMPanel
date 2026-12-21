package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func terminalSetupUser(args []string, lookup func(string) (*user.User, error)) (string, error) {
	if len(args) != 2 || args[0] != "--user" || !localAgentUsername.MatchString(args[1]) {
		return "", errors.New("用法为 mmpanel-agent terminal-setup --user <已有的普通用户名>")
	}
	u, err := lookup(args[1])
	if err != nil || u == nil || u.Username != args[1] || !validLocalAgentUser(u.Username, u.Uid) {
		return "", errors.New("请指定 VPS 上已存在的普通账户，UID 至少为 1000，不能使用 root 或 nobody")
	}
	return u.Username, nil
}

// The local administrator grants access separately. Never open a user's home
// directory or edit authorized_keys, sshd or service configuration here.
func setupAgentTerminal(etc *os.Root, name string, trusted func(os.FileInfo) bool) (string, error) {
	terminalSetupDir := filepath.Base(localAgentTerminalDir)
	if err := etc.Mkdir(terminalSetupDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	fi, err := etc.Lstat(terminalSetupDir)
	if err != nil || !fi.IsDir() || !trusted(fi) {
		return "", errors.New("终端配置目录须由 root 持有，权限为 0700，不能是符号链接")
	}
	dir, err := etc.OpenRoot(terminalSetupDir)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if opened, err := dir.Stat("."); err != nil || !os.SameFile(fi, opened) || !trusted(opened) {
		return "", errors.New("终端配置目录已改变，请核对后重试")
	}

	account, err := readTerminalSetupFile(dir, "user", 65, trusted)
	if err != nil {
		return "", err
	}
	if account != nil && strings.TrimSuffix(string(account), "\n") != name {
		return "", errors.New("已有终端账户与指定用户不一致，已停止配置，请先核对原授权")
	}
	identity, err := readTerminalSetupFile(dir, "id_ed25519", 16<<10, trusted)
	if err != nil {
		return "", err
	}
	generated := identity == nil
	if generated {
		identity, err = newTerminalIdentity()
		if err != nil {
			return "", err
		}
	}
	defer clear(identity)
	key, err := parseAgentTerminalIdentity(identity)
	if err != nil {
		return "", errors.New("现有 id_ed25519 不是有效的免口令 Ed25519 私钥，已停止配置")
	}
	defer clear(key)
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return "", err
	}
	if generated {
		if err := writeTerminalSetupFile(dir, "id_ed25519", identity, trusted); err != nil {
			return "", err
		}
	}
	// Write the account last. The Agent cannot use a partially written key.
	if account == nil {
		if err := writeTerminalSetupFile(dir, "user", []byte(name+"\n"), trusted); err != nil {
			return "", err
		}
	}
	return `from="127.0.0.1",restrict,pty ` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " mmpanel-agent-terminal", nil
}

func newTerminalIdentity() ([]byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := ssh.MarshalPrivateKey(key, "mmpanel-agent-terminal")
	if err != nil {
		return nil, err
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), nil
}

// Only an absent file permits creation. A link, unreadable file or malformed
// existing configuration must fail closed, never trigger key rotation.
func readTerminalSetupFile(dir *os.Root, name string, max int64, trusted func(os.FileInfo) bool) ([]byte, error) {
	fi, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !fi.Mode().IsRegular() || !trusted(fi) || fi.Size() < 1 || fi.Size() > max {
		return nil, fmt.Errorf("请检查 %s 的大小、类型和权限，应为 root 持有的独立普通文件，权限 0600", name)
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) || !trusted(opened) {
		return nil, fmt.Errorf("%s 已改变，请核对后重试", name)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != fi.Size() {
		clear(raw)
		return nil, fmt.Errorf("读取 %s 失败，请核对后重试", name)
	}
	return raw, nil
}

func writeTerminalSetupFile(dir *os.Root, name string, data []byte, trusted func(os.FileInfo) bool) error {
	f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if fi, err := f.Stat(); err != nil || !trusted(fi) {
		f.Close()
		return fmt.Errorf("新建 %s 权限异常，已停止写入", name)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
