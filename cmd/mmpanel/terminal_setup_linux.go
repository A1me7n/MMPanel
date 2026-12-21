package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"syscall"
)

func runTerminalSetup(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("请由 VPS 管理员在本机以 root 身份执行 terminal-setup")
	}
	name, err := terminalSetupUser(args, user.Lookup)
	if err != nil {
		return err
	}
	if !localTerminalDirTrusted("/etc", false) {
		return errors.New("请先检查 /etc 目录的所有者和权限")
	}
	etc, err := os.OpenRoot("/etc")
	if err != nil {
		return err
	}
	defer etc.Close()
	line, err := setupAgentTerminal(etc, name, terminalSetupTrusted)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "请核对账户 %s 的权限，建议使用无 sudo 权限的独立账户。授权后，面板管理员可使用该账户打开终端。\n", name)
	fmt.Fprintf(os.Stderr, "请手动将下面的完整一行加入 %s 的 ~/.ssh/authorized_keys，保留开头的限制，已有该行时无需重复添加。\n", name)
	if _, err := fmt.Fprintln(os.Stdout, line); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "完成授权后，重启 Agent 并刷新面板。请将私钥保留在本机。")
	fmt.Fprintln(os.Stderr, "撤销授权时移除该公钥行。要停用 Agent 终端，在 /etc/mmpanel-agent.env 中设置 MMPANEL_AGENT_TERMINAL_USER=0 并重启 Agent。")
	return nil
}

func terminalSetupTrusted(fi os.FileInfo) bool {
	if !localTerminalTrusted(fi) {
		return false
	}
	return fi.Mode() == os.ModeDir|0700 || fi.Mode() == 0600 && fi.Sys().(*syscall.Stat_t).Nlink == 1
}
