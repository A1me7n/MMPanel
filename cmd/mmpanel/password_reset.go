package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/term"
	"mmpanel/internal/store"
)

func readHiddenPassword() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("需要交互式终端，请直接在主控机执行；SSH 可使用 -t")
	}
	pw, err := term.ReadPassword(fd)
	if err != nil {
		clear(pw)
		return nil, errors.New("密码输入已取消或终端不可用")
	}
	return pw, nil
}

func runPasswordReset(args []string, out io.Writer, read func() ([]byte, error)) error {
	defaultDir := "./data"
	if runtime.GOOS == "linux" {
		defaultDir = "/opt/mmpanel/data"
	}
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	// Flag errors can otherwise echo a password mistakenly given as an argument.
	fs.SetOutput(io.Discard)
	data := fs.String("data", defaultDir, "主控数据目录")
	admin := fs.String("admin", "", "管理员用户名")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(out, "用法：mmpanel --reset-password [--data 数据目录] [--admin 用户名]\n默认目录为 %s。单个管理员会自动识别。请按提示输入新密码，不能将密码放在命令中。\n", defaultDir)
		return nil
	}
	if err != nil || fs.NArg() != 0 || strings.TrimSpace(*data) == "" || (*admin != "" && strings.TrimSpace(*admin) == "") {
		return errors.New("用法为 mmpanel --reset-password [--data 数据目录] [--admin 用户名]，请勿将密码放在命令中")
	}
	path, err := filepath.Abs(filepath.Join(*data, "mmpanel.db"))
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "主控数据库 %q\n", path)
	err = store.ResetLocalPassword(path, *admin, func(name string) ([]byte, error) {
		fmt.Fprintf(out, "管理员 %q。重置将注销该账号的所有登录会话，保留两步验证。\n", name)
		fmt.Fprint(out, "输入新密码（隐藏输入，至少 6 个字符，最多 72 字节）：")
		first, err := read()
		fmt.Fprintln(out)
		if err != nil {
			return nil, err
		}
		if len(first) == 0 {
			return nil, errors.New("已取消输入")
		}
		fmt.Fprint(out, "再次输入新密码：")
		second, err := read()
		fmt.Fprintln(out)
		defer clear(second)
		if err != nil {
			clear(first)
			return nil, err
		}
		if !bytes.Equal(first, second) {
			clear(first)
			return nil, errors.New("两次输入不一致")
		}
		return first, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "密码重置成功，旧会话已注销。请使用新密码登录，已启用两步验证的账号仍需验证码。")
	return nil
}
