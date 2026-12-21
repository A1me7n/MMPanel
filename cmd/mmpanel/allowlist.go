package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"mmpanel/internal/store"
)

func runDisableAllowlist(args []string) error {
	defaultDir := "./data"
	if runtime.GOOS == "linux" {
		defaultDir = "/opt/mmpanel/data"
	}
	fs := flag.NewFlagSet("--disable-allowlist", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("data", defaultDir, "主控数据目录")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(os.Stderr, "用法：mmpanel --disable-allowlist [--data 数据目录]\n关闭并清空管理 IP 白名单。默认目录为 %s，密码和两步验证保持不变。\n", defaultDir)
		return nil
	}
	if err != nil || fs.NArg() != 0 || strings.TrimSpace(*dir) == "" {
		return errors.New("用法为 mmpanel --disable-allowlist [--data 数据目录]")
	}
	path, err := filepath.Abs(filepath.Join(*dir, "mmpanel.db"))
	if err != nil {
		return err
	}
	changed, err := store.DisableLocalAllowlist(path)
	if err != nil {
		return err
	}
	if changed {
		fmt.Fprintf(os.Stderr, "已关闭并清空 %q 的管理 IP 白名单，无需重启。请重新登录面板并核对访问限制。\n", path)
	} else {
		fmt.Fprintf(os.Stderr, "主控数据库 %q 未启用管理 IP 白名单，无需修改。\n", path)
	}
	return nil
}
