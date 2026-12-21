package update

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	agentDir    = "/usr/local/bin/.mmpanel-agent-updates"
	agentMarker = "MMPANEL_AGENT_BOOT_DIGEST"
)

func trustedAgentPath(path string, dir bool) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Perm()&0022 != 0 || fi.IsDir() != dir || !dir && !fi.Mode().IsRegular() {
		return false
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// The original service entrypoint is immutable. Only that executable or an
// image it selected from its private directory may stage a new Agent.
func standardAgent() bool {
	if os.Geteuid() != 0 || os.Getenv("INVOCATION_ID") == "" || os.Getenv("MMP_AGENT_TOKEN") == "" ||
		(runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return false
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil || !strings.Contains(string(group), "/mmpanel-agent.service\n") {
		return false
	}
	for _, p := range []string{"/usr", "/usr/local", "/usr/local/bin"} {
		if !trustedAgentPath(p, true) {
			return false
		}
	}
	if !trustedAgentPath(agentBase, false) {
		return false
	}
	if _, err := os.Lstat(agentDir); !os.IsNotExist(err) && !trustedAgentPath(agentDir, true) {
		return false
	}
	exe, err := os.Executable()
	if err != nil || !trustedAgentPath(exe, false) {
		return false
	}
	if exe == agentBase {
		return true
	}
	st, err := Read(agentDir)
	return err == nil && (st.Pending != nil && st.Pending.path(agentDir) == exe || st.Active != nil && st.Active.path(agentDir) == exe)
}

func StartAgent(version string) (func() error, error) {
	if !standardAgent() {
		if os.Getenv(agentMarker) != "" {
			return nil, errState
		}
		return nil, nil
	}
	confirm, err := startImage(agentDir, version, agentMarker)
	if err != nil || confirm == nil {
		return nil, err
	}
	return func() error {
		if err := confirm(); err != nil {
			return err
		}
		pruneAgentImages(agentDir)
		return nil
	}, nil
}

// Disabling future installations must not discard a previously confirmed image.
func CanUpdateAgent() bool {
	if os.Getenv("MMPANEL_AGENT_UPDATE") == "0" || !standardAgent() {
		return false
	}
	const systemctl = "/usr/bin/systemctl"
	if !trustedAgentPath(agentUnit, false) || !trustedAgentPath("/etc/mmpanel-agent.env", false) || !trustedAgentPath(systemctl, false) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctl, "show", "mmpanel-agent.service", "--no-pager", "--all",
		"--property=Restart,MainPID,NeedDaemonReload,ActiveState,SubState,Type,RestartPreventExitStatus,FragmentPath,ExecStart")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin", "SYSTEMD_COLORS=0"}
	cmd.WaitDelay = 250 * time.Millisecond
	out, err := cmd.Output()
	return err == nil && agentServiceReady(string(out), os.Getpid())
}

func StageAgent(ctx context.Context, base string, want Image) error {
	if !CanUpdateAgent() {
		return errors.New("Agent 未启用在线升级")
	}
	src := Source{}
	return src.stageImage(ctx, agentDir, base, want, func() (string, error) {
		if !CanUpdateAgent() {
			return "", errors.New("Agent 服务启动配置发生变化")
		}
		// Read the running inode even if another administrator reinstalled
		// the base image while GitHub was responding.
		return backupAgent("/proc/self/exe", agentDir)
	})
}
