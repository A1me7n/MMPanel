package api

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type managedStatus struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Problem   string `json:"problem"`
}

type connectorProcess struct {
	id      string
	running bool
	problem string
}

// Only the controller owns this child. The controller's own service manager
// restarts the supervisor, and no service files or sudo rules are needed.
type managedConnector struct {
	mu      sync.Mutex
	stop    context.CancelFunc
	done    chan struct{}
	process atomic.Pointer[connectorProcess]
}

func connectorSupport() string {
	if _, ok := connectorAssets[runtime.GOARCH]; runtime.GOOS != "linux" || !ok {
		return "自动安装适用于 Linux AMD64 和 ARM64 主控"
	}
	if os.Geteuid() == 0 {
		return "请让主控使用独立的非 root 账号后再自动安装连接器"
	}
	for _, path := range []string{"/etc/systemd/system/mmpanel-cloudflared.service", "/opt/mmpanel-cloudflared"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return "检测到独立安装的 MMPanel 连接器或无法核实其状态，请继续使用原服务"
		}
	}
	return ""
}

func connectorDir(dbPath string) string { return filepath.Join(filepath.Dir(dbPath), ".cloudflared") }

// The token is committed last, and is the sole opt-in marker for automatic
// startup. A database restored from another controller cannot select it by path.
func storedConnectorToken(dir, id string) (string, error) {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !info.IsDir() || !connectorPrivate(info, 0700) {
		return "", errConnectorFiles
	}
	path := filepath.Join(dir, "token")
	info, err = os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !info.Mode().IsRegular() || !connectorPrivate(info, 0600) || info.Size() > 8192 {
		return "", errConnectorFiles
	}
	b, err := os.ReadFile(path)
	if err != nil || !validConnectorToken(string(b), "", id) {
		return "", errors.New("已保存的连接令牌无效或属于其他 Tunnel，请核对主控数据目录")
	}
	return string(b), nil
}

func (m *managedConnector) Status(dbPath, id string) managedStatus {
	if why := connectorSupport(); why != "" {
		return managedStatus{Problem: why}
	}
	s := managedStatus{Supported: true}
	if id == "" {
		return s
	}
	token, err := storedConnectorToken(connectorDir(dbPath), id)
	if err != nil {
		return managedStatus{Problem: err.Error()}
	}
	s.Installed = token != ""
	if p := m.process.Load(); p != nil && p.id == id {
		s.Running, s.Problem = p.running, p.problem
	}
	return s
}

func (m *managedConnector) Install(ctx context.Context, dbPath, id, token string) error {
	if why := connectorSupport(); why != "" {
		return errors.New(why)
	}
	if !validConnectorToken(token, "", id) {
		return errors.New("请重新获取当前 Tunnel 的连接令牌")
	}
	if !m.mu.TryLock() {
		return errors.New("正在启动或安装连接器，请稍后查看连接状态")
	}
	defer m.mu.Unlock()
	dir := connectorDir(dbPath)
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return errConnectorFiles
	}
	prev, err := storedConnectorToken(dir, id)
	if err != nil {
		return err
	}
	asset := connectorAssets[runtime.GOARCH]
	path := filepath.Join(dir, "cloudflared")
	if !asset.installed(path) {
		if err := asset.download(ctx, path, nil); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if prev != token {
		if err := saveConnectorData(dir, "token", token); err != nil {
			return err
		}
	}
	if err := m.start(dir, id); err != nil {
		// An unexecutable data directory must not leave an opt-in marker
		// that would preclude using the manual service as a fallback.
		if prev == "" {
			if removeErr := os.Remove(filepath.Join(dir, "token")); removeErr != nil {
				return errConnectorFiles
			}
		} else if prev != token {
			if restoreErr := saveConnectorData(dir, "token", prev); restoreErr != nil {
				return errConnectorFiles
			}
			_ = m.start(dir, id)
		}
		return err
	}
	return nil
}

func saveConnectorData(dir, file, value string) error {
	return writeConnectorFile(filepath.Join(dir, file), 0600, func(f *os.File) error {
		if _, err := f.WriteString(value); err != nil {
			return errConnectorFiles
		}
		return nil
	})
}

// Resume never obtains a new credential and never downloads software.
func (m *managedConnector) Resume(dbPath, id string) {
	if !validTunnelID(id) || connectorSupport() != "" {
		return
	}
	go func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		dir := connectorDir(dbPath)
		if token, err := storedConnectorToken(dir, id); err == nil && token != "" && m.stop == nil {
			_ = m.start(dir, id)
		}
	}()
}

// Called with mu held. A credential rotation must reap the old child before
// starting a replacement. Its lifetime is independent of the HTTP request.
func (m *managedConnector) start(dir, id string) error {
	if m.stop != nil {
		m.stop()
		<-m.done
	}
	ctx, stop := context.WithCancel(context.Background())
	m.stop, m.done = stop, make(chan struct{})
	started := make(chan error, 1)
	go m.supervise(ctx, id, started, func(ctx context.Context) (*exec.Cmd, error) {
		return launchConnector(ctx, dir, id)
	})
	return <-started
}

func connectorCommand(ctx context.Context, dir string) (*exec.Cmd, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, errConnectorFiles
	}
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "cloudflared"),
		"tunnel", "--no-autoupdate", "--config", "config.yml", "--metrics", "127.0.0.1:0", "run", "--token-file", "token")
	cmd.Dir = dir
	// Never inherit the controller's credentials, proxies, or output streams.
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	return cmd, nil
}

func launchConnector(ctx context.Context, dir, id string) (*exec.Cmd, error) {
	if why := connectorSupport(); why != "" {
		return nil, errors.New(why)
	}
	if token, err := storedConnectorToken(dir, id); err != nil || token == "" {
		return nil, errors.New("无法读取当前 Tunnel 的连接令牌")
	}
	cmd, err := connectorCommand(ctx, dir)
	if err != nil {
		return nil, err
	}
	if !connectorAssets[runtime.GOARCH].installed(cmd.Path) {
		return nil, errors.New("连接器程序校验失败，请重新安装")
	}
	// Never consume a locally edited ingress file, even after a restart.
	if err := saveConnectorData(dir, "config.yml", "{}\n"); err != nil {
		return nil, err
	}
	if err := startConnectorProcess(cmd); err != nil {
		return nil, errors.New("无法启动连接器，请检查主控数据目录是否允许执行程序")
	}
	return cmd, nil
}

func (m *managedConnector) supervise(ctx context.Context, id string, started chan<- error, launch func(context.Context) (*exec.Cmd, error)) {
	defer close(m.done)
	delay := 2 * time.Second
	for ctx.Err() == nil {
		// Linux ties Pdeathsig to the *thread* that called fork.
		runtime.LockOSThread()
		cmd, err := launch(ctx)
		if err != nil {
			runtime.UnlockOSThread()
			m.process.Store(&connectorProcess{id: id, problem: err.Error()})
			if started != nil {
				started <- err
			}
			return
		}
		t := time.Now()
		m.process.Store(&connectorProcess{id: id, running: true})
		if started != nil {
			started <- nil
			started = nil
		}
		_ = cmd.Wait()
		runtime.UnlockOSThread()
		m.process.Store(&connectorProcess{id: id, problem: "连接器已退出，正在自动重试。请检查出站网络和连接令牌"})
		if time.Since(t) > time.Minute {
			delay = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(2*delay, time.Minute)
		}
	}
}
