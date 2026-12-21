package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"mmpanel/internal/api"
	"mmpanel/internal/xray"
)

const managedCertDir = "/usr/local/etc/xray/certs"

// Create in the destination directory so the checked file can be renamed
// atomically. Each file has a unique private name, even on concurrent startup.
func stagedFile(path string, data []byte, mode os.FileMode) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".mmpanel-*"+filepath.Ext(path))
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

type pendingFile struct {
	path, staged, previous string
	committed, backup      bool
}

type fileBatch []pendingFile

func (b *fileBatch) stage(path string, data []byte, mode os.FileMode, backup, forXray bool) (string, error) {
	path = filepath.Clean(path)
	for _, p := range *b {
		if p.path == path {
			return "", errors.New("重复的部署文件")
		}
	}
	temp, err := stagedFile(path, data, mode)
	if err != nil {
		return "", err
	}
	if forXray {
		chownToService(temp)
	}
	*b = append(*b, pendingFile{path: path, staged: temp, backup: backup})
	return temp, nil
}

func (b fileBatch) cleanup() {
	for _, f := range b {
		if !f.committed {
			_ = os.Remove(f.staged)
		}
		if f.previous != "" {
			_ = os.Remove(f.previous)
		}
	}
}

func (b fileBatch) commit() error {
	for i := range b {
		f := &b[i]
		info, err := os.Lstat(f.path)
		if err == nil {
			// Keep the original inode, including its owner and permissions, until
			// both services have accepted their new configuration.
			old := f.staged + ".old"
			if !info.Mode().IsRegular() || os.Link(f.path, old) != nil {
				return errors.New("无法备份原文件")
			}
			f.previous = old
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err = os.Rename(f.staged, f.path); err != nil {
			return err
		}
		f.committed = true
	}
	return nil
}

func (b fileBatch) rollback() bool {
	ok := true
	for i := len(b) - 1; i >= 0; i-- {
		f := &b[i]
		if !f.committed {
			continue
		}
		if f.previous != "" {
			if os.Rename(f.previous, f.path) != nil {
				ok = false
			}
			f.previous = "" // Keep the recovery file if the rename failed.
		} else if os.Remove(f.path) != nil {
			ok = false
		}
	}
	return ok
}

func (b fileBatch) keepBackups() {
	for _, f := range b {
		if f.backup && f.previous != "" {
			// A restricted copy avoids inheriting old, overbroad permissions.
			data, err := os.ReadFile(f.previous)
			if err != nil {
				continue
			}
			dest := f.path + ".bak"
			if tmp, err := stagedFile(dest, data, 0600); err == nil && os.Rename(tmp, dest) != nil {
				_ = os.Remove(tmp)
			}
		}
	}
}

type coreConfig struct {
	name, path, service string
	raw                 json.RawMessage
}

type runCommand func(name string, args ...string) error

func runCoreCommand(name string, args ...string) error {
	timeout := 12 * time.Second
	if name == rcService && len(args) == 2 && (args[0] == "-e" || args[1] == "status") {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// Config diagnostics can contain private credentials. Only return a category.
	cmd := exec.CommandContext(ctx, name, args...)
	if name == rcService {
		// Do not pass Agent secrets to init scripts or their children.
		cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	}
	return cmd.Run()
}

// Point only certificate fields in a validation copy at the temporary assets.
// The deployed JSON must always contain the real, stable paths.
func certCheckPaths(v any, staged map[string]string) {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			switch k {
			case "certificateFile", "keyFile", "certificate_path", "key_path":
				if s, ok := child.(string); ok && staged[s] != "" {
					val[k] = staged[s]
				}
			default:
				certCheckPaths(child, staged)
			}
		}
	case []any:
		for _, child := range val {
			certCheckPaths(child, staged)
		}
	}
}

func (c coreConfig) validate(batch *fileBatch, certs map[string]string, run runCommand) ([]string, error) {
	var cfg map[string]any
	decoder := json.NewDecoder(bytes.NewReader(c.raw))
	decoder.UseNumber()
	if !json.Valid(c.raw) || decoder.Decode(&cfg) != nil || cfg == nil {
		return nil, errors.New(c.name + " 配置 JSON 解析失败")
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	path, err := batch.stage(c.path, data, 0600, true, c.name == "xray")
	if err != nil {
		return nil, errors.New("配置文件写入失败")
	}
	if len(certs) > 0 {
		certCheckPaths(cfg, certs)
		check, _ := json.Marshal(cfg)
		path, err = stagedFile(c.path, check, 0600)
		if err != nil {
			return nil, errors.New("配置文件写入失败")
		}
		defer os.Remove(path)
	}
	args := []string{"check", "-c", path}
	if c.name == "xray" {
		args = []string{"run", "-test", "-c", path}
	}
	if err = run(c.name, args...); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("未安装 " + c.name)
		}
		if missingLocalTLS(c.name, cfg, os.Stat) {
			return nil, errors.New(c.name + api.MissingLocalTLS)
		}
		return nil, errors.New(c.name + " 配置校验失败")
	}
	var tags []string
	if c.name == "sing-box" {
		ins, _ := cfg["inbounds"].([]any)
		for _, entry := range ins {
			in, _ := entry.(map[string]any)
			if tag, _ := in["tag"].(string); strings.HasPrefix(tag, "in-") {
				tags = append(tags, strings.TrimPrefix(tag, "in-"))
			}
		}
	}
	return tags, nil
}

// Only consult fixed default locations on an actual preflight failure.
// Never stat arbitrary paths from a request, read key material or infer
// absence from permission errors.
func missingLocalTLS(core string, cfg map[string]any, stat func(string) (os.FileInfo, error)) bool {
	if len(api.LocalTLSListeners(core, cfg)) == 0 {
		return false
	}
	for _, path := range []string{xray.DefaultCertPath, xray.DefaultKeyPath} {
		if _, err := stat(path); errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func (s agentServices) deployCores(configs []coreConfig, files []agentFile, certDir string) error {
	active := make([]bool, len(configs))
	if s.openRC {
		// OpenRC services must be provisioned locally. Check every service
		// before touching files and save its state for a possible rollback.
		for i, c := range configs {
			switch s.openRCStatus(c.service) {
			case "active":
				active[i] = true
			case "inactive", "failed":
			case "missing":
				return errors.New("未安装 " + c.name)
			default:
				return errors.New(c.name + " 重启失败")
			}
		}
	}
	var batch fileBatch
	defer func() { batch.cleanup() }()
	certs, err := writeFiles(&batch, files, certDir)
	if err != nil {
		return errors.New("写入证书文件失败")
	}
	var sbTags []string
	for _, cfg := range configs {
		tags, err := cfg.validate(&batch, certs, s.run)
		if err != nil {
			return err
		}
		if cfg.name == "sing-box" {
			sbTags = tags
		}
	}
	if err := batch.commit(); err != nil {
		if !batch.rollback() {
			return errors.New("恢复原配置失败")
		}
		return errors.New("配置文件写入失败")
	}
	for i, c := range configs {
		if !s.openRC {
			active[i] = s.isActive(c.service)
		}
		if s.change(c.service, "restart") && s.isActive(c.service) {
			continue
		}
		restored := batch.rollback()
		for j := 0; j <= i; j++ {
			op := "stop"
			if active[j] {
				op = "restart"
			}
			svc := configs[j].service
			if !s.change(svc, op) {
				restored = false
			} else if s.openRC {
				state := s.openRCStatus(svc)
				if (active[j] && state != "active") || (!active[j] && state != "inactive") {
					restored = false
				}
			}
		}
		if !restored {
			return errors.New("恢复原配置失败")
		}
		return errors.New(c.name + " 重启失败")
	}
	batch.keepBackups()
	for _, cfg := range configs {
		if cfg.name == "sing-box" {
			sbInboundsMu.Lock()
			sbInbounds = sbTags
			sbInboundsMu.Unlock()
		}
	}
	return nil
}
