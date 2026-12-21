package main

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"mmpanel/internal/api"
)

func coreELF(data io.ReaderAt, arch string) bool {
	f, err := elf.NewFile(data)
	if err != nil {
		return false
	}
	defer f.Close()
	return f.Class == elf.ELFCLASS64 && f.Data == elf.ELFDATA2LSB &&
		(f.Type == elf.ET_EXEC || f.Type == elf.ET_DYN) &&
		(arch == "amd64" && f.Machine == elf.EM_X86_64 || arch == "arm64" && f.Machine == elf.EM_AARCH64)
}

// Keep the live program, the previous known program and its digest in one
// reversible batch. Never overwrite service definitions already on the host.
type componentSwitch struct {
	bin, unit, config string
	version           func(string) string
	validate          func(string) bool
	current           func() api.ComponentStatus
	service           func(string) bool
	verified          func() bool
}

type componentWriter func(io.Writer) error

// Keep unverified data private and non-executable. Only publish via the same
// reversible rename batch as the backup, digest and service definition.
func (b *fileBatch) stageCore(path string, mode os.FileMode, write componentWriter) (string, string, string) {
	f, err := os.CreateTemp(filepath.Dir(path), ".mmpanel-core-*")
	if err != nil {
		return "", "", "write"
	}
	*b = append(*b, pendingFile{path: path, staged: f.Name()})
	hash := sha256.New()
	if err := write(io.MultiWriter(f, hash)); err != nil {
		f.Close()
		return "", "", "package"
	}
	err = f.Chmod(mode)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return "", "", "write"
	}
	return f.Name(), fmt.Sprintf("%x", hash.Sum(nil)), ""
}

func (h componentSwitch) install(req api.ComponentRequest, candidate, old componentWriter) (api.ComponentStatus, string) {
	before := req.Before
	if !req.Valid() || req.Mode == "status" || candidate == nil || (old == nil) != (before.Version == "") {
		return before, "stale"
	}
	target := req.Image.Version
	var batch fileBatch
	defer func() { batch.cleanup() }()
	path, digest, failure := batch.stageCore(h.bin, 0755, candidate)
	if failure != "" {
		return before, failure
	}
	if req.Mode == "rollback" {
		target = before.Previous
		if digest != before.PreviousDigest {
			return before, "package"
		}
	}
	if h.version(path) != target {
		return before, "package"
	}
	if !h.validate(path) {
		return before, "config"
	}
	if old != nil {
		_, backupDigest, failure := batch.stageCore(h.bin+".mmpanel-prev", 0700, old)
		if failure != "" {
			return before, "write"
		}
		if backupDigest != before.Digest {
			return before, "stale"
		}
		if _, err := batch.stage(h.bin+".mmpanel-prev.sha256", []byte(before.Digest), 0600, false, false); err != nil {
			return before, "write"
		}
	}
	addUnit := before.Service == "missing"
	if addUnit {
		if _, err := os.Lstat(h.unit); !os.IsNotExist(err) {
			return before, "stale"
		}
		text, mode := h.definition(req.Name, before.OpenRC)
		if _, err := batch.stage(h.unit, []byte(text), mode, false, false); err != nil {
			return before, "write"
		}
	}
	if h.current() != before {
		return before, "stale"
	}
	active := before.Service == "active"
	restore := func(restart bool) (api.ComponentStatus, string) {
		ok := batch.rollback()
		if addUnit && !before.OpenRC && !h.service("daemon-reload") {
			ok = false
		}
		if restart && (!h.service("restart") || !h.verified()) {
			ok = false
		}
		if ok && h.current() == before {
			return before, "restored"
		}
		return before, "recovery"
	}
	if err := batch.commit(); err != nil {
		return restore(false)
	}
	if addUnit && !before.OpenRC && !h.service("daemon-reload") {
		return restore(false)
	}
	if active && (!h.service("restart") || !h.verified()) {
		return restore(true)
	}
	after := h.current()
	if after.OpenRC != before.OpenRC || after.Musl != before.Musl || after.Version != target || after.Digest != digest || after.PreviousDigest != before.Digest ||
		after.Reason != "" || after.Config == "invalid" || active && after.Service != "active" || addUnit && after.Service != "inactive" {
		return restore(active)
	}
	return after, ""
}

// Both paths are validated against the fixed local layout before installation.
// First install never starts a service or writes the node configuration.
func (h componentSwitch) definition(name string, openRC bool) (string, os.FileMode) {
	if openRC {
		return fmt.Sprintf(`#!/sbin/openrc-run
# Managed by MMPanel
supervisor=supervise-daemon
command="%s"
command_args="run -c %s"
pidfile="/run/mmpanel-%s.pid"
respawn_delay=3
respawn_max=5
respawn_period=60
depend() {
  use net
  after firewall
}
`, h.bin, h.config, name), 0755
	}
	return strings.Join([]string{"[Unit]", "Description=MMPanel " + name, "After=network-online.target", "", "[Service]", "ExecStart=" + h.bin + " run -c " + h.config, "Restart=on-failure", "RestartSec=3", "LimitNOFILE=65535", "", "[Install]", "WantedBy=multi-user.target", ""}, "\n"), 0644
}
