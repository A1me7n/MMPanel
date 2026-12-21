package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"os"
	"strings"

	"mmpanel/internal/api"
)

func coreDigest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func matchesCoreArchitecture(data []byte, arch string) bool {
	f, err := elf.NewFile(bytes.NewReader(data))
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

func (h componentSwitch) install(req api.ComponentRequest, candidate, old []byte) (api.ComponentStatus, string) {
	before := req.Before
	if !req.Valid() || req.Mode == "status" || len(old) == 0 && before.Version != "" || len(old) > 0 && coreDigest(old) != before.Digest {
		return before, "stale"
	}
	target := req.Image.Version
	if req.Mode == "rollback" {
		target = before.Previous
		if coreDigest(candidate) != before.PreviousDigest {
			return before, "package"
		}
	}
	var batch fileBatch
	defer func() { batch.cleanup() }()
	path, err := batch.stage(h.bin, candidate, 0755, false, false)
	if err != nil {
		return before, "write"
	}
	if h.version(path) != target {
		return before, "package"
	}
	if !h.validate(path) {
		return before, "config"
	}
	if len(old) > 0 {
		if _, err = batch.stage(h.bin+".mmpanel-prev", old, 0700, false, false); err != nil {
			return before, "write"
		}
		if _, err = batch.stage(h.bin+".mmpanel-prev.sha256", []byte(before.Digest), 0600, false, false); err != nil {
			return before, "write"
		}
	}
	addUnit := before.Service == "missing"
	if addUnit {
		if _, err = os.Lstat(h.unit); !os.IsNotExist(err) {
			return before, "stale"
		}
		text := strings.Join([]string{"[Unit]", "Description=MMPanel " + req.Name, "After=network-online.target", "", "[Service]", "ExecStart=" + h.bin + " run -c " + h.config, "Restart=on-failure", "RestartSec=3", "LimitNOFILE=65535", "", "[Install]", "WantedBy=multi-user.target", ""}, "\n")
		if _, err = batch.stage(h.unit, []byte(text), 0644, false, false); err != nil {
			return before, "write"
		}
	}
	if h.current() != before {
		return before, "stale"
	}
	active := before.Service == "active"
	restore := func(restart bool) (api.ComponentStatus, string) {
		ok := batch.rollback()
		if addUnit && !h.service("daemon-reload") {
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
	if err = batch.commit(); err != nil {
		return restore(false)
	}
	if addUnit && !h.service("daemon-reload") {
		return restore(false)
	}
	if active && (!h.service("restart") || !h.verified()) {
		return restore(true)
	}
	after := h.current()
	if after.Version != target || after.Digest != coreDigest(candidate) || after.PreviousDigest != before.Digest ||
		after.Reason != "" || after.Config == "invalid" || active && after.Service != "active" || addUnit && after.Service != "inactive" {
		return restore(active)
	}
	return after, ""
}
