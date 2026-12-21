package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mmpanel/internal/api"
	"mmpanel/internal/update"
)

func coreDigest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func testCore(data []byte) componentWriter {
	return func(dst io.Writer) error {
		_, err := dst.Write(data)
		return err
	}
}

func TestComponentStreamInterrupted(t *testing.T) {
	dir := t.TempDir()
	h := componentSwitch{bin: filepath.Join(dir, "xray")}
	before := api.ComponentStatus{OpenRC: true, Name: "xray", Arch: "amd64", Config: "missing", Service: "missing"}
	im := update.ComponentImage{Name: "xray", Version: "1.2.3", Arch: "amd64", SHA256: strings.Repeat("a", 64), Size: 900, AssetID: 42}
	req := api.ComponentRequest{Mode: "upgrade", Name: "xray", Before: before, Image: im}
	_, reason := h.install(req, func(w io.Writer) error {
		if _, err := io.WriteString(w, "incomplete"); err != nil {
			t.Fatal(err)
		}
		return io.ErrUnexpectedEOF
	}, nil)
	if files, err := os.ReadDir(dir); reason != "package" || err != nil || len(files) != 0 {
		t.Fatal("partial download reached validation or left temporary files")
	}
}

func TestOpenRCComponentFirstInstall(t *testing.T) {
	for _, name := range []string{"xray", "sing-box"} {
		for _, fail := range []bool{false, true} {
			dir := t.TempDir()
			before := api.ComponentStatus{OpenRC: true, Name: name, Arch: "amd64", Config: "missing", Service: "missing"}
			image := update.ComponentImage{Name: name, Version: "1.3.2", Arch: "amd64", SHA256: strings.Repeat("a", 64), Size: 900, AssetID: 42}
			req := api.ComponentRequest{Mode: "upgrade", Name: name, Before: before, Image: image}
			if name == "sing-box" {
				before.Musl = true
				req.Before = before
				if req.Valid() {
					t.Fatal("Alpine accepted generic Linux release")
				}
				req.Image.Musl = true
			}
			data := []byte("component fixture")
			h := componentSwitch{bin: filepath.Join(dir, "bin", name), unit: filepath.Join(dir, "init.d", name), config: filepath.Join(dir, "config.json")}
			if err := os.Mkdir(filepath.Dir(h.bin), 0755); err != nil {
				t.Fatal(err)
			}
			h.version = func(string) string { return image.Version }
			h.validate = func(string) bool { return true }
			h.service = func(string) bool { t.Fatal("first install must not start a service or invoke systemd"); return false }
			h.current = func() api.ComponentStatus {
				st := before
				init, err := os.ReadFile(h.unit)
				if os.IsNotExist(err) {
					return st
				}
				if err != nil || !strings.HasPrefix(string(init), "#!/sbin/openrc-run\n") ||
					!strings.Contains(string(init), `command="`+h.bin+`"`) ||
					!strings.Contains(string(init), `command_args="run -c `+h.config+`"`) ||
					!strings.Contains(string(init), `pidfile="/run/mmpanel-`+name+`.pid"`) ||
					!strings.Contains(string(init), "supervisor=supervise-daemon") {
					t.Fatal("unexpected OpenRC definition")
				}
				if info, err := os.Stat(h.unit); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0755) {
					t.Fatal("init script not executable")
				}
				st.Digest, st.Version, st.Service = coreDigest(data), image.Version, "inactive"
				if fail {
					st.Service = "unknown"
				}
				return st
			}
			status, code := h.install(req, testCore(data), nil)
			if _, err := os.Stat(h.config); !os.IsNotExist(err) {
				t.Fatal("wrote an unsolicited configuration")
			}
			if fail {
				if code != "restored" {
					t.Fatalf("unverified service not rolled back: %s", code)
				}
				for _, file := range []string{h.unit, h.bin} {
					if _, err := os.Stat(file); !os.IsNotExist(err) {
						t.Fatal("left partial installation")
					}
				}
			} else if code != "" || status.Service != "inactive" || !status.OpenRC {
				t.Fatalf("installation failed: %s", code)
			}
		}
	}
}

func TestComponentSwitchRecovery(t *testing.T) {
	old, next := []byte("old-core"), []byte("new-core")
	for _, tc := range []struct {
		fail string
		want string
	}{{"config", "config"}, {"restart", "restored"}, {"restore", "recovery"}, {"version", "package"}, {"", ""}} {
		t.Run("switch-"+tc.fail, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "program")
			if err := os.WriteFile(path, old, 0755); err != nil {
				t.Fatal(err)
			}
			read := func(file string) string { data, _ := os.ReadFile(file); return string(data) }
			before := api.ComponentStatus{Name: "xray", Arch: "amd64", Version: "1.0.0", Digest: coreDigest(old), Config: "valid", Service: "active"}
			req := api.ComponentRequest{Name: "xray", Mode: "upgrade", Before: before, Image: update.ComponentImage{Name: "xray", Version: "2.0.0", Arch: "amd64", SHA256: strings.Repeat("c", 64), Size: 1000, AssetID: 10}}
			if !req.Valid() || coreELF(bytes.NewReader(old), "amd64") {
				t.Fatal("bad fixture")
			}
			h := componentSwitch{bin: path}
			h.current = func() api.ComponentStatus {
				if read(path) == string(old) {
					return before
				}
				cur := before
				cur.Digest, cur.Version = coreDigest(next), "2.0.0"
				cur.PreviousDigest, cur.Previous = before.Digest, before.Version
				return cur
			}
			h.version = func(file string) string {
				if tc.fail == "version" || read(file) != string(next) {
					return ""
				}
				return "2.0.0"
			}
			h.validate = func(string) bool { return tc.fail != "config" }
			calls := 0
			h.service = func(action string) bool {
				if action != "restart" {
					t.Fatal("unexpected service action")
				}
				calls++
				return tc.fail != "restore" && (tc.fail != "restart" || calls > 1)
			}
			h.verified = func() bool { return true }
			_, reason := h.install(req, testCore(next), testCore(old))
			if reason != tc.want {
				t.Fatalf("failure category %q", reason)
			}
			if reason != "" {
				if read(path) != string(old) || read(path+".mmpanel-prev") != "" {
					t.Fatal("original binary not restored")
				}
			} else {
				if read(path) != string(next) || read(path+".mmpanel-prev") != string(old) || read(path+".mmpanel-prev.sha256") != before.Digest {
					t.Fatal("backup or binary mismatch")
				}
				// A modified backup cannot be executed, even with a valid plan.
				rollback := api.ComponentRequest{Name: "xray", Mode: "rollback", Before: h.current()}
				if _, msg := h.install(rollback, testCore([]byte("modified")), testCore(next)); msg != "package" || read(path) != string(next) {
					t.Fatal("tampered rollback accepted")
				}
			}
		})
	}
}
