package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mmpanel/internal/api"
	"mmpanel/internal/update"
)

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
			if !req.Valid() || matchesCoreArchitecture(old, "amd64") {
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
			_, reason := h.install(req, next, old)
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
				if _, msg := h.install(rollback, []byte("modified"), next); msg != "package" || read(path) != string(next) {
					t.Fatal("tampered rollback accepted")
				}
			}
		})
	}
}
