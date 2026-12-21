package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Run both validators and simulated service operations without any real
// daemon binaries, service manager access, or filesystem writes outside temp.
func TestDeployCores(t *testing.T) {
	for _, tc := range []struct {
		name     string
		want     string
		restarts []string
	}{
		{"bad-xray", "xray 配置校验失败", nil},
		{"bad-sb", "sing-box 配置校验失败", nil},
		{"missing-sb", "未安装 sing-box", nil},
		{"invalid-json", "sing-box 配置 JSON 解析失败", nil},
		{"sb-restart-fails", "sing-box 重启失败", []string{"x", "s", "x", "s"}},
		{"sb-inactive", "sing-box 重启失败", []string{"x", "s", "x", "s"}},
		{"success", "", []string{"x", "s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			x := filepath.Join(dir, "x.json")
			sb := filepath.Join(dir, "s.json")
			key := filepath.Join(dir, "site.key")
			crt := filepath.Join(dir, "site.crt")
			read := func(path string) string {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			for _, p := range []string{x, sb, key} {
				if err := os.WriteFile(p, []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			snapshot := func() {
				t.Helper()
				if read(x) != "old" || read(sb) != "old" || read(key) != "old" {
					t.Fatal("live files changed after failed or incomplete preflight")
				}
				if _, err := os.Stat(crt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("new certificate appeared before commit or after rollback")
				}
			}
			raw, _ := json.Marshal(map[string]any{"tls": map[string]string{"keyFile": key, "certificateFile": crt}})
			sbc, _ := json.Marshal(map[string]any{"key_path": key, "certificate_path": crt, "inbounds": []map[string]string{{"tag": "in-first"}}})
			if tc.name == "invalid-json" {
				sbc = []byte("{")
			}
			files := []agentFile{{key, "new-key", "644"}, {crt, "new-crt", "644"}}
			configs := []coreConfig{{"xray", x, "x", raw}, {"sing-box", sb, "s", sbc}}
			var checked int
			var restarts []string
			saved := sbInbounds
			defer func() { sbInbounds = saved }()
			sbInbounds = []string{"original"}
			run := func(name string, args ...string) error {
				if name == "systemctl" {
					if checked != 2 {
						t.Fatal("service operation preceded successful preflight")
					}
					switch args[0] {
					case "restart":
						restarts = append(restarts, args[1])
						if len(restarts) <= 2 {
							if read(key) != "new-key" || read(crt) != "new-crt" || read(x) == "old" || read(sb) == "old" {
								t.Fatal("partial commit")
							}
						} else {
							snapshot()
						}
						if tc.name == "sb-restart-fails" && len(restarts) == 2 {
							return errors.New("raw sensitive restart output")
						}
					case "is-active":
						if tc.name == "sb-inactive" && len(restarts) == 2 {
							return errors.New("inactive")
						}
					default:
						t.Fatalf("unexpected operation %v", args)
					}
					return nil
				}
				snapshot()
				checked++
				tmp := args[len(args)-1]
				if filepath.Ext(tmp) != ".json" || tmp == x || tmp == sb || filepath.Dir(tmp) != dir {
					t.Fatal("not a temporary JSON config")
				}
				var obj map[string]any
				if err := json.Unmarshal([]byte(read(tmp)), &obj); err != nil {
					t.Fatal(err)
				}
				keyField, certField := "key_path", "certificate_path"
				if name == "xray" {
					if !slices.Equal(args[:len(args)-1], []string{"run", "-test", "-c"}) {
						t.Fatal("unexpected xray invocation")
					}
					obj = obj["tls"].(map[string]any)
					keyField, certField = "keyFile", "certificateFile"
				} else if name != "sing-box" || !slices.Equal(args[:len(args)-1], []string{"check", "-c"}) {
					t.Fatalf("unexpected validation %q", name)
				}
				if read(obj[keyField].(string)) != "new-key" || read(obj[certField].(string)) != "new-crt" {
					t.Fatal("checker read the old credential")
				}
				if tc.name == "bad-xray" && name == "xray" || tc.name == "bad-sb" && name == "sing-box" {
					return errors.New("raw sensitive output")
				}
				if tc.name == "missing-sb" && name == "sing-box" {
					return exec.ErrNotFound
				}
				return nil
			}
			err := (agentServices{run: run}).deployCores(configs, files, dir)
			if !slices.Equal(restarts, tc.restarts) {
				t.Errorf("restarts=%v want %v", restarts, tc.restarts)
			}
			if tc.want != "" {
				if err == nil || err.Error() != tc.want {
					t.Fatalf("error %v, want %q", err, tc.want)
				}
				snapshot()
				if !slices.Equal(sbInbounds, []string{"original"}) {
					t.Fatal("failed deployment changed traffic labels")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(sbInbounds, []string{"first"}) {
					t.Fatal("successful deployment did not set traffic labels")
				}
				for _, p := range []string{x, sb} {
					if read(p+".bak") != "old" || strings.Contains(read(p), ".mmpanel-") {
						t.Fatal("missing backup or temporary path in deployed config")
					}
				}
				if runtime.GOOS != "windows" {
					st, err := os.Stat(key)
					if err != nil || st.Mode().Perm() != 0600 {
						t.Fatal("private key permissions too broad")
					}
				}
			}
			names, err := filepath.Glob(filepath.Join(dir, ".mmpanel-*"))
			if err != nil || len(names) > 0 {
				t.Fatalf("left staged files: %v", names)
			}
		})
	}
}

func TestAgentFilesRollback(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "site.crt")
	cfg := filepath.Join(dir, "cfg.json")
	if err := os.Mkdir(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	failStatus := func(name string, _ ...string) error {
		if name == "systemctl" {
			t.Fatal("called services on commit failure")
		}
		return nil
	}
	files := []agentFile{{cert, "new", "644"}}
	configs := []coreConfig{{"xray", cfg, "test", []byte("{}")}}
	if err := (agentServices{run: failStatus}).deployCores(configs, files, dir); err == nil || err.Error() != "配置文件写入失败" {
		t.Fatalf("unexpected commit result %v", err)
	}
	if _, err := os.Stat(cert); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("did not undo partial commit")
	}
	for _, path := range []string{filepath.Join(dir, "config.json"), filepath.Join(dir, "other", "site.crt"), filepath.Join(dir, "..", "site.key")} {
		var batch fileBatch
		if _, err := writeFiles(&batch, []agentFile{{path, "data", "644"}}, dir); err == nil {
			batch.cleanup()
			t.Fatal("accepted a file outside the certificate allowlist")
		}
	}
}
