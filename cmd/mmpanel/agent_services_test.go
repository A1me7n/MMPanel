package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/api"
)

func TestOpenRCDetectionAndDefaults(t *testing.T) {
	root := fstest.MapFS{
		"sbin/rc-service": {Mode: 0755},
	}
	if usesOpenRC(root) {
		t.Fatal("a command alone is not a running service manager")
	}
	root["run/openrc/softlevel"] = &fstest.MapFile{}
	if !usesOpenRC(root) {
		t.Fatal("OpenRC not detected")
	}
	root["run/systemd/system"] = &fstest.MapFile{Mode: os.ModeDir}
	if usesOpenRC(root) {
		t.Fatal("overrode a running systemd")
	}
	for _, name := range []string{"xray", "sing-box"} {
		path := "etc/" + name + "/config.json"
		local := "usr/local/" + path
		if defaultCoreConfig(root, name, true) != "/"+path || defaultCoreConfig(root, name, false) != "/"+local {
			t.Fatal("unexpected distribution default")
		}
		root[local] = &fstest.MapFile{}
		if defaultCoreConfig(root, name, true) != "/"+local {
			t.Fatal("ignored existing local installation")
		}
		root[path] = &fstest.MapFile{}
		if defaultCoreConfig(root, name, true) != "/"+path {
			t.Fatal("ignored distribution configuration")
		}
	}
}

type rcExit int

func (e rcExit) Error() string { return "private error" }
func (e rcExit) ExitCode() int { return int(e) }

func TestOpenRCStatus(t *testing.T) {
	for _, tc := range []struct {
		exists, status error
		want           string
	}{
		{nil, nil, "active"}, {nil, rcExit(3), "inactive"}, {nil, rcExit(16), "inactive"},
		{nil, rcExit(4), "deactivating"}, {nil, rcExit(8), "activating"}, {nil, rcExit(32), "failed"},
		{rcExit(1), nil, "missing"}, {nil, rcExit(1), "unknown"}, {nil, errors.New("timeout"), "unknown"},
	} {
		s := agentServices{openRC: true, run: func(path string, args ...string) error {
			if path != rcService {
				t.Fatal("unexpected executable", path)
			}
			switch strings.Join(args, " ") {
			case "-e custom-xray.1":
				return tc.exists
			case "custom-xray.1 status":
				return tc.status
			}
			t.Fatalf("unexpected arguments %v", args)
			return nil
		}}
		if got := s.openRCStatus("custom-xray.1.service"); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
		for _, invalid := range []string{"-e", "../xray", "xray restart", ""} {
			if s.openRCStatus(invalid) != "unknown" || s.change(invalid, "restart") {
				t.Fatal("accepted unsafe service name")
			}
		}
	}
}

func TestOpenRCDeployment(t *testing.T) {
	for _, mode := range []string{"missing", "unknown", "restart-failed", "not-running", "rollback-failed", "success"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			x, sb := filepath.Join(dir, "x.json"), filepath.Join(dir, "sb.json")
			for _, name := range []string{x, sb} {
				if err := os.WriteFile(name, []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			read := func(name string) string {
				t.Helper()
				b, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			before := sbInbounds
			defer func() { sbInbounds = before }()
			var changes []string
			var sbRunning bool
			s := agentServices{openRC: true, run: func(path string, args ...string) error {
				if path == "sing-box" || path == "xray" {
					if mode == "missing" || mode == "unknown" || read(x) != "old" || read(sb) != "old" {
						t.Fatal("unexpected validation or premature commit")
					}
					return nil
				}
				if path != rcService {
					t.Fatalf("unexpected command %s", path)
				}
				command := strings.Join(args, " ")
				switch command {
				case "-e sing-box":
					if mode == "missing" {
						return rcExit(1)
					}
					return nil
				case "-e xray", "xray status":
					return nil
				case "sing-box status":
					if mode == "unknown" {
						return errors.New("timeout")
					}
					if !sbRunning {
						return rcExit(3)
					}
					return nil
				}
				changes = append(changes, command)
				if len(changes) > 2 && (read(x) != "old" || read(sb) != "old") {
					t.Fatal("service recovery preceded file rollback")
				}
				switch command {
				case "xray restart":
					if len(changes) > 2 && mode == "rollback-failed" {
						return rcExit(1)
					}
				case "sing-box restart":
					if mode == "restart-failed" || mode == "rollback-failed" {
						return rcExit(1)
					}
					sbRunning = mode == "success"
				case "sing-box stop":
					sbRunning = false
				default:
					t.Fatal("unexpected mutation", command)
				}
				return nil
			}}
			configs := []coreConfig{{"xray", x, "xray.service", []byte("{}")}, {"sing-box", sb, "sing-box", []byte("{}")}}
			err := s.deployCores(configs, nil, dir)
			if mode == "success" {
				if err != nil || read(x) != "{}" || read(sb) != "{}" || !slices.Equal(changes, []string{"xray restart", "sing-box restart"}) {
					t.Fatalf("unexpected commit %v %v", err, changes)
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "private") || read(x) != "old" || read(sb) != "old" {
				t.Fatalf("expected safe failure %v", err)
			}
			if mode == "missing" || mode == "unknown" {
				if len(changes) != 0 {
					t.Fatalf("deployment before service check %v", changes)
				}
			} else if !slices.Equal(changes, []string{"xray restart", "sing-box restart", "xray restart", "sing-box stop"}) ||
				(err.Error() == "恢复原配置失败") != (mode == "rollback-failed") {
				t.Fatalf("bad recovery %v %v", changes, err)
			}
		})
	}
}

func TestOpenRCOperations(t *testing.T) {
	ops := agentRuntime{services: agentServices{openRC: true}}
	ops.start()
	if ops.capabilities("wss://example.test/agent/ws", false).Upgrade || ops.ready != nil {
		t.Fatal("advertised a systemd upgrade")
	}
	if _, err := ops.services.applyConfig("", "", "", "", nil, nil, nil, nil, []agentExt{{}}); err == nil {
		t.Fatal("allowed systemd-only extension")
	}
	m, req := fakeVPS()
	m.locked, m.run = "disabled", func(...string) string { return "" }
	m.operations = newServiceOperations("xray", "sing-box", true)
	m.operations.control = true
	var calls []string
	m.operations.run = func(_ time.Duration, path string, args ...string) (string, bool) {
		if path != rcService {
			t.Fatalf("unexpected executable %s", path)
		}
		calls = append(calls, strings.Join(args, " "))
		return "", true
	}
	req.Mode = "inspect"
	if got := m.handle(&req); got.ServiceLogs || !got.ServiceControl || got.UFW != "unknown" {
		t.Fatalf("wrong capabilities %+v", got)
	}
	r := &api.VPSRequest{Mode: "service", Action: "logs", Service: "xray"}
	if m.handle(r).Error != "unsupported" || len(calls) != 0 {
		t.Fatal("attempted journal access")
	}
	for _, action := range []string{"start", "restart", "stop"} {
		r.Action = action
		if action == "stop" {
			m.service = func(bool) vpsService { return vpsService{state: "inactive"} }
		}
		if got := m.handle(r); got.Error != "" {
			t.Fatal("service operation", got.Error)
		}
	}
	if !slices.Equal(calls, []string{"xray start", "xray restart", "xray stop"}) {
		t.Fatal("unexpected mutations", calls)
	}
}

// Exercise the real hello and command dispatch against a local test endpoint.
// In particular, a controller cannot bypass missing capabilities by sending
// a component request directly.
func TestOpenRCAgentHandshake(t *testing.T) {
	up := websocket.Upgrader{}
	checked := make(chan bool, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var hello map[string]any
		if err := c.ReadJSON(&hello); err != nil || hello["type"] != "hello" ||
			hello["components"] != false || hello["component_write"] != false ||
			hello["deployment_checks"] != true || hello["monitor_only"] != false {
			t.Errorf("unexpected OpenRC handshake %v %v", hello, err)
			return
		}
		if err := c.WriteJSON(map[string]string{"type": "component", "id": "test"}); err != nil {
			t.Error(err)
			return
		}
		status, denied := false, false
		for !status || !denied {
			var msg map[string]any
			if err := c.ReadJSON(&msg); err != nil {
				t.Error(err)
				return
			}
			switch msg["type"] {
			case "status":
				status = msg["xray_running"] == true
			case "result":
				denied = msg["id"] == "test" && msg["ok"] == false && msg["msg"] == "unsupported"
			}
		}
		checked <- true
	}))
	defer ts.Close()
	ops := &agentRuntime{services: agentServices{openRC: true, run: func(path string, args ...string) error {
		if path == rcService && (slices.Equal(args, []string{"-e", "xray"}) || slices.Equal(args, []string{"xray", "status"})) {
			return nil
		}
		return errors.New("unexpected command")
	}}}
	_ = agentSession("ws"+strings.TrimPrefix(ts.URL, "http"), "test", "", "xray", "", "sing-box", false, ops)
	select {
	case <-checked:
	default:
		t.Fatal("Agent did not complete OpenRC handshake and status")
	}
}
