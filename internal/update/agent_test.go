package update

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentEffectiveSystemdSettings(t *testing.T) {
	valid := `Restart=always
MainPID=1234
NeedDaemonReload=no
ActiveState=active
SubState=running
Type=simple
RestartPreventExitStatus=
FragmentPath=/etc/systemd/system/mmpanel-agent.service
ExecStart={ path=/usr/local/bin/mmpanel-agent ; argv[]=/usr/local/bin/mmpanel-agent agent --master https://panel.example.com ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=1234 ; code=(null) ; status=0/0 }
`
	if !agentServiceReady(valid, 1234) {
		t.Fatal("standard Agent service rejected")
	}
	for from, to := range map[string]string{
		"Restart=always":            "Restart=no",
		"MainPID=1234":              "MainPID=12345",
		"NeedDaemonReload=no":       "NeedDaemonReload=yes",
		"ActiveState=active":        "ActiveState=activating",
		"SubState=running":          "SubState=failed",
		"Type=simple":               "Type=oneshot",
		"RestartPreventExitStatus=": "RestartPreventExitStatus=75",
		"FragmentPath=/etc":         "FragmentPath=/run",
		"ExecStart={ path=/usr/local/bin/mmpanel-agent": "ExecStart={ path=/usr/bin/env",
		"--master https://":                             "--master http://",
		"Restart=always\n":                              "Restart=no\nRestart=always\n",
		"NeedDaemonReload=no\n":                         "",
	} {
		if agentServiceReady(strings.Replace(valid, from, to, 1), 1234) {
			t.Errorf("accepted unsafe setting %q", to)
		}
	}
}

func TestAgentUpdateBackup(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "mmpanel-agent")
	if err := os.WriteFile(base, []byte("base"), 0700); err != nil {
		t.Fatal(err)
	}
	name, err := backupAgent(base, dir)
	if err != nil || name != "agent.previous" {
		t.Fatal("no backup", err)
	}
	if _, err := backupAgent(filepath.Join(dir, "nonexistent"), dir); err == nil {
		t.Fatal("missing file accepted")
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != "base" {
		t.Fatal("backup changed", err)
	}
	src, im := fixture(t, []byte("not an ELF binary"), "0.22.0", "")
	snapshot := func() (string, error) { t.Fatal("invalid package reached backup"); return "", nil }
	for _, want := range []Image{im, {"0.21.0", im.Digest}, {"0.23.0", im.Digest}, {im.Version, strings.Repeat("f", 64)}} {
		if src.stageImage(context.Background(), dir, "0.21.0", want, snapshot) == nil {
			t.Fatal("accepted invalid package")
		}
	}
	if _, err := src.LatestForArch(t.Context(), "../../"); err == nil {
		t.Fatal("unsupported architecture")
	}
}

func TestAgentUpdateTrial(t *testing.T) {
	path := os.Getenv("MMPANEL_TEST_LINUX_BINARY")
	if path == "" {
		t.Skip("set MMPANEL_TEST_LINUX_BINARY to a local Linux build")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src, im := fixture(t, data, "0.22.0", "")
	for _, success := range []bool{true, false} {
		dir := filepath.Join(t.TempDir(), "updates")
		err := src.stageImage(t.Context(), dir, "0.21.0", im, func() (string, error) { return backupAgent(path, dir) })
		if err != nil {
			t.Fatal(err)
		}
		test, err := selectImage(dir, "0.21.0")
		if err != nil || test == nil || *test != im {
			t.Fatal("trial image not started", err)
		}
		if success {
			if err := ready(dir, im.Version, im.Digest); err != nil {
				t.Fatal(err)
			}
			obsolete := filepath.Join(dir, "mmpanel-"+strings.Repeat("f", 64))
			if err := os.WriteFile(obsolete, []byte("old"), 0700); err != nil {
				t.Fatal(err)
			}
			pruneAgentImages(dir)
			if _, err := os.Stat(obsolete); !os.IsNotExist(err) {
				t.Fatal("obsolete image retained")
			}
		}
		next, err := selectImage(dir, "0.21.0")
		if err != nil || success != (next != nil && *next == im) {
			t.Fatal("wrong selection on restart", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "agent.previous")); err != nil {
			t.Fatal("lost Agent backup")
		}
	}
}
