package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mmpanel/internal/api"
)

func workspaceFile(t *testing.T, base string, q api.FileRequest, want string) api.FileReport {
	t.Helper()
	report := manageFiles(base, &q)
	if report.Error != want {
		t.Fatalf("%s %q: error %q, want %q", q.Action, q.Path, report.Error, want)
	}
	return report
}

func TestAgentWorkspaceVersions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	workspaceFile(t, dir, api.FileRequest{Action: "mkdir", Path: "文档"}, "")
	const name = "文档/service.txt"
	create := api.FileRequest{Action: "save", Path: name, Revision: "new", Data: []byte("original\n")}
	first := workspaceFile(t, dir, create, "")
	workspaceFile(t, dir, create, "changed")
	workspaceFile(t, dir, api.FileRequest{Action: "restore", Path: name, Revision: first.Revision}, "missing")
	read := api.FileRequest{Action: "read", Path: name}
	if r := workspaceFile(t, dir, read, ""); !r.Text || !bytes.Equal(r.Data, create.Data) || r.Previous || r.Revision != fileRevision(create.Data) {
		t.Fatal("incorrect initial snapshot")
	}
	edit := api.FileRequest{Action: "save", Path: name, Revision: first.Revision, Data: []byte{0, 1, 2, 3}}
	second := workspaceFile(t, dir, edit, "")
	if r := workspaceFile(t, dir, read, ""); r.Text || !r.Previous || !bytes.Equal(r.Data, edit.Data) || r.Revision != second.Revision {
		t.Fatal("binary data or version lost")
	}
	workspaceFile(t, dir, edit, "changed")
	edit.Revision = second.Revision
	workspaceFile(t, dir, edit, "")
	restored := workspaceFile(t, dir, api.FileRequest{Action: "restore", Path: name, Revision: second.Revision}, "")
	if restored.Revision != first.Revision || !bytes.Equal(workspaceFile(t, dir, read, "").Data, create.Data) {
		t.Fatal("failed one-step rollback after no-op save")
	}
	if r := workspaceFile(t, dir, api.FileRequest{Action: "list", Path: "文档"}, ""); len(r.Items) != 1 || r.Items[0].Name != "service.txt" || r.Truncated {
		t.Fatal("private files exposed in directory")
	}
	if runtime.GOOS == "linux" {
		for path, mode := range map[string]os.FileMode{dir: 0700, filepath.Join(dir, "文档"): 0700, filepath.Join(dir, name): 0600} {
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != mode {
				t.Fatal("wrong workspace permissions")
			}
		}
	}
}

func TestAgentWorkspaceConcurrentEdits(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "workspace")
	const name = "same.txt"
	initial := workspaceFile(t, dir, api.FileRequest{Action: "save", Path: name, Revision: "new", Data: []byte("original")}, "")
	start := make(chan struct{})
	results := make(chan api.FileReport, 8)
	for i := range 8 {
		go func() {
			<-start
			results <- manageFiles(dir, &api.FileRequest{Action: "save", Path: name, Revision: initial.Revision, Data: []byte(fmt.Sprint(i))})
		}()
	}
	close(start)
	var winner string
	for range 8 {
		r := <-results
		if r.Error == "changed" {
			continue
		}
		if r.Error != "" || winner != "" {
			t.Fatal("multiple writers committed the same revision")
		}
		winner = r.Revision
	}
	if winner == "" {
		t.Fatal("all writes failed")
	}
	if restored := workspaceFile(t, dir, api.FileRequest{Action: "restore", Path: name, Revision: winner}, ""); restored.Revision != initial.Revision {
		t.Fatal("conflicting writer lost rollback version")
	}
}

func TestAgentWorkspaceQuota(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	workspaceFile(t, dir, api.FileRequest{Action: "mkdir", Path: "folder"}, "")
	for i := 0; i < 498; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("data-%03d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".previous-hidden"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	item := api.FileRequest{Action: "save", Path: "last.txt", Data: []byte("A"), Revision: "new"}
	last := workspaceFile(t, dir, item, "")
	list := api.FileRequest{Action: "list"}
	if r := workspaceFile(t, dir, list, ""); len(r.Items) != 500 || r.Truncated || !r.Items[0].Directory {
		t.Fatal("wrong visible quota or sorting")
	}
	for _, q := range []api.FileRequest{{Action: "mkdir", Path: "overflow"}, {Action: "save", Path: "extra", Revision: "new"}} {
		workspaceFile(t, dir, q, "limit")
		if _, err := os.Stat(filepath.Join(dir, q.Path)); !os.IsNotExist(err) {
			t.Fatal("full directory accepted new file")
		}
	}
	workspaceFile(t, dir, api.FileRequest{Action: "save", Path: "folder/independent", Revision: "new"}, "")
	if err := os.WriteFile(filepath.Join(dir, "placed-outside-agent"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if r := workspaceFile(t, dir, list, ""); len(r.Items) != 500 || !r.Truncated {
		t.Fatal("oversized directory inaccessible or unbounded")
	}
	item.Data, item.Revision = []byte("B"), last.Revision
	next := workspaceFile(t, dir, item, "")
	restored := workspaceFile(t, dir, api.FileRequest{Action: "restore", Path: item.Path, Revision: next.Revision}, "")
	if restored.Revision != last.Revision {
		t.Fatal("rotation failed at quota")
	}
}

func TestAgentWorkspaceBoundaries(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "files")
	if manageFiles(dir, nil).Error != "path" {
		t.Fatal("nil command accepted")
	}
	for _, name := range []string{"../escape", ".hidden", "/etc/passwd", "a\\b", "a//b", "a/../b", "C:/windows", "a\nb", strings.Repeat("a/", 12) + "file"} {
		workspaceFile(t, dir, api.FileRequest{Action: "save", Path: name, Revision: "new"}, "path")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("invalid commands created a workspace")
	}
	workspaceFile(t, dir, api.FileRequest{Action: "list"}, "")
	large := bytes.Repeat([]byte("X"), api.FileLimit+1)
	if err := os.WriteFile(filepath.Join(dir, "large"), large, 0600); err != nil {
		t.Fatal(err)
	}
	workspaceFile(t, dir, api.FileRequest{Action: "read", Path: "large"}, "limit")
	if r := workspaceFile(t, dir, api.FileRequest{Action: "tail", Path: "large"}, ""); len(r.Data) != 32<<10 {
		t.Fatal("tail limit not applied")
	}
	workspaceFile(t, dir, api.FileRequest{Action: "save", Path: "oversized", Revision: "new", Data: large}, "path")
	outside := filepath.Join(base, "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err == nil {
		workspaceFile(t, dir, api.FileRequest{Action: "save", Path: "linked/write", Revision: "new"}, "path")
		if _, err := os.Stat(filepath.Join(outside, "write")); !os.IsNotExist(err) {
			t.Fatal("escaped directory")
		}
	} else if runtime.GOOS == "linux" {
		t.Fatal(err)
	}
	t.Setenv("MMPANEL_FILES_DISABLED", "1")
	if agentFilesEnabled("wss://panel.example/agent/ws") {
		t.Fatal("ignored local opt-out")
	}
	t.Setenv("MMPANEL_FILES_DISABLED", "0")
	if agentFilesEnabled("ws://panel.example/agent/ws") {
		t.Fatal("allowed remote plaintext socket")
	}
	if runtime.GOOS != "linux" {
		return
	}
	private := filepath.Join(dir, "local")
	if err := os.WriteFile(private, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0644, 0700} {
		if err := os.Chmod(private, mode); err != nil {
			t.Fatal(err)
		}
		workspaceFile(t, dir, api.FileRequest{Action: "read", Path: "local"}, "path")
	}
	if err := os.Chmod(private, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(private, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	workspaceFile(t, dir, api.FileRequest{Action: "read", Path: "alias"}, "path")
	workspaceFile(t, filepath.Join(dir, "linked", "missing"), api.FileRequest{Action: "list"}, "path")
	if _, err := os.Stat(filepath.Join(outside, "missing")); !os.IsNotExist(err) {
		t.Fatal("symlink ancestor created directory outside workspace")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	workspaceFile(t, dir, api.FileRequest{Action: "list"}, "path")
}
