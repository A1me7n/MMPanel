package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestManagedConnectorDownload(t *testing.T) {
	data := append([]byte("\x7fELF\x02\x01"), make([]byte, 29)...)
	data[18] = 62
	sum := sha256.Sum256(data)
	asset := connectorAsset{"amd64", 62, int64(len(data)), hex.EncodeToString(sum[:])}
	path := filepath.Join(t.TempDir(), "cloudflared")
	download := func(body []byte, target string) error {
		return asset.download(t.Context(), path, cfTestTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" || r.Method != http.MethodGet {
				t.Fatal("unexpected request credentials or method")
			}
			switch r.URL.String() {
			case "https://github.com/cloudflare/cloudflared/releases/download/" + connectorRelease + "/cloudflared-linux-amd64":
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": {target}}, Body: http.NoBody}, nil
			case "https://release-assets.githubusercontent.com/asset?private=signed":
				return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(body))}, nil
			default:
				t.Fatal("unsafe download destination")
				return nil, nil
			}
		}))
	}
	const assetURL = "https://release-assets.githubusercontent.com/asset?private=signed"
	if err := download(data, assetURL); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && !asset.installed(path) {
		t.Fatal("installed image invalid")
	}
	if a := connectorAssets["arm64"]; a.verify(bytes.NewReader(data)) {
		t.Fatal("accepted unpinned image")
	}
	for _, u := range []string{"http://release-assets.githubusercontent.com/asset", "https://example.org/", "https://u@objects.githubusercontent.com/a", "https://objects.githubusercontent.com:444/a"} {
		if err := download(data, u); err == nil {
			t.Fatal("unsafe redirect accepted")
		}
	}
	u, _ := url.Parse(assetURL)
	r := &http.Request{URL: u, Header: http.Header{"Authorization": {"secret"}, "Referer": {"private"}}}
	if connectorRedirect(r, make([]*http.Request, 4)) != http.ErrUseLastResponse || len(r.Header) != 0 {
		t.Fatal("redirect limit or credential stripping failed")
	}
	corrupt := bytes.Clone(data)
	corrupt[len(data)-1]++
	for _, b := range [][]byte{data[:10], corrupt, append(bytes.Clone(data), 0)} {
		if err := download(b, assetURL); err == nil || strings.Contains(err.Error(), "signed") {
			t.Fatal("accepted damaged image or leaked redirect")
		}
	}
	asset.machine = 183
	if err := download(data, assetURL); err == nil {
		t.Fatal("wrong architecture accepted")
	}
	got, err := os.ReadFile(path)
	files, _ := os.ReadDir(filepath.Dir(path))
	if err != nil || !bytes.Equal(got, data) || len(files) != 1 {
		t.Fatal("a failed download modified the installed file or left a temporary file")
	}
}

func TestManagedConnectorCredential(t *testing.T) {
	dir := t.TempDir()
	token := providerToken("acct", providerTunnelID)
	const other = "56c5e854-f982-4059-94d1-f785ec5ad28b"
	if !validConnectorToken(token, "", providerTunnelID) || validConnectorToken(token, "", other) ||
		validConnectorToken(token+"\n", "", providerTunnelID) || validConnectorToken(token, "other", providerTunnelID) {
		t.Fatal("connector credential ownership check failed")
	}
	t.Setenv("MMPANEL_GITHUB_TOKEN", "private")
	t.Setenv("TUNNEL_TOKEN", "private")
	cmd, err := connectorCommand(t.Context(), dir)
	if err != nil || cmd.Dir != dir || cmd.Stdout != nil || cmd.Stderr != nil || cmd.Stdin != nil ||
		!slices.Equal(cmd.Env, []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}) ||
		!slices.Equal(cmd.Args[1:], []string{"tunnel", "--no-autoupdate", "--config", "config.yml", "--metrics", "127.0.0.1:0", "run", "--token-file", "token"}) {
		t.Fatal("unsafe command arguments or inherited environment")
	}
	if err := saveConnectorData(dir, "token", token); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if value, err := storedConnectorToken(dir, providerTunnelID); err != nil || value != token {
			t.Fatal("could not read committed private token")
		}
		if _, err := storedConnectorToken(dir, other); err == nil {
			t.Fatal("accepted credential for a different Tunnel")
		}
		if err := os.Chmod(filepath.Join(dir, "token"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := storedConnectorToken(dir, providerTunnelID); err == nil {
			t.Fatal("accepted insecure credential permissions")
		}
	}
	var m managedConnector
	dbPath := filepath.Join(dir, "panel.db")
	if err := m.Install(t.Context(), dbPath, other, token); err == nil {
		t.Fatal("installed wrong token")
	}
	if _, err := os.Stat(connectorDir(dbPath)); !os.IsNotExist(err) {
		t.Fatal("unexpected connector installation")
	}
}

func TestManagedConnectorWorker(t *testing.T) {
	switch os.Getenv("MMPANEL_TEST_CONNECTOR") {
	case "child":
		time.Sleep(time.Minute)
		return
	case "exit":
		return
	}
	m := managedConnector{done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan error, 1)
	restarted := make(chan struct{})
	calls := 0
	go m.supervise(ctx, providerTunnelID, started, func(ctx context.Context) (*exec.Cmd, error) {
		calls++
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedConnectorWorker$")
		cmd.Env = []string{"MMPANEL_TEST_CONNECTOR=exit"}
		if calls == 2 {
			cmd.Env = []string{"MMPANEL_TEST_CONNECTOR=child"}
		}
		err := cmd.Start()
		if calls == 2 && err == nil {
			close(restarted)
		}
		return cmd, err
	})
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	select {
	case <-restarted:
	case <-time.After(8 * time.Second):
		t.Fatal("exited connector was not restarted")
	}
	cancel()
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
		t.Fatal("managed process survived cancellation")
	}
	if calls != 2 || m.process.Load().running {
		t.Fatal("connector not reaped")
	}
}
