package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAgentFileRequestBoundaries(t *testing.T) {
	rev := strings.Repeat("f", 64)
	for _, bad := range []string{"", "/etc/passwd", "a//file", "a/./b", "a/../b", ".hidden", "dir/.previous-old", "a\\b", "name:stream", "a\x00b", "a\nb", " trailing", "trailing ", strings.Repeat("a", 141), strings.Repeat("a/", 12) + "a", strings.Repeat("中", 47)} {
		if ValidAgentPath(bad) {
			t.Fatalf("invalid path %q", bad)
		}
	}
	for _, q := range []*FileRequest{
		nil, {Action: "delete", Path: "foo"}, {Action: "save", Path: "foo", Revision: strings.Repeat("g", 64)},
		{Action: "save", Path: "foo", Revision: "new", Data: make([]byte, FileLimit+1)},
		{Action: "list", Revision: rev}, {Action: "tail", Path: "log", Data: []byte("bad")},
		{Action: "restore", Path: "foo", Revision: "new"}, {Action: "restore", Path: "foo", Revision: rev, Data: []byte("bad")},
	} {
		if q.Valid() {
			t.Fatal("accepted malformed file operation")
		}
	}
	for _, q := range []FileRequest{
		{Action: "list"}, {Action: "list", Path: "文档"}, {Action: "mkdir", Path: "目录"},
		{Action: "read", Path: "notes/file.txt"}, {Action: "save", Revision: "new", Path: "binary", Data: make([]byte, FileLimit)},
		{Action: "save", Revision: rev, Path: "current"}, {Action: "restore", Revision: rev, Path: "current"},
	} {
		if !q.Valid() {
			t.Fatal("rejected safe request", q.Action)
		}
	}
}

func TestAgentFilePermissionsAndReceipts(t *testing.T) {
	c := newTestClient(t)
	server, err := c.app.st.CreateServer("file-agent", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("/api/servers/%d/files", server.ID)
	c.request("GET", url, nil, 401)
	c.request("POST", url, nil, 401)
	c.login()
	inspect := func(allowed, available bool) string {
		t.Helper()
		res := policyRequest(c, "GET", url, policyOrigin, nil, 200)
		var data struct {
			Allowed, Available, Secure bool
			Revision                   string
		}
		if json.Unmarshal(res.Body.Bytes(), &data) != nil || data.Allowed != allowed || data.Available != available || !data.Secure || data.Revision == "" || strings.Contains(res.Body.String(), server.Token) {
			t.Fatal("unexpected file capability")
		}
		return data.Revision
	}
	revision := inspect(false, false)
	body := map[string]any{"file": FileRequest{Action: "list"}, "policy": revision}
	policyRequest(c, "POST", url, policyOrigin, body, 403)
	change := func(enabled bool) {
		t.Helper()
		p, err := c.app.st.AgentPermissions(server.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.Files = enabled
		if err = c.app.st.SetAgentPermissions(server.ID, p, "127.0.0.1", "admin"); err != nil {
			t.Fatal(err)
		}
	}
	change(true)
	policyRequest(c, "POST", url, policyOrigin, body, 409)
	ts := httptest.NewServer(c.app)
	t.Cleanup(ts.Close)
	agentOpsConnect(t, c, ts.URL, server.Token, server.ID, msgIn{MonitorOnly: true, CanFiles: true})
	inspect(true, false)
	policyRequest(c, "POST", url, policyOrigin, body, 409)
	ws := agentOpsConnect(t, c, ts.URL, server.Token, server.ID, msgIn{CanFiles: true})
	policyRequest(c, "POST", url, policyOrigin, body, 409)
	body["policy"] = inspect(true, true)
	for _, origin := range []string{"", "https://other.example"} {
		policyRequest(c, "POST", url, origin, body, 403)
	}
	c.request("POST", url, body, 403)
	body["file"] = FileRequest{Action: "read", Path: "../outside"}
	policyRequest(c, "POST", url, policyOrigin, body, 400)
	const name = "local-test.txt"
	content := []byte("private file fixture")
	revision = fmt.Sprintf("%x", sha256.Sum256(content))
	body["file"] = FileRequest{Action: "save", Path: name, Revision: "new", Data: content}
	policyRequest(c, "POST", url, policyOrigin, body, 400)
	body["confirm"] = true
	body["password"] = "wrong"
	policyRequest(c, "POST", url, policyOrigin, body, 403)
	body["password"] = c.password
	secret := newTOTPSecret()
	if err = c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	policyRequest(c, "POST", url, policyOrigin, body, 403)
	body["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	lock := new(sync.Mutex)
	c.app.deployments.Store(server.ID, lock)
	lock.Lock()
	policyRequest(c, "POST", url, policyOrigin, body, 409)
	lock.Unlock()

	exchange := func(action string, report FileReport, status int) string {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, raw, err := ws.ReadMessage()
			if err != nil {
				done <- err
				return
			}
			var msg msgOut
			if json.Unmarshal(raw, &msg) != nil || msg.Type != "file-op" || msg.FileRequest == nil || msg.FileRequest.Action != action ||
				bytes.Contains(raw, []byte(c.password)) || bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("password")) {
				done <- fmt.Errorf("bad Agent command or leaked credentials")
				return
			}
			done <- ws.WriteJSON(msgIn{Type: "result", ID: msg.ID, OK: report.Error == "", FileReport: &report})
		}()
		res := policyRequest(c, "POST", url, policyOrigin, body, status)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return res.Body.String()
	}
	exchange("save", FileReport{Revision: revision}, 200)
	body["file"] = FileRequest{Action: "restore", Path: name, Revision: revision}
	if !strings.Contains(exchange("restore", FileReport{Error: "changed"}, 409), "已变化") {
		t.Fatal("lost conflict message")
	}
	exchange("restore", FileReport{Revision: revision, Previous: true}, 200)
	delete(body, "code")
	delete(body, "password")
	delete(body, "confirm")
	body["file"] = FileRequest{Action: "read", Path: name}
	exchange("read", FileReport{Data: content, Revision: revision, Text: true}, 200)
	body["file"] = FileRequest{Action: "tail", Path: name}
	exchange("tail", FileReport{Data: content, Revision: revision, Text: true}, 200)
	body["file"] = FileRequest{Action: "list"}
	exchange("list", FileReport{Items: []FileItem{{Name: "../escape"}}}, 409)
	exchange("list", FileReport{Items: make([]FileItem, 501)}, 409)
	if !strings.Contains(exchange("list", FileReport{Items: []FileItem{{Name: name, Mode: "0600"}}, Truncated: true}, 200), "truncated") {
		t.Fatal("missing directory truncation indicator")
	}
	change(false)
	policyRequest(c, "POST", url, policyOrigin, body, 403)
	events, err := c.app.st.ListSecurityEvents(40)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, event := range events {
		kinds[event.Kind]++
		for _, s := range []string{name, string(content), server.Token, c.password, secret} {
			if strings.Contains(event.Detail, s) {
				t.Fatal("sensitive file audit")
			}
		}
	}
	if kinds["file_read"] != 2 || kinds["file_pending"] != 3 || kinds["file_failed"] != 1 || kinds["file_change"] != 2 {
		t.Fatal("missing or duplicate file audit", kinds)
	}
}
