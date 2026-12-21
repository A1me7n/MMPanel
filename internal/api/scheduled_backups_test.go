package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

const scheduleURL = "/api/backup/schedule"
const scheduledTestPassword = "仅供测试🛡️-0123456789"

func testBackupPlan(c *testClient) map[string]any {
	return map[string]any{"password": c.password, "enabled": true, "revision": "new", "daily": "05:07", "keep": 7, "passphrase": scheduledTestPassword}
}

func readSchedule(t *testing.T, a *API) backupState {
	t.Helper()
	a.scheduled.mu.Lock()
	defer a.scheduled.mu.Unlock()
	s, err := a.loadBackupState()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func awaitBackup(t *testing.T, a *API) backupState {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if s := readSchedule(t, a); s.Running == nil && len(s.History) > 0 {
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("automatic backup did not finish")
	return backupState{}
}

func TestScheduledBackupAPI(t *testing.T) {
	c := newTestClient(t)
	a := c.app
	c.request("GET", scheduleURL, nil, 401)
	c.request("POST", scheduleURL+"/run", nil, 401)
	c.request("POST", scheduleURL+"/download", nil, 401)
	c.login()
	a.scheduledTick(time.Now())
	if _, err := os.Stat(a.scheduleDir()); !os.IsNotExist(err) {
		t.Fatal("disabled scheduler wrote to disk")
	}
	policyRequest(c, "POST", scheduleURL+"/run", policyOrigin, map[string]any{"password": c.password, "revision": "new"}, 409)
	req := testBackupPlan(c)
	for _, origin := range []string{"", "https://wrong.example"} {
		policyRequest(c, "PUT", scheduleURL, origin, req, 403)
	}
	c.request("PUT", scheduleURL, req, 403)
	secret := newTOTPSecret()
	if err := a.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	policyRequest(c, "PUT", scheduleURL, policyOrigin, req, 403)
	req["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	req["password"] = "invalid"
	policyRequest(c, "PUT", scheduleURL, policyOrigin, req, 403)
	req["password"] = c.password
	req["passphrase"] = c.password
	policyRequest(c, "PUT", scheduleURL, policyOrigin, req, 400)
	req["passphrase"] = scheduledTestPassword
	policyRequest(c, "PUT", scheduleURL, policyOrigin, req, 200)
	policyRequest(c, "PUT", scheduleURL, policyOrigin, req, 409)
	s := readSchedule(t, a)
	if s.Passphrase != scheduledTestPassword || s.NextAt == 0 || s.Keep != 7 {
		t.Fatal("wrong persisted plan")
	}
	run := map[string]any{"password": c.password, "revision": s.Revision}
	policyRequest(c, "POST", scheduleURL+"/run", policyOrigin, run, 403)
	run["code"] = req["code"]
	a.backupMu.Lock()
	policyRequest(c, "POST", scheduleURL+"/run", policyOrigin, run, 409)
	a.backupMu.Unlock()
	policyRequest(c, "POST", scheduleURL+"/run", policyOrigin, run, 200)
	result := awaitBackup(t, a)
	first := result.History[0]
	if !first.Local || !first.Manual || first.Error != "" || first.R2 || s.NextAt != result.NextAt {
		t.Fatalf("unexpected run: %+v", first)
	}
	status := policyRequest(c, "GET", scheduleURL, policyOrigin, nil, 200)
	if status.Header().Get("Cache-Control") != "no-store" || !strings.Contains(status.Body.String(), first.SHA256) {
		t.Fatal("missing private backup metadata")
	}
	fetch := map[string]any{"name": "../" + scheduleKey, "password": c.password, "code": req["code"]}
	policyRequest(c, "POST", scheduleURL+"/download", policyOrigin, fetch, 404)
	fetch["name"] = first.Name
	data := policyRequest(c, "POST", scheduleURL+"/download", policyOrigin, fetch, 200).Body.Bytes()
	if !bytes.HasPrefix(data, []byte("MMPSNAP\x01")) || fmt.Sprintf("%x", sha256.Sum256(data)) != first.SHA256 {
		t.Fatal("published digest invalid")
	}
	encrypted, err := os.ReadFile(filepath.Join(a.scheduleDir(), scheduleFile))
	if err != nil {
		t.Fatal(err)
	}
	events, _ := a.st.ListSecurityEvents(100)
	audit, _ := json.Marshal(events)
	for _, source := range [][]byte{audit, status.Body.Bytes(), encrypted, data, c.request("GET", "/api/backup/download", nil, 200).Body.Bytes()} {
		for _, sensitive := range []string{scheduledTestPassword, c.password, c.session.Value} {
			if bytes.Contains(source, []byte(sensitive)) {
				t.Fatal("exposed a secret")
			}
		}
	}
	if err := os.WriteFile(filepath.Join(a.scheduleDir(), first.Name), data[:len(data)-1], 0600); err != nil {
		t.Fatal(err)
	}
	policyRequest(c, "POST", scheduleURL+"/download", policyOrigin, fetch, 409)
	run["enabled"] = false
	policyRequest(c, "PUT", scheduleURL, policyOrigin, run, 200)
	s = readSchedule(t, a)
	if s.Passphrase != "" || s.NextAt != 0 || len(s.History) != 1 {
		t.Fatal("disabling failed to clear credentials or preserve history")
	}
}

func TestScheduledBackupBrowserRestore(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is needed for browser compatibility test")
	}
	c := newTestClient(t)
	c.login()
	a := c.app
	if err := a.st.SetSetting("backup_interop", strings.Repeat("large fixture ", 95000)); err != nil {
		t.Fatal(err)
	}
	policyRequest(c, "PUT", scheduleURL, policyOrigin, testBackupPlan(c), 200)
	due := time.Unix(readSchedule(t, a).NextAt, 0)
	a.scheduledTick(due.Add(-time.Second))
	if readSchedule(t, a).Running != nil {
		t.Fatal("started too soon")
	}
	a.scheduledTick(due.Add(48 * time.Hour))
	s := awaitBackup(t, a)
	r := s.History[0]
	if r.Manual || s.NextAt != due.Add(72*time.Hour).Unix() || !r.Local || r.Size < backupChunk {
		t.Fatalf("missing multi-chunk scheduled snapshot: %+v", r)
	}
	a.scheduledTick(due.Add(49 * time.Hour))
	if st := readSchedule(t, a); st.Running != nil || len(st.History) != 1 {
		t.Fatal("repeated the daily slot")
	}

	script := `import {readFileSync} from 'node:fs'
    import {webcrypto} from 'node:crypto'
    const source=readFileSync('../web/assets/backup-file.js')
    const {restoreSnapshot}=await import('data:text/javascript;base64,'+source.toString('base64'))
    if (!globalThis.crypto) globalThis.crypto=webcrypto
    const bytes=readFileSync(process.argv[1])
    const plain=await restoreSnapshot(new Blob([bytes]),readFileSync(0,'utf8'))
    process.stdout.write(Buffer.from(await plain.arrayBuffer()))`
	cmd := exec.Command(node, "--input-type=module", "-e", script, filepath.Join(a.scheduleDir(), r.Name))
	cmd.Stdin = strings.NewReader(scheduledTestPassword)
	cmd.Stderr = os.Stderr
	decoded, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(decoded, []byte(c.session.Value)) || bytes.Contains(decoded, []byte(scheduledTestPassword)) {
		t.Fatal("unsafe snapshot")
	}
	if err := a.st.StageRestore(t.Context(), a.dbPath, bytes.NewReader(decoded)); err != nil {
		t.Fatal(err)
	}
}

func TestScheduledValidationAndState(t *testing.T) {
	now := time.Date(2026, 1, 1, 2, 5, 0, 0, backupZone)
	if nextBackupTime(now, "02:05") != now.Add(24*time.Hour).Unix() {
		t.Fatal("daily slot boundary")
	}
	for _, bad := range []string{"3:00", "24:00", "11:61", "04:20:00", ""} {
		if nextBackupTime(now, bad) != 0 {
			t.Fatalf("bad time %q accepted", bad)
		}
	}
	if validBackupPassword(strings.Repeat("🛡", 129)) || validBackupPassword(strings.Repeat("a", 11)) {
		t.Fatal("browser-incompatible password")
	}
	if err := sealSnapshot(io.Discard, nil, store.MaxRestoreSize+1, scheduledTestPassword); err != store.ErrRestoreTooLarge {
		t.Fatal("allowed oversized snapshot")
	}
	a := newTestClient(t).app
	s := readSchedule(t, a)
	if err := a.saveBackupState(&s); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(a.scheduleDir(), scheduleKey)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := a.loadBackupState(); err == nil {
		t.Fatal("missing schedule key treated as default")
	}
	if a.saveBackupState(&s) == nil {
		t.Fatal("replaced missing key")
	}
}

type backupTransport func(*http.Request) (*http.Response, error)

func (f backupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestScheduledR2MirrorAndRetention(t *testing.T) {
	c := newTestClient(t)
	c.login()
	a := c.app
	alerts := make(chan string, 2)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		alerts <- string(data)
	}))
	defer webhook.Close()
	if err := a.st.SetSetting("webhook_url", webhook.URL); err != nil {
		t.Fatal(err)
	}
	plan := testBackupPlan(c)
	plan["keep"] = 1
	plan["r2"] = true
	plan["account"] = "wrong.example"
	plan["bucket"] = "backups-only"
	plan["zone"] = "eu"
	plan["accesskey"] = strings.Repeat("a", 32)
	plan["secretkey"] = strings.Repeat("b", 64)
	policyRequest(c, "PUT", scheduleURL, policyOrigin, plan, 400)
	plan["account"] = strings.Repeat("d", 32)
	policyRequest(c, "PUT", scheduleURL, policyOrigin, plan, 200)
	state := readSchedule(t, a)
	endpoint := state.Remote.Account + ".eu.r2.cloudflarestorage.com"
	if !state.Remote.valid() {
		t.Fatal("R2 not configured")
	}
	objects := map[string][]byte{"unrelated": []byte("untouched")}
	corrupt := false
	a.scheduled.transport = backupTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != endpoint || !strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") ||
			!strings.HasPrefix(req.URL.Path, "/backups-only/mmpanel/") || !validBackupName.MatchString(filepath.Base(req.URL.Path)) {
			t.Error("incorrect host, path or signing")
		}
		key := filepath.Base(req.URL.Path)
		var payload []byte
		switch req.Method {
		case "PUT":
			if !a.backupMu.TryLock() {
				t.Error("held the restore lock during R2 transfer")
			} else {
				a.backupMu.Unlock()
			}
			body, err := io.ReadAll(req.Body)
			if err != nil || !bytes.HasPrefix(body, []byte("MMPSNAP\x01")) {
				t.Error("not an encrypted upload")
			}
			objects[key] = body
		case "GET":
			payload = objects[key]
			if corrupt {
				payload = []byte("broken")
			}
		case "DELETE":
			delete(objects, key)
		default:
			t.Error("unexpected S3 operation")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload)), Request: req}, nil
	})
	run := map[string]any{"password": c.password, "revision": state.Revision}
	start := func() backupRecord {
		policyRequest(c, "POST", scheduleURL+"/run", policyOrigin, run, 200)
		return awaitBackup(t, a).History[0]
	}
	first := start()
	if !first.R2 || first.Error != "" || !first.Local {
		t.Fatalf("mirror failed: %+v", first)
	}
	corrupt = true
	second := start()
	if second.R2 || !second.Local || !strings.Contains(second.Error, "校验失败") || objects[first.Name] == nil {
		t.Fatal("corruption lost prior R2 copy or latest local copy")
	}
	select {
	case msg := <-alerts:
		if !strings.Contains(msg, "校验失败") || strings.Contains(msg, state.Remote.SecretKey) {
			t.Fatal("failure notification invalid")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing notification")
	}
	corrupt = false
	third := start()
	if !third.R2 || objects[first.Name] != nil || objects[third.Name] == nil || string(objects["unrelated"]) != "untouched" {
		t.Fatal("incorrect object rotation")
	}
	names, err := filepath.Glob(filepath.Join(a.scheduleDir(), "*.mmpbak"))
	if err != nil || len(names) != 1 || filepath.Base(names[0]) != third.Name {
		t.Fatal("incorrect local rotation")
	}
	events, _ := a.st.ListSecurityEvents(50)
	audit, _ := json.Marshal(events)
	for _, data := range [][]byte{audit, policyRequest(c, "GET", scheduleURL, policyOrigin, nil, 200).Body.Bytes(), c.request("GET", "/api/backup/download", nil, 200).Body.Bytes()} {
		for _, sensitive := range []string{state.Remote.SecretKey, state.Remote.AccessKey, state.Remote.Account, scheduledTestPassword} {
			if bytes.Contains(data, []byte(sensitive)) {
				t.Fatal("R2 secret escaped")
			}
		}
	}
}

func TestScheduledRestartAndRotationSafety(t *testing.T) {
	a := newTestClient(t).app
	now := time.Now()
	r := backupRecord{Name: "mmpanel-20260101-010203Z-" + newBackupID() + ".mmpbak", Started: now.Add(-time.Minute).Unix()}
	s := backupState{Revision: newBackupID(), Running: &r, Passphrase: scheduledTestPassword, Daily: "01:00", NextAt: now.Add(time.Hour).Unix(), Keep: 1}
	if err := a.saveBackupState(&s); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(a.scheduleDir(), ".work-"+r.Name)
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "snapshot.db"), []byte("local test"), 0600); err != nil {
		t.Fatal(err)
	}
	a.scheduledTick(now)
	a.scheduledTick(now)
	s = readSchedule(t, a)
	if len(s.History) != 1 || s.History[0].Error == "" || s.Running != nil || s.History[0].Local {
		t.Fatal("interrupted run was trusted or restarted")
	}
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatal("interrupted plaintext work file survived")
	}
	s.History = []backupRecord{{Name: "../unrelated", Local: true}}
	if s.prune(false, func(string) error { t.Fatal("removed unrelated file"); return nil }) {
		t.Fatal("unsafe manifest entry accepted")
	}
}
