package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTaskCenterUsesExistingSchedules(t *testing.T) {
	c := newTestClient(t)
	c.request("GET", "/api/tasks", nil, 401)
	c.request("POST", "/api/tasks/alerts/123/retry", nil, 401)
	c.login()
	a := c.app
	target := time.Now().Add(time.Minute)
	a.taskBegin("traffic", target)
	a.taskDone("traffic", "本轮采集异常", true)
	if err := a.saveAgentQuality(qualitySet{42: &agentQuality{Panel: "name-that-should-be-private", History: []qualitySample{{At: target.Unix() - 70, PanelTiming: PanelTiming{Error: "offline"}}}}}); err != nil {
		t.Fatal(err)
	}
	var data struct {
		Tasks  []taskItem
		Alerts []alertView
	}
	w := c.request("GET", "/api/tasks", nil, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Tasks) < 10 || len(data.Alerts) != 0 || strings.Contains(w.Body.String(), "name-that-should-be-private") {
		t.Fatal("incomplete or unsafe summary")
	}
	for _, task := range data.Tasks {
		switch task.ID {
		case "lines":
			if task.State != "disabled" || task.Route != "quality" {
				t.Fatal("wrong line schedule")
			}
		case "deployment":
			if task.State != "idle" || task.Route != "inbounds" {
				t.Fatal("unexpected deployment status")
			}
		case "quality":
			if task.State != "failed" || task.NextAt != target.Unix()-70+qualityGap {
				t.Fatal("wrong quality timing")
			}
		case "traffic":
			if task.State != "failed" || task.NextAt != target.Unix() || task.LastAt == 0 {
				t.Fatal("traffic loop missing")
			}
		case "backup":
			if task.State != "disabled" {
				t.Fatal("backup not opt-in")
			}
		}
	}
	for _, path := range []string{a.scheduleDir(), a.alertsFile().dir} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("viewing tasks mutated state")
		}
	}
}

func TestTaskAlertRetryIsolationAndPersistence(t *testing.T) {
	c := newTestClient(t)
	a := c.app
	c.login()
	var attempts atomic.Int32
	const secret = "message-and-target-must-stay-private"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(secret)) {
			t.Error("missing original message")
		}
		if attempts.Add(1) == 1 {
			http.Error(w, "provider reply contains "+secret, 503)
		}
	}))
	defer srv.Close()
	if err := a.st.SetSetting("webhook_url", srv.URL+"/"+secret); err != nil {
		t.Fatal(err)
	}
	a.notify("MMPanel 安全提醒\n" + secret)
	rows, warning := a.alertHistory(time.Now())
	if warning != "" || len(rows) != 1 || rows[0].State != "failed" || rows[0].Channel != "webhook" || !rows[0].Retryable ||
		rows[0].NextAt != rows[0].UpdatedAt+60 || !strings.Contains(rows[0].Detail, "503") {
		t.Fatal("failed delivery not persisted")
	}
	failed := rows[0]
	journal := a.alertsFile()
	file, err := os.ReadFile(filepath.Join(journal.dir, journal.name))
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{file, c.request("GET", "/api/tasks", nil, 200).Body.Bytes()} {
		if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(srv.URL)) {
			t.Fatal("sensitive alert contents exposed")
		}
	}
	resumed := &API{st: a.st, dbPath: a.dbPath}
	resumed.retryDueAlerts(failed.NextAt - 1)
	if attempts.Load() != 1 {
		t.Fatal("retried too soon")
	}
	resumed.retryDueAlerts(failed.NextAt)
	resumed.retryDueAlerts(failed.NextAt + 5000)
	if attempts.Load() != 2 {
		t.Fatal("duplicate or missing retry")
	}
	rows, warning = a.alertHistory(time.Now())
	if warning != "" || len(rows) != 1 || rows[0].State != "sent" || rows[0].Attempts != 2 || rows[0].NextAt != 0 || rows[0].Retryable {
		t.Fatal("missing success result")
	}
	saved, err := a.readAlerts()
	if err != nil || saved[0].Text != "" || saved[0].Target != "" {
		t.Fatal("retained message after success")
	}
	policyRequest(c, "POST", "/api/tasks/alerts/"+failed.ID+"/retry", policyOrigin, map[string]any{"attempts": 2, "password": c.password}, 409)
	if attempts.Load() != 2 {
		t.Fatal("replayed successful notification")
	}
}

func TestTaskAlertManualAndBoundedRetries(t *testing.T) {
	c := newTestClient(t)
	a := c.app
	c.login()
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(403)
	}))
	defer srv.Close()
	if err := a.st.SetSetting("webhook_url", srv.URL); err != nil {
		t.Fatal(err)
	}
	secret := newTOTPSecret()
	if err := a.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	a.notify("test event")
	rows, _ := a.alertHistory(time.Now())
	id := rows[0].ID
	path := "/api/tasks/alerts/" + id + "/retry"
	a.retryDueAlerts(rows[0].NextAt)
	rows, _ = a.alertHistory(time.Now())
	if rows[0].NextAt != rows[0].UpdatedAt+300 {
		t.Fatal("incorrect second retry delay")
	}
	a.retryDueAlerts(rows[0].NextAt)
	a.retryDueAlerts(time.Now().Unix() + 600)
	rows, _ = a.alertHistory(time.Now())
	if attempts.Load() != 3 || rows[0].NextAt != 0 || !rows[0].Retryable {
		t.Fatal("automatic retries unbounded")
	}
	body := map[string]any{"attempts": 3, "password": c.password}
	policyRequest(c, "POST", path, policyOrigin, body, 403)
	body["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	policyRequest(c, "POST", path, "https://wrong.example", body, 403)
	policyRequest(c, "POST", path, policyOrigin, body, 200)
	policyRequest(c, "POST", path, policyOrigin, body, 409)
	if attempts.Load() != 4 {
		t.Fatal("manual replay or origin bypass")
	}
	if err := a.st.SetSetting("webhook_url", srv.URL+"/changed"); err != nil {
		t.Fatal(err)
	}
	body["attempts"] = 4
	policyRequest(c, "POST", path, policyOrigin, body, 200)
	rows, _ = a.alertHistory(time.Now())
	if attempts.Load() != 4 || rows[0].Retryable || !strings.Contains(rows[0].Detail, "更改") {
		t.Fatal("retry reached a changed recipient")
	}
	events, err := a.st.ListSecurityEvents(10)
	if err != nil || events[0].Kind != "alert_retry" || events[0].Username != "admin" {
		t.Fatal("missing sanitized audit")
	}
}

func TestTaskAlertConcurrentAndExpired(t *testing.T) {
	c := newTestClient(t)
	a := c.app
	var attempts atomic.Int32
	claimed, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 2 {
			close(claimed)
			<-release
		}
		w.WriteHeader(503)
	}))
	defer srv.Close()
	if err := a.st.SetSetting("webhook_url", srv.URL); err != nil {
		t.Fatal(err)
	}
	a.notify("test alert")
	rows, _ := a.alertHistory(time.Now())
	x := rows[0]
	done := make(chan struct{})
	go func() { a.retryDueAlerts(x.NextAt); close(done) }()
	select {
	case <-claimed:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("retry did not start")
	}
	accepted, _ := a.retryAlert(x.ID, 1, true, time.Now().Unix())
	close(release)
	<-done
	if accepted || attempts.Load() != 2 {
		t.Fatal("in-flight retry duplicated")
	}
	a.retryDueAlerts(x.At + retryLifetime)
	rows, _ = a.alertHistory(time.Now())
	if rows[0].Retryable || rows[0].NextAt != 0 || attempts.Load() != 2 {
		t.Fatal("expired notification was retried")
	}
	if a.sendAlert(context.Background(), alertTarget{kind: "webhook", endpoint: srv.URL}, "渠道测试", "test") {
		t.Fatal("rejected test passed")
	}
	rows, _ = a.alertHistory(time.Now())
	if rows[0].Retryable || rows[0].NextAt != 0 {
		t.Fatal("test messages should never be repeated automatically")
	}
}
