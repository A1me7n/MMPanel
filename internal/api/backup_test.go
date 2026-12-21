package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

const restoreURL = "/api/backup/restore"

func requestUpload(t *testing.T, c *testClient, data []byte, size int64, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, restoreURL, bytes.NewReader(data))
	r.ContentLength = size
	r.Header.Set("Content-Type", "application/octet-stream")
	r.AddCookie(c.session)
	w := httptest.NewRecorder()
	c.app.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("upload got %d, want %d (%s)", w.Code, want, w.Body.String())
	}
	return w
}

func readRestorePlan(t *testing.T, w *httptest.ResponseRecorder) *store.RestorePlan {
	t.Helper()
	var status store.RestoreStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	return status.Plan
}

func TestBackupAndRestoreAPI(t *testing.T) {
	c := newTestClient(t)
	for method, path := range map[string]string{"GET": restoreURL, "POST": restoreURL, "DELETE": restoreURL} {
		c.request(method, path, nil, 401)
	}
	c.request("POST", restoreURL+"/confirm", nil, 401)
	c.request("GET", "/api/backup/download", nil, 401)
	c.login()
	snapshot := c.request("GET", "/api/backup/download", nil, 200)
	if !strings.Contains(snapshot.Header().Get("Cache-Control"), "no-store") || bytes.Contains(snapshot.Body.Bytes(), []byte(c.session.Value)) {
		t.Fatal("backup cache or session exposure")
	}
	events, err := c.app.st.ListSecurityEvents(1)
	if err != nil || len(events) != 1 || events[0].Kind != "backup_download" || events[0].Username != "admin" || events[0].Detail != "" {
		t.Fatal("missing sanitized backup download event")
	}
	data := snapshot.Body.Bytes()
	requestUpload(t, c, nil, store.MaxRestoreSize+1, 413)
	requestUpload(t, c, []byte("SQLite format 3"), -1, 400)
	plan := readRestorePlan(t, requestUpload(t, c, data, -1, 200))
	if plan == nil || plan.State != "staged" || plan.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || plan.Size != int64(len(data)) {
		t.Fatalf("invalid plan %+v", plan)
	}
	requestUpload(t, c, data, -1, 409)
	if err := c.app.st.ApplyPendingRestore(c.app.dbPath); err != nil {
		t.Fatal(err)
	}
	if p := readRestorePlan(t, c.request("GET", restoreURL, nil, 200)); p == nil || p.ID != plan.ID || p.State != "staged" {
		t.Fatal("unconfirmed plan was lost or applied")
	}
	c.request("DELETE", restoreURL, map[string]string{"id": "../../db"}, 409)
	confirm := restoreURL + "/confirm"
	c.request("POST", confirm, map[string]string{"id": plan.ID, "password": strings.Repeat("a", 5000)}, 400)
	c.request("POST", confirm, map[string]string{"id": plan.ID, "path": "forbidden"}, 400)
	c.request("POST", confirm, map[string]string{"id": plan.ID, "password": "incorrect"}, 403)
	c.request("POST", confirm, map[string]string{"id": "wrong", "password": c.password}, 409)
	secret := newTOTPSecret()
	if err := c.app.st.SetSetting("totp_secret", secret); err != nil {
		t.Fatal(err)
	}
	req := map[string]string{"id": plan.ID, "password": c.password}
	c.request("POST", confirm, req, 403)
	req["code"] = totpCode(secret, uint64(time.Now().Unix()/30))
	pending := readRestorePlan(t, c.request("POST", confirm, req, 200))
	if pending == nil || pending.ID != plan.ID || pending.State != "pending" {
		t.Fatal("not pending")
	}
	c.request("POST", confirm, req, 409)
	if p := readRestorePlan(t, c.request("DELETE", restoreURL, map[string]string{"id": plan.ID}, 200)); p != nil {
		t.Fatal("cancel retained plan")
	}
	if err := c.app.st.ApplyPendingRestore(c.app.dbPath); err != nil {
		t.Fatal(err)
	}
	c.request("GET", "/api/me", nil, 200)
}

func TestRestoreConfirmThrottling(t *testing.T) {
	c := newTestClient(t)
	c.login()
	data := c.request("GET", "/api/backup/download", nil, 200).Body.Bytes()
	plan := readRestorePlan(t, requestUpload(t, c, data, -1, 200))
	for i := 0; i < 5; i++ {
		c.request("POST", restoreURL+"/confirm", map[string]string{"id": plan.ID, "password": "incorrect"}, 403)
	}
	c.request("POST", restoreURL+"/confirm", map[string]string{"id": plan.ID, "password": c.password}, 403)
	if p := readRestorePlan(t, c.request("GET", restoreURL, nil, 200)); p == nil || p.State != "staged" {
		t.Fatal("throttled confirmation changed plan")
	}
}
