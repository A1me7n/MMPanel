package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestBatchDrafts(t *testing.T) {
	c := newTestClient(t)
	c.request("POST", "/api/servers/1/batch-inbounds", nil, 401)
	c.login()
	st := c.app.st
	srv, err := st.CreateServer("a", "a.example.test")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/servers/%d", srv.ID)
	plan, err := c.app.serverConfig(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	version := plan.snapshot.Version
	save := func(items []batchItem, status int) string {
		t.Helper()
		return c.request("POST", path+"/batch-inbounds", map[string]any{"version": version, "items": items}, status).Body.String()
	}
	v := batchItem{Profile: "vision", Name: "main", Port: 24443}
	x := batchItem{Profile: "xhttp", Name: "alternate", Port: 24444}
	w := batchItem{Profile: "ws", Name: "web", Port: 8443, CertName: "site"}
	tr := batchItem{Profile: "trojan", Name: "trojan", Port: 24445, DefaultCert: true}
	h := batchItem{Profile: "hy2", Name: "udp", Port: v.Port, CertName: "site"}
	if err := st.RecordAgentMode(srv.ID, true); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v}, 409)
	if err := st.RecordAgentMode(srv.ID, false); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v, w}, 400)
	save([]batchItem{v, {Profile: "xhttp", Name: x.Name, Port: v.Port}}, 409)
	save([]batchItem{v, {Profile: "vision", Name: x.Name, Port: x.Port}}, 409)
	save([]batchItem{v, {Profile: "xhttp", Name: v.Name, Port: x.Port}}, 409)
	save([]batchItem{v, {Profile: "custom", Name: x.Name, Port: x.Port}}, 400)
	save([]batchItem{v, {Profile: "ws", Name: w.Name, Port: w.Port}}, 400)
	leaf, key := localCertPair(t, srv.Address, time.Hour)
	if err := st.UpsertCert(&store.Cert{Name: "site", Domain: srv.Address, CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	mismatch := w
	mismatch.SNI = "other.example.test"
	save([]batchItem{v, mismatch}, 400)

	// Fail the final INSERT after the first one has run. No partial group
	// may survive even when the failure is inside SQLite.
	if _, err := st.DB().Exec(`CREATE TRIGGER fail_batch BEFORE INSERT ON inbounds
		WHEN NEW.name='alternate' BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	save([]batchItem{v, x}, 500)
	if _, err := st.DB().Exec("DROP TRIGGER fail_batch"); err != nil {
		t.Fatal(err)
	}
	if rows, err := st.ListInbounds(srv.ID); err != nil || len(rows) != 0 {
		t.Fatal("partial batch was saved")
	}

	items := []batchItem{v, x, w, tr, h}
	raw := save(items, 200)
	var response struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(raw), &response); err != nil || len(response.IDs) != len(items) ||
		strings.Contains(raw, "private_key") || strings.Contains(raw, "password") {
		t.Fatal("invalid draft response")
	}
	save(items, 409)
	c.request("POST", path+"/deploy?version="+version, nil, 409)
	latest, err := c.app.serverConfig(srv.ID)
	if err != nil || latest.applied != nil || latest.blocked != "" || len(latest.history) != 0 ||
		len(latest.snapshot.Inbounds) != 5 || version == latest.snapshot.Version {
		t.Fatal("expected five pending drafts")
	}
	spec := latest.snapshot.Inbounds
	for i, in := range spec {
		if in.ID != response.IDs[i] || !in.Enabled || in.Name != items[i].Name || in.ServerID != srv.ID {
			t.Fatalf("wrong draft %d", i)
		}
	}
	vision, xhttp := buildSpec(spec[0]), buildSpec(spec[1])
	if vision.Flow != "xtls-rprx-vision" || vision.UUID == "" || vision.UUID == xhttp.UUID ||
		vision.PrivateKey == "" || vision.PrivateKey == xhttp.PrivateKey || xhttp.Path == "" || xhttp.Flow != "" {
		t.Fatal("batch must use the normal per-node credential defaults")
	}
	if spec[4].Core != "sing-box" || buildSpec(spec[2]).CertName != "site" || buildSpec(spec[3]).CertName != "" {
		t.Fatal("TLS or sing-box mismatch")
	}
	version = latest.snapshot.Version
	save([]batchItem{{Profile: "xhttp", Name: "new", Port: v.Port}}, 409)
	save([]batchItem{{Profile: "xhttp", Name: "new", Port: 24448}}, 200)
}
