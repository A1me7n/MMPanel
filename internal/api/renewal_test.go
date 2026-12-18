package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestRenewalWindow(t *testing.T) {
	for _, tt := range []struct{ lifetime, before, warning int64 }{
		{90 * 24, 30 * 24, 7 * 24},
		{45 * 24, 15 * 24, 7 * 24},
		{160, 80, 24},
	} {
		// localCertPair sets NotBefore 24 hours before the test starts.
		leaf, _ := localCertPair(t, "example.test", time.Duration(tt.lifetime-24)*time.Hour)
		const end = 2_000_000_000
		due, warn := certWindows(store.CertificateRenewalInput{
			Cert: store.Cert{NotAfter: end}, Chain: []byte(leaf),
		})
		if due != end-tt.before*3600 || warn != end-tt.warning*3600 {
			t.Fatalf("%d hour lifetime scheduled at %d, %d", tt.lifetime, due, warn)
		}
	}
}

func renewalFixture(t *testing.T, c *testClient, provider, creds string, left time.Duration) certEntry {
	t.Helper()
	const domain = "edge.example.test"
	leaf, key := localCertPair(t, domain, left)
	item := &store.Cert{Name: "test", Domain: domain, Source: "acme", Provider: provider, CertPEM: leaf, KeyPEM: key}
	if provider == "http-01" {
		item.Source = "acme-http"
	}
	if _, err := checkCertificate(item); err != nil {
		t.Fatal(err)
	}
	meta := &store.ACMEMeta{CertName: item.Name, Domain: domain, Provider: provider, Email: "acme@example.test", Creds: creds}
	if err := c.app.st.SaveCertificate(item, nil, meta); err != nil {
		t.Fatal(err)
	}
	return renewalStatusForTest(t, c)
}

func renewalStatusForTest(t *testing.T, c *testClient) certEntry {
	t.Helper()
	body := c.request("GET", "/api/certs", nil, 200).Body.String()
	for _, secret := range []string{"-----BEGIN", "acme@example.test", "server_id", "cf_saved", "hidden-test-token", "creds"} {
		if strings.Contains(body, secret) {
			t.Fatal("certificate status included secret material")
		}
	}
	var result struct{ Data []certEntry }
	if err := json.Unmarshal([]byte(body), &result); err != nil || len(result.Data) != 1 {
		t.Fatal("invalid certificate list")
	}
	return result.Data[0]
}

func TestRenewalPolicyAndAutomaticRetry(t *testing.T) {
	c := newTestClient(t)
	c.request("POST", "/api/certs/1/renew", nil, 401)
	c.request("PUT", "/api/certs/1/renewal", nil, 401)
	c.login()
	item := renewalFixture(t, c, "http-01", `{"server_id":12}`, time.Hour)
	path := fmt.Sprintf("/api/certs/%d", item.ID)
	policy := map[string]any{"not_after": item.NotAfter, "enabled": false}
	now := map[string]any{"not_after": item.NotAfter, "confirm": true}
	c.request("POST", path+"/renew", policy, 400)
	c.request("PUT", path+"/renewal", now, 400)
	c.request("PUT", path+"/renewal", map[string]any{"not_after": item.NotAfter - 1, "enabled": true}, 409)
	c.request("PUT", path+"/renewal", policy, 200)
	c.app.renewCerts()
	s := renewalStatusForTest(t, c).Renewal
	if !s.Paused || s.NextAt != 0 || s.LastAttempt != 0 {
		t.Fatal("paused cert attempted automatic issuance")
	}
	policy["enabled"] = true
	c.request("PUT", path+"/renewal", policy, 200)
	c.app.updating.Store(true)
	c.app.renewCerts()
	if renewalStatusForTest(t, c).Renewal.LastAttempt != 0 {
		t.Fatal("ACME order started during an update")
	}
	c.app.updating.Store(false)
	c.app.renewCerts() // disconnected agent
	s = renewalStatusForTest(t, c).Renewal
	if s.LastAttempt == 0 || s.Failures != 1 || !strings.Contains(s.LastError, "不在线") || s.NextAt < s.LastAttempt+3600 {
		t.Fatalf("offline retry not scheduled: %+v", s)
	}
	c.app.renewCerts()
	if got := renewalStatusForTest(t, c); got.Renewal.Failures != 1 || got.NotAfter != item.NotAfter {
		t.Fatal("retry was not throttled or overwrote the old cert")
	}
	c.request("POST", path+"/renew", now, 429)
	c.request("DELETE", path, nil, 200)
	if c.app.st.GetSetting(fmt.Sprintf("cert_renewal_%d", item.ID)) != "" {
		t.Fatal("deletion retained renewal data")
	}
}

func TestRenewNowConcurrencyAndDirtyDraft(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	server, err := st.CreateServer("edge", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ws := mockDeploymentAgent(t, c, server)
	item := renewalFixture(t, c, "http-01", fmt.Sprintf(`{"server_id":%d}`, server.ID), 20*24*time.Hour)
	path := fmt.Sprintf("/api/certs/%d", item.ID)
	c.request("PUT", path+"/renewal", map[string]any{"enabled": false, "not_after": item.NotAfter}, 200)
	// A previously deployed listener still uses this alias. It was removed
	// from the draft, so a successful renewal must not push the draft.
	snap := &store.Deployment{Version: "applied", AppliedAt: 1, SourceHash: "changed",
		Inbounds: []store.Inbound{{ID: 1, ServerID: server.ID, Enabled: true, Protocol: "vless", Security: "tls", Params: `{"cert_name":"test"}`}}}
	if err := st.RecordDeployment(server.ID, store.DeploymentReceipt{At: 1, Version: "applied", OK: true}, snap); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"confirm": true, "not_after": item.NotAfter}
	c.request("POST", path+"/renew", body, 200)
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m msgOut
	if err := ws.ReadJSON(&m); err != nil || m.Type != "acme-http" || m.Domain != server.Address {
		t.Fatalf("missing ACME request: %v", err)
	}
	if !renewalStatusForTest(t, c).Renewal.Busy {
		t.Fatal("missing pending status")
	}
	c.request("POST", path+"/renew", body, 409)
	c.request("DELETE", path, nil, 409)
	c.request("PUT", path+"/renewal", map[string]any{"enabled": true, "not_after": item.NotAfter}, 409)
	leaf, key := localCertPair(t, server.Address, 89*24*time.Hour)
	if err := ws.WriteJSON(msgIn{Type: "result", ID: m.ID, OK: true, Cert: leaf, Key: key}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, busy := c.app.renewals.Load(item.ID); !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("renewal did not finish without deploying the dirty draft")
		}
		time.Sleep(5 * time.Millisecond)
	}
	result := renewalStatusForTest(t, c)
	s := result.Renewal
	if result.NotAfter <= item.NotAfter || !s.Paused || s.LastSuccess == 0 || s.LastError != "" || !s.ReviewNodes || len(s.PendingServers) != 1 || s.PendingServers[0] != server.ID {
		t.Fatalf("unexpected renewal state: %+v", s)
	}
	snap.AppliedAt = s.LastSuccess + 10
	if err := st.RecordDeployment(server.ID, store.DeploymentReceipt{At: snap.AppliedAt, Version: "applied", OK: true}, snap); err != nil {
		t.Fatal(err)
	}
	if renewalStatusForTest(t, c).Renewal.ReviewNodes {
		t.Fatal("stale review warning after a successful deployment")
	}
	c.request("POST", path+"/renew", body, 409)
	body["not_after"] = result.NotAfter
	c.request("POST", path+"/renew", body, 429)
	c.request("POST", "/api/certs", map[string]any{"name": "test", "cert_pem": leaf, "key_pem": key, "replace_id": result.ID}, 200)
	if renewalStatusForTest(t, c).Renewal != nil {
		t.Fatal("manual upload retained ACME policy")
	}
	c.request("POST", path+"/renew", body, 409)
}

func TestCloudflareRenewalStatus(t *testing.T) {
	c := newTestClient(t)
	c.login()
	item := renewalFixture(t, c, "cloudflare", store.SavedCloudflareCredentials, 89*24*time.Hour)
	if item.Renewal.Problem == "" {
		t.Fatal("missing CF token not reported")
	}
	c.request("POST", fmt.Sprintf("/api/certs/%d/renew", item.ID), map[string]any{"confirm": true, "not_after": item.NotAfter}, 409)
	if err := c.app.st.SetCFToken("hidden-test-token", "1"); err != nil {
		t.Fatal(err)
	}
	// A 90-day certificate is well outside the renewal window.
	if s := renewalStatusForTest(t, c).Renewal; s.Problem != "" || s.NextAt <= time.Now().Unix() {
		t.Fatal("CF reconnect not recognized")
	}
}

func TestAutomaticRenewalSyncsAppliedTLS(t *testing.T) {
	c := newTestClient(t)
	c.login()
	st := c.app.st
	server, err := st.CreateServer("edge", "edge.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ws := mockDeploymentAgent(t, c, server)
	renewalFixture(t, c, "http-01", fmt.Sprintf(`{"server_id":%d}`, server.ID), time.Hour)
	_, err = st.CreateInbound(&store.Inbound{ServerID: server.ID, Name: "live", Enabled: true, Port: 9443, Protocol: "hysteria2", Core: "sing-box", Security: "tls", Params: `{"cert_name":"test","password":"fake"}`})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.app.serverConfig(server.ID)
	if err != nil || p.blocked != "" {
		t.Fatalf("invalid plan: %v", err)
	}
	d := p.snapshot
	d.AppliedAt = 1
	if err := st.RecordDeployment(server.ID, store.DeploymentReceipt{At: 1, Version: d.Version, OK: true}, &d); err != nil {
		t.Fatal(err)
	}
	leaf, key := localCertPair(t, server.Address, 89*24*time.Hour)
	done := make(chan struct{})
	go func() { c.app.renewCerts(); close(done) }()
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	var order, apply msgOut
	if err := ws.ReadJSON(&order); err != nil || order.Type != "acme-http" {
		t.Fatalf("missing order: %v", err)
	}
	if err := ws.WriteJSON(msgIn{Type: "result", OK: true, ID: order.ID, Cert: leaf, Key: key}); err != nil {
		t.Fatal(err)
	}
	if err := ws.ReadJSON(&apply); err != nil || apply.Type != "apply" || len(apply.Files) != 2 ||
		apply.Files[0].Content != strings.TrimSpace(leaf) || apply.Files[1].Content != strings.TrimSpace(key) {
		t.Fatalf("fresh TLS material not delivered: %v", err)
	}
	if err := ws.WriteJSON(msgIn{Type: "result", OK: true, ID: apply.ID}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("automatic renewal still running")
	}
	after, err := st.GetDeployment(server.ID)
	if err != nil || after == nil || after.Version == d.Version || after.SourceHash != d.SourceHash {
		t.Fatal("automatic sync should only update TLS material")
	}
	s := renewalStatusForTest(t, c).Renewal
	if s.LastSuccess == 0 || s.LastError != "" || s.ReviewNodes || s.NextAt <= time.Now().Unix() {
		t.Fatalf("invalid next renewal after successful sync: %+v", s)
	}
}
