package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type cfTestTransport func(*http.Request) (*http.Response, error)

func (f cfTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Intercept transport instead of overriding the API origin. No test uses
// external DNS, Cloudflare credentials, or a live ACME server.
func mockCloudflare(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	old := cfClient.Transport
	t.Cleanup(func() { cfClient.Transport = old })
	cfClient.Transport = cfTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.cloudflare.com" || !strings.HasPrefix(r.URL.Path, "/client/v4/") {
			t.Fatal("unexpected Cloudflare target")
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || strings.Contains(r.URL.String(), "secret") {
			t.Fatal("invalid token placement")
		}
		if _, ok := r.Context().Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		rec := httptest.NewRecorder()
		handler(rec, r)
		return rec.Result(), nil
	})
}

func TestCFConnection(t *testing.T) {
	c := newTestClient(t)
	const tokenPath = "/api/cf/token"
	const zonePath = "/api/cf/zones"
	for _, ep := range []string{"POST " + tokenPath, "DELETE " + tokenPath, "GET " + zonePath, "POST /api/certs/cf", "POST /api/cf/dns/preview", "POST /api/cf/dns/apply"} {
		method, path, _ := strings.Cut(ep, " ")
		c.request(method, path, nil, 401)
	}
	c.login()
	c.request("POST", tokenPath, map[string]string{"token": "over-http"}, 403)
	if !strings.Contains(c.request("GET", zonePath, nil, 200).Body.String(), `"configured":false`) {
		t.Fatal("fresh panel should not be connected")
	}
	mockCloudflare(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/client/v4/zones" || r.Method != "GET" {
			t.Fatal("token check attempted access outside zones")
		}
		switch r.Header.Get("Authorization") {
		case "Bearer active-secret":
			page := r.URL.Query().Get("page")
			if page != "1" && page != "2" {
				t.Fatal("unexpected page")
			}
			fmt.Fprintf(w, `{"success":true,"result":[{"id":"id%s","name":"example%s.test","status":"active","account":{"name":"private-account"}}],"result_info":{"page":%s,"total_pages":2,"total_count":2}}`, page, page, page)
		case "Bearer empty-secret":
			fmt.Fprint(w, `{"success":true,"result":[]}`)
		case "Bearer redirect-secret":
			w.Header().Set("Location", "https://wrong.example.test/")
			w.WriteHeader(302)
		case "Bearer broken-secret":
			fmt.Fprint(w, `{"success":true,"result":[{"id":"zone","name":"example.test","status":"active"}],"result_info":{"total_count":5}}`)
		default:
			w.WriteHeader(403)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"private <bad-secret>"}]}`)
		}
	})
	post := func(token string, status int) string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": token})
		r := httptest.NewRequest("POST", "https://panel.example.test"+tokenPath, strings.NewReader(string(body)))
		r.AddCookie(c.session)
		rec := httptest.NewRecorder()
		c.app.ServeHTTP(rec, r)
		if rec.Code != status {
			t.Fatalf("unexpected token response %d, want %d", rec.Code, status)
		}
		if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "private") {
			t.Fatal("provider error or credentials leaked")
		}
		return rec.Body.String()
	}
	for _, data := range []string{post("active-secret", 200), c.request("GET", zonePath, nil, 200).Body.String()} {
		if !strings.Contains(data, "example2.test") || !strings.Contains(data, `"configured":true`) || strings.Contains(data, "private") || strings.Contains(data, "secret") {
			t.Fatal("zone pagination or allowlist failed")
		}
	}
	for _, token := range []string{"bad-secret", "empty-secret", "redirect-secret", "broken-secret", "not valid"} {
		post(token, 400)
	}
	c.request("DELETE", tokenPath, map[string]bool{"confirm": false}, 400)
	st := c.app.st
	if st.GetSetting("cf_api_token") != "active-secret" || st.GetSetting("cf_token_verified_at") == "" {
		t.Fatal("failed operation changed saved credential")
	}
	c.request("DELETE", tokenPath, map[string]bool{"confirm": true}, 200)
	if st.GetSetting("cf_api_token") != "" || st.GetSetting("cf_token_verified_at") != "" {
		t.Fatal("unlink did not remove token")
	}
	c.request("POST", "/api/certs/cf", map[string]string{"domain": "node.example.test"}, 400)
}

func TestCFDNSReview(t *testing.T) {
	c := newTestClient(t)
	c.login()
	const host = "edge.example.test"
	const preview = "/api/cf/dns/preview"
	const apply = "/api/cf/dns/apply"
	const apiRecords = "/client/v4/zones/main/dns_records"
	st := c.app.st
	if err := st.SetCFToken("active-secret", "1"); err != nil {
		t.Fatal(err)
	}
	var records = []cfRecord{}
	var writes int
	zone := cfZone{ID: "main", Name: "example.test", Status: "active"}
	mockCloudflare(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /client/v4/zones":
			writeJSON(w, map[string]any{"success": true, "result": []cfZone{zone, {ID: "sub", Name: "branch.example.test", Status: "active"}}})
		case "GET " + apiRecords:
			if r.URL.Query().Get("name") != host {
				t.Fatal("name was not constrained to the reviewed host")
			}
			writeJSON(w, map[string]any{"success": true, "result": records})
		case "POST " + apiRecords:
			writes++
			var v cfRecord
			if json.NewDecoder(r.Body).Decode(&v) != nil || v.Name != host || v.Type != "A" || v.Content != "192.0.2.1" || v.Proxied || v.TTL != 1 || v.ID != "" {
				t.Fatal("wrong create payload")
			}
			v.ID = "our-id"
			records = []cfRecord{v}
			writeJSON(w, map[string]any{"success": true, "result": v})
		case "PATCH " + apiRecords + "/our-id":
			writes++
			var patch map[string]any
			if json.NewDecoder(r.Body).Decode(&patch) != nil || len(patch) != 2 || patch["content"] != "192.0.2.2" || patch["proxied"] != false {
				t.Fatal("PATCH must preserve metadata and TTL")
			}
			records[0].Content = "192.0.2.2"
			writeJSON(w, map[string]any{"success": true, "result": records[0]})
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})
	req := cfDNSRequest{ZoneID: "main", Name: host, Type: "A"}
	inspect := func(action string) cfDNSPlan {
		t.Helper()
		rec := c.request("POST", preview, req, 200)
		var p cfDNSPlan
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.Action != action || !p.OK || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("expected %s preview, got %s", action, rec.Body.String())
		}
		if (action == "create" || action == "update") != (p.Revision != "") {
			t.Fatal("revision must be available only for writable plans")
		}
		return p
	}
	inspect("inspect")
	req.Content = "192.0.2.1"
	create := inspect("create")
	req.Revision = create.Revision
	c.request("POST", apply, req, 400)
	req.Confirm = true
	tamper := req
	tamper.Proxied = true
	c.request("POST", apply, tamper, 409)
	tamper = req
	tamper.Revision = create.signature("active-secret", time.Now().Unix()-301)
	c.request("POST", apply, tamper, 409)
	if err := st.SetCFToken("replacement-secret", "2"); err != nil {
		t.Fatal(err)
	}
	c.request("POST", apply, req, 409)
	if writes != 0 {
		t.Fatal("unconfirmed or stale preview was written")
	}
	req.Revision = inspect("create").Revision
	c.request("POST", apply, req, 200)
	c.request("POST", apply, req, 409)
	inspect("unchanged")
	records[0].TTL = 3600
	req.Content = "192.0.2.2"
	p := inspect("update")
	if p.Desired.TTL != 3600 {
		t.Fatal("custom DNS TTL lost")
	}
	req.Revision = p.Revision
	records[0].Modified = "later"
	c.request("POST", apply, req, 409)
	records[0].Content = "192.0.2.4"
	c.request("POST", apply, req, 409)
	req.Revision = inspect("update").Revision
	c.request("POST", apply, req, 200)
	if writes != 2 {
		t.Fatalf("expected exactly two writes, got %d", writes)
	}
	req.Content = "192.0.2.3"
	a := records[0]
	other := a
	other.ID = "other"
	records = []cfRecord{a, other}
	inspect("blocked")
	records = []cfRecord{{ID: "alias", Type: "CNAME", Name: host, Content: "target.example.test", TTL: 1}}
	inspect("blocked")
	records = []cfRecord{{ID: "v6", Type: "AAAA", Name: host, Content: "2001:db8::1234", Proxied: true, TTL: 1}}
	inspect("blocked")
	req.Proxied = true
	inspect("create")
	req.Type = "AAAA"
	req.Content = "2001:db8::1234"
	inspect("unchanged")
	req.Proxied = false
	inspect("update")
	zone.Status = "pending"
	inspect("blocked")
	for _, name := range []string{"badexample.test", "edge.example.test.fake", "a.branch.example.test", "*.example.test", "a.example.test/path", "example.test:443"} {
		invalid := req
		invalid.Name = name
		c.request("POST", preview, invalid, 400)
	}
	for _, addr := range []string{"127.0.0.1", "192.0.2.1", "::", "::1", "fe80::1%eth0", "::ffff:192.0.2.1", "[2001:db8::1]:443"} {
		invalid := req
		invalid.Content = addr
		c.request("POST", preview, invalid, 400)
	}
	for _, domain := range []string{"*.badexample.test", "child.branch.example.test", "*.example.test"} {
		c.request("POST", "/api/certs/cf", map[string]string{"zone_id": "main", "domain": domain}, 400)
	}
	if writes != 2 {
		t.Fatal("unexpected DNS mutation")
	}
}
