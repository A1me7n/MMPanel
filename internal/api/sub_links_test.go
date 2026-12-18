package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"mmpanel/internal/store"
)

func TestSubscriptionSummaryAndPrivateLinks(t *testing.T) {
	c := newTestClient(t)
	const root = "/api/subscriptions"
	const origin = "https://links.example.test:8443/prefix"
	legacy, err := c.app.st.CreateSub("phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Token = strings.Repeat("a", 24)
	if _, err = c.app.st.DB().Exec("UPDATE subscriptions SET token=? WHERE id=?", legacy.Token, legacy.ID); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("%s/%d", root, legacy.ID)
	assertPrivate := func(rec *httptest.ResponseRecorder, forbidden ...string) {
		t.Helper()
		if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("subscription response can be cached")
		}
		for _, s := range forbidden {
			if s != "" && strings.Contains(rec.Body.String(), s) {
				t.Fatal("unexpected disclosure of a subscription credential")
			}
		}
	}
	assertPrivate(c.request("POST", path+"/link", nil, 401), legacy.Token)
	assertPrivate(c.request("GET", root+"?summary=1", nil, 401), legacy.Token)
	c.login()
	created := c.request("POST", root+"?summary=1", map[string]string{"name": "tablet"}, 200)
	assertPrivate(created, `"token"`, legacy.Token)
	var result struct{ Data store.Subscription }
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || result.Data.ID == 0 {
		t.Fatal("summary omitted created ID")
	}
	modern, err := c.app.st.GetSub(result.Data.ID)
	if err != nil || modern == nil || len(modern.Token) != 48 {
		t.Fatal("summary create did not retain a 192-bit token in storage")
	}
	list := func(wantLegacy []int64, current string) {
		t.Helper()
		rec := c.request("GET", root+"?summary=1", nil, 200)
		assertPrivate(rec, `"token"`, `"link"`, legacy.Token, modern.Token, current)
		var response struct {
			Data      []store.Subscription
			LegacyIDs []int64 `json:"legacy_ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || len(response.Data) != 2 || response.LegacyIDs == nil || !slices.Equal(response.LegacyIDs, wantLegacy) {
			t.Fatal("wrong legacy subscription metadata")
		}
		// Unflagged requests preserve the response used by older clients.
		full := c.request("GET", root, nil, 200)
		assertPrivate(full)
		if !strings.Contains(full.Body.String(), current) || !strings.Contains(full.Body.String(), modern.Token) {
			t.Fatal("legacy list response lost credentials")
		}
	}
	list([]int64{legacy.ID}, legacy.Token)
	assertPrivate(c.request("POST", root+"/999/link", nil, 404), legacy.Token, modern.Token)
	assertPrivate(c.request("POST", path+"/link?format=bad", nil, 400), legacy.Token, modern.Token)
	assertPrivate(c.request("POST", path+"/link?origin=javascript%3Aalert%281%29", nil, 400), legacy.Token, modern.Token)
	c.request("PUT", root+"/base-url", map[string]string{"base_url": origin + "/"}, 200)
	copyLink := func(token, format, suffix string) string {
		t.Helper()
		rec := c.request("POST", path+"/link?format="+format+"&origin="+url.QueryEscape("https://other.example.test"), nil, 200)
		assertPrivate(rec, modern.Token, `"token"`)
		var response struct{ Link string }
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Link != origin+"/sub/"+token+suffix {
			t.Fatal("link must contain only the chosen subscription on its configured origin")
		}
		return strings.TrimPrefix(response.Link, origin)
	}
	oldURL := copyLink(legacy.Token, "v2ray", "?format=v2ray")
	c.request("GET", oldURL, nil, 200)
	rotated := c.request("POST", path+"/rotate?summary=1", nil, 200)
	fresh, err := c.app.st.GetSub(legacy.ID)
	if err != nil || fresh == nil || len(fresh.Token) != 48 || fresh.Token == legacy.Token {
		t.Fatal("failed to rotate a legacy subscription")
	}
	assertPrivate(rotated, `"token"`, legacy.Token, modern.Token, fresh.Token)
	list([]int64{}, fresh.Token)
	c.request("GET", oldURL, nil, 404)
	currentURL := copyLink(fresh.Token, "auto", "")
	c.request("GET", currentURL, nil, 200)
	updated := c.request("PUT", path+"?summary=1", map[string]int64{"expire_at": time.Now().Add(-time.Hour).Unix()}, 200)
	assertPrivate(updated, `"token"`, fresh.Token, modern.Token)
	assertPrivate(c.request("GET", currentURL, nil, 403), fresh.Token, modern.Token)
	c.request("GET", "/sub/"+modern.Token, nil, 200)
}

func TestChangedPasswordBlocksStoredLinkSessions(t *testing.T) {
	c := newTestClient(t)
	s, err := c.app.st.CreateSub("phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("/api/subscriptions/%d/link", s.ID)
	c.login()
	previous := c.session
	c.login()
	current := c.session
	next := "Test-only-replacement-password"
	rec := c.request("POST", "/api/password", map[string]string{"old": c.password, "new": next}, 200)
	cleared := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "mmp_s" && cookie.MaxAge < 0 && cookie.Value == "" {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("password change did not clear browser session")
	}
	c.session = previous
	c.request("POST", link, nil, 401)
	c.session = current
	c.request("POST", link, nil, 401)
	c.password = next
	c.login()
	c.request("POST", link, nil, 200)
}
