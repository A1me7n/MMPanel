package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const providerTunnelID = "e33c5a39-c74a-4701-94da-0aa96e995af2"

func providerToken(account, id string) string {
	data, _ := json.Marshal(map[string]any{"a": account, "t": id, "s": make([]byte, 32)})
	return base64.StdEncoding.EncodeToString(data)
}

func TestTunnelProviderLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), cfTimeout)
	defer cancel()
	const apiToken = "fixture-secret"
	const collection = "/client/v4/accounts/acct/cfd_tunnel"
	const endpoint = collection + "/" + providerTunnelID
	const rules = `{"ingress":[{"service":"http_status:404"}]}`
	state := "inactive"
	encoded := providerToken("acct", providerTunnelID)
	configured := false
	mockCloudflare(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiToken || r.URL.RawQuery != "" {
			t.Fatal("unexpected credentials or query")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /client/v4/zones/zone":
			fmt.Fprint(w, `{"success":true,"result":{"id":"zone","account":{"id":"acct","name":"private-account"}}}`)
		case "POST " + collection:
			var req map[string]string
			if json.NewDecoder(r.Body).Decode(&req) != nil || len(req) != 2 || req["name"] != "panel" || req["config_src"] != "cloudflare" {
				t.Fatal("expected remote tunnel with no locally managed secret")
			}
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"account_tag":"acct","config_src":"cloudflare","name":"panel","token":%q}}`, providerTunnelID, encoded)
		case "GET " + endpoint:
			fmt.Fprintf(w, `{"success":true,"result":{"id":%q,"account_tag":"acct","remote_config":true,"status":%q,"deleted_at":null}}`, providerTunnelID, state)
		case "GET " + endpoint + "/token":
			fmt.Fprintf(w, `{"success":true,"result":%q}`, encoded)
		case "PUT " + endpoint + "/configurations":
			var req map[string]json.RawMessage
			if json.NewDecoder(r.Body).Decode(&req) != nil || len(req) != 1 || string(req["config"]) != rules {
				t.Fatal("invalid config payload")
			}
			configured = true
			fallthrough
		case "GET " + endpoint + "/configurations":
			if !configured {
				fmt.Fprintf(w, `{"success":true,"result":{"version":0,"tunnel_id":%q,"config":null}}`, providerTunnelID)
				return
			}
			fmt.Fprintf(w, `{"success":true,"result":{"version":1,"tunnel_id":%q,"source":"cloudflare","config":{"ingress":[{"service":"http_status:404"}],"warp-routing":{"enabled":false}}}}`, providerTunnelID)
		default:
			t.Fatal("unexpected API method or path")
		}
	})
	account, err := tunnelAccount(ctx, apiToken, "zone")
	if err != nil || account != "acct" {
		t.Fatal("could not resolve Cloudflare account")
	}
	ref, err := createTunnel(ctx, apiToken, account, "zone", "panel")
	if err != nil || ref != (tunnelRef{ID: providerTunnelID, Name: "panel", ZoneID: "zone", AccountID: account}) {
		t.Fatal("unexpected dedicated tunnel reference")
	}
	if data, _ := json.Marshal(ref); strings.Contains(string(data), encoded) || strings.Contains(string(data), apiToken) {
		t.Fatal("provider credential in tunnel reference")
	}
	for _, want := range []string{"inactive", "healthy", "degraded", "down"} {
		state = want
		if actual, err := tunnelState(ctx, apiToken, ref); err != nil || actual != want {
			t.Fatalf("failed to read %s status", want)
		}
	}
	if got, err := tunnelConnectorToken(ctx, apiToken, ref); err != nil || got != encoded {
		t.Fatal("unexpected connector credential")
	}
	if raw, v, err := readTunnelConfig(ctx, apiToken, ref); err != nil || v != 0 || string(raw) != "{}" {
		t.Fatal("unconfigured tunnel not recognized")
	}
	if err := putTunnelConfig(ctx, apiToken, ref, json.RawMessage(rules)); err != nil {
		t.Fatal(err)
	}
	if raw, v, err := readTunnelConfig(ctx, apiToken, ref); err != nil || v != 1 || !strings.Contains(string(raw), "warp-routing") {
		t.Fatal("provider defaults or version lost")
	}
}

func TestTunnelProviderRejectsInvalidRequests(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), cfTimeout)
	defer cancel()
	mockCloudflare(t, func(http.ResponseWriter, *http.Request) { t.Fatal("invalid request reached Cloudflare") })
	ref := tunnelRef{ID: providerTunnelID, AccountID: "acct", ZoneID: "zone", Name: "panel"}
	for _, raw := range []string{"", "../", "a%2Fb", "a/b", "x?key", "a#b", "bad\n"} {
		if _, err := tunnelAccount(ctx, "token", raw); err == nil {
			t.Fatal("invalid zone accepted")
		}
		if _, err := createTunnel(ctx, "token", raw, ref.ZoneID, ref.Name); err == nil {
			t.Fatal("invalid account accepted")
		}
	}
	for _, id := range []string{"", "../", "00000000-0000-0000-0000-000000000000", providerTunnelID + "/token", providerTunnelID + "?x", providerTunnelID + "\n"} {
		bad := ref
		bad.ID = id
		if _, err := tunnelConnectorToken(ctx, "token", bad); err == nil {
			t.Fatal("invalid UUID accepted")
		}
	}
	for _, cfg := range []string{"", "[]", "null", `{"ingress":[]`} {
		if err := putTunnelConfig(ctx, "token", ref, json.RawMessage(cfg)); err == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

func TestTunnelProviderRejectsMismatchedResponses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), cfTimeout)
	defer cancel()
	ref := tunnelRef{ID: providerTunnelID, AccountID: "acct", ZoneID: "zone", Name: "panel"}
	var result any
	status := 200
	mockCloudflare(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if status != 200 {
			fmt.Fprint(w, `{"success":false,"errors":[{"message":"sensitive-error"}]}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	})
	result = map[string]any{"id": "other", "account": map[string]string{"id": "acct"}}
	if _, err := tunnelAccount(ctx, "token", "zone"); err == nil {
		t.Fatal("wrong zone accepted")
	}
	for key, bad := range map[string]any{"id": "wrong", "account_tag": "elsewhere", "config_src": "local", "remote_config": false, "deleted_at": "2026-01-02T00:00:00Z", "status": "unknown"} {
		state := map[string]any{"id": ref.ID, "account_tag": "acct", "config_src": "cloudflare", "status": "healthy"}
		state[key] = bad
		result = state
		if _, err := tunnelState(ctx, "token", ref); err == nil {
			t.Fatalf("invalid tunnel %s accepted", key)
		}
	}
	missingSecret := base64.StdEncoding.EncodeToString([]byte(`{"a":"acct","t":"` + ref.ID + `"}`))
	for _, value := range []string{"", "x\ny", "not a secret", missingSecret, providerToken("other", ref.ID), providerToken("acct", "other")} {
		result = value
		if got, err := tunnelConnectorToken(ctx, "token", ref); got != "" || err == nil || value != "" && strings.Contains(err.Error(), value) {
			t.Fatal("invalid connector token accepted or disclosed")
		}
	}
	for key, bad := range map[string]any{"source": "local", "tunnel_id": "wrong", "version": nil, "config": nil} {
		cfg := map[string]any{"source": "cloudflare", "tunnel_id": ref.ID, "version": 1, "config": map[string]any{}}
		cfg[key] = bad
		result = cfg
		if _, _, err := readTunnelConfig(ctx, "token", ref); err == nil {
			t.Fatalf("invalid config %s accepted", key)
		}
		if err := putTunnelConfig(ctx, "token", ref, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("invalid write receipt %s accepted", key)
		}
	}
	for _, code := range []int{403, 404, 429} {
		status = code
		if _, err := tunnelAccount(ctx, "token", ref.ZoneID); err == nil || strings.Contains(err.Error(), "sensitive-error") || code == 403 && !strings.Contains(err.Error(), "Zone Read") {
			t.Fatalf("incorrect handling of zone HTTP %d", code)
		}
		if _, _, err := readTunnelConfig(ctx, "token", ref); err == nil || strings.Contains(err.Error(), "sensitive-error") || code == 403 && !strings.Contains(err.Error(), "Tunnel Write") {
			t.Fatalf("incorrect handling of Cloudflare HTTP %d", code)
		}
	}
}
