package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mmpanel/internal/store"
)

var cfClient = &http.Client{Timeout: 20 * time.Second}

func cfAPI(token, method, path string, body any) (map[string]any, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "https://api.cloudflare.com/client/v4"+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cfClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("Cloudflare 返回非 JSON (HTTP %d)", resp.StatusCode)
	}
	if ok, _ := out["success"].(bool); !ok {
		msg := "Cloudflare API 失败"
		if errs, ok := out["errors"].([]any); ok && len(errs) > 0 {
			if e0, ok := errs[0].(map[string]any); ok {
				if m, ok := e0["message"].(string); ok {
					msg = m
				}
			}
		}
		return out, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func cfZones(token string) ([]map[string]any, error) {
	out, err := cfAPI(token, "GET", "/zones?per_page=50", nil)
	if err != nil {
		return nil, err
	}
	var zones []map[string]any
	if res, ok := out["result"].([]any); ok {
		for _, z := range res {
			if zm, ok := z.(map[string]any); ok {
				zones = append(zones, map[string]any{"name": zm["name"], "id": zm["id"], "status": zm["status"]})
			}
		}
	}
	return zones, nil
}

// hCFToken 保存并验证 Cloudflare API Token，返回账号下的域名列表
func (a *API) hCFToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok = a.st.GetSetting("cf_api_token")
	}
	if tok == "" {
		writeErr(w, 400, "请填 Cloudflare API Token")
		return
	}
	if _, err := cfAPI(tok, "GET", "/user/tokens/verify", nil); err != nil {
		writeErr(w, 400, "Token 验证失败: "+err.Error())
		return
	}
	zones, err := cfZones(tok)
	if err != nil {
		writeErr(w, 400, "读取域名列表失败: "+err.Error()+"（Token 需要 Zone:Read + DNS:Edit 权限）")
		return
	}
	_ = a.st.SetSetting("cf_api_token", tok)
	_ = a.st.SetSetting("cf_token_verified_at", fmt.Sprint(time.Now().Unix()))
	writeJSON(w, map[string]any{"ok": true, "zones": zones})
}

func (a *API) hCFZones(w http.ResponseWriter, r *http.Request) {
	tok := a.st.GetSetting("cf_api_token")
	if tok == "" {
		writeJSON(w, map[string]any{"ok": true, "zones": []any{}, "configured": false})
		return
	}
	zones, err := cfZones(tok)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "zones": zones, "configured": true,
		"verified_at": a.st.GetSetting("cf_token_verified_at")})
}

// hCFIssue 用已保存的 Cloudflare Token 走 DNS-01 签证书
func (a *API) hCFIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		Email  string `json:"email"`
		Name   string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	req.Domain = strings.TrimSpace(req.Domain)
	req.Email = strings.TrimSpace(req.Email)
	if req.Domain == "" {
		writeErr(w, 400, "domain 必填")
		return
	}
	tok := a.st.GetSetting("cf_api_token")
	if tok == "" {
		writeErr(w, 400, "还没保存 Cloudflare Token")
		return
	}
	if req.Email == "" {
		req.Email = "admin@" + req.Domain
	}
	if req.Name == "" {
		req.Name = strings.ReplaceAll(req.Domain, "*.", "wildcard-")
	}
	creds := map[string]string{"CLOUDFLARE_DNS_API_TOKEN": tok}
	certPEM, keyPEM, notAfter, err := a.issueCert(req.Domain, req.Email, "cloudflare", creds)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c := &store.Cert{Name: req.Name, Domain: req.Domain, CertPEM: certPEM, KeyPEM: keyPEM,
		Source: "acme", Provider: "cloudflare", NotAfter: notAfter, CreatedAt: time.Now().Unix()}
	if err := a.st.UpsertCert(c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = a.st.SaveACMEMeta(&store.ACMEMeta{CertName: req.Name, Domain: req.Domain, Email: req.Email,
		Provider: "cloudflare", Creds: `{"CLOUDFLARE_DNS_API_TOKEN":"` + tok + `"}`})
	a.redeployCertUsers(req.Name)
	writeJSON(w, map[string]any{"ok": true, "not_after": notAfter})
}

var _ = url.QueryEscape
