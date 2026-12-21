package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
)

const cfOrigin = "https://api.cloudflare.com/client/v4"
const cfTimeout = 25 * time.Second

// Only send credentials to the fixed API origin, including on redirects.
// Do not forward provider error text, headers or request bodies to the browser.
var cfClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// An apply must compare and write using the same account. Serialize local
// writes (including token replacement), but never lock out reads.
var cfWriteMu sync.Mutex
var cfID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var cfPermissionDenied = errors.New("Cloudflare 拒绝了请求，请检查令牌有效期、允许的 IP、区域读取和 DNS 权限")
var cfBadResponse = errors.New("Cloudflare 返回的数据不完整，请稍后重试")

type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Paused bool   `json:"paused,omitempty"`
}

type cfPage struct {
	Page       int `json:"page"`
	TotalPages int `json:"total_pages"`
	TotalCount int `json:"total_count"`
}

func cfCall(ctx context.Context, token, method, path string, body, result any) (cfPage, error) {
	var rdr io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return cfPage{}, errors.New("Cloudflare 请求参数错误")
		}
		rdr = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfOrigin+path, rdr)
	if err != nil {
		return cfPage{}, errors.New("Cloudflare 请求地址错误")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cfClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return cfPage{}, errors.New("连接 Cloudflare 超时")
		}
		return cfPage{}, errors.New("连接 Cloudflare 失败，请检查主控网络")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(data) > 2<<20 {
		return cfPage{}, cfBadResponse
	}
	var envelope struct {
		Success bool            `json:"success"`
		Info    cfPage          `json:"result_info"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Code int `json:"code"`
		} `json:"errors"`
	}
	err = json.Unmarshal(data, &envelope)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || !envelope.Success {
		if resp.StatusCode == 429 {
			return cfPage{}, errors.New("Cloudflare API 请求过于频繁，请稍后重试")
		}
		code := 0
		if len(envelope.Errors) > 0 {
			code = envelope.Errors[0].Code
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 || code == 10000 || code == 9109 || code == 6003 {
			return cfPage{}, cfPermissionDenied
		}
		if code != 0 {
			return cfPage{}, fmt.Errorf("Cloudflare 请求失败（HTTP %d，错误码 %d）", resp.StatusCode, code)
		}
		return cfPage{}, fmt.Errorf("Cloudflare 请求失败（HTTP %d）", resp.StatusCode)
	}
	if bytes.Equal(envelope.Result, []byte("null")) || json.Unmarshal(envelope.Result, result) != nil {
		return cfPage{}, cfBadResponse
	}
	return envelope.Info, nil
}

// Read every page before deciding a name is free, including when there are
// many non-address records at the apex.
func cfList[T any](ctx context.Context, token, path string, query url.Values) ([]T, error) {
	const perPage = 50
	query.Set("per_page", strconv.Itoa(perPage))
	rows := []T{}
	for page := 1; page <= 200; page++ {
		query.Set("page", strconv.Itoa(page))
		var part []T
		info, err := cfCall(ctx, token, "GET", path+"?"+query.Encode(), nil, &part)
		if err != nil {
			return nil, err
		}
		if info.Page != 0 && info.Page != page {
			return nil, cfBadResponse
		}
		rows = append(rows, part...)
		if page >= info.TotalPages {
			if info.TotalCount > 0 && info.TotalCount != len(rows) || info.TotalPages == 0 && len(part) >= perPage && info.TotalCount == 0 {
				return nil, cfBadResponse
			}
			return rows, nil
		}
		if len(part) == 0 {
			return nil, cfBadResponse
		}
	}
	return nil, errors.New("Cloudflare 记录过多，请缩小令牌权限范围")
}

func cfZones(ctx context.Context, token string) ([]cfZone, error) {
	zones, err := cfList[cfZone](ctx, token, "/zones", url.Values{})
	if err != nil {
		return nil, err
	}
	for i, z := range zones {
		if !cfID.MatchString(z.ID) || z.Name == "" || z.Status == "" {
			return nil, cfBadResponse
		}
		zones[i].Name = strings.ToLower(strings.TrimSuffix(z.Name, "."))
	}
	return zones, nil
}

func cfDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "请求格式错误")
		return false
	}
	return true
}

func (a *API) cfSavedToken(w http.ResponseWriter) string {
	token, err := a.st.ReadSetting("cf_api_token")
	if err != nil {
		writeErr(w, 500, "读取 Cloudflare 令牌失败")
		return ""
	}
	if token == "" {
		writeErr(w, 400, "请先连接 Cloudflare")
	}
	return token
}

// Listing the zones verifies the permission we actually need. The older
// /user/tokens/verify endpoint rejects valid account-owned API tokens.
func (a *API) hCFToken(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil && !localAddress(r.RemoteAddr) && !isTunnelRequest(r) {
		writeErr(w, 403, "请通过 HTTPS 或本机访问面板后再连接 Cloudflare")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	cfWriteMu.Lock()
	defer cfWriteMu.Unlock()
	token := strings.TrimSpace(req.Token)
	if token == "" {
		token = a.cfSavedToken(w)
		if token == "" {
			return
		}
	}
	if len(token) > 2048 || strings.IndexFunc(token, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
		writeErr(w, 400, "令牌格式无效，请粘贴不带 Bearer 前缀的 API Token")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	zones, err := cfZones(ctx, token)
	if err != nil {
		writeErr(w, 400, "验证令牌失败，"+err.Error())
		return
	}
	if len(zones) == 0 {
		writeErr(w, 400, "未读取到可用区域，请检查令牌的区域范围和读取权限。原令牌未更改。")
		return
	}
	at := strconv.FormatInt(time.Now().Unix(), 10)
	var event store.SecurityEvent
	if strings.TrimSpace(req.Token) != "" {
		event = requestEvent(r, "cf_token_saved", "Cloudflare")
	}
	if err := a.st.SetCFTokenWithAudit(token, at, event); err != nil {
		writeErr(w, 500, "保存 Cloudflare 令牌失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "configured": true, "verified_at": at, "zones": zones})
}

func (a *API) hCFDisconnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "请确认断开后相关证书自动续期将暂停")
		return
	}
	cfWriteMu.Lock()
	defer cfWriteMu.Unlock()
	if err := a.st.SetCFTokenWithAudit("", "", requestEvent(r, "cf_token_removed", "Cloudflare")); err != nil {
		writeErr(w, 500, "断开 Cloudflare 失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "configured": false, "verified_at": "", "zones": []cfZone{}})
}

func (a *API) hCFZones(w http.ResponseWriter, r *http.Request) {
	token, err := a.st.ReadSetting("cf_api_token")
	if err != nil {
		writeErr(w, 500, "读取 Cloudflare 令牌失败")
		return
	}
	if token == "" {
		writeJSON(w, map[string]any{"ok": true, "configured": false, "verified_at": "", "zones": []cfZone{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	zones, err := cfZones(ctx, token)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "configured": true, "zones": zones, "verified_at": a.st.GetSetting("cf_token_verified_at")})
}

// A domain can be delegated to a child zone. Require an exact zone label
// boundary and use the most specific zone visible to the supplied credential.
func cfFindZone(w http.ResponseWriter, ctx context.Context, token, id, name string) (cfZone, bool) {
	zones, err := cfZones(ctx, token)
	if err != nil {
		writeErr(w, 502, err.Error())
		return cfZone{}, false
	}
	var match cfZone
	for _, z := range zones {
		if name != z.Name && !strings.HasSuffix(name, "."+z.Name) {
			continue
		}
		if len(z.Name) > len(match.Name) || (z.Name == match.Name && z.ID == id) {
			match = z
		}
	}
	if match.ID == "" || (id != "" && id != match.ID) {
		writeErr(w, 400, "域名与所选 Cloudflare 区域不匹配，请检查子域授权")
		return cfZone{}, false
	}
	return match, true
}

func (a *API) hCFIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain    string `json:"domain"`
		Email     string `json:"email"`
		Name      string `json:"name"`
		ZoneID    string `json:"zone_id"`
		ReplaceID int64  `json:"replace_id"`
	}
	if !cfDecode(w, r, &req) {
		return
	}
	domain, err := normalizeCertDomain(req.Domain, true, false)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	token := a.cfSavedToken(w)
	if token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfTimeout)
	defer cancel()
	host := strings.TrimPrefix(domain, "*.")
	zone, ok := cfFindZone(w, ctx, token, req.ZoneID, host)
	if !ok {
		return
	}
	if zone.Status != "active" {
		writeErr(w, 400, "所选区域尚未激活，请先在 Cloudflare 核对域名服务器")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.ReplaceAll(domain, "*.", "wildcard-")
	}
	email := strings.TrimSpace(req.Email)
	a.issueSavedCF(w, name, domain, email, req.ReplaceID, token)
}
