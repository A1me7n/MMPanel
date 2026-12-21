package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"mmpanel/internal/store"
)

func (a *API) registerCostRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/costs", a.auth(a.hCosts))
	m.HandleFunc("PUT /api/costs/{id}", a.auth(a.hSaveCost))
}

func (a *API) hCosts(w http.ResponseWriter, r *http.Request) {
	rows, err := a.st.ServerCosts(time.Now())
	if err != nil {
		writeErr(w, 500, "读取 VPS 资产失败")
		return
	}
	for i := range rows {
		if !validCostURL(rows[i].ManagementURL) {
			rows[i].ManagementURL = ""
		}
	}
	writeJSON(w, map[string]any{"ok": true, "data": rows})
}

// Only used as a browser link. The server never resolves or requests it.
func validCostURL(raw string) bool {
	if raw == "" {
		return true
	}
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.ContainsFunc(decoded, unicode.IsControl) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

func (a *API) hSaveCost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		store.ServerCost
		ExpiresAt *int64 `json:"expires_at"`
		Expected  *int64 `json:"expected_expires_at"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 12<<10))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "资产参数无效")
		return
	}
	c := req.ServerCost
	c.Provider = strings.TrimSpace(c.Provider)
	c.Currency = strings.ToUpper(strings.TrimSpace(c.Currency))
	c.ManagementURL = strings.TrimSpace(c.ManagementURL)
	if utf8.RuneCountInString(c.Provider) > 80 || strings.ContainsFunc(c.Provider, unicode.IsControl) {
		writeErr(w, 400, "供应商名称请使用不超过 80 字的单行文本")
		return
	}
	if c.PurchasedOn != "" {
		if t, err := time.Parse(time.DateOnly, c.PurchasedOn); err != nil || t.Year() < 1 {
			writeErr(w, 400, "购买日期无效")
			return
		}
	}
	if req.ExpiresAt != nil && (*req.ExpiresAt < 0 || *req.ExpiresAt > 253402300799) {
		writeErr(w, 400, "到期时间无效")
		return
	}
	if c.PriceCents != nil && (*c.PriceCents < 0 || *c.PriceCents > 9999999999) {
		writeErr(w, 400, "续费金额应在 0 至 99999999.99 之间")
		return
	}
	if c.Currency != "" || c.PriceCents != nil {
		if len(c.Currency) != 3 || strings.ContainsFunc(c.Currency, func(r rune) bool { return r < 'A' || r > 'Z' }) {
			writeErr(w, 400, "币种请填写三位英文字母，例如 CNY 或 USD")
			return
		}
	}
	if !(c.CycleMonths == 1 || c.CycleMonths == 3 || c.CycleMonths == 12 || c.CycleMonths == 0 && c.PriceCents == nil) {
		writeErr(w, 400, "请选择月付、季付或年付")
		return
	}
	if !validCostURL(c.ManagementURL) {
		writeErr(w, 400, "请填入不含登录信息的完整 HTTPS 管理网址")
		return
	}
	if err := a.st.SaveServerCost(idParam(r), c, req.ExpiresAt, req.Expected); err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			writeErr(w, 404, "服务器不存在")
		case errors.Is(err, store.ErrCostChanged):
			writeErr(w, 409, "服务器到期时间已被修改，请刷新后重试")
		default:
			writeErr(w, 500, "保存资产失败")
		}
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
