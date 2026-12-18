package api

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/store"
)

// ---------- 备份 / 恢复 ----------

func (a *API) hBackup(w http.ResponseWriter, r *http.Request) {
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("mmpanel-backup-%d.db", time.Now().UnixNano()))
	defer os.Remove(tmp)
	if _, err := a.st.DB().Exec("VACUUM INTO ?", tmp); err != nil {
		writeErr(w, 500, "备份失败: "+err.Error())
		return
	}
	f, err := os.Open(tmp)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"mmpanel-%s.db\"", time.Now().Format("20060102-150405")))
	_, _ = io.Copy(w, f)
}

func (a *API) hRestore(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 200<<20))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(body) < 100 || string(body[:15]) != "SQLite format 3" {
		writeErr(w, 400, "不是 SQLite 数据库文件")
		return
	}
	dbPath := a.dbPath
	if dbPath == "" {
		writeErr(w, 500, "不知道数据库路径")
		return
	}
	tmp := dbPath + ".restore"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = os.Rename(dbPath, dbPath+".bak-"+time.Now().Format("20060102-150405"))
	if err := os.Rename(tmp, dbPath); err != nil {
		writeErr(w, 500, "替换数据库失败: "+err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "message": "已替换数据库，进程即将重启"})
	go func() {
		time.Sleep(800 * time.Millisecond)
		os.Exit(0)
	}()
}

// ---------- Webhook 通知 ----------

func (a *API) webhookNotify(text string) {
	u := a.st.GetSetting("webhook_url")
	if u == "" {
		return
	}
	payload, _ := json.Marshal(map[string]any{"text": text, "content": text, "msgtype": "text", "message": map[string]any{"text": text}})
	req, err := http.NewRequest("POST", u, strings.NewReader(string(payload)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: 10 * time.Second}
	if resp, err := cl.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

func (a *API) notify(text string) {
	a.tgNotify(text)
	a.webhookNotify(text)
}

// ---------- TOTP 2FA ----------

func (a *API) totpEnabled() bool { return a.st.GetSetting("totp_secret") != "" }

func totpCode(secret string, counter uint64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return ""
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1000000
	return fmt.Sprintf("%06d", code)
}

func totpVerify(secret, code string) bool {
	return totpVerifyAt(secret, code, time.Now())
}

func totpVerifyAt(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 || strings.TrimSpace(secret) == "" {
		return false
	}
	c := now.Unix() / 30
	for counter := max(0, c-1); counter <= c+1; counter++ {
		want := totpCode(secret, uint64(counter))
		if want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func newTOTPSecret() string {
	var b [20]byte
	_, _ = randRead(b[:])
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}

func (a *API) canEnrollTOTP(w http.ResponseWriter) bool {
	secret, err := a.st.ReadSetting("totp_secret")
	if err != nil {
		writeErr(w, 500, "无法读取两步验证设置")
		return false
	}
	if secret != "" {
		writeErr(w, http.StatusConflict, "已启用两步验证，请先用当前验证码停用")
		return false
	}
	return true
}

// hTOTPSetup 生成待验证的 TOTP 密钥
func (a *API) hTOTPSetup(w http.ResponseWriter, r *http.Request) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	if !a.canEnrollTOTP(w) {
		return
	}
	secret := newTOTPSecret()
	if err := a.st.SetSetting("totp_pending", secret); err != nil {
		writeErr(w, 500, "保存待验证密钥失败")
		return
	}
	issuer := url.QueryEscape("MMPanel")
	otpauth := fmt.Sprintf("otpauth://totp/%s:admin?secret=%s&issuer=%s", issuer, secret, issuer)
	writeJSON(w, map[string]any{"ok": true, "secret": secret, "otpauth": otpauth})
}

func (a *API) hTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	if !a.canEnrollTOTP(w) {
		return
	}
	pending := a.st.GetSetting("totp_pending")
	if pending == "" {
		writeErr(w, 400, "先调用 setup 拿密钥")
		return
	}
	if !totpVerify(pending, req.Code) {
		writeErr(w, 400, "验证码不对")
		return
	}
	if err := a.st.SetSettings(map[string]string{"totp_secret": pending, "totp_pending": ""}); err != nil {
		writeErr(w, 500, "启用两步验证失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	if !totpVerify(a.st.GetSetting("totp_secret"), req.Code) {
		writeErr(w, 400, "验证码不对")
		return
	}
	if err := a.st.SetSettings(map[string]string{"totp_secret": "", "totp_pending": ""}); err != nil {
		writeErr(w, 500, "停用两步验证失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hTOTPStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"ok": true, "enabled": a.totpEnabled()})
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
		return cf
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *API) hSecurityEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	list, err := a.st.ListSecurityEvents(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.SecurityEvent{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

func (a *API) hSecurityBans(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.IPBan{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

func (a *API) hUnban(w http.ResponseWriter, r *http.Request) {
	a.st.UnbanIP(r.PathValue("ip"))
	writeJSON(w, map[string]any{"ok": true})
}

// hPingServer 主控直接 TCP 连接该服务器的入站端口，测握手延迟
func (a *API) hPingServer(w http.ResponseWriter, r *http.Request) {
	sv, err := a.st.GetServer(idParam(r))
	if err != nil || sv == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	inbs, _ := a.st.ListInbounds(sv.ID)
	var results []map[string]any
	for _, in := range inbs {
		if !in.Enabled {
			continue
		}
		addr := net.JoinHostPort(sv.Address, strconv.Itoa(in.Port))
		best := int64(-1)
		ok := 0
		for i := 0; i < 3; i++ {
			t0 := time.Now()
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err == nil {
				ms := time.Since(t0).Milliseconds()
				_ = c.Close()
				ok++
				if best < 0 || ms < best {
					best = ms
				}
			}
		}
		results = append(results, map[string]any{"name": in.Name, "addr": addr, "ok": ok, "best_ms": best})
	}
	writeJSON(w, map[string]any{"ok": true, "data": results})
}

var _ = store.Cert{}
