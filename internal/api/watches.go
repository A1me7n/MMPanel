package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type watchRuntime struct {
	mu          sync.Mutex
	active      map[int64]bool
	settings    sync.Mutex
	publicMu    sync.Mutex
	publicCache statusSnapshot
	publicKey   string
}

type watchConfig struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Target   int64  `json:"target,omitempty"`
	Format   string `json:"format,omitempty"`
	URL      string `json:"url,omitempty"`
	Method   string `json:"method,omitempty"`
	Expect   string `json:"expect,omitempty"`
	Contains string `json:"contains,omitempty"`
	Interval int    `json:"interval"`
	Timeout  int    `json:"timeout"`
	Paused   bool   `json:"paused"`
}

type watchResult struct {
	State   string `json:"state"`
	Detail  string `json:"detail"`
	Code    int    `json:"code"`
	Latency int64  `json:"latency"`
}

type watchItem struct {
	ID       int64       `json:"id"`
	Config   watchConfig `json:"config"`
	Checked  int64       `json:"checked"`
	Streak   int         `json:"streak"`
	revision int64
	watchResult
	Hours [24]watchHour `json:"hours"`
}

func (a *API) registerWatchRoutes(m *http.ServeMux) {
	for route, h := range map[string]http.HandlerFunc{
		"GET /api/watches": a.hWatches, "POST /api/watches": a.hSaveWatch,
		"PUT /api/watches/{id}": a.hSaveWatch, "DELETE /api/watches/{id}": a.hSaveWatch,
		"POST /api/watches/{id}/run": a.hRunWatch,
		"GET /api/watches/preview":   a.hStatusPreview, "PUT /api/watches/status": a.hSaveStatus,
		"GET /api/watches/channels": a.hChannels, "PUT /api/watches/channels": a.hChannels,
		"POST /api/watches/channels/test": a.hChannelTest,
	} {
		m.Handle(route, a.auth(http.NewCrossOriginProtection().Handler(h).ServeHTTP))
	}
	m.HandleFunc("GET /status", a.hPublicStatus)
	m.HandleFunc("GET /api/public/status", a.hPublicStatus)
	m.HandleFunc("GET /sub/health", watchEntry)
	m.HandleFunc("GET /api/health", watchEntry)
}

func (c *watchConfig) validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || utf8.RuneCountInString(c.Name) > 50 || strings.ContainsFunc(c.Name, unicode.IsControl) {
		return errors.New("请填写 1 至 50 个字符的监控名称")
	}
	if c.Interval < 60 || c.Interval > 86400 || c.Timeout < 3 || c.Timeout > 45 {
		return errors.New("间隔须为 60 至 86400 秒，超时须为 3 至 45 秒")
	}
	if c.Kind != "http" {
		c.URL, c.Method, c.Expect, c.Contains = "", "", "", ""
	}
	if c.Kind != "subscription" {
		c.Format = ""
	}
	if c.Kind != "node" && c.Kind != "subscription" {
		c.Target = 0
	}
	switch c.Kind {
	case "http":
		return c.validateHTTP()
	case "node":
		if c.Target <= 0 || c.Interval < 300 || c.Timeout < 15 {
			return errors.New("请选择节点，体检间隔至少 5 分钟，超时至少 15 秒")
		}
	case "subscription":
		if c.Target <= 0 || (c.Format != "v2ray" && c.Format != "clash" && c.Format != "singbox") {
			return errors.New("请选择订阅和导出格式")
		}
	case "tunnel", "entry", "panel":
	default:
		return errors.New("不支持的监控类型")
	}
	return nil
}

func (a *API) hSaveWatch(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	create, remove := r.Method == "POST", r.Method == "DELETE"
	if !create && id <= 0 {
		writeErr(w, 400, "编号无效")
		return
	}
	var c watchConfig
	if !remove {
		if !cfDecode(w, r, &c) {
			return
		}
		if err := c.validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	raw, _ := json.Marshal(c)
	tx, err := a.st.DB().Begin()
	if err != nil {
		writeErr(w, 500, "无法写入监控")
		return
	}
	defer tx.Rollback()
	if create {
		var count int
		if tx.QueryRow("SELECT count(*) FROM watches").Scan(&count) != nil || count >= 64 {
			writeErr(w, 409, "最多添加 64 项监控")
			return
		}
		var res sql.Result
		res, err = tx.Exec("INSERT INTO watches(config) VALUES(?)", string(raw))
		if err == nil {
			id, err = res.LastInsertId()
		}
	} else {
		var previous string
		if tx.QueryRow("SELECT config FROM watches WHERE id=?", id).Scan(&previous) != nil {
			writeErr(w, 404, "监控不存在")
			return
		}
		var old watchConfig
		_ = json.Unmarshal([]byte(previous), &old)
		changed := old.Kind != c.Kind || old.Target != c.Target || old.Format != c.Format || old.URL != c.URL || old.Method != c.Method || old.Expect != c.Expect || old.Contains != c.Contains
		if remove || changed {
			_, err = tx.Exec("DELETE FROM watch_hours WHERE watch_id=?", id)
		}
		if err == nil && (remove || changed || c.Paused) {
			_, err = tx.Exec("UPDATE watch_incidents SET ended=?,resolution='已停止监控' WHERE kind='watch' AND target=? AND ended=0", time.Now().Unix(), id)
		}
		if err == nil {
			if remove {
				_, err = tx.Exec("DELETE FROM watches WHERE id=?", id)
			} else {
				reset := ""
				if changed || c.Paused != old.Paused {
					reset = ",checked=0,state='unknown',streak=0,detail='',latency=0,code=0"
				}
				_, err = tx.Exec("UPDATE watches SET config=?,revision=revision+1"+reset+" WHERE id=?", string(raw), id)
			}
		}
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "保存监控失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": id})
}

func (a *API) readWatches() ([]watchItem, error) {
	rows, err := a.st.DB().Query("SELECT id,config,revision,checked,state,streak,detail,latency,code FROM watches ORDER BY checked,id LIMIT 64")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []watchItem{}
	for rows.Next() {
		var x watchItem
		var raw string
		if err := rows.Scan(&x.ID, &raw, &x.revision, &x.Checked, &x.State, &x.Streak, &x.Detail, &x.Latency, &x.Code); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &x.Config) != nil || x.Config.validate() != nil {
			return nil, errors.New("监控配置无效")
		}
		items = append(items, x)
	}
	return items, rows.Err()
}

func (a *API) hRunWatch(w http.ResponseWriter, r *http.Request) {
	items, err := a.readWatches()
	if err != nil {
		writeErr(w, 500, "读取监控失败")
		return
	}
	for _, x := range items {
		if x.ID != idParam(r) {
			continue
		}
		if x.Config.Paused || !a.watch.claim(x.ID) {
			writeErr(w, 409, "已暂停或还有检查正在进行，请稍后重试")
			return
		}
		res, err := a.runWatch(r.Context(), x)
		if errors.Is(err, errWatchBusy) {
			writeErr(w, 429, "已有节点体检正在进行，请稍后再试")
			return
		}
		if err != nil {
			writeErr(w, 409, "配置已变更或检查中断，请刷新")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "data": res})
		return
	}
	writeErr(w, 404, "监控不存在")
}

func (rt *watchRuntime) claim(id int64) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.active[id] || len(rt.active) >= 6 {
		return false
	}
	if rt.active == nil {
		rt.active = make(map[int64]bool)
	}
	rt.active[id] = true
	return true
}

func (a *API) watchLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	var nextAlerts time.Time
	for now := range t.C {
		if a.updating.Load() {
			continue
		}
		items, err := a.readWatches()
		if err != nil {
			if a.st.DB().Ping() != nil {
				return
			}
			continue
		}
		if now.After(nextAlerts) {
			nextAlerts = now.Add(2 * time.Minute)
			_, _ = a.st.DB().Exec("DELETE FROM watch_hours WHERE hour<?", now.Unix()/3600-24)
			_, _ = a.st.DB().Exec("DELETE FROM watch_incidents WHERE ended>0 AND ended<?", now.Add(-30*24*time.Hour).Unix())
			go a.checkFleetAlerts(now)
		}
		for _, x := range items {
			if !x.Config.Paused && now.Unix()-x.Checked >= int64(x.Config.Interval) && a.watch.claim(x.ID) {
				go a.runWatch(context.Background(), x)
			}
		}
	}
}

var errWatchBusy = errors.New("node diagnostics busy")

func (a *API) runWatch(parent context.Context, x watchItem) (watchResult, error) {
	defer func() { a.watch.mu.Lock(); delete(a.watch.active, x.ID); a.watch.mu.Unlock() }()
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, time.Duration(x.Config.Timeout)*time.Second)
	defer cancel()
	res := a.probeWatch(ctx, x.Config)
	// Do not count contention for the per-VPS diagnostic lock as a sample.
	// Leave the check due, so the next scheduling pass can retry it.
	if res.State == "busy" {
		return res, errWatchBusy
	}
	if parent.Err() != nil || a.updating.Load() {
		return res, context.Canceled
	}
	if ctx.Err() != nil {
		res = watchFailure("检查超时")
	}
	res.Latency = time.Since(start).Milliseconds()
	msg, err := a.commitWatch(x, res, time.Now().Unix())
	if err == nil && msg != "" {
		go a.notify(msg)
	}
	return res, err
}

// A single failed measurement appears immediately. Only consecutive failures
// open an incident. An inconclusive probe never closes a confirmed outage.
func (a *API) commitWatch(x watchItem, r watchResult, now int64) (string, error) {
	tx, err := a.st.DB().Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	good, bad, uncertain, streak := 0, 0, 0, 0
	switch r.State {
	case "up":
		good = 1
	case "down":
		bad, streak = 1, x.Streak+1
	default:
		uncertain = 1
	}
	result, err := tx.Exec(`UPDATE watches SET checked=?,state=?,streak=?,detail=?,latency=?,code=?
 WHERE id=? AND revision=? AND checked=?`, now, r.State, streak, r.Detail, r.Latency, r.Code, x.ID, x.revision, x.Checked)
	if err != nil {
		return "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return "", errors.New("stale probe")
	}
	_, err = tx.Exec(`INSERT INTO watch_hours(watch_id,hour,good,bad,uncertain,elapsed) VALUES(?,?,?,?,?,?)
 ON CONFLICT(watch_id,hour) DO UPDATE SET good=good+excluded.good,bad=bad+excluded.bad,
 uncertain=uncertain+excluded.uncertain,elapsed=elapsed+excluded.elapsed`, x.ID, now/3600, good, bad, uncertain, r.Latency)
	if err != nil {
		return "", err
	}
	var message string
	if streak >= 2 {
		result, err = tx.Exec(`INSERT OR IGNORE INTO watch_incidents(kind,target,name,started,detail) VALUES('watch',?,?,?,?)`, x.ID, x.Config.Name, x.Checked, r.Detail)
		if err == nil {
			if n, _ := result.RowsAffected(); n == 1 {
				message = fmt.Sprintf("🔴 %s 连续两次失败 · %s", x.Config.Name, r.Detail)
			}
		}
	} else if good == 1 {
		result, err = tx.Exec(`UPDATE watch_incidents SET ended=?,resolution='已恢复' WHERE kind='watch' AND target=? AND ended=0`, now, x.ID)
		if err == nil {
			if n, _ := result.RowsAffected(); n == 1 {
				message = "🟢 " + x.Config.Name + " 已恢复"
			}
		}
	}
	if err != nil {
		return "", err
	}
	return message, tx.Commit()
}

func (a *API) serverIncident(id int64, name string, online bool) {
	if online {
		_, _ = a.st.DB().Exec("UPDATE watch_incidents SET ended=?,resolution='已重新连接' WHERE kind='server' AND target=? AND ended=0", time.Now().Unix(), id)
	} else {
		_, _ = a.st.DB().Exec("INSERT OR IGNORE INTO watch_incidents(kind,target,name,started,detail) SELECT 'server',?,?,?,'Agent 连接中断' WHERE EXISTS(SELECT 1 FROM servers WHERE id=?)", id, name, time.Now().Unix(), id)
	}
}
