package api

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

type watchHour struct {
	Good      int   `json:"good"`
	Bad       int   `json:"bad"`
	Uncertain int   `json:"unknown"`
	Elapsed   int64 `json:"elapsed"`
}

type watchHost struct {
	ID    int64         `json:"id"`
	Name  string        `json:"name"`
	State string        `json:"state"`
	Hours [24]watchHour `json:"hours"`
}

type watchIncident struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Detail     string `json:"detail"`
	Resolution string `json:"resolution"`
	Started    int64  `json:"started"`
	Ended      int64  `json:"ended"`
}

func (a *API) watchOverview(now int64) ([]watchItem, []watchHost, error) {
	items, err := a.readWatches()
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	byID := map[int64]*watchItem{}
	for i := range items {
		x := &items[i]
		byID[x.ID] = x
		if x.Config.Paused {
			x.State = "paused"
		} else if x.Checked != 0 && now-x.Checked > int64(2*x.Config.Interval+60) {
			x.State = "unknown"
			x.Detail = "检查数据已过期"
		}
	}
	// Hours are aligned to UTC and include the current partial hour.
	first := now/3600 - 23
	rows, err := a.st.DB().Query("SELECT watch_id,hour,good,bad,uncertain,elapsed FROM watch_hours WHERE hour BETWEEN ? AND ?", first, first+23)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, hour int64
		var h watchHour
		if err := rows.Scan(&id, &hour, &h.Good, &h.Bad, &h.Uncertain, &h.Elapsed); err != nil {
			return nil, nil, err
		}
		if x := byID[id]; x != nil {
			x.Hours[hour-first] = h
		}
	}
	if err = rows.Err(); err != nil {
		return nil, nil, err
	}
	servers, err := a.st.ListServers()
	if err != nil {
		return nil, nil, err
	}
	hosts := make([]watchHost, len(servers))
	indexes := map[int64]int{}
	for i, s := range servers {
		h := &hosts[i]
		indexes[s.ID] = i
		h.ID, h.Name, h.State = s.ID, s.Name, "unknown"
		if a.hub.Get(s.ID) != nil {
			h.State = "up"
		} else if s.LastSeen != 0 {
			h.State = "down"
		}
		for j := range h.Hours {
			start := (first + int64(j)) * 60
			// Missing reports are gaps in coverage. They do not prove network failure.
			h.Hours[j].Uncertain = int(max(int64(0), min(start+60, now/60+1)-max(start, s.CreatedAt/60)))
		}
	}
	rows, err = a.st.DB().Query("SELECT server_id,minute/60,count(*) FROM monitor_samples WHERE at>=? AND at<=? GROUP BY server_id,minute/60", first*3600, now)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, hour int64
		var count int
		if err := rows.Scan(&id, &hour, &count); err != nil {
			return nil, nil, err
		}
		if i, ok := indexes[id]; ok && hour >= first && hour <= first+23 {
			h := &hosts[i].Hours[hour-first]
			h.Good = count
			h.Uncertain = max(0, h.Uncertain-count)
		}
	}
	return items, hosts, rows.Err()
}

func (a *API) hWatches(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	items, hosts, err := a.watchOverview(now)
	if err != nil {
		writeErr(w, 500, "无法读取监控数据")
		return
	}
	incidents := []watchIncident{}
	rows, err := a.st.DB().Query("SELECT name,kind,started,ended,detail,resolution FROM watch_incidents ORDER BY (ended=0) DESC, started DESC LIMIT 100")
	if err != nil {
		writeErr(w, 500, "无法读取故障记录")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var x watchIncident
		if rows.Scan(&x.Name, &x.Kind, &x.Started, &x.Ended, &x.Detail, &x.Resolution) != nil {
			writeErr(w, 500, "故障记录无效")
			return
		}
		incidents = append(incidents, x)
	}
	if rows.Err() != nil {
		writeErr(w, 500, "故障记录读取中断")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "now": now, "data": items, "hosts": hosts, "incidents": incidents, "status": a.statusConfig(), "status_url": a.publishedURL("status")})
}

const statusKey = "watch_public_status"

type statusSelection struct {
	Kind  string `json:"kind"`
	ID    int64  `json:"id"`
	Alias string `json:"alias"`
}
type statusConfig struct {
	Enabled   bool              `json:"enabled"`
	PanelPath bool              `json:"panel_path"`
	Title     string            `json:"title"`
	Items     []statusSelection `json:"items"`
}

var publicLabel = regexp.MustCompile(`^[\p{Han}a-zA-Z0-9 _（）()-]{1,32}$`)

func (a *API) statusConfig() statusConfig {
	var cfg statusConfig
	if json.Unmarshal([]byte(a.st.GetSetting(statusKey)), &cfg) != nil {
		return statusConfig{Title: "服务状态", Items: []statusSelection{}}
	}
	return cfg
}
func (a *API) hSaveStatus(w http.ResponseWriter, r *http.Request) {
	var c statusConfig
	if !cfDecode(w, r, &c) {
		return
	}
	c.Title = strings.TrimSpace(c.Title)
	if !publicLabel.MatchString(c.Title) || len(c.Items) > 64 || c.Enabled && len(c.Items) == 0 {
		writeErr(w, 400, "请填写公开标题，启用时至少选择一项，最多 64 项")
		return
	}
	if c.Enabled && !c.PanelPath && a.tunnel.Load().binding("status") == nil {
		writeErr(w, 400, "请先绑定状态页域名，或勾选通过面板 /status 公开")
		return
	}
	seen := map[string]bool{}
	for i, x := range c.Items {
		alias := strings.TrimSpace(x.Alias)
		if (x.Kind != "watch" && x.Kind != "server") || x.ID <= 0 || !publicLabel.MatchString(alias) || seen[alias] {
			writeErr(w, 400, "公开别名须唯一，仅限中英文、数字、空格、括号、横线和下划线，最多 32 字")
			return
		}
		var count int
		query := "SELECT count(*) FROM watches WHERE id=?"
		if x.Kind == "server" {
			query = "SELECT count(*) FROM servers WHERE id=?"
		}
		if a.st.DB().QueryRow(query, x.ID).Scan(&count) != nil || count != 1 {
			writeErr(w, 409, "所选项目已变更，请刷新")
			return
		}
		c.Items[i].Alias = alias
		seen[alias] = true
	}
	b, _ := json.Marshal(c)
	if a.st.SetSetting(statusKey, string(b)) != nil {
		writeErr(w, 500, "保存状态页失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

// Never marshal a server or private watch into the anonymous response.
type statusRow struct {
	Alias string     `json:"alias"`
	State string     `json:"state"`
	Hours [24]string `json:"hours"`
}
type statusSnapshot struct {
	Title string      `json:"title"`
	At    int64       `json:"at"`
	Items []statusRow `json:"items"`
}

func (s statusSnapshot) Time() string { return time.Unix(s.At, 0).UTC().Format("2006-01-02 15:04 UTC") }

func (a *API) snapshotStatus(c statusConfig) (statusSnapshot, error) {
	a.watch.publicMu.Lock()
	defer a.watch.publicMu.Unlock()
	now := time.Now().Unix()
	key, _ := json.Marshal(c)
	if a.watch.publicKey == string(key) && now-a.watch.publicCache.At < 10 {
		return a.watch.publicCache, nil
	}
	data, hosts, err := a.watchOverview(now)
	if err != nil {
		return statusSnapshot{}, err
	}
	snap := statusSnapshot{At: now, Title: c.Title, Items: []statusRow{}}
	for _, item := range c.Items {
		if !publicLabel.MatchString(item.Alias) {
			continue
		}
		var state string
		var hours [24]watchHour
		if item.Kind == "watch" {
			for _, x := range data {
				if item.ID == x.ID {
					state, hours = x.State, x.Hours
					break
				}
			}
		} else if item.Kind == "server" {
			for _, x := range hosts {
				if item.ID == x.ID {
					state, hours = x.State, x.Hours
					break
				}
			}
		}
		if state == "" {
			continue
		}
		if state != "up" && state != "down" && state != "paused" {
			state = "unknown"
		}
		row := statusRow{Alias: item.Alias, State: state}
		for j, h := range hours {
			switch {
			case h.Bad > 0:
				row.Hours[j] = "down"
			case h.Good > 0 && h.Uncertain > 0:
				row.Hours[j] = "partial"
			case h.Good > 0:
				row.Hours[j] = "up"
			default:
				row.Hours[j] = "unknown"
			}
		}
		snap.Items = append(snap.Items, row)
	}
	a.watch.publicCache, a.watch.publicKey = snap, string(key)
	return snap, nil
}

//go:embed status.html
var statusHTML string
var statusPage = template.Must(template.New("status").Funcs(template.FuncMap{"label": func(s string) string {
	return map[string]string{"up": "正常", "down": "异常", "paused": "已暂停", "partial": "数据不全", "unknown": "暂无数据"}[s]
}}).Parse(statusHTML))

func (a *API) serveStatusHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "HEAD" || r.URL.RawPath != "" || r.URL.Path != "/" && r.URL.Path != "/api/public/status" {
		http.NotFound(w, r)
		return
	}
	a.serveStatus(w, r, true, false)
}
func (a *API) hPublicStatus(w http.ResponseWriter, r *http.Request) {
	a.serveStatus(w, r, false, false)
}
func (a *API) hStatusPreview(w http.ResponseWriter, r *http.Request) {
	a.serveStatus(w, r, false, true)
}
func (a *API) serveStatus(w http.ResponseWriter, r *http.Request, dedicated, preview bool) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	cfg := a.statusConfig()
	if !preview && (!cfg.Enabled || !dedicated && !cfg.PanelPath) {
		http.NotFound(w, r)
		return
	}
	data, err := a.snapshotStatus(cfg)
	if err != nil {
		http.Error(w, "暂时无法获取状态", 503)
		return
	}
	if r.URL.Path == "/api/public/status" {
		writeJSON(w, data)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = statusPage.Execute(w, data)
}
