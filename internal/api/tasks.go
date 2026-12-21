package api

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

type taskRuntime struct {
	mu     sync.Mutex
	ticks  map[string]taskItem
	alerts alertRuntime
}

type taskItem struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	State   string `json:"state"`
	LastAt  int64  `json:"last_at"`
	NextAt  int64  `json:"next_at"`
	Route   string `json:"route"`
}

func (a *API) registerTasks(m *http.ServeMux) {
	m.HandleFunc("GET /api/tasks", a.auth(a.hTasks))
	m.HandleFunc("POST /api/tasks/alerts/{id}/retry", a.auth(a.hRetryAlert))
}

func (a *API) taskBegin(id string, next time.Time) {
	a.tasks.mu.Lock()
	defer a.tasks.mu.Unlock()
	if a.tasks.ticks == nil {
		a.tasks.ticks = map[string]taskItem{}
	}
	t := a.tasks.ticks[id]
	t.NextAt = next.Unix()
	t.State = "running"
	t.Summary = "正在执行"
	a.tasks.ticks[id] = t
}

func (a *API) taskDone(id, summary string, failed bool) {
	a.tasks.mu.Lock()
	defer a.tasks.mu.Unlock()
	t := a.tasks.ticks[id]
	t.LastAt = time.Now().Unix()
	t.State = "ok"
	if failed {
		t.State = "failed"
	}
	t.Summary = summary
	a.tasks.ticks[id] = t
}

func (a *API) timedTask(id, title, route string) taskItem {
	a.tasks.mu.Lock()
	defer a.tasks.mu.Unlock()
	t := a.tasks.ticks[id]
	t.ID, t.Title, t.Route = id, title, route
	if t.State == "" {
		t.State = "idle"
		t.Summary = "等待本次启动后的首轮检查"
	}
	return t
}

func (t *taskItem) unreadable() taskItem {
	t.State = "failed"
	t.Summary = "暂时无法读取任务状态"
	return *t
}

func (a *API) backupTask() taskItem {
	t := taskItem{ID: "backup", Title: "每日加密备份", Route: "settings", State: "disabled", Summary: "未启用"}
	a.scheduled.mu.Lock()
	s, err := a.loadBackupState()
	step := a.scheduled.step
	a.scheduled.mu.Unlock()
	if err != nil {
		return t.unreadable()
	}
	if len(s.History) > 0 {
		t.LastAt = s.History[0].Finished
	}
	if s.Passphrase == "" {
		return t
	}
	t.State = "idle"
	t.NextAt = s.NextAt
	t.Summary = "每日 " + s.Daily + "（北京时间）"
	if s.Running != nil {
		t.State = "running"
		t.Summary = step
	} else if len(s.History) > 0 {
		r := s.History[0]
		switch {
		case r.Error != "":
			t.State = "failed"
			t.Summary = r.Error
		case r.R2:
			t.State = "ok"
			t.Summary = "本机与 R2 均已校验"
		default:
			t.State = "ok"
			t.Summary = "本机文件已校验"
		}
	}
	return t
}

// Existing jobs have their own locks, skip rules and timing. Read the latest
// attempt and earliest upcoming due time without dispatching or claiming work.
type taskGroup struct {
	taskItem
	active, failed int
	running        bool
}

func (g *taskGroup) add(last, due int64, failed bool) {
	g.active++
	if failed {
		g.failed++
	}
	g.LastAt = max(g.LastAt, last)
	if due > 0 && (g.NextAt == 0 || due < g.NextAt) {
		g.NextAt = due
	}
}

func (g *taskGroup) report(unit, interval string) taskItem {
	g.Summary = fmt.Sprintf("%d %s启用，%s", g.active, unit, interval)
	switch {
	case g.running:
		g.State = "running"
	case g.active == 0:
		g.State = "disabled"
		g.Summary = "尚未配置或已暂停"
	case g.failed > 0:
		g.State = "failed"
		g.Summary = fmt.Sprintf("%d / %d %s异常，%s", g.failed, g.active, unit, interval)
	case g.LastAt == 0:
		g.State = "idle"
	default:
		g.State = "ok"
	}
	return g.taskItem
}

func (a *API) renewalTask() taskItem {
	g := taskGroup{taskItem: taskItem{ID: "certs", Title: "证书自动续期", Route: "certs"}}
	rows, err := a.renewalEntries(0)
	if err != nil {
		return g.unreadable()
	}
	for _, c := range rows {
		if r := c.Renewal; r != nil && !r.Paused {
			g.running = g.running || r.Busy
			g.add(r.LastAttempt, r.NextAt, r.LastError != "" || r.Problem != "")
		}
	}
	return g.report("张", "每小时检查")
}

func (a *API) sourceTask() taskItem {
	g := taskGroup{taskItem: taskItem{ID: "sources", Title: "上游订阅刷新", Route: "subs"}}
	rows, err := a.st.ListSources()
	if err != nil {
		return g.unreadable()
	}
	a.sources.mu.Lock()
	defer a.sources.mu.Unlock()
	for _, r := range rows {
		if r.Enabled && r.IntervalHours > 0 {
			g.running = g.running || a.sources.active[r.ID]
			g.add(r.LastTry, r.NextRefresh, r.Error != "")
		}
	}
	return g.report("个", "每分钟检查")
}

func (a *API) watchTask(now int64) taskItem {
	g := taskGroup{taskItem: taskItem{ID: "watches", Title: "服务监控", Route: "watches"}}
	rows, err := a.readWatches()
	if err != nil {
		return g.unreadable()
	}
	a.watch.mu.Lock()
	defer a.watch.mu.Unlock()
	for _, r := range rows {
		if !r.Config.Paused {
			g.running = g.running || a.watch.active[r.ID]
			due := r.Checked + int64(r.Config.Interval)
			if r.Checked == 0 {
				due = now
			}
			g.add(r.Checked, due, r.Checked > 0 && r.State != "up")
		}
	}
	return g.report("项", "每 5 秒检查")
}

func (a *API) qualityTask(now time.Time) taskItem {
	g := taskGroup{taskItem: taskItem{ID: "quality", Title: "Agent 多地探测", Route: "agentops"}}
	rows, err := a.readAgentQuality(now)
	if err != nil {
		return g.unreadable()
	}
	for _, r := range rows {
		if n := len(r.History); n > 0 {
			last := r.History[n-1]
			g.add(last.At, last.At+qualityGap, last.Error != "")
		} else {
			g.add(0, now.Unix(), false)
		}
	}
	return g.report("台", "约每 5 分钟采样")
}

func (a *API) lineTask(now time.Time) taskItem {
	g := taskGroup{taskItem: taskItem{ID: "lines", Title: "线路质量测试", Route: "quality"}}
	a.line.mu.Lock()
	g.running = a.line.busy
	last, problem, done, total := a.line.last, a.line.problem, a.line.done, a.line.total
	a.line.mu.Unlock()
	if !last.IsZero() {
		g.LastAt = last.Unix()
	}
	if g.running {
		g.State = "running"
		g.Summary = fmt.Sprintf("已处理 %d / %d 条线路", done, total)
		return g.taskItem
	}
	plan, err := a.linePlan()
	if err != nil {
		return g.unreadable()
	}
	if plan.Minutes == 0 {
		g.State, g.Summary = "disabled", "定时测试未开启"
		return g.taskItem
	}
	lines, err := a.lines()
	if err != nil {
		return g.unreadable()
	}
	for _, l := range lines {
		if l.Stamp == "" || plan.Targets[l.Key] != l.Stamp || l.Role == "off" || l.Reason != "" {
			continue
		}
		if len(l.History) == 0 {
			g.add(0, now.Unix(), false)
			continue
		}
		sample := l.History[0]
		g.add(sample.At, sample.At+int64(plan.Minutes*60), sample.Result == "fail" || sample.Result == "unknown")
	}
	result := g.report("条", fmt.Sprintf("每 %d 分钟", plan.Minutes))
	if g.active < len(plan.Targets) {
		result.State = "failed"
		result.Summary = fmt.Sprintf("%d / %d 条可执行，请核对已变化或暂停的目标", g.active, len(plan.Targets))
	}
	if problem != "" {
		result.State, result.Summary = "failed", problem
	}
	return result
}

func (a *API) deploymentTask(now time.Time) taskItem {
	t := taskItem{ID: "deployment", Title: "节点部署回执", Route: "inbounds"}
	pending, late, latest, err := a.st.DeploymentProgress(now.Unix() - 60)
	if err != nil {
		return t.unreadable()
	}
	t.LastAt = latest
	switch {
	case late > 0:
		t.State = "failed"
		t.Summary = fmt.Sprintf("%d 台等待超过 60 秒，请核对回执后再部署", late)
	case pending > 0:
		t.State = "running"
		t.Summary = fmt.Sprintf("等待 %d 台 VPS 回执", pending)
	case latest == 0:
		t.State, t.Summary = "idle", "暂无部署记录"
	default:
		t.State, t.Summary = "ok", "没有待核对的回执，部署结果见节点管理"
	}
	return t
}

func (a *API) hTasks(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	tasks := []taskItem{
		a.backupTask(), a.deploymentTask(now), a.lineTask(now), a.renewalTask(), a.sourceTask(), a.watchTask(now.Unix()), a.qualityTask(now),
		a.timedTask("traffic", "流量采集", "traffic"),
		a.timedTask("resource", "VPS 资源告警", "settings"),
		a.timedTask("expiry", "证书到期提醒", "certs"),
	}
	alerts, warning := a.alertHistory(now)
	failed := 0
	for _, v := range alerts {
		if v.State == "failed" {
			failed++
		}
	}
	writeJSON(w, map[string]any{
		"ok": true, "tasks": tasks, "alerts": alerts, "failed": failed, "warning": warning,
		"secure": vpsScheme(r) != "", "totp": a.totpEnabled(), "now": now.Unix(),
	})
}
