package api

import (
	_ "embed"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"mmpanel/internal/monitor"
	"mmpanel/internal/store"
)

//go:embed monitor.sh
var monitorScript []byte

func (a *API) hMonitorSh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = w.Write(monitorScript)
}

func (a *API) disconnect(id int64) {
	if c := a.hub.Get(id); c != nil {
		_ = c.conn.Close()
	}
}

func (c *agentConn) readOnly() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.monitorOnly
}

const rttLifetime = 20 * time.Second

// Measure round-trip time on the existing connection, without opening
// additional ports. Never hold the samples lock during socket writes.
func (c *agentConn) ping() error {
	c.mu.Lock()
	now := time.Now()
	if now.Sub(c.sentPing) < 15*time.Second {
		c.mu.Unlock()
		return nil
	}
	c.sentPing = now
	c.mu.Unlock()
	key := strconv.FormatInt(now.UnixNano(), 10)
	return c.conn.WriteControl(websocket.PingMessage, []byte(key), now.Add(5*time.Second))
}

func (c *agentConn) receivePong(key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.sentPing.IsZero() || !c.pongAt.Before(c.sentPing) || now.Sub(c.sentPing) > rttLifetime ||
		key != strconv.FormatInt(c.sentPing.UnixNano(), 10) {
		return nil
	}
	c.rtt = now.Sub(c.sentPing)
	c.pongAt = now
	return nil
}

// Called with c.mu held. Return an independent value so future pongs cannot
// change historical samples. Zero is valid on local, low-latency connections.
func (c *agentConn) latestRTT(now time.Time) *float64 {
	if c.pongAt.IsZero() || now.Sub(c.pongAt) > rttLifetime {
		return nil
	}
	ms := float64(c.rtt) / float64(time.Millisecond)
	return &ms
}

// Keep a short live window per connection. Only one point per minute goes
// to SQLite. Server time avoids gaps and retention problems from clock skew.
func (a *API) acceptSample(c *agentConn, s monitor.Sample) {
	if s.CPU < 0 || s.CPU > 100 || s.MemoryUsed > s.MemoryTotal ||
		s.DiskUsed > s.DiskTotal || s.SwapUsed > s.SwapTotal ||
		len(s.OS)+len(s.Kernel)+len(s.Arch)+len(s.CPUModel) > 1024 {
		return
	}
	c.mu.Lock()
	now := time.Now()
	s.At = now.Unix()
	s.RTT = c.latestRTT(now) // Ignore any value supplied by the agent.
	n := len(c.samples)
	first := n == 0
	if !first && s.At-c.samples[n-1].At < 2 {
		c.mu.Unlock()
		return
	}
	save := first || s.At/60 != c.samples[n-1].At/60
	if n >= 180 {
		c.samples = c.samples[1:]
	}
	c.samples = append(c.samples, s)
	c.mu.Unlock()
	if save {
		a.st.TouchServer(c.srvID)
		if err := a.st.RecordSample(c.srvID, s); err != nil {
			log.Printf("服务器 %d 监控数据保存失败: %v", c.srvID, err)
		}
		if err := a.st.RecordFleetSample(c.srvID, s); err != nil {
			log.Printf("服务器 %d 主机流量保存失败: %v", c.srvID, err)
		}
	}
}

// Explicit allowlist: the dashboard never needs a server token.
type nodeStatus struct {
	ID              int64               `json:"id"`
	Name            string              `json:"name"`
	Address         string              `json:"address"`
	Online          bool                `json:"online"`
	LastSeen        int64               `json:"last_seen"`
	Version         string              `json:"version"`
	XrayRunning     bool                `json:"xray_running"`
	MonitorOnly     bool                `json:"monitor_only"`
	UpgradeDisabled bool                `json:"upgrade_disabled,omitempty"`
	RTT             *float64            `json:"rtt_ms,omitempty"`
	Latest          *monitor.Sample     `json:"latest"`
	Trend           []float64           `json:"trend"`
	Fleet           *store.FleetSummary `json:"fleet"`
	store.ServerMeta
}

func (a *API) hMonitor(w http.ResponseWriter, r *http.Request) {
	servers, err := a.st.ListServers()
	if err != nil {
		writeErr(w, 500, "无法读取服务器")
		return
	}
	meta, err := a.st.ListServerMeta()
	if err != nil {
		writeErr(w, 500, "无法读取分组")
		return
	}
	fleet, err := a.st.FleetSummaries(time.Now())
	if err != nil {
		writeErr(w, 500, "无法读取主机流量")
		return
	}
	data := make([]nodeStatus, 0, len(servers))
	disabled, policyErr := a.st.DisabledAgentUpgrades()
	for _, s := range servers {
		row := nodeStatus{ID: s.ID, Name: s.Name, Address: s.Address, LastSeen: s.LastSeen, Version: s.AgentVer, ServerMeta: meta[s.ID]}
		row.MonitorOnly = row.LastMonitorOnly
		row.UpgradeDisabled = policyErr != nil || disabled[s.ID]
		row.Fleet = fleet[s.ID]
		if c := a.hub.Get(s.ID); c != nil {
			c.mu.Lock()
			row.Online = true
			row.MonitorOnly = c.monitorOnly
			now := time.Now()
			row.RTT = c.latestRTT(now)
			row.XrayRunning = s.XrayRunning && !c.monitorOnly
			if n := len(c.samples); n > 0 {
				last := c.samples[n-1]
				if row.RTT == nil || now.Unix()-last.At > int64(rttLifetime/time.Second) {
					last.RTT = nil
				}
				row.Latest = &last
				row.LastSeen = max(last.At, row.LastSeen)
				for _, x := range c.samples[max(0, n-36):] {
					row.Trend = append(row.Trend, x.CPU)
				}
			}
			c.mu.Unlock()
		}
		data = append(data, row)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "data": data, "now": time.Now().Unix()})
}

func (a *API) hMetrics(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	if s, err := a.st.GetServer(id); err != nil || s == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	span := r.URL.Query().Get("range")
	duration, ok := map[string]int64{"": 3600, "15m": 900, "1h": 3600, "24h": 86400, "7d": 604800}[span]
	if !ok {
		writeErr(w, 400, "时间范围无效")
		return
	}
	now := time.Now().Unix()
	since := now - duration
	data, err := a.st.SampleHistory(id, since)
	if err != nil {
		writeErr(w, 500, "无法读取监控历史")
		return
	}
	if c := a.hub.Get(id); c != nil {
		c.mu.Lock()
		live := append([]monitor.Sample(nil), c.samples...)
		c.mu.Unlock()
		if len(live) > 0 {
			if duration > 3600 {
				live = live[len(live)-1:]
			}
			for len(data) > 0 && data[len(data)-1].At >= live[0].At {
				data = data[:len(data)-1]
			}
			for _, x := range live {
				if x.At >= since {
					data = append(data, x)
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"ok": true, "data": data, "now": now, "since": since})
}

func (a *API) hServerMeta(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	if s, err := a.st.GetServer(id); err != nil || s == nil {
		writeErr(w, 404, "服务器不存在")
		return
	}
	var meta struct {
		store.ServerMeta
		Fleet *store.FleetSettings `json:"fleet"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&meta); err != nil {
		writeErr(w, 400, "格式错误")
		return
	}
	meta.Group = strings.TrimSpace(meta.Group)
	meta.Note = strings.TrimSpace(meta.Note)
	if len([]rune(meta.Group)) > 40 || len([]rune(meta.Note)) > 500 || meta.ExpiresAt < 0 || meta.ExpiresAt > 253402300799 {
		writeErr(w, 400, "分组、备注或到期日无效")
		return
	}
	if f := meta.Fleet; f != nil {
		f.Location = strings.TrimSpace(f.Location)
		if !f.Valid() {
			writeErr(w, 400, "请检查经纬度、流量额度、统计方式、重置日和提醒阈值")
			return
		}
	}
	if err := a.st.SaveFleet(id, meta.ServerMeta, meta.Fleet); err != nil {
		writeErr(w, 500, "保存失败")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
