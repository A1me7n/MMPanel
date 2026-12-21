package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

const qualityKey = "agent_quality_v1"
const maxSources = 16
const maxPoints = 288
const qualityGap int64 = 295

type qualitySample struct {
	At int64 `json:"at"`
	PanelTiming
}

type agentQuality struct {
	Panel   string          `json:"panel"`
	History []qualitySample `json:"history"`
}

type qualitySet map[int64]*agentQuality

func (a *API) readAgentQuality(now time.Time) (qualitySet, error) {
	data, err := a.st.ReadSetting(qualityKey)
	if err != nil {
		return nil, err
	}
	q := qualitySet{}
	invalid := errors.New("探测记录无效")
	if data != "" && (len(data) > 1<<20 || json.Unmarshal([]byte(data), &q) != nil || q == nil || len(q) > maxSources) {
		return nil, invalid
	}
	for _, src := range q {
		if src == nil || len(src.History) > maxPoints || len(src.Panel) > 253 {
			return nil, invalid
		}
		src.History = slices.DeleteFunc(src.History, func(s qualitySample) bool {
			return s.At < now.Add(-24*time.Hour).Unix() || s.At > now.Unix()
		})
	}
	return q, nil
}

func (a *API) saveAgentQuality(q qualitySet) error {
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	return a.st.SetSetting(qualityKey, string(b))
}

func (a *API) hAgentQuality(w http.ResponseWriter, r *http.Request) {
	lock := &a.hub.ops.qualityMu
	if !lock.TryLock() {
		writeErr(w, 409, "正在采样，请稍后重试")
		return
	}
	defer lock.Unlock()
	if r.Method == http.MethodPost {
		if !readAgentRequest(w, r, &struct{}{}) {
			return
		}
		n, err := a.sampleQuality(r.Context(), true)
		if err != nil {
			writeErr(w, 500, "保存探测记录失败")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "count": n})
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if !readAgentRequest(w, r, &req) {
		return
	}
	if req.IDs == nil || len(req.IDs) > maxSources {
		writeErr(w, 400, "请选择至多 16 台服务器")
		return
	}
	prev, err := a.readAgentQuality(time.Now())
	if err != nil {
		writeErr(w, 500, "读取探测设置失败")
		return
	}
	next := qualitySet{}
	for _, id := range req.IDs {
		s, err := a.st.GetServer(id)
		if id <= 0 || err != nil || s == nil || next[id] != nil {
			writeErr(w, 400, "请选择有效且不重复的服务器")
			return
		}
		c := a.hub.Get(id)
		if prev[id] != nil && (c == nil || c.ops.Panel == prev[id].Panel) {
			next[id] = prev[id]
			continue
		}
		if c == nil || c.readOnly() || c.ops.Panel == "" {
			writeErr(w, 409, "请选择支持公网 HTTPS 探测的在线完整管理 Agent")
			return
		}
		next[id] = &agentQuality{Panel: c.ops.Panel}
	}
	if a.saveAgentQuality(next) != nil {
		writeErr(w, 500, "保存探测设置失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) agentQualityLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if !a.hub.ops.qualityMu.TryLock() {
			continue
		}
		if a.writes.TryRLock() {
			if !a.updating.Load() {
				_, _ = a.sampleQuality(context.Background(), false)
			}
			a.writes.RUnlock()
		}
		a.hub.ops.qualityMu.Unlock()
	}
}

// Serialize each batch with configuration changes, but start the small set
// of probes together so all regions see comparable conditions.
func (a *API) sampleQuality(ctx context.Context, manual bool) (int, error) {
	now := time.Now()
	q, err := a.readAgentQuality(now)
	if err != nil || len(q) == 0 {
		return 0, err
	}
	gap := qualityGap
	if manual {
		gap = 60
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	count := 0
	changed := false
	for id, src := range q {
		s, err := a.st.GetServer(id)
		if err != nil {
			continue
		}
		if s == nil {
			delete(q, id)
			changed = true
			continue
		}
		if n := len(src.History); n > 0 && now.Unix()-src.History[n-1].At < gap {
			continue
		}
		c := a.hub.Get(id)
		if a.hub.ops.job(id).running() || c != nil && (c.readOnly() || c.ops.Panel == "" || c.ops.Panel != src.Panel) {
			continue
		}
		count++
		wg.Go(func() {
			sample := qualitySample{At: now.Unix(), PanelTiming: PanelTiming{Error: "offline"}}
			if c != nil {
				sample.PanelTiming = c.qualityTiming(ctx)
			}
			src.History = append(src.History, sample)
			if len(src.History) > maxPoints {
				src.History = src.History[1:]
			}
		})
	}
	wg.Wait()
	if count == 0 && !changed {
		return 0, nil
	}
	return count, a.saveAgentQuality(q)
}

func (c *agentConn) qualityTiming(ctx context.Context) PanelTiming {
	res, ok := c.requestOperation(ctx, msgOut{Type: "agent-probe"})
	p := res.Timing
	if ok && res.OK && p != nil && p.TCP >= 0 && p.Total >= p.TCP && p.Total <= 10000 {
		switch p.Error {
		case "":
			if p.Status >= 200 && p.Status < 400 {
				return *p
			}
		case "http":
			if p.Status >= 400 && p.Status < 600 {
				return *p
			}
		case "dns", "blocked", "tcp", "https", "timeout":
			if p.Status == 0 {
				return *p
			}
		}
	}
	return PanelTiming{Error: "unconfirmed"}
}
