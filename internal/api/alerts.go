package api

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/monitor"
)

var resourceKeys = [...]string{"alert_cpu", "alert_memory", "alert_disk"}
var resourceNames = [...]string{"CPU", "内存", "磁盘"}

func (a *API) resourceLimits() [3]int {
	var limits [3]int
	for i, key := range resourceKeys {
		if value, err := strconv.Atoi(a.st.GetSetting(key)); err == nil && value >= 1 && value <= 100 {
			limits[i] = value
		}
	}
	return limits
}

type resourceAlert struct {
	limit  int
	streak int
	active bool
}

// 缺少有效数据时中断计数，但不能据此判定告警已经恢复。
func (s *resourceAlert) changed(limit int, usage float64, valid bool) bool {
	if limit == 0 {
		*s = resourceAlert{}
		return false
	}
	if s.limit != limit {
		s.limit, s.streak = limit, 0
	}
	high := usage >= float64(limit)
	if !valid || high == s.active {
		s.streak = 0
		return false
	}
	s.streak++
	if s.streak < 3 {
		return false
	}
	s.active, s.streak = high, 0
	return true
}

type resourceStates map[int64][3]resourceAlert

// 每次只复制最新样本。节点离线时保留告警状态，删除节点时自动丢弃状态。
func (a *API) checkResourceAlerts(prev resourceStates, now int64) (resourceStates, []string) {
	limits := a.resourceLimits()
	if limits == [3]int{} {
		return nil, nil
	}
	servers, err := a.st.ListServers()
	if err != nil {
		return prev, nil
	}
	conns := a.hub.snapshot()
	next := make(resourceStates, len(servers))
	var notices []string
	for _, server := range servers {
		var sample monitor.Sample
		if c := conns[server.ID]; c != nil {
			c.mu.Lock()
			if n := len(c.samples); n > 0 {
				sample = c.samples[n-1]
			}
			c.mu.Unlock()
		}
		fresh := sample.At > 0 && sample.At <= now && now-sample.At <= 20
		usage := [3]float64{
			sample.CPU,
			float64(sample.MemoryUsed) * 100 / float64(max(sample.MemoryTotal, 1)),
			float64(sample.DiskUsed) * 100 / float64(max(sample.DiskTotal, 1)),
		}
		valid := [3]bool{fresh, fresh && sample.MemoryTotal > 0, fresh && sample.DiskTotal > 0}
		state := prev[server.ID]
		for i, limit := range limits {
			if !state[i].changed(limit, usage[i], valid[i]) {
				continue
			}
			event := "恢复"
			if state[i].active {
				event = "告警"
			}
			notices = append(notices, fmt.Sprintf("「%.80s」%s%s，当前 %.1f%%，阈值 %d%%",
				server.Name, resourceNames[i], event, usage[i], limit))
		}
		next[server.ID] = state
	}
	return next, notices
}

// 此循环独立于采样和请求处理。先完成所有检查，再合并同一分钟的通知。
func (a *API) resourceAlertLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var states resourceStates
	for range ticker.C {
		a.taskBegin("resource", time.Now().Add(time.Minute))
		var notices []string
		states, notices = a.checkResourceAlerts(states, time.Now().Unix())
		count := len(notices)
		for len(notices) > 0 {
			n := min(len(notices), 10)
			a.notify("MMPanel · VPS 资源监控\n" + strings.Join(notices[:n], "\n"))
			notices = notices[n:]
		}
		a.taskDone("resource", fmt.Sprintf("本轮产生 %d 条状态变化提醒", count), false)
	}
}
