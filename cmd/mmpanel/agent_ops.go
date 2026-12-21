package main

import (
	"context"
	"errors"
	"log"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"mmpanel/internal/api"
	"mmpanel/internal/update"
)

type agentRuntime struct {
	services agentServices
	// Only the command loop accesses this. Survives reconnects, not restarts.
	lastTask  *api.AgentDeploymentResult
	ready     func() error
	timer     *time.Timer
	lastProbe time.Time
	upgrading atomic.Bool
}

func (a *agentRuntime) start() {
	if a.services.openRC {
		return
	}
	ready, err := update.StartAgent(agentVersion)
	if err != nil {
		log.Fatal("Agent 更新校验失败，等待 systemd 回退")
	}
	a.ready = ready
	if ready != nil {
		a.timer = time.AfterFunc(45*time.Second, func() {
			log.Print("新版 Agent 未在 45 秒内完成主控握手，等待 systemd 回退")
			os.Exit(75)
		})
	}
}

func (a *agentRuntime) capabilities(wsURL string, watch bool) *api.AgentCapabilities {
	if watch {
		return nil
	}
	c := &api.AgentCapabilities{Arch: runtime.GOARCH, Trial: a.ready != nil}
	c.Upgrade = !a.services.openRC && strings.HasPrefix(wsURL, "wss://") && vpsSecure(wsURL) && update.CanUpdateAgent()
	if os.Getenv("MMPANEL_AGENT_PROBE") != "0" {
		c.Panel = api.ProbePanel(wsURL)
	}
	return c
}

// A successful WebSocket upgrade alone does not prove the controller accepted
// the hello frame. Wait for its explicit acknowledgement on a trial boot.
func (a *agentRuntime) confirmTrial(c *websocket.Conn) error {
	if a.ready == nil {
		return nil
	}
	var ack struct{ Type string }
	_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
	if c.ReadJSON(&ack) != nil || ack.Type != "agent-ready" {
		return errors.New("主控尚未确认升级握手")
	}
	_ = c.SetReadDeadline(time.Time{})
	if err := a.ready(); err != nil {
		return err
	}
	a.timer.Stop()
	a.ready = nil
	return nil
}

func (a *agentRuntime) probe(c *api.AgentCapabilities, wsURL, id string, send func(any) error) {
	if c == nil || c.Panel == "" || time.Since(a.lastProbe) < time.Minute || a.upgrading.Load() {
		_ = send(map[string]any{"type": "result", "id": id, "ok": false})
		return
	}
	a.lastProbe = time.Now()
	go func() {
		result := api.MeasurePanel(context.Background(), wsURL)
		_ = send(map[string]any{"type": "result", "id": id, "ok": true, "timing": result})
	}()
}

func (a *agentRuntime) upgrade(c *api.AgentCapabilities, im *update.Image, id string, send func(any) error) {
	if c == nil || !c.Upgrade || im == nil || !a.upgrading.CompareAndSwap(false, true) {
		_ = send(map[string]any{"type": "result", "id": id, "ok": false})
		return
	}
	// Keep reading WebSocket control frames during the bounded download.
	go func() {
		defer a.upgrading.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		err := update.StageAgent(ctx, agentVersion, *im)
		if err != nil {
			log.Printf("Agent 未安装更新：%v", err)
		}
		_ = send(map[string]any{"type": "result", "id": id, "ok": err == nil})
		if err == nil {
			os.Exit(75)
		}
	}()
}
