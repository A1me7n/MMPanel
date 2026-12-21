package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"mmpanel/internal/api"
	"mmpanel/internal/monitor"
	"mmpanel/internal/store"
	"mmpanel/internal/update"
)

const agentVersion = api.Version

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--disable-allowlist" {
		if err := runDisableAllowlist(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "停用管理 IP 白名单失败。", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "--reset-password" || os.Args[1] == "reset-password") {
		if err := runPasswordReset(os.Args[2:], os.Stderr, readHiddenPassword); err != nil {
			fmt.Fprintln(os.Stderr, "重置失败，密码未修改。", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "terminal-setup" {
		if err := runTerminalSetup(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		runAgent(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "acme-http" {
		runACMEHTTP(os.Args[2:])
		return
	}
	runMaster(os.Args[1:])
}

func runMaster(args []string) {
	fs := flag.NewFlagSet("mmpanel", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "启动主控：mmpanel [选项]")
		fs.PrintDefaults()
		fmt.Fprintln(fs.Output(), "本机重置管理员密码：mmpanel --reset-password [--data 数据目录] [--admin 用户名]")
		fmt.Fprintln(fs.Output(), "本机停用管理 IP 白名单：mmpanel --disable-allowlist [--data 数据目录]")
	}
	port := fs.Int("port", 12889, "监听端口")
	bind := fs.String("bind", "", "监听地址，留空监听所有接口")
	edge := fs.String("cloudflare-origin", os.Getenv("MMPANEL_CLOUDFLARE_ORIGIN"), "独立 Cloudflare HTTPS 回源地址，如 0.0.0.0:2053，要求 -bind 绑定回环地址")
	dataDir := fs.String("data", "./data", "数据目录")
	adminUser := fs.String("admin", "admin", "管理员用户名")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		log.Fatal("主控启动参数有误，请使用 mmpanel --help 查看用法")
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("创建数据目录失败: %v", err)
	}
	dbPath := filepath.Join(*dataDir, "mmpanel.db")
	lock, err := store.LockMaster(dbPath)
	if err != nil {
		log.Fatalf("无法独占主控数据目录，请检查是否已有实例运行: %v", err)
	}
	defer lock.Close()
	ready, err := update.Start(dbPath, api.Version)
	if err != nil {
		log.Fatalf("无法启动更新版主控: %v", err)
	}
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	defer st.DB().Close()
	if err := st.ApplyPendingRestore(dbPath); err != nil {
		log.Printf("恢复失败，继续使用原数据库: %v", err)
	}
	pw, err := st.EnsureAdmin(*adminUser)
	if err != nil {
		log.Fatalf("初始化管理员失败: %v", err)
	}
	if pw != "" {
		fmt.Printf("\n=== MMPanel 首次启动 ===\n用户名: %s\n密码:   %s\n（请登录后尽快修改）\n\n", *adminUser, pw)
	}
	a := api.New(st, dbPath)
	a.OnReady = ready
	addr := net.JoinHostPort(*bind, fmt.Sprint(*port))
	if err := a.ServePanel(addr, strings.TrimSpace(*edge)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// ---------- sing-box 流量累计（Clash API /connections 轮询 + wg show）----------

var (
	sbTrafficMu  sync.Mutex
	sbTraffic    = map[string][2]int64{} // inbound 名 -> {up, down}
	connStateMu  sync.Mutex
	connState    = map[string][2]int64{} // conn id -> {up, down}
	sbInboundsMu sync.Mutex
	sbInbounds   []string // 最近一次下发的 sing-box 入站名
)

func sbAccumulate(name string, up, down int64) {
	sbTrafficMu.Lock()
	v := sbTraffic[name]
	v[0] += up
	v[1] += down
	sbTraffic[name] = v
	sbTrafficMu.Unlock()
}

func sbTake() map[string][2]int64 {
	sbTrafficMu.Lock()
	defer sbTrafficMu.Unlock()
	out := sbTraffic
	sbTraffic = map[string][2]int64{}
	return out
}

func sbClashPoller() {
	cl := &http.Client{Timeout: 4 * time.Second}
	var lastUp, lastDown int64
	for {
		time.Sleep(300 * time.Millisecond)
		resp, err := cl.Get("http://127.0.0.1:9090/connections")
		if err != nil {
			connStateMu.Lock()
			connState = map[string][2]int64{}
			connStateMu.Unlock()
			lastUp, lastDown = 0, 0
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var doc struct {
			UploadTotal   int64 `json:"uploadTotal"`
			DownloadTotal int64 `json:"downloadTotal"`
			Connections   []struct {
				ID       string `json:"id"`
				Upload   int64  `json:"upload"`
				Download int64  `json:"download"`
				Metadata struct {
					Type string `json:"type"`
				} `json:"metadata"`
			} `json:"connections"`
		}
		if json.Unmarshal(body, &doc) != nil {
			continue
		}
		if os.Getenv("MMP_DEBUG") != "" {
			log.Printf("[sbpoll] conns=%d up=%d down=%d", len(doc.Connections), doc.UploadTotal, doc.DownloadTotal)
		}
		// 每个连接在本轮的新增
		seen := map[string]bool{}
		perInbound := map[string][2]int64{}
		connStateMu.Lock()
		for _, c := range doc.Connections {
			seen[c.ID] = true
			prev := connState[c.ID]
			du, dd := c.Upload-prev[0], c.Download-prev[1]
			if du < 0 {
				du = 0
			}
			if dd < 0 {
				dd = 0
			}
			if du > 0 || dd > 0 {
				tag := c.Metadata.Type
				if i := strings.LastIndex(tag, "/"); i >= 0 {
					tag = tag[i+1:]
				}
				tag = strings.TrimPrefix(tag, "in-")
				if tag != "" {
					v := perInbound[tag]
					v[0] += du
					v[1] += dd
					perInbound[tag] = v
				}
			}
			connState[c.ID] = [2]int64{c.Upload, c.Download}
		}
		for id := range connState {
			if !seen[id] {
				delete(connState, id)
			}
		}
		connStateMu.Unlock()

		// 全局总量增量（包含轮询间隔内已关闭的连接）
		duTotal := doc.UploadTotal - lastUp
		ddTotal := doc.DownloadTotal - lastDown
		lastUp, lastDown = doc.UploadTotal, doc.DownloadTotal
		if duTotal < 0 {
			duTotal = 0
		}
		if ddTotal < 0 {
			ddTotal = 0
		}
		var sumUp, sumDown int64
		for _, v := range perInbound {
			sumUp += v[0]
			sumDown += v[1]
		}
		remUp, remDown := duTotal-sumUp, ddTotal-sumDown
		if remUp < 0 {
			remUp = 0
		}
		if remDown < 0 {
			remDown = 0
		}
		if (remUp > 0 || remDown > 0) && len(perInbound) == 0 {
			// 间隔内连接太短没抓到：只有一个 sing-box 入站时全算它的
			sbInboundsMu.Lock()
			names := append([]string(nil), sbInbounds...)
			sbInboundsMu.Unlock()
			if len(names) == 1 {
				perInbound[names[0]] = [2]int64{remUp, remDown}
				remUp, remDown = 0, 0
			} else if len(names) > 1 {
				for _, n := range names {
					perInbound[n] = [2]int64{remUp / int64(len(names)), remDown / int64(len(names))}
				}
				remUp, remDown = 0, 0
			}
		}
		if (remUp > 0 || remDown > 0) && len(perInbound) > 0 {
			// 把剩余量按已有归属的比例摊回各入站
			for name, v := range perInbound {
				if sumUp > 0 {
					v[0] += remUp * v[0] / sumUp
				}
				if sumDown > 0 {
					v[1] += remDown * v[1] / sumDown
				}
				perInbound[name] = v
			}
			// 因整除丢失的余数补给占比最大的入站
			var best string
			for name := range perInbound {
				if best == "" || perInbound[name][0]+perInbound[name][1] > perInbound[best][0]+perInbound[best][1] {
					best = name
				}
			}
			if best != "" {
				usedUp, usedDown := int64(0), int64(0)
				for _, v := range perInbound {
					usedUp += v[0]
					usedDown += v[1]
				}
				b := perInbound[best]
				b[0] += remUp - usedUp
				b[1] += remDown - usedDown
				perInbound[best] = b
			}
		}
		for name, v := range perInbound {
			if v[0] > 0 || v[1] > 0 {
				sbAccumulate(name, v[0], v[1])
			}
		}
	}
}

// Unlike Xray, WireGuard reports cumulative counters. Keep the baseline
// across controller reconnects and handle counter resets independently.
var wgPrevious = map[string][2]int64{}

func wgDelta(prev, cur [2]int64) [2]int64 {
	for i := range cur {
		if cur[i] >= prev[i] {
			cur[i] -= prev[i]
		}
	}
	return cur
}

// wgTraffic 读取内核 wireguard 接口的转发计数（接口名 wg-<inbound 名>）
func wgTraffic() map[string][2]int64 {
	out := map[string][2]int64{}
	ifaces, err := exec.Command("wg", "show", "interfaces").Output()
	if err != nil {
		return out
	}
	for _, iface := range strings.Fields(string(ifaces)) {
		if !strings.HasPrefix(iface, "wg-") {
			continue
		}
		b, err := exec.Command("wg", "show", iface, "transfer").Output()
		if err != nil {
			continue
		}
		var rx, tx int64
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				var a, c int64
				_, _ = fmt.Sscanf(f[1], "%d", &a)
				_, _ = fmt.Sscanf(f[2], "%d", &c)
				rx += a
				tx += c
			}
		}
		name := strings.TrimPrefix(iface, "wg-")
		current := [2]int64{tx, rx}
		if prev, ok := wgPrevious[iface]; ok {
			out[name] = wgDelta(prev, current)
		} else {
			out[name] = current
		}
		wgPrevious[iface] = current
	}
	return out
}

func runAgent(args []string) {
	root := os.DirFS("/")
	openRC := runtime.GOOS == "linux" && usesOpenRC(root)
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	master := fs.String("master", "", "主控地址，如 http://1.2.3.4:12889")
	token := fs.String("token", os.Getenv("MMP_AGENT_TOKEN"), "服务器 token（也可用 MMP_AGENT_TOKEN）")
	watch := fs.Bool("monitor-only", false, "仅上报系统指标，不执行配置、证书或流量操作")
	xrayCfg := fs.String("xray-config", defaultCoreConfig(root, "xray", openRC), "xray 配置文件路径")
	xraySvc := fs.String("xray-service", "xray", "xray 服务名")
	sbCfg := fs.String("singbox-config", defaultCoreConfig(root, "sing-box", openRC), "sing-box 配置文件路径")
	sbSvc := fs.String("singbox-service", "sing-box", "sing-box 服务名")
	_ = fs.Parse(args)
	if *master == "" || *token == "" {
		log.Fatal("agent 需要 --master 和 --token")
	}

	ops := agentRuntime{services: agentServices{openRC: openRC, run: runCoreCommand}}
	if !*watch {
		ops.start()
		_ = wgTraffic()
		go sbClashPoller()
	}

	wsURL := strings.Replace(*master, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL = strings.TrimRight(wsURL, "/") + "/agent/ws"

	for {
		if err := agentSession(wsURL, *token, *xrayCfg, *xraySvc, *sbCfg, *sbSvc, *watch, &ops); err != nil {
			log.Printf("agent 断开: %v（3 秒后重连）", err)
		}
		time.Sleep(3 * time.Second)
	}
}

func agentSession(wsURL, token, cfgPath, svc, sbCfgPath, sbSvc string, watch bool, ops *agentRuntime) error {
	c, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": {"Bearer " + token}})
	if err != nil {
		return err
	}
	defer c.Close()
	// Commands and sampling share the same socket. Gorilla permits one writer.
	var mu sync.Mutex
	send := func(msg any) error {
		mu.Lock()
		defer mu.Unlock()
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return c.WriteJSON(msg)
	}
	manager := ops.services.newVPSManager(wsURL, token, cfgPath, svc, sbCfgPath, sbSvc)
	caps := ops.capabilities(wsURL, watch)
	var terminal api.TerminalSlot
	defer terminal.Stop()
	if caps != nil && manager != nil && strings.HasPrefix(wsURL, "wss://") && vpsSecure(wsURL) {
		caps.TerminalUser = localAgentTerminalUser()
	}
	hello := map[string]any{"type": "hello", "version": agentVersion, "monitor_only": watch, "diagnostics": !watch, "vps_management": !watch && manager != nil, "agent_ops": caps}
	if !watch {
		hello["deployment_checks"] = true
		hello["can_files"] = agentFilesEnabled(wsURL)
		components := manager != nil && !ops.services.openRC
		hello["components"] = components
		hello["component_write"] = components && componentWritesAllowed(wsURL)
		hello["last_task"] = ops.lastTask
	}
	if err := send(hello); err != nil {
		return err
	}
	if err := ops.confirmTrial(c); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		sampler := monitor.NewSampler()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		ready := false
		var nextStatus time.Time
		for {
			sample, err := sampler.Sample()
			if err == nil {
				// The first sample establishes the CPU/network baseline.
				if ready && send(map[string]any{"type": "metrics", "sample": sample}) != nil {
					_ = c.Close()
					return
				}
				ready = true
			}
			if !watch && time.Now().After(nextStatus) {
				nextStatus = time.Now().Add(time.Minute)
				if send(map[string]any{"type": "status", "xray_running": ops.services.isActive(svc)}) != nil {
					_ = c.Close()
					return
				}
			}
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	log.Print("已连接主控")

	for {
		var m struct {
			Preflight   *api.PreflightRequest `json:"preflight"`
			Component   *api.ComponentRequest `json:"component"`
			Version     string                `json:"version"`
			TaskID      string                `json:"task_id"`
			Upgrade     *update.Image         `json:"upgrade"`
			Type        string                `json:"type"`
			ID          string                `json:"id"`
			Domain      string                `json:"domain"`
			Email       string                `json:"email"`
			Config      json.RawMessage       `json:"config"`
			SingBox     json.RawMessage       `json:"singbox"`
			WireGuard   map[string]string     `json:"wireguard"`
			Ext         []agentExt            `json:"ext"`
			Files       []agentFile           `json:"files"`
			Ports       []api.DiagnosticPort  `json:"ports"`
			FileRequest *api.FileRequest      `json:"file_request"`
			VPS         *api.VPSRequest       `json:"vps"`
			Terminal    *api.TerminalFrame    `json:"terminal"`
		}
		if err := c.ReadJSON(&m); err != nil {
			return err
		}
		if watch {
			if err := send(map[string]any{"type": "result", "id": m.ID, "ok": false, "msg": "节点处于仅监控模式"}); err != nil {
				return err
			}
			continue
		}
		if ops.upgrading.Load() && m.Type != "status" && m.Type != "traffic" {
			if err := send(map[string]any{"type": "result", "id": m.ID, "version": m.Version, "ok": false, "msg": "Agent 正在升级，请等待回连"}); err != nil {
				return err
			}
			continue
		}
		switch m.Type {
		case "file-op":
			report := api.FileReport{Error: "path"}
			if agentFilesEnabled(wsURL) {
				report = manageFiles("/var/lib/mmpanel/files", m.FileRequest)
			}
			if err := send(map[string]any{"type": "result", "id": m.ID, "ok": report.Error == "", "file_report": report}); err != nil {
				return err
			}
		case "terminal":
			if caps != nil && caps.TerminalUser != "" {
				terminal.Handle(m.Terminal, caps.TerminalUser, openLocalAgentTerminal, func(f api.TerminalFrame) error {
					return send(map[string]any{"type": "terminal", "terminal": f})
				})
			}
		case "agent-probe":
			ops.probe(caps, wsURL, m.ID, send)
		case "agent-upgrade":
			ops.upgrade(caps, m.Upgrade, m.ID, send)
			if ops.upgrading.Load() {
				terminal.Stop()
			}
		case "vps":
			result := manager.handle(m.VPS)
			_ = send(map[string]any{"type": "vps", "id": m.ID, "ok": result.Error == "", "vps": result})
		case "diagnostics":
			if len(m.Ports) == 0 || len(m.Ports) > 64 {
				_ = send(map[string]any{"type": "diagnostics", "id": m.ID, "ok": false})
				continue
			}
			_ = send(map[string]any{"type": "diagnostics", "id": m.ID, "ok": true, "checks": diagnoseListeners(m.Ports)})
		case "component":
			if ops.services.openRC {
				_ = send(map[string]any{"type": "result", "id": m.ID, "ok": false, "msg": "unsupported"})
				continue
			}
			status, code := handleComponent(m.Component, wsURL, cfgPath, svc, sbCfgPath, sbSvc)
			_ = send(map[string]any{"type": "result", "id": m.ID, "ok": code == "", "component": status, "msg": code})
		case "deployment-check":
			report := ops.services.deploymentPreflight(m.Preflight, svc, sbSvc)
			_ = send(map[string]any{"type": "result", "id": m.ID, "ok": report != nil, "preflight": report})
		case "deployment-task":
			result := ops.findTask(m.TaskID, m.Version)
			_ = send(map[string]any{"type": "result", "id": m.ID, "ok": result != nil, "last_task": result})
		case "apply":
			if prev := ops.findTask(m.ID, m.Version); prev != nil {
				_ = send(map[string]any{"type": "result", "id": prev.ID, "version": prev.Version, "ok": prev.OK, "msg": prev.Msg})
				continue
			}
			if manager != nil {
				manager.pending = nil
			}
			msg, err := ops.services.applyConfig(cfgPath, svc, sbCfgPath, sbSvc, m.Files, m.Config, m.SingBox, m.WireGuard, m.Ext)
			ops.rememberTask(m.ID, m.Version, err == nil, msg)
			_ = send(map[string]any{"type": "result", "id": m.ID, "version": m.Version, "ok": err == nil, "msg": msg})
		case "status":
			running := ops.services.isActive(svc)
			_ = send(map[string]any{"type": "status", "id": m.ID, "ok": true, "xray_running": running})
		case "acme-http":
			dir, _ := os.MkdirTemp("", "mmacme-*")
			exe, _ := os.Executable()
			out, err := exec.Command(exe, "acme-http", "--domain", m.Domain, "--email", m.Email, "--out", dir).CombinedOutput()
			rec := map[string]any{"type": "result", "id": m.ID, "ok": err == nil, "msg": tail(string(out), 300)}
			if err == nil {
				cb, e1 := os.ReadFile(filepath.Join(dir, "cert.pem"))
				kb, e2 := os.ReadFile(filepath.Join(dir, "key.pem"))
				if e1 == nil && e2 == nil {
					rec["cert"] = string(cb)
					rec["key"] = string(kb)
				} else {
					rec["ok"] = false
					rec["msg"] = "证书文件读取失败"
				}
			}
			_ = os.RemoveAll(dir)
			_ = send(rec)
		case "traffic":
			stats, err := queryTraffic()
			out := map[string]any{"type": "traffic", "id": m.ID, "ok": err == nil, "traffic": stats}
			if err != nil {
				out["msg"] = err.Error()
			}
			_ = send(out)
		}
	}
}

type agentFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode"`
}

// chownToService 把文件交给 xray 服务用户（官方安装包的服务以 User=xray 运行）
func chownToService(path string) {
	u, err := user.Lookup("xray")
	if err != nil {
		return
	}
	var uid, gid int
	if _, err := fmt.Sscanf(u.Uid, "%d", &uid); err != nil {
		return
	}
	if _, err := fmt.Sscanf(u.Gid, "%d", &gid); err != nil {
		return
	}
	_ = os.Chown(path, uid, gid)
}

func writeFiles(batch *fileBatch, files []agentFile, dir string) (map[string]string, error) {
	staged := make(map[string]string, len(files))
	for _, f := range files {
		if filepath.Dir(f.Path) != dir || filepath.Clean(f.Path) != f.Path {
			return nil, errors.New("证书路径无效")
		}
		mode := fs.FileMode(0600)
		switch filepath.Ext(f.Path) {
		case ".crt":
			if f.Mode == "644" {
				mode = 0644
			}
		case ".key":
		default:
			return nil, errors.New("证书扩展名无效")
		}
		tmp, err := batch.stage(f.Path, []byte(f.Content), mode, false, true)
		if err != nil {
			return nil, err
		}
		staged[f.Path] = tmp
	}
	return staged, nil
}

// queryTraffic 通过 xray api 查询各入站与各用户的流量（并清零计数器）
func queryTraffic() (map[string]map[string]int64, error) {
	bin, err := exec.LookPath("xray")
	hasXray := err == nil
	res := map[string]map[string]int64{}

	runOn := func(server, pattern string) ([]struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
	}, error) {
		cmd := exec.Command(bin, "api", "statsquery", "--server="+server, "-pattern", pattern, "-reset")
		out, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		var resp struct {
			Stat []struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"stat"`
		}
		if err := json.Unmarshal(out, &resp); err != nil {
			return nil, err
		}
		return resp.Stat, nil
	}
	add := func(key, dir string, v int64) {
		m := res[key]
		if m == nil {
			m = map[string]int64{"up": 0, "down": 0}
			res[key] = m
		}
		switch dir {
		case "uplink":
			m["up"] += v
		case "downlink":
			m["down"] += v
		}
	}
	toInt := func(x any) int64 {
		switch t := x.(type) {
		case float64:
			return int64(t)
		case string:
			var v int64
			_, _ = fmt.Sscanf(t, "%d", &v)
			return v
		}
		return 0
	}

	run := func(pattern string) ([]struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
	}, error) {
		// xray(10085) 为主；sing-box 也暴露 v2ray stats api(10086)，能连上就合并
		st, err := runOn("127.0.0.1:10085", pattern)
		if sbStats, err2 := runOn("127.0.0.1:10086", pattern); err2 == nil {
			st = append(st, sbStats...)
		}
		return st, err
	}

	// 入站维度
	if hasXray {
		if stats, err := run("inbound>>>"); err == nil {
			for _, st := range stats {
				parts := strings.Split(st.Name, ">>>")
				if len(parts) != 4 || parts[1] == "api" {
					continue
				}
				add(strings.TrimPrefix(parts[1], "in-"), parts[3], toInt(st.Value))
			}
		}
	}
	// sing-box（Clash API 轮询累计）+ wireguard（内核计数）
	sbt := sbTake()
	if os.Getenv("MMP_DEBUG") != "" {
		log.Printf("[traffic] sb=%v hasXray=%v", sbt, hasXray)
	}
	for name, v := range sbt {
		res[name] = map[string]int64{"up": v[0], "down": v[1]}
	}
	for name, v := range wgTraffic() {
		if cur, ok := res[name]; ok {
			cur["up"] += v[0]
			cur["down"] += v[1]
		} else {
			res[name] = map[string]int64{"up": v[0], "down": v[1]}
		}
	}
	// 用户维度
	if hasXray {
		if stats, err := run("user>>>"); err == nil {
			for _, st := range stats {
				parts := strings.Split(st.Name, ">>>")
				if len(parts) != 4 || !strings.HasPrefix(parts[1], "u-") {
					continue
				}
				name := strings.TrimPrefix(strings.Split(parts[1], "@")[0], "u-")
				add("user:"+name, parts[3], toInt(st.Value))
			}
		}
	}
	return res, nil
}

// applyWireGuard 写 /etc/wireguard/<iface>.conf 并拉起 wg-quick@<iface>
func applyWireGuard(confs map[string]string) (string, error) {
	if len(confs) == 0 {
		return "", nil
	}
	if _, err := exec.LookPath("wg-quick"); err != nil {
		return "已写入 WireGuard 配置，但本机未安装 wireguard-tools", nil
	}
	if err := os.MkdirAll("/etc/wireguard", 0o700); err != nil {
		return err.Error(), err
	}
	var okNames []string
	for iface, conf := range confs {
		path := "/etc/wireguard/" + iface + ".conf"
		if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
			return "写入 " + path + " 失败: " + err.Error(), err
		}
		_ = exec.Command("wg-quick", "down", iface).Run()
		if out, err := exec.Command("wg-quick", "up", iface).CombinedOutput(); err != nil {
			return "wg-quick up " + iface + " 失败: " + tail(string(out), 300), err
		}
		okNames = append(okNames, iface)
	}
	return "wireguard 已启动: " + strings.Join(okNames, ","), nil
}

func (s agentServices) applyConfig(path, svc, sbPath, sbSvc string, files []agentFile, raw json.RawMessage, sbc json.RawMessage, wgc map[string]string, extp []agentExt) (string, error) {
	if s.openRC && len(extp) > 0 {
		return "独立服务部署失败", errors.New("独立服务部署需要 systemd")
	}
	if len(wgc) > 0 {
		if _, err := exec.LookPath("wg-quick"); err != nil {
			return "未安装 wireguard-tools", err
		}
	}
	var configs []coreConfig
	for _, c := range []coreConfig{{"xray", path, svc, raw}, {"sing-box", sbPath, sbSvc, sbc}} {
		if len(c.raw) > 0 && strings.TrimSpace(string(c.raw)) != "null" {
			configs = append(configs, c)
		}
	}
	if len(configs) == 0 && (len(files) > 0 || (len(wgc) == 0 && len(extp) == 0)) {
		return "配置 JSON 解析失败", errors.New("缺少配置")
	}
	if err := s.deployCores(configs, files, managedCertDir); err != nil {
		return err.Error(), err
	}
	if msg, err := applyWireGuard(wgc); err != nil || strings.Contains(msg, "未安装 wireguard-tools") {
		return "WireGuard 启动失败", errors.New("WireGuard 启动失败")
	}
	if _, err := applyExt(extp); err != nil {
		return "独立服务部署失败", errors.New("独立服务部署失败")
	}
	return "配置已写入并重启相关服务", nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
