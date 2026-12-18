package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"sync"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"mmpanel/internal/api"
	"mmpanel/internal/store"
)

const agentVersion = "0.1.0"

func main() {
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
	port := fs.Int("port", 12889, "监听端口")
	dataDir := fs.String("data", "./data", "数据目录")
	adminUser := fs.String("admin", "admin", "管理员用户名")
	_ = fs.Parse(args)

	_ = os.MkdirAll(*dataDir, 0o755)
	st, err := store.Open(filepath.Join(*dataDir, "mmpanel.db"))
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	pw, err := st.EnsureAdmin(*adminUser)
	if err != nil {
		log.Fatalf("初始化管理员失败: %v", err)
	}
	if pw != "" {
		fmt.Printf("\n=== MMPanel 首次启动 ===\n用户名: %s\n密码:   %s\n（请登录后尽快修改）\n\n", *adminUser, pw)
	}
	a := api.New(st, filepath.Join(*dataDir, "mmpanel.db"))
	addr := fmt.Sprintf(":%d", *port)
	srv := &http.Server{Addr: addr, Handler: a, ReadHeaderTimeout: 20 * time.Second}
	// 若设置里指定了证书名（tls_cert_name）且证书库里有 → 直接上 HTTPS
	if certName := st.GetSetting("tls_cert_name"); certName != "" {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				c, err := st.GetCertByName(certName)
				if err != nil || c == nil {
					return nil, fmt.Errorf("证书 %s 不存在", certName)
				}
				cert, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
				if err != nil {
					return nil, err
				}
				return &cert, nil
			},
		}
		srv.TLSConfig = tlsCfg
		log.Printf("MMPanel 主控已启动: https://0.0.0.0:%d (证书 %s)", *port, certName)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
		return
	}
	log.Printf("MMPanel 主控已启动: http://0.0.0.0:%d", *port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// ---------- sing-box 流量累计（Clash API /connections 轮询 + wg show）----------

var (
	sbTrafficMu sync.Mutex
	sbTraffic   = map[string][2]int64{} // inbound 名 -> {up, down}
	connStateMu sync.Mutex
	connState   = map[string][2]int64{} // conn id -> {up, down}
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
		out[name] = [2]int64{tx, rx} // up=tx(发出), down=rx(收到)
	}
	return out
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	master := fs.String("master", "", "主控地址，如 http://1.2.3.4:12889")
	token := fs.String("token", "", "服务器 token")
	xrayCfg := fs.String("xray-config", "/usr/local/etc/xray/config.json", "xray 配置文件路径")
	xraySvc := fs.String("xray-service", "xray", "xray systemd 服务名")
	sbCfg := fs.String("singbox-config", "/usr/local/etc/sing-box/config.json", "sing-box 配置文件路径")
	sbSvc := fs.String("singbox-service", "sing-box", "sing-box systemd 服务名")
	_ = fs.Parse(args)
	if *master == "" || *token == "" {
		log.Fatal("agent 需要 --master 和 --token")
	}

	go sbClashPoller()

	wsURL := strings.Replace(*master, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL = strings.TrimRight(wsURL, "/") + "/agent/ws?token=" + *token

	for {
		if err := agentSession(wsURL, *xrayCfg, *xraySvc, *sbCfg, *sbSvc); err != nil {
			log.Printf("agent 断开: %v（3 秒后重连）", err)
		}
		time.Sleep(3 * time.Second)
	}
}

func agentSession(wsURL, cfgPath, svc, sbCfgPath, sbSvc string) error {
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.WriteJSON(map[string]any{"type": "hello", "version": agentVersion})
	log.Printf("已连接主控 %s", wsURL)

	for {
		var m struct {
			Type      string            `json:"type"`
			ID        string            `json:"id"`
			Domain    string            `json:"domain"`
			Email     string            `json:"email"`
			Config    json.RawMessage   `json:"config"`
			SingBox   json.RawMessage   `json:"singbox"`
			WireGuard map[string]string `json:"wireguard"`
			Ext       []agentExt        `json:"ext"`
			Files     []agentFile       `json:"files"`
		}
		if err := c.ReadJSON(&m); err != nil {
			return err
		}
		switch m.Type {
		case "apply":
			msg, err := applyConfig(cfgPath, svc, sbCfgPath, sbSvc, m.Files, m.Config, m.SingBox, m.WireGuard, m.Ext)
			_ = c.WriteJSON(map[string]any{"type": "result", "id": m.ID, "ok": err == nil, "msg": msg})
		case "status":
			running := isActive(svc)
			_ = c.WriteJSON(map[string]any{"type": "status", "id": m.ID, "ok": true, "xray_running": running})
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
			_ = c.WriteJSON(rec)
		case "traffic":
			stats, err := queryTraffic()
			out := map[string]any{"type": "traffic", "id": m.ID, "ok": err == nil, "traffic": stats}
			if err != nil {
				out["msg"] = err.Error()
			}
			_ = c.WriteJSON(out)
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

func writeFiles(files []agentFile) error {
	for _, f := range files {
		mode := fs.FileMode(0o600)
		if f.Mode == "644" {
			mode = 0o644
		}
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f.Path, []byte(f.Content), mode); err != nil {
			return err
		}
		chownToService(f.Path)
	}
	return nil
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

func applySingBox(path, svc string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "sing-box 配置 JSON 解析失败: " + err.Error(), err
	}
	if m, ok := v.(map[string]any); ok {
		if ins, ok := m["inbounds"].([]any); ok {
			var names []string
			for _, it := range ins {
				if im, ok := it.(map[string]any); ok {
					if tag, _ := im["tag"].(string); strings.HasPrefix(tag, "in-") {
						names = append(names, strings.TrimPrefix(tag, "in-"))
					}
				}
			}
			sbInboundsMu.Lock()
			sbInbounds = names
			sbInboundsMu.Unlock()
		}
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err.Error(), err
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(path+".bak", b, 0o600)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return err.Error(), err
	}
	bin, err := exec.LookPath("sing-box")
	if err != nil {
		return "已写入 sing-box 配置，但本机未安装 sing-box", nil
	}
	if chk := exec.Command(bin, "check", "-c", path); true {
		if cb, err := chk.CombinedOutput(); err != nil {
			return "sing-box 配置校验失败: " + tail(string(cb), 300), err
		}
	}
	res := exec.Command("systemctl", "restart", svc)
	if rb, err := res.CombinedOutput(); err != nil {
		return "sing-box 重启失败: " + tail(string(rb), 300), err
	}
	return "sing-box 配置已写入并重启 " + svc, nil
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

func applyConfig(path, svc, sbPath, sbSvc string, files []agentFile, raw json.RawMessage, sbc json.RawMessage, wgc map[string]string, extp []agentExt) (string, error) {
	if len(files) > 0 {
		if err := writeFiles(files); err != nil {
			return "写入证书文件失败: " + err.Error(), err
		}
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "配置 JSON 解析失败: " + err.Error(), err
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err.Error(), err
	}
	// 备份旧配置
	if b, err := os.ReadFile(path); err == nil {
		_ = os.WriteFile(path+".bak", b, 0o600)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return err.Error(), err
	}
	chownToService(path)
	// 可选：校验配置
	if bin, err := exec.LookPath("xray"); err == nil {
		test := exec.Command(bin, "run", "-test", "-c", path)
		if tb, err := test.CombinedOutput(); err != nil {
			return "xray 配置校验失败: " + tail(string(tb), 300), err
		}
	}
	// 重启服务（xray / sing-box / wireguard 各自尝试，错误汇总返回）
	var msgs, errs []string
	if len(raw) > 0 && string(raw) != "null" {
		if rb, err := exec.Command("systemctl", "restart", svc).CombinedOutput(); err != nil {
			errs = append(errs, "xray 重启失败: "+tail(string(rb), 200))
		} else {
			msgs = append(msgs, "配置已写入并重启 "+svc)
		}
	}
	if sbm, err := applySingBox(sbPath, sbSvc, sbc); err != nil {
		errs = append(errs, sbm)
	} else if sbm != "" {
		msgs = append(msgs, sbm)
	}
	if wgm, err := applyWireGuard(wgc); err != nil {
		errs = append(errs, wgm)
	} else if wgm != "" {
		msgs = append(msgs, wgm)
	}
	if exm, err := applyExt(extp); err != nil {
		errs = append(errs, exm)
	} else if exm != "" {
		msgs = append(msgs, exm)
	}
	if len(errs) > 0 {
		return strings.Join(msgs, "；"), errors.New(strings.Join(errs, "；"))
	}
	if len(msgs) == 0 {
		return "已写入配置", nil
	}
	return strings.Join(msgs, "；"), nil
}

func isActive(svc string) bool {
	out, err := exec.Command("systemctl", "is-active", svc).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
