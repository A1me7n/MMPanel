package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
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
	a := api.New(st)
	addr := fmt.Sprintf(":%d", *port)
	log.Printf("MMPanel 主控已启动: http://0.0.0.0:%d", *port)
	srv := &http.Server{Addr: addr, Handler: a, ReadHeaderTimeout: 20 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	master := fs.String("master", "", "主控地址，如 http://1.2.3.4:12889")
	token := fs.String("token", "", "服务器 token")
	xrayCfg := fs.String("xray-config", "/usr/local/etc/xray/config.json", "xray 配置文件路径")
	xraySvc := fs.String("xray-service", "xray", "xray systemd 服务名")
	_ = fs.Parse(args)
	if *master == "" || *token == "" {
		log.Fatal("agent 需要 --master 和 --token")
	}

	wsURL := strings.Replace(*master, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1)
	wsURL = strings.TrimRight(wsURL, "/") + "/agent/ws?token=" + *token

	for {
		if err := agentSession(wsURL, *xrayCfg, *xraySvc); err != nil {
			log.Printf("agent 断开: %v（3 秒后重连）", err)
		}
		time.Sleep(3 * time.Second)
	}
}

func agentSession(wsURL, cfgPath, svc string) error {
	c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.WriteJSON(map[string]any{"type": "hello", "version": agentVersion})
	log.Printf("已连接主控 %s", wsURL)

	for {
		var m struct {
			Type   string          `json:"type"`
			ID     string          `json:"id"`
			Config json.RawMessage `json:"config"`
			Files  []agentFile     `json:"files"`
		}
		if err := c.ReadJSON(&m); err != nil {
			return err
		}
		switch m.Type {
		case "apply":
			msg, err := applyConfig(cfgPath, svc, m.Files, m.Config)
			_ = c.WriteJSON(map[string]any{"type": "result", "id": m.ID, "ok": err == nil, "msg": msg})
		case "status":
			running := isActive(svc)
			_ = c.WriteJSON(map[string]any{"type": "status", "id": m.ID, "ok": true, "xray_running": running})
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
	}
	return nil
}

// queryTraffic 通过 xray api 查询各入站与各用户的流量（并清零计数器）
func queryTraffic() (map[string]map[string]int64, error) {
	bin, err := exec.LookPath("xray")
	if err != nil {
		return nil, errors.New("未找到 xray 可执行文件")
	}
	res := map[string]map[string]int64{}

	run := func(pattern string) ([]struct {
		Name  string `json:"name"`
		Value any    `json:"value"`
	}, error) {
		cmd := exec.Command(bin, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", pattern, "-reset")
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

	// 入站维度
	if stats, err := run("inbound>>>"); err == nil {
		for _, st := range stats {
			parts := strings.Split(st.Name, ">>>")
			if len(parts) != 4 || parts[1] == "api" {
				continue
			}
			add(strings.TrimPrefix(parts[1], "in-"), parts[3], toInt(st.Value))
		}
	} else {
		return nil, fmt.Errorf("statsquery(inbound) 失败: %v", err)
	}
	// 用户维度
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
	return res, nil
}

func applyConfig(path, svc string, files []agentFile, raw json.RawMessage) (string, error) {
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
	// 可选：校验配置
	if bin, err := exec.LookPath("xray"); err == nil {
		test := exec.Command(bin, "run", "-test", "-c", path)
		if tb, err := test.CombinedOutput(); err != nil {
			return "xray 配置校验失败: " + tail(string(tb), 300), err
		}
	}
	// 重启服务
	res := exec.Command("systemctl", "restart", svc)
	if rb, err := res.CombinedOutput(); err != nil {
		return "xray 重启失败: " + tail(string(rb), 300), err
	}
	return "配置已写入并重启 " + svc, nil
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
