package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/web"
)

// hListTemplates / hSaveTemplate / hDeleteTemplate 订阅模板
func (a *API) hListTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListTemplates()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []store.Template{}
	}
	writeJSON(w, map[string]any{"ok": true, "data": list, "active": a.st.GetSetting("clash_template_id")})
}

func (a *API) hSaveTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		Content string `json:"content"`
		Active  bool   `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "名称不能为空")
		return
	}
	t := &store.Template{ID: req.ID, Name: strings.TrimSpace(req.Name), Content: req.Content}
	if err := a.st.SaveTemplate(t); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Active {
		_ = a.st.SetSetting("clash_template_id", strconv.FormatInt(t.ID, 10))
	}
	writeJSON(w, map[string]any{"ok": true, "data": t})
}

func (a *API) hDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	var id int64
	_, _ = fmt.Sscanf(r.PathValue("id"), "%d", &id)
	_ = a.st.DeleteTemplate(id)
	if a.st.GetSetting("clash_template_id") == r.PathValue("id") {
		_ = a.st.SetSetting("clash_template_id", "")
	}
	writeJSON(w, map[string]any{"ok": true})
}

// hLogs 返回 mmpanel 服务最近的 journald 日志
func (a *API) hLogs(w http.ResponseWriter, r *http.Request) {
	n := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if x, err := strconv.Atoi(v); err == nil && x > 0 && x <= 2000 {
			n = x
		}
	}
	out, err := exec.Command("journalctl", "-u", "mmpanel", "-n", strconv.Itoa(n), "--no-pager", "-o", "cat").Output()
	if err != nil {
		writeJSON(w, map[string]any{"ok": true, "lines": []string{"（读不到 journald 日志：可能不是 systemd 部署）"}})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "lines": strings.Split(strings.TrimRight(string(out), "\n"), "\n")})
}

func randRead(b []byte) (int, error) { return rand.Read(b) }

func base64Raw(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func serveWeb(w http.ResponseWriter, r *http.Request) { web.Serve(w, r) }

const agentSh = `#!/usr/bin/env bash
set -euo pipefail
MASTER=""; TOKEN=""
while [ $# -gt 0 ]; do
  case "${1:-}" in
    --master) MASTER="${2:-}"; shift 2;;
    --token) TOKEN="${2:-}"; shift 2;;
    *) shift;;
  esac
done
if [ -z "$MASTER" ] || [ -z "$TOKEN" ]; then
  echo "usage: bash agent.sh --master http://MASTER:PORT --token TOKEN"; exit 1
fi
echo "[1/4] 下载 agent 程序..."
curl -fsSL "$MASTER/bin/mmpanel" -o /usr/local/bin/mmpanel
chmod +x /usr/local/bin/mmpanel
echo "[2/4] 检查 Xray..."
if ! command -v xray >/dev/null 2>&1; then
  echo "未检测到 xray，尝试官方脚本安装（失败请手动装）..."
  bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install >/dev/null 2>&1 || true
fi
mkdir -p /usr/local/etc/xray
echo "[2.5/4] 检查 sing-box（Hysteria2/AnyTLS/WireGuard 用）..."
if ! command -v sing-box >/dev/null 2>&1; then
  (curl -fsSL https://sing-box.app/install.sh | sh) >/dev/null 2>&1 || true
fi
mkdir -p /usr/local/etc/sing-box
if [ ! -f /usr/local/etc/sing-box/config.json ]; then
  echo '{"outbounds":[{"type":"direct","tag":"direct"}]}' > /usr/local/etc/sing-box/config.json
fi
SB_BIN="$(command -v sing-box || true)"
if [ -n "$SB_BIN" ] && [ ! -f /etc/systemd/system/sing-box.service ]; then
  cat > /etc/systemd/system/sing-box.service <<SUNIT
[Unit]
Description=sing-box
After=network-online.target
[Service]
ExecStart=$SB_BIN run -c /usr/local/etc/sing-box/config.json
Restart=always
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
SUNIT
  systemctl daemon-reload
  systemctl enable --now sing-box || true
fi
if ! command -v wg-quick >/dev/null 2>&1; then
  apt-get install -y -qq wireguard-tools >/dev/null 2>&1 || true
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
echo "[3/4] 写入 systemd 服务..."
cat > /etc/systemd/system/mmpanel-agent.service <<EOF
[Unit]
Description=MMPanel Agent
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/bin/mmpanel agent --master $MASTER --token $TOKEN
Restart=always
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
echo "[4/4] 启动..."
systemctl enable --now mmpanel-agent
sleep 1
systemctl --no-pager --lines=3 status mmpanel-agent || true
echo "✅ Agent 已安装。回主控刷新即可看到在线。"
`
