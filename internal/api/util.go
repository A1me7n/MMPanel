package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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
		Active  *bool  `json:"active"`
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
	if t.ID != 0 {
		if _, err := a.st.GetTemplate(t.ID); err != nil {
			writeErr(w, 404, "模板不存在")
			return
		}
	}
	if err := a.st.SaveTemplate(t); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Active != nil {
		var err error
		if *req.Active {
			err = a.st.SetSetting("clash_template_id", strconv.FormatInt(t.ID, 10))
		} else {
			err = a.st.UnsetTemplate(t.ID)
		}
		if err != nil {
			writeErr(w, 500, "更新默认模板失败")
			return
		}
	}
	writeJSON(w, map[string]any{"ok": true, "data": t})
}

func (a *API) hClearDefaultTemplate(w http.ResponseWriter, r *http.Request) {
	if err := a.st.SetSetting("clash_template_id", ""); err != nil {
		writeErr(w, 500, "取消默认模板失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	if id <= 0 {
		writeErr(w, 400, "模板 ID 无效")
		return
	}
	if err := a.st.DeleteTemplate(id); err != nil {
		writeErr(w, 500, "删除模板失败")
		return
	}
	if err := a.st.UnsetTemplate(id); err != nil {
		writeErr(w, 500, "取消默认模板失败")
		return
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
usage() {
  echo "用法: sudo bash agent.sh --master https://panel.example.com --token 服务器令牌" >&2
  exit 1
}
master= token=
while [ $# -gt 0 ]; do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --master) master="$2";;
    --token) token="$2";;
    *) usage;;
  esac
  shift 2
done
echo "[1/4] 检查配置并下载 Agent..."
master=${master%/}
url_re='^https?://([a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?|\[[a-fA-F0-9:.]+\])(:([0-9]{1,5}))?$'
if [[ ! $token =~ ^[a-fA-F0-9]{32}$ || ! $master =~ $url_re ]]; then
  usage
fi
port=${BASH_REMATCH[4]:-}
if [[ -n $port ]] && (( 10#$port < 1 || 10#$port > 65535 )); then
  usage
fi
if [[ $EUID != 0 || $(uname -s) != Linux ]] || ! command -v systemctl >/dev/null; then
  echo "请在支持 systemd 的 Linux 节点上以 root 执行" >&2
  exit 1
fi

mkdir -p /usr/local/bin
target=/usr/local/bin/mmpanel-agent
tmp=$(mktemp /usr/local/bin/.mmpanel-agent.XXXXXX)
envtmp= unittmp=
trap 'rm -f -- "$tmp" "$envtmp" "$unittmp"' EXIT
curl -gfsSL --proto-redir '=https' "$master/bin/mmpanel" -o "$tmp"
chmod 700 "$tmp"
if [[ $(head -c 4 "$tmp") != $'\177ELF' ]] ||
   ! help=$("$tmp" agent --help 2>&1) || [[ $help != *-monitor-only* ]]; then
  echo "下载的程序不可用，请确认主控版本及 Linux CPU 架构一致" >&2
  exit 1
fi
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
envtmp=$(mktemp /etc/.mmpanel-agent.env.XXXXXX)
printf 'MMP_AGENT_TOKEN=%s\n' "$token" > "$envtmp"
unittmp=$(mktemp /etc/systemd/system/.mmpanel-agent.XXXXXX)
cat > "$unittmp" <<UNIT
[Unit]
Description=MMPanel Agent
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/etc/mmpanel-agent.env
ExecStart=$target agent --master $master
Restart=always
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
UNIT
echo "[4/4] 启动..."
chmod 755 "$tmp"
chmod 600 "$envtmp"
chmod 644 "$unittmp"
mv -f "$tmp" "$target"
mv -f "$envtmp" /etc/mmpanel-agent.env
mv -f "$unittmp" /etc/systemd/system/mmpanel-agent.service
systemctl daemon-reload
systemctl enable mmpanel-agent
systemctl restart mmpanel-agent
sleep 1
systemctl is-active --quiet mmpanel-agent
echo "Agent 服务已启动，请回主控确认连接状态。"
`
