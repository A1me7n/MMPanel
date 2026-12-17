package api

import (
	"encoding/base64"
	"net/http"

	"mmpanel/internal/web"
)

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
