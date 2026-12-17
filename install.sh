#!/usr/bin/env bash
# MMPanel 主控一键安装/更新脚本
# 用法: curl -fsSL <本脚本地址> | sudo bash -s -- [--port 12889]
set -euo pipefail

PORT=12889
while [ $# -gt 0 ]; do
  case "${1:-}" in
    --port) PORT="${2:-12889}"; shift 2;;
    *) shift;;
  esac
done

REPO="${MMPANEL_REPO:-}"
SRC_DIR=/opt/mmpanel-src
BIN=/usr/local/bin/mmpanel
DATA=/opt/mmpanel/data

if [ -z "$REPO" ]; then
  if [ -d "$SRC_DIR/.git" ]; then REPO="$SRC_DIR"; else
    echo "用法: 先把本仓库克隆到 $SRC_DIR（或设置 MMPANEL_REPO=路径/URL）"; exit 1
  fi
fi

echo "[1/4] 获取源码..."
if [ -d "$REPO/.git" ] || [ -f "$REPO/go.mod" ]; then
  cd "$REPO"
else
  git clone "$REPO" "$SRC_DIR" && cd "$SRC_DIR"
fi

echo "[2/4] 构建..."
if ! command -v go >/dev/null 2>&1; then
  echo "未找到 go；尝试 apt 安装 golang-go ..."
  apt-get update -qq && apt-get install -y -qq golang-go
fi
CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/mmpanel
chmod +x "$BIN"

echo "[3/4] 写入 systemd 服务..."
mkdir -p "$DATA"
cat > /etc/systemd/system/mmpanel.service <<EOF
[Unit]
Description=MMPanel 主控
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$BIN -port $PORT -data $DATA -admin admin
Restart=always
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

echo "[4/4] 启动..."
systemctl enable --now mmpanel
sleep 1
systemctl --no-pager --lines=12 status mmpanel || true
echo "完成。首次启动的管理员密码在: journalctl -u mmpanel | grep 密码"
