#!/usr/bin/env bash
# Install the read-only agent without touching the regular MMPanel installation.
set -euo pipefail
usage() {
  echo "用法: sudo bash monitor.sh https://panel.example.com 服务器令牌" >&2
  exit 1
}
[[ $# == 2 ]] || usage
master=$1
token=$2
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
target=/usr/local/bin/mmpanel-monitor
tmp=$(mktemp /usr/local/bin/.mmpanel-monitor.XXXXXX)
envtmp= unittmp=
trap 'rm -f -- "$tmp" "$envtmp" "$unittmp"' EXIT
curl -gfsSL --proto-redir '=https' "$master/bin/mmpanel" -o "$tmp"
chmod 700 "$tmp"
if [[ $(head -c 4 "$tmp") != $'\177ELF' ]] ||
   ! help=$("$tmp" agent --help 2>&1) || [[ $help != *-monitor-only* ]]; then
  echo "下载的程序不可用，请确认主控版本及 Linux CPU 架构一致" >&2
  exit 1
fi
envtmp=$(mktemp /etc/.mmpanel-monitor.env.XXXXXX)
printf 'MMP_AGENT_TOKEN=%s\n' "$token" > "$envtmp"
unittmp=$(mktemp /etc/systemd/system/.mmpanel-monitor.XXXXXX)
cat > "$unittmp" <<UNIT
[Unit]
Description=MMPanel read-only host monitor
After=network-online.target
Wants=network-online.target
[Service]
DynamicUser=yes
EnvironmentFile=/etc/mmpanel-monitor.env
ExecStart=$target agent -monitor-only -master $master
ProtectHome=yes
ProtectSystem=strict
NoNewPrivileges=yes
PrivateTmp=yes
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
chmod 755 "$tmp"
chmod 600 "$envtmp"
chmod 644 "$unittmp"
mv -f "$tmp" "$target"
mv -f "$envtmp" /etc/mmpanel-monitor.env
mv -f "$unittmp" /etc/systemd/system/mmpanel-monitor.service
systemctl daemon-reload
systemctl enable mmpanel-monitor
systemctl restart mmpanel-monitor
sleep 1
systemctl is-active --quiet mmpanel-monitor
echo "仅监控 Agent 已启动。查看状态请运行 systemctl status mmpanel-monitor"
