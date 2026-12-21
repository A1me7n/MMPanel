#!/bin/sh
# Install either MMPanel Agent on Alpine. Compatible with BusyBox ash.
set -eu
umask 077

fail() { echo "$*" >&2; exit 1; }
usage() { fail "用法：sh agent-alpine.sh --master https://panel.example.com --token 服务器令牌 [--monitor-only | --allow-components]"; }

master= token= mode=agent allow_components=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --master) [ -z "$master" ] && [ -n "${2-}" ] || usage; master=$2; shift 2 ;;
    --token) [ -z "$token" ] && [ -n "${2-}" ] || usage; token=$2; shift 2 ;;
    --monitor-only) [ "$mode" = agent ] || usage; mode=monitor; shift ;;
    --allow-components) [ "$allow_components" = 0 ] || usage; allow_components=1; shift ;;
    *) usage ;;
  esac
done
if [ "$mode" = monitor ] && [ "$allow_components" = 1 ]; then
  fail "仅监控模式不允许安装和更新组件"
fi
master=${master%/}
case "$token" in *[!0-9a-fA-F]*) usage ;; esac
[ "${#token}" -eq 32 ] || usage
case "$master" in *[[:space:]]*) usage ;; esac
printf '%s\n' "$master" | grep -Eq '^https?://([a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?|\[[a-fA-F0-9:.]+\])(:[0-9]{1,5})?$' || usage
host=${master#*://}
case "$host" in
  *']') ;;
  *:*) port=${host##*:}; [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || usage; host=${host%:*} ;;
esac
case "$master" in
  https://*) ;;
  *) case "$host" in 127.0.0.1|'[::1]'|localhost) ;; *) fail "请使用可验证的 HTTPS 主控地址，避免明文传输令牌" ;; esac ;;
esac
[ "$(id -u)" = 0 ] || fail "请以 root 身份安装"
[ -f /etc/alpine-release ] && [ -f /run/openrc/softlevel ] && [ -x /sbin/openrc-run ] ||
  fail "需要正在运行 OpenRC 的 Alpine 系统，普通容器中请先检查 init"
for tool in rc-service rc-update supervise-daemon curl; do
  command -v "$tool" >/dev/null || fail "缺少 $tool，请先安装 openrc、curl 和 ca-certificates"
done
case "$(uname -m)" in
  x86_64) machine=3e00 ;;
  aarch64) machine=b700 ;;
  *) fail "仅支持 Linux amd64 和 arm64" ;;
esac

service=mmpanel-$mode
other=mmpanel-monitor
user=root
flags=
if [ "$mode" = monitor ]; then
  other=mmpanel-agent
  user=mmpanel-monitor
  flags=' --monitor-only'
fi
target=/usr/local/bin/$service
envfile=/etc/$service.env
init=/etc/init.d/$service
for path in "$target" "$envfile" "$init"; do
  if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
    fail "请先检查异常文件：$path"
  fi
done
if [ -f "$init" ] && ! grep -Fxq '# Managed by MMPanel' "$init"; then
  fail "已有自定义服务 $init，请先备份并确认"
fi
(umask 022; mkdir -p /usr/local/bin)
lock=/run/mmpanel-agent-install.lock
mkdir "$lock" 2>/dev/null || fail "已有安装任务，请稍后重试"
stage= binary= changed=0 running=0 enabled=0 created=0
restore() {
  if [ -f "$1" ]; then mv -f "$1" "$2"; else rm -f "$2"; fi
}
cleanup() {
  result=$?
  trap - EXIT INT TERM HUP
  set +e
  if [ "$result" -ne 0 ]; then
    if [ "$changed" = 1 ]; then
      echo "安装未完成，恢复原文件和服务状态" >&2
      if [ -f "$init" ]; then
        rc-service "$service" stop >/dev/null 2>&1
        if [ "$enabled" = 0 ]; then rc-update del "$service" default >/dev/null 2>&1; fi
      fi
      restore "$binary/previous" "$target"
      restore "$stage/previous.env" "$envfile"
      restore "$stage/previous.init" "$init"
      if [ "$running" = 1 ]; then rc-service "$service" start || echo "请检查原服务 $service" >&2; fi
    fi
    if [ "$created" = 1 ]; then deluser "$user"; fi
  fi
  if [ -n "$binary" ]; then rm -f "$binary/new" "$binary/previous"; rmdir "$binary"; fi
  if [ -n "$stage" ]; then
    rm -f "$stage/env" "$stage/init" "$stage/previous.env" "$stage/previous.init"
    rmdir "$stage"
  fi
  rmdir "$lock"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

if [ -f "/etc/$other.env" ] && grep -Fxq "MMP_AGENT_TOKEN=$token" "/etc/$other.env" &&
   { rc-service "$other" status >/dev/null 2>&1 || [ -L "/etc/runlevels/default/$other" ]; }; then
  fail "同一令牌已用于 $other，请先停止原服务并取消其开机自启"
fi

echo "[1/3] 下载并验证 Agent 架构…"
binary=$(mktemp -d /usr/local/bin/.mmpanel.XXXXXX)
stage=$(mktemp -d /etc/.mmpanel.XXXXXX)
curl -gfsSL --proto-redir '=https' "$master/bin/mmpanel" -o "$binary/new"
if [ "$(od -An -tx1 -N6 "$binary/new" | tr -d '[:space:]')" != 7f454c460201 ] ||
   [ "$(od -An -tx1 -j18 -N2 "$binary/new" | tr -d '[:space:]')" != "$machine" ]; then
  fail "下载的程序与本机架构不符，请确认主控为相同 CPU 架构的 Linux 系统"
fi
chmod 700 "$binary/new"
help=$("$binary/new" agent --help 2>&1) || fail "无法执行下载的 Agent，请检查程序和主控版本"
case "$help" in *-monitor-only*) ;; *) fail "下载的程序不支持 Agent 模式" ;; esac

echo "[2/3] 配置 OpenRC 服务 $service…"
if [ "$mode" = monitor ]; then
  if ! id "$user" >/dev/null 2>&1; then
    adduser -S -D -H -s /sbin/nologin "$user"
    created=1
  fi
  [ "$(id -u "$user")" != 0 ] || fail "仅监控服务不能使用 root 身份"
fi
printf 'MMP_AGENT_TOKEN=%s\n' "$token" > "$stage/env"
if [ "$mode" = agent ]; then
  # With no explicit opt-in, keep a single, exact local grant on reinstall.
  if [ "$allow_components" = 0 ] && [ -f "$envfile" ] &&
     [ "$(sed -n '/^MMP_ALLOW_COMPONENTS=/p' "$envfile")" = MMP_ALLOW_COMPONENTS=1 ]; then
    allow_components=1
  fi
  printf 'MMP_ALLOW_COMPONENTS=%s\n' "$allow_components" >> "$stage/env"
fi
if [ -f "$envfile" ]; then
  # Retain local restrictions on reinstall. Never source the env file as shell code.
  sed '/^MMP_AGENT_TOKEN=/d; /^MMP_ALLOW_COMPONENTS=/d' "$envfile" >> "$stage/env"
  cp -p "$envfile" "$stage/previous.env"
fi
cat > "$stage/init" <<UNIT
#!/sbin/openrc-run
# Managed by MMPanel
supervisor=supervise-daemon
command="$target"
command_args="agent --master $master$flags"
command_user="$user"
respawn_delay=3
respawn_max=5
respawn_period=60
UNIT
cat >> "$stage/init" <<'UNIT'
depend() {
  use net
  after firewall
}
start_pre() {
  # OpenRC adds its own helpers (ebegin, eend, ...) to PATH.
  export PATH="/usr/local/bin:$PATH"
  export MMPANEL_AGENT_UPDATE=0 MMP_ALLOW_COMPONENTS=0
  component_setting=
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      MMP_AGENT_TOKEN=*|MMP_SSH_PORT=*|MMPANEL_FILES_DISABLED=*|MMPANEL_AGENT_TERMINAL_USER=*|MMPANEL_AGENT_PROBE=*)
        export "$line" ;;
      MMP_ALLOW_COMPONENTS=*)
        if [ -n "$component_setting" ]; then component_setting=duplicate; else component_setting=$line; fi ;;
    esac
  done < "/etc/$RC_SVCNAME.env"
  if [ "$RC_SVCNAME" = mmpanel-agent ] && [ "$component_setting" = MMP_ALLOW_COMPONENTS=1 ]; then
    export MMP_ALLOW_COMPONENTS=1
  fi
  [ -n "$MMP_AGENT_TOKEN" ] || { eerror "Missing Agent token"; return 1; }
}
UNIT
chmod 755 "$binary/new" "$stage/init"
chmod 600 "$stage/env"
if [ -f "$target" ]; then ln "$target" "$binary/previous"; fi
if [ -f "$init" ]; then
  cp -p "$init" "$stage/previous.init"
  if rc-service "$service" status >/dev/null 2>&1; then running=1; fi
fi
if [ -L "/etc/runlevels/default/$service" ]; then enabled=1; fi

echo "[3/3] 启动并检查服务…"
if [ "$running" = 1 ]; then rc-service "$service" stop; fi
changed=1
mv -f "$binary/new" "$target"
mv -f "$stage/env" "$envfile"
mv -f "$stage/init" "$init"
rc-service "$service" start
sleep 2
rc-service "$service" status
if [ "$enabled" = 0 ]; then rc-update add "$service" default; fi
echo "$service 已启动，请在主控确认在线。查看状态：rc-service $service status"
if [ "$mode" = agent ]; then
  if [ "$allow_components" = 1 ]; then
    echo "已允许本机安装和更新组件。还需在面板开启「组件变更」权限，并由管理员逐次确认。"
    echo "如需撤销，请在 $envfile 中设置 MMP_ALLOW_COMPONENTS=0 并执行 rc-service $service restart。"
  else
    echo "本机未授权组件变更。部署线路前请自行准备 Xray 和按需使用的 sing-box OpenRC 服务。"
  fi
  echo "此脚本不安装代理内核，也不更改防火墙和 IP 转发。"
fi
