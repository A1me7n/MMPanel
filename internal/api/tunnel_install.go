package api

import "strings"

// Never interpolate credentials into a command that may end up in history.
// The second copy action supplies the token only at the hidden TTY prompt.
func tunnelInstallCommand(id string) string {
	if !validTunnelID(id) {
		return ""
	}
	return strings.Replace(tunnelInstallScript, "@TUNNEL_ID@", strings.ToLower(id), 1)
}

// A separate unit and empty local config keep an existing cloudflared service
// independent. If needed, extract only the executable from the signed APT
// repository, without running package hooks or modifying system sources.
const tunnelInstallScript = `(
runner=()
if (( EUID != 0 )); then runner=(sudo); fi
"${runner[@]}" bash -s -- '@TUNNEL_ID@' <<'MMPANEL_TUNNEL_INSTALL'
set +ax
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset mm_token TUNNEL_TOKEN TUNNEL_TOKEN_FILE
fail() { echo "$*" >&2; exit 1; }
id=$1
service=mmpanel-cloudflared.service
unit=/etc/systemd/system/$service
dir=/opt/mmpanel-cloudflared
[[ $EUID == 0 && -d /run/systemd/system ]] || fail '需要支持 systemd 的 Linux 主控机'
[[ -r /dev/tty ]] || fail '请在可交互的 SSH 终端运行安装命令'
version=$(systemctl --version)
[[ $version =~ ^systemd[[:space:]]+([0-9]+) ]] && (( BASH_REMATCH[1] >= 247 )) || fail '需要 systemd 247 或更新版本'
exec 9>>/run/mmpanel-cloudflared.lock
flock -n 9 || fail '已有安装任务正在执行'
fragment=$(systemctl show -p FragmentPath --value "$service") || [[ $? == 4 && -z $fragment ]]
overrides=$(systemctl show -p DropInPaths --value "$service") || [[ $? == 4 && -z $overrides ]]
[[ -z $overrides && ( -z $fragment || $fragment == "$unit" ) ]] || fail '已存在同名服务或覆盖配置，请先核查'
for f in "$unit" "$dir" "$dir/token" "$dir/config.yml" "$dir/cloudflared"; do
  [[ ! -L $f ]] || fail "发现符号链接，请先核查 $f"
done
existing=0
if [[ -e $dir || -e $unit || -n $fragment ]]; then
  [[ -O $dir && -d $dir && $(stat -c %a "$dir") == 755 && -O $unit && -f $unit && -O $dir/token && -f $dir/token && $(stat -c %a "$dir/token") == 600 ]] || fail '已存在非标准安装，请先核查目录和服务'
  [[ -f $dir/config.yml && $(<"$dir/config.yml") == '{}' ]] && grep -Fxq "# MMPanel Tunnel $id" "$unit" || fail '已有服务与所选 Tunnel 不一致，已停止覆盖'
  existing=1
fi
work=$(mktemp -d /run/mmpanel-cloudflared.XXXXXXXX)
created=0 registered=0 replaced=0 active=0 enable=0
cleanup() {
  local rc=$?
  set +e
  if (( rc )); then
    if (( enable )); then systemctl disable "$service"; fi
    if (( registered || replaced )); then systemctl stop "$service"; fi
    if (( replaced )); then
      if mv -f "$work/previous" "$dir/token"; then
        if (( active )); then systemctl start "$service" || echo '请核查原服务状态' >&2; fi
      else
        echo "还原失败，原令牌备份保存在 $work/previous" >&2
        return
      fi
    fi
    if (( registered )); then rm -f "$unit"; systemctl daemon-reload; fi
    if (( created )); then
      rm -f "$dir/token" "$dir/config.yml" "$dir/cloudflared"
      rmdir "$dir"
    fi
    echo '安装未完成，请检查上方提示和出站 7844 端口' >&2
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
bin=$dir/cloudflared
if [[ ! -x $bin ]]; then
  bin=$(command -v cloudflared || true)
  if [[ -z $bin ]]; then
    guide='请先从 https://pkg.cloudflare.com/ 安装 cloudflared 2025.4.0 或更新版本'
    [[ -f /etc/debian_version && $existing == 0 ]] || fail "$guide"
    case $(dpkg --print-architecture) in amd64|arm64) ;; *) fail "$guide";; esac
    repo=$work/repo
    mkdir -p "$repo/lists/partial"
    curl -qfsSL --proto '=https' --proto-redir '=https' --max-time 60 https://pkg.cloudflare.com/cloudflare-main.gpg -o "$repo/cloudflare.gpg"
    echo "deb [signed-by=$repo/cloudflare.gpg] https://pkg.cloudflare.com/cloudflared any main" >"$repo/source.list"
    chmod 755 "$work" "$repo" "$repo/lists"
    chmod 644 "$repo/cloudflare.gpg" "$repo/source.list"
    (
      umask 022
      cd "$repo"
      options=(-o Dir::Etc::sourcelist="$repo/source.list" -o Dir::Etc::sourceparts=- -o Dir::State::lists="$repo/lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false)
      apt-get "${options[@]}" update
      apt-get "${options[@]}" download cloudflared
    )
    chmod 700 "$work"
    dpkg-deb -x "$repo"/cloudflared*.deb "$work/pkg"
    bin=$dir/cloudflared
    mkdir "$dir"
    created=1
    chmod 755 "$dir"
    for src in "$work/pkg/usr/bin/cloudflared" "$work/pkg/usr/local/bin/cloudflared"; do
      if [[ -f $src && ! -L $src ]]; then install -m 755 "$src" "$bin"; break; fi
    done
    [[ -x $bin ]] || fail "$guide"
  fi
fi
echo '{}' >"$work/config.yml"
help=$("$bin" tunnel --config "$work/config.yml" run --help)
[[ $help == *--token-file* ]] || fail '请将 cloudflared 更新至 2025.4.0 或更新版本'
cat >"$work/unit" <<UNIT
# MMPanel Tunnel $id
[Unit]
Description=MMPanel Cloudflare Tunnel
After=network-online.target
Wants=network-online.target
[Service]
Type=notify
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
UnsetEnvironment=TUNNEL_TOKEN TUNNEL_TOKEN_FILE
LoadCredential=token:$dir/token
ExecStart=$bin --no-autoupdate tunnel --config $dir/config.yml --metrics 127.0.0.1:0 run --token-file \${CREDENTIALS_DIRECTORY}/token
TimeoutStartSec=60
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
if (( existing )); then
  cmp -s "$work/unit" "$unit" || fail '服务内容或程序路径已变更，已停止覆盖'
  if systemctl is-active --quiet "$service"; then active=1; fi
fi
IFS= read -rs -p "粘贴 MMPanel 中 $id 的 Tunnel 令牌并回车（输入隐藏） " mm_token </dev/tty
echo
printf %s "$mm_token" >"$work/token"
unset mm_token
base64 -d <"$work/token" 2>/dev/null | grep -Ei '"t"[[:space:]]*:[[:space:]]*"'"$id"'"' >/dev/null || fail '令牌无效或属于其他 Tunnel，请复制专用 Tunnel 令牌'
if (( ! created && ! existing )); then
  mkdir "$dir"
  created=1
  chmod 755 "$dir"
fi
if (( created )); then
  install -m 644 "$work/config.yml" "$dir/config.yml"
  install -m 600 "$work/token" "$dir/token"
  install -m 644 "$work/unit" "$unit"
  registered=1
  systemctl daemon-reload
elif ! cmp -s "$dir/token" "$work/token"; then
  cp "$dir/token" "$work/previous"
  replaced=1
  install -m 600 "$work/token" "$dir/token"
fi
if ! systemctl is-enabled --quiet "$service"; then enable=1; systemctl enable "$service"; fi
echo '正在等待 Cloudflare 确认连接，最长约 60 秒…'
if (( replaced )); then systemctl restart "$service"; else systemctl start "$service"; fi
systemctl is-active --quiet "$service"
echo '专用 Tunnel 已启动。请返回 MMPanel 刷新连接状态，再绑定域名。'
MMPANEL_TUNNEL_INSTALL
)`
