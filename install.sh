#!/usr/bin/env bash
# MMPanel 主控。用法见 docs/install.md。脚本末尾才执行安装。
set -euo pipefail
umask 077

app=/opt/mmpanel
bin=/usr/local/bin/mmpanel
unit=/etc/systemd/system/mmpanel.service
service=mmpanel.service
repo=${MMPANEL_REPO:-}
ref=${MMPANEL_REF:-}
script=${BASH_SOURCE[0]:-}
binary= digest= port= work= stage= backup=
update=0 active=0 stopped=0 restore=0
operation=安装 uninstall=0 dry_run=0 reinstall=0 enabled=0

fail() { echo "${operation}失败：$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || fail "缺少 $1，请先安装"; }

parse_args() {
  if [[ ${1:-} == --uninstall ]]; then
    operation=卸载
    uninstall=1
    if [[ $# == 2 && $2 == --dry-run ]]; then dry_run=1
    elif [[ $# != 1 ]]; then fail '用法 sudo bash ./install.sh --uninstall [--dry-run]'; fi
    return
  fi
  while (($#)); do
    case $1 in
      --port) port=${2:?请指定端口}; shift 2 ;;
      --binary) binary=${2:?请指定离线程序文件}; shift 2 ;;
      --sha256) digest=${2:?请指定 SHA256}; shift 2 ;;
      --help|-h)
        echo 'sudo bash ./install.sh [--port 12889] [--binary ./mmpanel-linux-amd64 --sha256 <SHA256>]'
        echo 'sudo bash ./install.sh --uninstall [--dry-run]  卸载标准主控，保留数据和备份。加 --dry-run 只预览。'
        echo '默认从脚本所在的源码目录构建。可用 MMPANEL_REPO 指定源码路径或 Git 仓库，MMPANEL_REF 指定完整提交 SHA。'
        exit 0 ;;
      *) fail "未知参数 $1，使用 --help 查看用法" ;;
    esac
  done
  [[ -z $port || $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || fail '端口范围为 1–65535'
  if [[ -n $binary || -n $digest ]]; then
    [[ -f $binary && $digest =~ ^[a-fA-F0-9]{64}$ ]] || fail '离线安装需提供本地 --binary 文件及 --sha256 校验值'
    [[ -z $ref && -z $repo ]] || fail '离线模式不使用 MMPANEL_REPO 或 MMPANEL_REF'
  fi
  [[ -z $ref || $ref =~ ^[a-fA-F0-9]{40}$ ]] || fail 'MMPANEL_REF 必须是完整的 40 位 Git 提交 SHA'
}

check_host() {
  [[ $EUID == 0 && $(uname -s) == Linux && -d /run/systemd/system ]] || fail '请在使用 systemd 的 Linux 主机上以 root 运行'
  for tool in systemctl flock; do need "$tool"; done
  if ((!uninstall)); then need sha256sum; need od; fi
  [[ ! -L $app ]] || fail '安装目录不能是符号链接'
  if ((uninstall)) && [[ ! -e $app ]]; then
    [[ ! -e $bin && ! -L $bin && ! -e $unit && ! -L $unit ]] || fail '主控目录缺失，请核对现有程序与服务'
    echo '未发现标准主控，无需卸载。'
    exit 0
  fi
  if [[ ! -e $app ]]; then install -d -m 755 "$app"; fi
  local mode
  mode=$(stat -c %a "$app")
  [[ -O $app && -d $app ]] && (( (8#$mode & 022) == 0 )) || fail '安装目录须归 root 所有且仅 root 可写'
  exec 9<"$app"
  flock -n 9 || fail '另一个安装或卸载任务正在执行'
}

# Only trust a saved unit under the root-owned application directory. Never
# restore service definitions from the writable database or update directory.
check_standard_unit() {
  local file=$1 mode
  mode=$(stat -c %a "$file")
  [[ -f $file && -O $file ]] && (( (8#$mode & 022) == 0 )) &&
    grep -qx 'Description=MMPanel' "$file" && grep -qx 'User=mmpanel' "$file" &&
    ! grep -Eq '^[[:space:]]*(Also|Alias)[[:space:]]*=' "$file" ||
    fail '只支持标准非 root 主控服务，请手动核对已有服务'
}

check_existing() {
  local file fragment line old config=$unit
  for file in "$bin" "$unit" "$data" "$app/backups" "$saved_dir" "$saved"; do
    [[ ! -L $file ]] || fail "发现符号链接，请人工核对 $file"
  done
  if [[ -e $saved_dir ]]; then
    [[ -d $saved_dir && -O $saved_dir && $(stat -c %a "$saved_dir") == 700 ]] || fail "请核对 $saved_dir 的所有者和权限"
  fi
  fragment=$(systemctl show -p FragmentPath --value "$service") ||
    [[ $? == 4 && -z $fragment ]] || fail '无法查询 systemd'
  [[ -z $fragment || $fragment == "$unit" ]] || fail "检测到其他服务文件 $fragment"
  if [[ -e $saved ]]; then
    # The saved unit distinguishes a deliberate uninstall from orphaned data.
    [[ ! -e $unit && ! -e $bin && -f $saved && -d $data ]] || fail "卸载记录与当前安装不一致，请核对 $saved"
    check_standard_unit "$saved"
    config=$saved
    reinstall=1
  fi
  if [[ -f $config ]]; then
    line=$(grep '^ExecStart=' "$config") || fail "请先核对 $config"
    [[ ( -f $bin || $reinstall == 1 ) && -d $data && $line != *$'\n'* && $line == "ExecStart=$bin "* && " $line " == *" -data $data "* &&
       $line =~ [[:space:]]-port[[:space:]]([0-9]+)([[:space:]]|$) ]] || fail '已有服务并非标准主控安装，已停止覆盖'
    old=${BASH_REMATCH[1]}
    [[ -z $port || $port == "$old" ]] || fail "原服务使用端口 $old。升级将保留原配置，请省略 --port"
    port=$old
    if ((reinstall)); then return; fi
    update=1
    if systemctl is-active --quiet "$service"; then active=1; fi
  else
    [[ ! -e $unit && ! -e $bin && ! -e $data ]] || fail '发现已有程序或数据，但缺少匹配的主控服务。请先核对旧安装'
    port=${port:-12889}
  fi
}

check_uninstall() {
  local other cmd target
  check_standard_unit "$unit"
  cmd=$(systemctl show -p ExecStart --value "$service") || fail '无法核对主控启动命令'
  [[ $cmd == *"path=$bin ;"* && " $cmd " == *" -data $data "* ]] || fail '实际启动参数与标准主控不符，请检查 systemd 覆盖配置'
  for other in mmpanel-agent.service mmpanel-monitor.service; do
    target=${bin%/*}/${other%.service}
    cmd=$(systemctl show -p ExecStart --value "$other") ||
      [[ $? == 4 && -z $cmd ]] || fail "无法确认 $other 是否共用主控程序"
    if [[ " $cmd " == *"$bin "* || ( -L $target && $target -ef $bin ) ]]; then
      fail "$other 仍使用 $bin，请先迁移到独立 Agent 程序"
    fi
  done
}

undo_uninstall() {
  local rc=$?
  trap - EXIT HUP INT TERM
  set +e
  if ((rc)) && [[ -f $bin ]]; then
    echo '卸载未完成，正在恢复主控服务。' >&2
    if [[ ! -e $unit ]]; then cp -p -- "$saved" "$unit" || exit 1; fi
    systemctl daemon-reload
    if ((enabled)); then systemctl enable "$service"; fi
    if ((active)); then systemctl start "$service" || echo '主控未能重启，请检查服务日志' >&2; fi
    rm -f -- "$saved"
    rmdir "$saved_dir" 2>/dev/null
  fi
  exit "$rc"
}

uninstall_master() {
  if ((!update)); then echo '未发现已安装的标准主控，无需卸载。'; return; fi
  check_uninstall
  echo "将停止并禁用 $service，移除 $unit 和 $bin。"
  echo "保留 $data、$app/backups、系统账号和原服务配置，不卸载 Agent 或节点服务。"
  echo '面板和订阅将停止访问，主控托管的 Tunnel 连接器会停止，Cloudflare 配置保持不变。'
  if ((dry_run)); then echo '以上为预览，未执行任何更改。'; return; fi
  if systemctl is-enabled --quiet "$service"; then enabled=1; fi
  install -d -m 700 "$saved_dir"
  trap undo_uninstall EXIT
  trap 'exit 130' HUP INT TERM
  cp -p -- "$unit" "$saved"
  systemctl stop "$service"
  if systemctl is-active --quiet "$service"; then fail '主控仍在运行'; fi
  systemctl disable "$service"
  rm -- "$unit"
  systemctl daemon-reload
  # Remove the binary last so earlier failures can restart the old service.
  rm -- "$bin"
  trap - EXIT HUP INT TERM
  echo "主控已卸载。重新运行新版安装脚本即可恢复原配置和数据，原服务文件保存在 $saved。"
}

fetch() {
  need curl
  curl -q -fLsS --proto '=https' --proto-redir '=https' --connect-timeout 15 --retry 2 "$1" -o "$2"
}

source_tree() {
  local here
  if [[ -z $repo && -n $script && -f $script ]]; then
    here=$(cd -- "$(dirname -- "$script")" && pwd -P)
    if [[ -f $here/go.mod ]]; then repo=$here; fi
  fi
  if [[ -z $repo ]]; then
    # Archive mode for a public repository or a public fork. Private installs
    # should clone as the authenticated user before invoking sudo.
    mkdir "$work/src"
    fetch "https://codeload.github.com/A1me7n/MMPanel/tar.gz/${ref:-refs/heads/main}" "$work/src.tgz" ||
      fail '无法下载源码。私有仓库请先用有权限的账号克隆，再在源码目录运行 sudo bash ./install.sh'
    tar -xzf "$work/src.tgz" --no-same-owner --strip-components=1 -C "$work/src"
    src=$work/src
  elif [[ -d $repo ]]; then
    src=$(cd -- "$repo" && pwd -P)
    if [[ -n $ref ]]; then
      need git
      mkdir "$work/src"
      git -c safe.directory="$src" -C "$src" archive "$ref" | tar -xf - --no-same-owner -C "$work/src"
      src=$work/src
    fi
  else
    need git
    [[ $repo =~ ^(git@[a-zA-Z0-9.-]+:|ssh://|https://[^/@]+/) ]] || fail '请指定本地源码目录或不含令牌的 HTTPS / SSH 仓库'
    git init -q "$work/src"
    src=$work/src
    GIT_TERMINAL_PROMPT=0 git -C "$src" fetch -q --depth=1 "$repo" "${ref:-HEAD}"
    git -C "$src" checkout -q --detach FETCH_HEAD
    [[ -z $ref || $(git -C "$src" rev-parse HEAD) == "${ref,,}" ]] || fail '提交 SHA 不匹配'
  fi
  [[ -f $src/cmd/mmpanel/main.go ]] && grep -Eq '^module[[:space:]]+mmpanel[[:space:]]*$' "$src/go.mod" || fail '未找到 MMPanel 源码'
}

build() {
  local compiler version archive
  source_tree
  export GOENV=off GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
  compiler=$(command -v go || true)
  version=$("$compiler" env GOVERSION 2>/dev/null || true)
  if [[ ! $version =~ ^go1\.([0-9]+)(\.[0-9]+)?$ ]] || (( BASH_REMATCH[1] < 26 )); then
    archive=go1.26.11.linux-$arch.tar.gz
    echo "临时下载并校验 $archive"
    fetch "https://go.dev/dl/$archive" "$work/go.tgz"
    verify_hash "$work/go.tgz" "$go_hash"
    tar -xzf "$work/go.tgz" --no-same-owner -C "$work"
    compiler=$work/go/bin/go
    export GOROOT="$work/go"
  fi
  (cd "$src" && "$compiler" build -p 2 -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w' -o "$work/mmpanel" ./cmd/mmpanel)
}

verify_hash() {
  local actual
  actual=$(sha256sum "$1")
  [[ ${actual%% *} == "${2,,}" ]] || fail 'SHA256 校验失败，未安装'
}

prepare() {
  # Pinned Go archives and checksums from https://go.dev/dl/
  case $(uname -m) in
    x86_64|amd64) arch=amd64; machine='62 0'; go_hash=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec ;;
    aarch64|arm64) arch=arm64; machine='183 0'; go_hash=6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e ;;
    *) fail '当前安装脚本支持 Linux AMD64 和 ARM64' ;;
  esac
  if [[ -n $binary ]]; then
    install -m 600 -- "$binary" "$work/mmpanel"
    verify_hash "$work/mmpanel" "$digest"
  else
    build
  fi
  local elf
  elf=$(od -An -t u1 -N 20 "$work/mmpanel" | xargs)
  [[ $elf == "127 69 76 70 2 1 "* && $elf == *" $machine" ]] || fail "程序并非 Linux $arch 可执行文件"
  chmod 700 "$work/mmpanel"
  check_cli
}

check_cli() {
  local help
  help=$("$work/mmpanel" --help 2>&1) && [[ $help == *-bind* && $help == *-data* ]] || fail '主控程序检查失败'
  help=$("$work/mmpanel" agent --help 2>&1) && [[ $help == *-monitor-only* ]] || fail 'Agent 程序检查失败'
}

write_service() {
  if ! id -u mmpanel >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir "$app" --shell /usr/sbin/nologin mmpanel
  fi
  [[ $(getent passwd mmpanel) == *":$app:/usr/sbin/nologin" && $(id -u mmpanel) != 0 ]] || fail '已有同名系统账号，请先核对'
  install -d -m 700 -o mmpanel -g mmpanel "$data"
  cat >"$work/unit" <<EOF
[Unit]
Description=MMPanel
After=network-online.target
Wants=network-online.target

[Service]
User=mmpanel
Group=mmpanel
ExecStart=$bin -bind 0.0.0.0 -port $port -data $data -admin admin
UMask=0077
Environment=MMPANEL_SETUP_HTTPS=1
Environment=MMPANEL_ONLINE_UPDATE=1
ProtectSystem=strict
ReadWritePaths=$data
PrivateTmp=true
NoNewPrivileges=true
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  install -m 644 "$work/unit" "$unit"
}

publish() {
  stage=$(mktemp "${bin%/*}/.mmpanel.XXXXXXXX") || return 1
  install -m 755 "$1" "$stage" || return 1
  mv -fT -- "$stage" "$bin" || return 1
  stage=
}

verify_service() {
  local pid now
  pid=$(systemctl show -p MainPID --value "$service")
  sleep 2
  now=$(systemctl show -p MainPID --value "$service")
  [[ $pid =~ ^[1-9][0-9]*$ && $pid == "$now" ]] || fail '主控启动后退出或重复重启'
  systemctl is-active --quiet "$service" || fail '主控未运行'
  if command -v ss >/dev/null; then
    ss -Hlntp "sport = :$port" | grep -F "pid=$pid," >/dev/null || fail "主控未监听 $port"
  fi
}

# Back up SQLite, including WAL sidecars, only while the previous service is stopped.
deploy() {
  install -d -m 700 "$app/backups"
  backup=$(mktemp -d "$app/backups/$(date +%Y%m%d-%H%M%S)-XXXXXX")
  if ((update)); then
    cp -a -- "$bin" "$backup/mmpanel"
    cp -a -- "$unit" "$backup/mmpanel.service"
    stopped=$active
    systemctl stop "$service"
    cp -a -- "$data" "$backup/data"
    echo "备份已保存到 $backup"
  elif ((reinstall)); then
    cp -a -- "$data" "$backup/data"
    cp -p -- "$saved" "$backup/mmpanel.service"
    echo "重装前备份已保存到 $backup"
  fi
  restore=1
  if ((reinstall)); then cp -p -- "$saved" "$unit"
  elif ((!update)); then write_service; fi
  publish "$work/mmpanel"
  systemctl daemon-reload
  if ((!update)); then systemctl enable "$service"; fi
  if ((active || !update)); then
    systemctl start "$service"
    verify_service
  fi
  if ((reinstall)); then
    rm -- "$saved"
    rmdir "$saved_dir" 2>/dev/null || true
  fi
  restore=0
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  set +e
  if ((rc && restore)); then
    echo "安装未完成，正在回退。备份目录为 $backup" >&2
    if [[ ! -e $unit ]] || systemctl stop "$service" 2>/dev/null; then
      if [[ -d $data ]]; then mv -- "$data" "$backup/failed-data" || exit 1; fi
      if ((update || reinstall)); then cp -a -- "$backup/data" "$data" || exit 1; fi
      if ((update)); then
        publish "$backup/mmpanel" || exit 1
      else
        if [[ -f $unit ]]; then systemctl disable "$service" 2>/dev/null; fi
        rm -f -- "$unit" "$bin"
      fi
      systemctl daemon-reload
    else
      echo "无法停止主控，请从 $backup 人工恢复" >&2
      exit 1
    fi
  fi
  if ((rc && stopped)); then systemctl start "$service" || echo '原服务启动失败，请检查日志' >&2; fi
  if [[ -n $stage ]]; then rm -f -- "$stage"; fi
  if [[ $work == "$app"/.install.???????? ]]; then rm -rf -- "$work"; fi
  if [[ -n $backup ]]; then rmdir "$backup" 2>/dev/null; fi
  exit "$rc"
}

main() {
  parse_args "$@"
  check_host
  data=$app/data
  saved_dir=$app/.uninstalled
  saved=$saved_dir/mmpanel.service
  check_existing
  if ((uninstall)); then uninstall_master; return; fi
  if [[ ! -d ${bin%/*} ]]; then install -d -m 755 "${bin%/*}"; fi
  work=$(mktemp -d "$app/.install.XXXXXXXX")
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  echo '[1/2] 准备并校验 MMPanel'
  prepare
  echo '[2/2] 安装主控服务'
  deploy
  if ((update)); then echo '更新完成，原服务配置和启停状态已保留。'; fi
  if ((reinstall)); then echo "主控已重装，已恢复原配置与数据。请使用原登录入口和账号，端口 $port。"; fi
  echo '如需卸载主控并保留数据，请使用新版安装脚本执行 sudo bash ./install.sh --uninstall'
  local fingerprint='' pid
  if command -v journalctl >/dev/null && pid=$(systemctl show -p MainPID --value "$service") && [[ $pid =~ ^[1-9][0-9]*$ ]]; then
    fingerprint=$(journalctl -b -u "$service" "_PID=$pid" -n 40 --no-pager -o cat 2>/dev/null |
      sed -nE 's/^.*MMPanel setup HTTPS SHA256=([a-f0-9]{64})$/\1/p' | tail -n 1) || fingerprint=''
  fi
  if ((!update && !reinstall)) || [[ -n $fingerprint ]]; then
    echo "临时入口 https://你的主控IP:$port/#/domains （不自动修改防火墙）"
    echo '临时证书为自签名，请先核对浏览器显示的证书 SHA-256 指纹，再登录。'
    if [[ $fingerprint =~ ^[a-f0-9]{64}$ ]]; then echo "SHA-256: $fingerprint"; fi
    echo '查看首次登录信息和指纹：sudo journalctl -u mmpanel -n 40 --no-pager'
    echo '登录后前往「域名管理 → Cloudflare Tunnel」，用新域名验证后关闭 IP 入口。'
    echo "备用入口：ssh -N -L 127.0.0.1:$port:127.0.0.1:$port 用户@服务器"
  fi
}

# Keep the entry point last so an incomplete download cannot start installation.
if [[ -z $script || $script == "$0" ]]; then main "$@"; fi
