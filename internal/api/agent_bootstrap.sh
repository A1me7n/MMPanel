#!/bin/bash
# Fixed SSH operation for a standard, running full Agent. No uploaded shell
# fragments, file paths, unit names, environment assignments or URLs.
set +x
set -euo pipefail
export PATH=/usr/bin:/bin LC_ALL=C SYSTEMD_COLORS=0
umask 077
exec 3>&2 2>/dev/null
stage=args
cleanup() {
  local rc=$?
  if [[ -n ${tmp:-} ]]; then rm -f -- "$tmp"; fi
  if (( rc )); then printf '%s\n' "$stage" >&3; fi
}
tmp=
trap cleanup EXIT

readonly unit=mmpanel-agent.service
readonly bin=/usr/local/bin
readonly agent=$bin/mmpanel-agent
readonly state=$bin/.mmpanel-agent-bootstrap
readonly envfile=/etc/mmpanel-agent.env
readonly service=/etc/systemd/system/mmpanel-agent.service
[[ $# -ge 3 && $2 =~ ^[a-f0-9]{32}$ && $3 =~ ^[a-f0-9]{64}$ ]]
readonly action=$1 nonce=$2 proof=$3
case "$action" in
  check) [[ $# == 3 ]] ;;
  install)
    [[ $# == 7 && ( $4 == amd64 || $4 == arm64 ) && $5 =~ ^[1-9][0-9]{0,9}$ && $7 =~ ^[1-9][0-9]{0,8}$ ]]
    (( $7 <= 100663296 ))
    readonly arch=$4 oldpid=$5 digest=$6 size=$7 ;;
  confirm|rollback) [[ $# == 4 ]]; readonly digest=$4 ;;
  *) exit 1 ;;
esac
if [[ $action != check ]]; then
  [[ $digest =~ ^[a-f0-9]{64}$ ]]
  key=$(printf '%s' "$nonce$proof$digest" | sha256sum)
  key=${key%% *}
fi

trusted() {
  local mode
  [[ ! -L $1 && -O $1 ]]
  mode=$(stat -c %a -- "$1")
  (( (8#$mode & 0022) == 0 ))
}

hash_file() {
  local result
  result=$(sha256sum < "$1") || return 1
  printf '%s' "${result%% *}"
}

# The fallback and the controller's explicit rollback use exactly the same
# transaction. Never restore over a subsequent manual installation.
restore() {
  local current
  [[ $previous =~ ^[a-f0-9]{64}$ && $(hash_file "$state/agent.previous") == "$previous" ]]
  [[ -f $agent && ! -L $agent ]]
  current=$(hash_file "$agent")
  if [[ $current == "$digest" ]]; then
    # Hard-link inside the same filesystem so rollback needs no spare image.
    ln -fT -- "$state/agent.previous" "$state/restoring"
    mv -fT -- "$state/restoring" "$agent"
  else
    [[ $current == "$previous" ]]
  fi
  timeout 5 systemctl reset-failed "$unit" >/dev/null || true
  timeout 25 systemctl restart "$unit" >/dev/null
  rm -f -- "$state/pending"
}

# systemd owns this timer, independently of the SSH session and the Agent.
# A later attempt has a different transaction key. A stale timer does nothing.
arm_guard() {
  {
    printf '%s\n' '#!/bin/bash' 'set -euo pipefail' 'export PATH=/usr/bin:/bin LC_ALL=C'
    declare -p unit agent state
    declare -f restore hash_file
    cat <<'GUARD'
exec 9<"$state"
flock -w 30 9
[[ -f $state/pending ]] || exit 0
read -r active previous < "$state/pending"
[[ $active == "$1" ]] || exit 0
digest=$2
restore
GUARD
  } > "$state/watchdog.next"
  mv -fT -- "$state/watchdog.next" "$state/watchdog"
  systemd-run --quiet --unit="mmpanel-agent-bootstrap-$nonce" --on-active=90s \
    --timer-property=AccuracySec=1s /bin/bash --noprofile --norc "$state/watchdog" "$key" "$digest" >/dev/null
}

preflight() {
  stage=preflight
  local info proc line credential= url_re mode
  local -a args saved
  [[ ! -e $bin/.mmpanel-agent-updates && ! -L $bin/.mmpanel-agent-updates ]]
  [[ -x $agent && -f $agent && -f $service && -f $envfile ]]
  for file in "$agent" "$service" "$envfile" /usr/bin/systemctl; do trusted "$file"; done
  mode=$(stat -c %a -- "$envfile")
  (( (8#$mode & 0077) == 0 ))
  info=$(systemctl show "$unit" --no-pager --all \
    --property=ActiveState,SubState,Type,Restart,RestartPreventExitStatus,NeedDaemonReload,FragmentPath,DropInPaths,MainPID,ExecStart)
  pid=$(sed -n 's/^MainPID=//p' <<< "$info")
  [[ $pid =~ ^[1-9][0-9]{0,9}$ && $pid != 1 ]]
  proc=/proc/$pid
  [[ -O $proc && $agent -ef $proc/exe ]]
  mapfile -d '' -t args < "$proc/cmdline"
  [[ ${#args[@]} == 4 && ${args[0]} == "$agent" && ${args[1]} == agent && ${args[2]} == --master ]]
  url_re='^https://([A-Za-z0-9][A-Za-z0-9.-]*|\[[a-fA-F0-9:.]+\])(:[0-9]{1,5})?$'
  [[ ${args[3]} =~ $url_re ]]
  while IFS= read -r -d '' line; do
    case "$line" in
      MMP_AGENT_TOKEN=*) credential=${line#*=} ;;
      MMPANEL_AGENT_UPDATE=0) stage=disabled; exit 1 ;;
    esac
  done < "$proc/environ"
  # A drop-in can change the environment at the next restart. Require the
  # effective unit and the already running command to agree with our installer.
  info=$'\n'"$info"$'\n'
  for line in ActiveState=active SubState=running Type=simple Restart=always \
    RestartPreventExitStatus= NeedDaemonReload=no "FragmentPath=$service" DropInPaths=; do
    [[ $info == *$'\n'"$line"$'\n'* ]]
  done
  [[ $info == *$'\n'"ExecStart={ path=$agent ; argv[]=$agent agent --master ${args[3]} ;"* ]]
  stage=identity
  mapfile -t saved < "$envfile"
  [[ $credential =~ ^[A-Fa-f0-9]{32}$ && ${#saved[@]} == 1 && ${saved[0]} == "MMP_AGENT_TOKEN=$credential" ]]
  local actual
  actual=$(printf '%s' "$nonce$credential" | sha256sum)
  [[ ${actual%% *} == "$proof" ]]
}

stage=preflight
[[ $EUID == 0 && $(uname -s) == Linux ]]
case "$(uname -m)" in
  x86_64) machine=amd64 ;;
  aarch64) machine=arm64 ;;
  *) exit 1 ;;
esac
for dir in /usr /usr/local "$bin" /etc /etc/systemd /etc/systemd/system; do trusted "$dir"; done
for cmd in flock timeout systemd-run sha256sum; do command -v "$cmd" >/dev/null; done

if [[ $action == install || $action == check ]]; then
  preflight
  stage=preflight
  if [[ $action == install ]]; then
    [[ $machine == "$arch" && $pid == "$oldpid" ]]
    mkdir -p -- "$state"
  fi
fi
if [[ -e $state || -L $state || $action != check ]]; then
  trusted "$state"
  [[ -d $state && $(stat -c %a -- "$state") == 700 ]]
  # Do not let mv fall back to a non-atomic cross-device copy.
  [[ $(stat -c %d -- "$state") == "$(stat -c %d -- "$bin")" ]]
  stage=busy
  exec 9<"$state"
  flock -w 5 9
fi

case "$action" in
  check)
    stage=busy
    [[ ! -e $state/pending ]]
    printf '%s %s\n' "$machine" "$pid"
    ;;
  install)
    stage=busy
    [[ ! -e $state/pending ]]
    stage=upload
    tmp=$(mktemp "$state/incoming.XXXXXXXX")
    timeout 120 head -c "$((size+1))" > "$tmp"
    [[ $(stat -c %s -- "$tmp") == "$size" && $(hash_file "$tmp") == "$digest" ]]
    # Linux 64-bit little-endian ELF and the requested machine type.
    [[ $(head -c 6 "$tmp") == $'\177ELF\002\001' ]]
    elf=$(od -An -tx1 -j18 -N2 "$tmp" | tr -d ' \n')
    [[ ( $arch == amd64 && $elf == 3e00 ) || ( $arch == arm64 && $elf == b700 ) ]]
    chmod 755 "$tmp"

    preflight
    stage=preflight
    [[ $pid == "$oldpid" ]]
    stage=backup
    previous=$(hash_file "$agent")
    [[ $previous != "$digest" ]]
    cp -p -- "$agent" "$state/previous.next"
    [[ $(hash_file "$state/previous.next") == "$previous" ]]
    mv -fT -- "$state/previous.next" "$state/agent.previous"
    stage=guard
    arm_guard
    printf '%s %s\n' "$key" "$previous" > "$state/pending.next"
    mv -fT -- "$state/pending.next" "$state/pending"
    stage=restart
    mv -fT -- "$tmp" "$agent"
    tmp=
    timeout 25 systemctl restart "$unit" >/dev/null
    printf '%s\n' installed
    ;;
  confirm|rollback)
    stage=$action
    read -r active previous < "$state/pending"
    [[ $active == "$key" ]]
    if [[ $action == rollback ]]; then
      restore
      printf '%s\n' rolledback
    else
      preflight
      stage=confirm
      [[ $(hash_file "$agent") == "$digest" ]]
      rm -f -- "$state/pending"
      printf '%s\n' confirmed
    fi
    ;;
esac
