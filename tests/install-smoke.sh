#!/usr/bin/env bash
# No root, network, real systemd or OS user modifications.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
bash -n install.sh
bash -s -- --help <install.sh | grep -F -- '--uninstall [--dry-run]' >/dev/null
lab=$(mktemp -d "$PWD/.install-test.XXXXXXXX")
trap '[[ $lab == "$PWD"/.install-test.???????? ]] && rm -rf -- "$lab"' EXIT
export lab
unset MMPANEL_REF MMPANEL_REPO
if (($#)); then
  # Optional native Linux build. Run the actual ELF and CLI checks only.
  (
    source ./install.sh
    work=$lab/artifact
    mkdir "$work"
    parse_args --binary "$1" --sha256 "$(sha256sum "$1" | cut -d ' ' -f1)"
    prepare
  )
  echo 'PASS native Linux artifact validation'
fi
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\076\000test' > "$lab/elf"
digest=$(sha256sum "$lab/elf")
digest=${digest%% *}

run() {
  bash -e -s -- "$@" <<'LAB'
source ./install.sh
app=$lab/app
unit=$lab/mmpanel.service
bin=$lab/bin/mmpanel
check_host() { mkdir -p "$app"; }
if [[ $OSTYPE == msys* ]]; then
  # Git Bash presents synthetic Unix modes on NTFS.
  stat() {
    if [[ ${!#} == "$app/.uninstalled" ]]; then echo 700; else command stat "$@"; fi
  }
fi
uname() { echo x86_64; }
check_cli() { [[ -s $work/mmpanel ]]; }
id() { echo 500; }
getent() { echo "mmpanel:x:500:500::$app:/usr/sbin/nologin"; }
useradd() { fail 'unexpected useradd'; }
install() {
  if [[ $1 == -d ]]; then mkdir -p "${!#}"
  else cp "${@: -2}"; fi
}
systemctl() {
  echo "$*" >>"$lab/events"
  if [[ $1 == show && ${!#} != mmpanel.service ]]; then
    if [[ ${!#} == mmpanel-agent.service && -e $lab/shared ]]; then
      echo "{ path=$bin ; argv[]=$bin agent --master https://example.test ; }"
    elif [[ ${!#} == mmpanel-monitor.service ]]; then
      echo "{ path=$bin-monitor ; argv[]=$bin-monitor agent -monitor-only ; }"
    else return 4; fi
    return
  fi
  case $1 in
    show)
      if [[ $3 == MainPID ]]; then echo 999
      elif [[ $3 == ExecStart && -e $lab/override ]]; then echo '{ path=/usr/bin/other ; }'
      elif [[ $3 == ExecStart ]]; then echo "{ path=$bin ; argv[]=$bin -port 12889 -data $data -admin admin ; }"
      elif [[ -f $unit ]]; then echo "$unit"; else return 4; fi ;;
    is-active) [[ -f $lab/active ]] ;;
    is-enabled) [[ -f $lab/enabled ]] ;;
    stop) [[ ! -f $lab/fail-stop ]] || return 1; rm -f "$lab/active" ;;
    start)
      [[ -f $unit && -f $bin ]]
      touch "$lab/active" "$data/mmpanel.db"
      if [[ -f $lab/fail-start ]]; then
        rm -f "$lab/fail-start"
        echo partial >"$data/mmpanel.db"
        exit 1
      fi ;;
    enable) touch "$lab/enabled" ;;
    disable) rm -f "$lab/enabled" ;;
    daemon-reload)
      if [[ -f $lab/fail-reload ]]; then rm "$lab/fail-reload"; return 1; fi ;;
    *) fail "unexpected systemctl $*" ;;
  esac
}
ss() { echo 'LISTEN 0 4096 127.0.0.1:12889 users:(("mmpanel",pid=999,fd=3))'; }
journalctl() { printf 'MMPanel setup HTTPS SHA256=%064d\n' 123; }
sleep() { :; }
curl() { fail 'unexpected network request'; }
go() {
  case $1 in
    env) echo go1.26.11 ;;
    build)
      [[ -f go.mod && $GOARCH == amd64 && $CGO_ENABLED == 0 ]]
      while [[ $1 != -o ]]; do shift; done
      cp "$lab/elf" "$2" ;;
    *) fail "unexpected Go command $*" ;;
  esac
}
main "$@"
LAB
}

reject() {
  if run "$@" >"$lab/out" 2>&1; then echo "Expected failure for: $*" >&2; exit 1; fi
}

reject --port 0
reject --port 65536
reject --port abc
reject --bad-argument
reject --uninstall --port 12889
reject --uninstall --purge
reject --uninstall --dry-run extra
reject --dry-run
reject --port 12889 --uninstall
run --uninstall
reject --binary "$lab/elf"
reject --binary "$lab/elf" --sha256 "${digest//?/0}"
printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000\267\000' > "$lab/arm"
reject --binary "$lab/arm" --sha256 "$(sha256sum "$lab/arm" | cut -d ' ' -f1)"
grep -q 'Linux amd64' "$lab/out"
MMPANEL_REF=HEAD reject
[[ ! -e $lab/mmpanel.service && ! -e $lab/bin/mmpanel ]]
echo 'PASS argument validation, architecture and checksum rejection'

touch "$lab/fail-start"
reject --binary "$lab/elf" --sha256 "$digest"
[[ ! -e $lab/mmpanel.service && ! -e $lab/bin/mmpanel && ! -e $lab/app/data ]]
echo 'PASS failed initial start clears new unit and preserves failed data'

run --binary "$lab/elf" --sha256 "$digest" --port 12889 >"$lab/installed"
grep -q 'https://.*:12889/#/domains' "$lab/installed"
grep -Eq '^SHA-256: 0{61}123$' "$lab/installed"
grep -q -- '-bind 0.0.0.0 -port 12889' "$lab/mmpanel.service"
grep -qx 'Environment=MMPANEL_SETUP_HTTPS=1' "$lab/mmpanel.service"
grep -q '^User=mmpanel' "$lab/mmpanel.service"
[[ -f $lab/active ]]
cmp "$lab/elf" "$lab/bin/mmpanel"
echo 'PASS offline fresh install'

echo saved > "$lab/app/data/mmpanel.db"
echo wal > "$lab/app/data/mmpanel.db-wal"
echo '# site customization' >> "$lab/mmpanel.service"
cp "$lab/mmpanel.service" "$lab/old-unit"
echo update >>"$lab/elf"
run
cmp "$lab/old-unit" "$lab/mmpanel.service"
cmp "$lab/bin/mmpanel" "$lab/elf"
grep -q '^saved$' "$lab/app/data/mmpanel.db"
reject --port 20001
echo 'PASS local source auto-detection, update and port conflict'

cp "$lab/bin/mmpanel" "$lab/old"
echo broken >>"$lab/elf"
touch "$lab/fail-start"
reject
cmp "$lab/old" "$lab/bin/mmpanel"
cmp "$lab/old-unit" "$lab/mmpanel.service"
grep -q '^saved$' "$lab/app/data/mmpanel.db"
grep -q '^wal$' "$lab/app/data/mmpanel.db-wal"
[[ -f $lab/active ]]
echo 'PASS rollback including WAL and service recovery'

rm "$lab/active"
run
[[ ! -e $lab/active ]]
mv "$lab/mmpanel.service" "$lab/original.service"
reject
cmp "$lab/bin/mmpanel" "$lab/elf"
echo 'PASS stopped service stays stopped, unrelated binary protected'

reject --uninstall
mv "$lab/original.service" "$lab/mmpanel.service"
touch "$lab/active"
echo restricted > "$lab/app/data/.tunnel-loopback"
echo keep > "$lab/app/backups/keep"
saved=$lab/app/.uninstalled/mmpanel.service
unit=$lab/mmpanel.service
bin=$lab/bin/mmpanel
cp "$unit" "$lab/reference.service"
cp "$bin" "$lab/reference-bin"
check_preserved() {
  grep -qx saved "$lab/app/data/mmpanel.db"
  grep -qx wal "$lab/app/data/mmpanel.db-wal"
  grep -qx restricted "$lab/app/data/.tunnel-loopback"
  grep -qx keep "$lab/app/backups/keep"
}
check_installed() {
  [[ -e $lab/active && -e $lab/enabled && ! -e $saved ]]
  cmp "$lab/reference.service" "$unit"
  cmp "$lab/reference-bin" "$bin"
  check_preserved
}
check_removed() {
  [[ ! -e $lab/active && ! -e $lab/enabled && ! -e $unit && ! -e $bin ]]
  cmp "$lab/reference.service" "$saved"
  check_preserved
}
: >"$lab/events"
run --uninstall --dry-run
check_installed
if [[ $OSTYPE == linux* ]]; then
  ln -s "$bin" "$lab/bin/mmpanel-agent"
  reject --uninstall
  rm "$lab/bin/mmpanel-agent"
  check_installed
fi
for unsafe in shared override; do
  touch "$lab/$unsafe"
  reject --uninstall
  rm "$lab/$unsafe"
  check_installed
done
echo 'Also=other.service' >>"$unit"
reject --uninstall
cp "$lab/reference.service" "$unit"
if grep -Eq '^(stop|start|enable|disable|daemon-reload)' "$lab/events"; then exit 1; fi
echo 'PASS dry-run, shared Agent, unrelated unit and systemd override checks'

for error in fail-stop fail-reload; do
  touch "$lab/$error"
  reject --uninstall
  rm -f "$lab/$error"
  check_installed
done
echo 'PASS uninstall failure restores the original service and leaves data intact'

run --uninstall
check_removed
run --uninstall
check_removed
if [[ $OSTYPE == linux* ]]; then
  chmod 777 "$lab/app/.uninstalled"
  reject
  chmod 700 "$lab/app/.uninstalled"
  check_removed
fi
if grep -E '^(stop|start|enable|disable) ' "$lab/events" | grep -v ' mmpanel.service$'; then exit 1; fi
echo 'PASS repeatable uninstall preserves configuration, backups, WAL and Tunnel restriction'

reject --port 20001
check_removed
touch "$lab/fail-start"
reject
check_removed
run
check_installed
echo 'PASS failed reinstall rolls back and a new attempt recovers prior data and settings'
