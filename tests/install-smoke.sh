#!/usr/bin/env bash
# No root, network, real systemd or OS user modifications.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
bash -n install.sh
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
  case $1 in
    show)
      if [[ $3 == MainPID ]]; then echo 999
      elif [[ -f $unit ]]; then echo "$unit"; else return 4; fi ;;
    is-active) [[ -f $lab/active ]] ;;
    stop) rm -f "$lab/active" ;;
    start)
      [[ -f $unit && -f $bin ]]
      touch "$lab/active" "$data/mmpanel.db"
      if [[ -f $lab/fail-start ]]; then
        rm -f "$lab/fail-start"
        echo partial >"$data/mmpanel.db"
        exit 1
      fi ;;
    enable|disable|daemon-reload) : ;;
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
