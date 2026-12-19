#!/usr/bin/env bash
# Boot an offline package in an isolated namespace with a minimal service shim.
# Usage as root on Linux: bash tests/install-linux.sh bin/MMPanel-install-linux-amd64.sh
set -euo pipefail
[[ $EUID == 0 && -f $1 ]]
for tool in unshare setpriv ip curl ss; do command -v "$tool" >/dev/null; done
exec unshare --net --mount --pid --fork --kill-child --mount-proc bash -se -- "$1" <<'LAB'
set -euo pipefail
mount --make-rprivate /
exec 8<"$1"
for target in /run /tmp /etc /opt /usr/local/bin; do
  mount -t tmpfs -o mode=755,size=96m tmpfs "$target"
done
cd /run
cat <&8 >offline.sh
exec 8<&-
chmod 1777 /tmp
mkdir -p /run/systemd/system /etc/systemd/system
printf 'root:x:0:0:root:/root:/bin/bash\nmmpanel:x:65534:65534::/opt/mmpanel:/usr/sbin/nologin\n' >/etc/passwd
printf 'root:x:0:\nmmpanel:x:65534:\n' >/etc/group
ip link set lo up
export PATH=/run:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset MMPANEL_REPO MMPANEL_REF TMPDIR
cat >systemctl <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
unit=/etc/systemd/system/mmpanel.service
# Only the controller exists here. Fail if the installer tries to manage an Agent.
if [[ $1 != daemon-reload && ${!#} != mmpanel.service ]]; then
  [[ $1 == show && ( ${!#} == mmpanel-agent.service || ${!#} == mmpanel-monitor.service ) ]] || exit 1
  exit 4
fi
case "$1" in
  show)
    [[ -f $unit ]] || exit 4
    case $3 in
      MainPID) cat /run/server.pid ;;
      FragmentPath) echo "$unit" ;;
      ExecStart) printf '{ path=/usr/local/bin/mmpanel ; argv[]=%s ; }\n' "$(sed -n 's/^ExecStart=//p' "$unit")" ;;
      *) exit 1 ;;
    esac ;;
  is-active) [[ -s /run/server.pid ]] && kill -0 "$(cat /run/server.pid)" ;;
  is-enabled) [[ -f /run/server.enabled ]] ;;
  start)
    read -ra cmd <<<"$(sed -n 's/^ExecStart=//p' "$unit")"
    [[ ${cmd[0]} == /usr/local/bin/mmpanel ]]
    grep -qx 'Environment=MMPANEL_SETUP_HTTPS=1' "$unit"
    MMPANEL_SETUP_HTTPS=1 setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs "${cmd[@]}" </dev/null >/run/server.log 2>&1 9>&- &
    echo $! >/run/server.pid ;;
  stop) if [[ -s /run/server.pid ]]; then kill "$(cat /run/server.pid)"; sleep 1; : >/run/server.pid; fi ;;
  enable) touch /run/server.enabled ;;
  disable) rm -f /run/server.enabled ;;
  daemon-reload) : ;;
  *) exit 1 ;;
esac
SHIM
chmod 700 systemctl
bash offline.sh --port 12889
test -s /opt/mmpanel/data/mmpanel.db
test "$(stat -c %u /opt/mmpanel/data/mmpanel.db)" = 65534
password=$(sed -nE 's/^密码: +([0-9a-f]+)$/\1/p' /run/server.log)
test -n "$password"
grep -Eq 'MMPanel setup HTTPS SHA256=[0-9a-f]{64}$' /run/server.log
curl --noproxy '*' --cacert /opt/mmpanel/data/.setup-https/certificate.pem -sf https://127.0.0.1:12889/ | grep MMPanel >/dev/null
curl --noproxy '*' -sf http://127.0.0.1:12889/ | grep MMPanel >/dev/null
test "$(curl --noproxy '*' -so /dev/null -w '%{http_code}' http://127.0.0.1:12889/api/me)" = 401
echo "PASS isolated offline installation, non-root server, HTTP and admin gate"
bash offline.sh
test -n "$(find /opt/mmpanel/backups -name mmpanel.db -size +0c)"
curl --noproxy '*' -sf http://127.0.0.1:12889/assets/node-profiles.js | grep 'profiles' >/dev/null
echo "PASS isolated update, backup and restart"

unit=/etc/systemd/system/mmpanel.service
saved=/opt/mmpanel/.uninstalled/mmpanel.service
db=/opt/mmpanel/data/mmpanel.db
backup=$(find /opt/mmpanel/backups -name mmpanel.db -size +0c -print -quit)
printf '\n# retained site settings\n' >>"$unit"
cp "$unit" /run/original.service
cp /opt/mmpanel/data/.setup-https/certificate.pem /run/original.pem
pid=$(cat /run/server.pid)
bash offline.sh --uninstall --dry-run
systemctl is-active --quiet mmpanel.service
systemctl is-enabled --quiet mmpanel.service
test "$(cat /run/server.pid)" = "$pid"
cmp "$unit" /run/original.service
test -x /usr/local/bin/mmpanel
test ! -e "$saved"
echo "PASS uninstall preview leaves the running controller unchanged"

for attempt in 1 2; do
  bash offline.sh --uninstall
  test ! -s /run/server.pid
  test ! -e /run/server.enabled
  test ! -e "$unit"
  test ! -e /usr/local/bin/mmpanel
  test -s "$db"
  test -s "$backup"
  cmp "$saved" /run/original.service
  cmp /opt/mmpanel/data/.setup-https/certificate.pem /run/original.pem
done
echo "PASS repeatable uninstall preserves SQLite, backups, certificate and service settings"

bash offline.sh
systemctl is-active --quiet mmpanel.service
systemctl is-enabled --quiet mmpanel.service
cmp "$unit" /run/original.service
test -s "$backup"
printf '{"username":"admin","password":"%s"}' "$password" |
  curl --noproxy '*' --cacert /run/original.pem -sf -H 'Content-Type: application/json' \
    --data-binary @- https://127.0.0.1:12889/api/login >/dev/null
echo "PASS reinstall restores the original service, HTTPS certificate and administrator login"
LAB
