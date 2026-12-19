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
case "$1" in
  show)
    if [[ $3 == MainPID ]]; then cat /run/server.pid
    elif [[ -f $unit ]]; then echo "$unit"
    else exit 4; fi ;;
  is-active) [[ -s /run/server.pid ]] && kill -0 "$(cat /run/server.pid)" ;;
  start)
    read -ra cmd <<<"$(sed -n 's/^ExecStart=//p' "$unit")"
    [[ ${cmd[0]} == /usr/local/bin/mmpanel ]]
    grep -qx 'Environment=MMPANEL_SETUP_HTTPS=1' "$unit"
    MMPANEL_SETUP_HTTPS=1 setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs "${cmd[@]}" </dev/null >/run/server.log 2>&1 9>&- &
    echo $! >/run/server.pid ;;
  stop) if [[ -s /run/server.pid ]]; then kill "$(cat /run/server.pid)"; sleep 1; : >/run/server.pid; fi ;;
  daemon-reload|enable|disable) : ;;
  *) exit 1 ;;
esac
SHIM
chmod 700 systemctl
bash offline.sh --port 12889
test -s /opt/mmpanel/data/mmpanel.db
test "$(stat -c %u /opt/mmpanel/data/mmpanel.db)" = 65534
grep -Eq 'MMPanel setup HTTPS SHA256=[0-9a-f]{64}$' /run/server.log
curl --noproxy '*' --cacert /opt/mmpanel/data/.setup-https/certificate.pem -sf https://127.0.0.1:12889/ | grep MMPanel >/dev/null
curl --noproxy '*' -sf http://127.0.0.1:12889/ | grep MMPanel >/dev/null
test "$(curl --noproxy '*' -so /dev/null -w '%{http_code}' http://127.0.0.1:12889/api/me)" = 401
echo "PASS isolated offline installation, non-root server, HTTP and admin gate"
bash offline.sh
test -n "$(find /opt/mmpanel/backups -name mmpanel.db -size +0c)"
curl --noproxy '*' -sf http://127.0.0.1:12889/assets/node-profiles.js | grep 'profiles' >/dev/null
echo "PASS isolated update, backup and restart"
LAB
