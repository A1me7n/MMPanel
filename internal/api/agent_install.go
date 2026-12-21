package api

import (
	_ "embed"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

//go:embed agent-alpine.sh
var alpineAgentScript string

//go:embed monitor.sh
var monitorScript string

// Keep the arguments accepted by older copies of both installation commands.
// The shell must not parse any Bash-specific syntax on a minimal Alpine host.
func serveAgentInstaller(w http.ResponseWriter, monitor bool) {
	systemd, args := agentSh, `"$@"`
	check := ""
	if monitor {
		// Check before translating the two positional arguments for Alpine.
		// Never silently discard extra flags or pass them on as Agent options.
		check = `[ "$#" -eq 2 ] || { echo '仅监控安装只接受主控地址和服务器令牌' >&2; exit 1; }
`
		systemd, args = monitorScript, `--monitor-only --master "$1" --token "$2"`
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `#!/bin/sh
set -eu
%sif [ -f /etc/alpine-release ]; then
  exec /bin/sh -s -- %s <<'MMPANEL_ALPINE'
%s
MMPANEL_ALPINE
fi
for arg do
  if [ "$arg" = --allow-components ]; then echo '--allow-components 仅适用于 Alpine（OpenRC）' >&2; exit 1; fi
done
command -v bash >/dev/null || { echo 'systemd 安装需要 Bash' >&2; exit 1; }
exec bash -s -- "$@" <<'MMPANEL_SYSTEMD'
%s
MMPANEL_SYSTEMD
`, check, args, alpineAgentScript, systemd)
}

type agentInstallMode int

const (
	installManaged agentInstallMode = iota
	installMonitor
	installAlpineComponents
)

func agentInstallCommand(base, token string, mode agentInstallMode) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	file, args := "/agent.sh", "--master "+quote(base)+" --token "+quote(token)
	guard := ""
	switch mode {
	case installMonitor:
		file, args = "/monitor.sh", quote(base)+" "+quote(token)
	case installAlpineComponents:
		args += " --allow-components"
		guard = `  if [ ! -f /etc/alpine-release ]; then echo '此命令仅适用于 Alpine（OpenRC），请取消勾选组件授权后重新复制' >&2; exit 1; fi
`
	}
	// Refuse a plaintext remote Alpine bootstrap before even fetching the
	// installer. The standalone script repeats the check for manual installs.
	if u, err := url.Parse(base); err != nil || (u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost") {
		guard += `  if [ -f /etc/alpine-release ]; then echo '请通过 HTTPS 面板重新获取安装命令' >&2; exit 1; fi
`
	}
	// Download completely before invoking sh. No partial execution on failure.
	return fmt.Sprintf(`(
  set -eu
%s  elevate=
  if [ "$(id -u)" != 0 ]; then
    if command -v sudo >/dev/null; then elevate=sudo
    elif command -v doas >/dev/null; then elevate=doas
    else echo '请切换到 root 后再执行' >&2; exit 1; fi
  fi
  if [ -f /etc/alpine-release ] && { ! command -v curl >/dev/null || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; }; then
    $elevate apk add --no-cache ca-certificates curl
  fi
  script=$(mktemp)
  trap 'rm -f "$script"' EXIT
  curl -gfsSL --proto-redir '=https' %s -o "$script"
  $elevate sh "$script" %s
)`, guard, quote(base+file), args)
}
