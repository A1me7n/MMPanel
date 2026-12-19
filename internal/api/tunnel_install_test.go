package api

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const installTestTunnel = "f70ff985-a4ef-4643-bbbc-4a0ed4fc8415"

func TestTunnelInstallCommand(t *testing.T) {
	for _, id := range []string{"", "00000000-0000-0000-0000-000000000000", installTestTunnel + "\n", "'$(echo unsafe)'"} {
		if tunnelInstallCommand(id) != "" {
			t.Fatal("accepted an invalid tunnel ID")
		}
	}
	s := tunnelInstallCommand(strings.ToUpper(installTestTunnel))
	for _, part := range []string{installTestTunnel, "read -rs", "</dev/tty", "LoadCredential=token:", "run --token-file", "DynamicUser=yes", "mmpanel-cloudflared.service", "signed-by="} {
		if !strings.Contains(s, part) {
			t.Errorf("missing %q", part)
		}
	}
	for _, forbidden := range []string{"--token ", "service install", "TUNNEL_TOKEN=", "ufw ", "iptables ", "/etc/cloudflared/", "/etc/apt/", "@TUNNEL_ID@"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("unexpected command fragment %q", forbidden)
		}
	}
}

// Replace paths and intercept all external actions. Run only the fixture
// inside a temporary directory. No sudo, real package manager or service.
func TestTunnelInstallLifecycle(t *testing.T) {
	bash, err := exec.LookPath("bash")
	switch runtime.GOOS {
	case "windows":
		git, e := exec.LookPath("git")
		if e != nil {
			t.Skip("requires Git Bash")
		}
		bash = filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "bash.exe")
		_, err = os.Stat(bash)
	case "linux":
	default:
		t.Skip("requires GNU tools")
	}
	if err != nil {
		t.Skip("requires Bash")
	}
	dir := t.TempDir()
	for _, name := range []string{"etc/systemd/system", "run/systemd/system", "opt", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const unit = "etc/systemd/system/mmpanel-cloudflared.service"
	const tokenFile = "opt/mmpanel-cloudflared/token"
	const stubs = `
export PATH="$PWD/bin:/usr/bin:/bin"
systemctl() {
  case "$1" in
    --version) echo 'systemd 252';;
    show|daemon-reload) ;;
    is-active) [[ -f active ]];;
    is-enabled) [[ -f enabled ]];;
    enable) touch enabled;;
    disable) rm -f enabled;;
    start|restart) [[ $1 != "$fail_service" ]] && touch active;;
    stop) rm -f active;;
    *) exit 91;;
  esac
}
flock() { :; }
curl() { touch "${!#}"; }
dpkg() { echo amd64; }
apt-get() {
  [[ "$*" == *Dir::Etc::sourceparts=-* ]] || exit 92
  if [[ "${!#}" == cloudflared ]]; then touch cloudflared.deb; fi
}
dpkg-deb() {
  mkdir -p "$3/usr/bin"
  printf '#!/bin/bash\necho --token-file\n' >"$3/usr/bin/cloudflared"
  chmod +x "$3/usr/bin/cloudflared"
}
if [[ $OSTYPE == msys* ]]; then
  stat() { if [[ -d $3 ]]; then echo 755; else echo 600; fi; }
fi
`
	script := strings.NewReplacer(
		"if (( EUID != 0 )); then runner=(sudo); fi", "",
		"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", stubs,
		"$EUID == 0", "1 == 1",
		"bin=$(command -v cloudflared || true)", "bin=",
		"/etc/debian_version", "$PWD/debian",
		"/etc/systemd/", "$PWD/etc/systemd/",
		"/run/", "$PWD/run/",
		"/opt/", "$PWD/opt/",
		"/dev/tty", "input",
	).Replace(tunnelInstallCommand(installTestTunnel))
	if strings.Contains(script, "sudo") || !strings.Contains(script, stubs) || !strings.Contains(script, "dir=$PWD/opt/") || !strings.Contains(script, "unit=$PWD/etc/") {
		t.Fatal("test fixture no longer isolated")
	}
	write("debian", "12")
	run := func(token, fail string, ok bool) {
		t.Helper()
		write("input", token+"\n")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-s")
		cmd.Env = append(os.Environ(), "fail_service="+fail, "BASH_ENV=")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(script + "\n")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), token) {
			t.Fatal("token printed to stdout or stderr")
		}
		if ok != (err == nil) {
			t.Fatalf("expected success=%v, got %v\n%s", ok, err, out)
		}
		if list, _ := filepath.Glob(filepath.Join(dir, "run", "mmpanel-cloudflared.*")); len(list) != 1 || filepath.Base(list[0]) != "mmpanel-cloudflared.lock" {
			t.Fatalf("incorrect temporary file cleanup (%d entries): %v\n%s", len(list), err, out)
		}
	}
	token := func(id, secret string) string {
		return base64.StdEncoding.EncodeToString([]byte(`{"t":"` + id + `","s":"` + secret + `","a":"test"}`))
	}
	initial := token(installTestTunnel, "YQ==")
	rotated := token(installTestTunnel, "Yg==")
	run(token("another-tunnel", "YQ=="), "", false)
	run(initial, "start", false)
	for _, target := range []string{unit, "opt/mmpanel-cloudflared", "enabled", "active"} {
		if _, err := os.Stat(filepath.Join(dir, target)); !os.IsNotExist(err) {
			t.Fatalf("rollback left %s", target)
		}
	}
	run(initial, "", true)
	if !strings.Contains(read(unit), "--token-file ${CREDENTIALS_DIRECTORY}/token") || strings.Contains(read(unit), initial) || read(tokenFile) != initial {
		t.Fatal("incorrect unit or credential")
	}
	if fi, err := os.Stat(filepath.Join(dir, tokenFile)); err != nil || runtime.GOOS == "linux" && fi.Mode().Perm() != 0600 {
		t.Fatal("expected a private token file")
	}
	run(initial, "restart", true)
	run(rotated, "restart", false)
	if read(tokenFile) != initial {
		t.Fatal("previous credential was not restored")
	}
	run(rotated, "", true)
	if read(tokenFile) != rotated {
		t.Fatal("failed to replace credential")
	}
	write(unit, "some-other-unit")
	run(initial, "", false)
	if read(unit) != "some-other-unit" || read(tokenFile) != rotated {
		t.Fatal("unrelated unit or credential overwritten")
	}
}
