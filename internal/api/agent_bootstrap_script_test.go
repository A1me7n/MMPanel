package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise the exact stream framing, identity checks, locking and rollback
// script in an isolated fixture. Even on a Linux CI runner running as root,
// there are no real service calls or access to a real Agent's credentials.
func TestAgentBootstrapScriptLifecycle(t *testing.T) {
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
	root := t.TempDir()
	const (
		agent   = "usr/local/bin/mmpanel-agent"
		state   = "usr/local/bin/.mmpanel-agent-bootstrap/"
		service = "etc/systemd/system/mmpanel-agent.service"
		envfile = "etc/mmpanel-agent.env"
		proc    = "proc/1234/"
		token   = "ae9cd491bd38af419a0f885a8201b682"
		nonce   = "abcd1234abcd1234abcd1234abcd1234"
		prior   = "prior Agent"
		host    = "https://panel.example.com"
		env     = "MMP_AGENT_TOKEN=" + token
		cmdline = "./" + agent + "\x00agent\x00--master\x00" + host + "\x00"
	)
	path := func(rel string) string { return filepath.Join(root, rel) }
	write := func(rel, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path(rel)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path(rel), []byte(s), 0755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(path(rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write(service, "test unit")
	write(envfile, env+"\n")
	write(proc+"cmdline", cmdline)
	write(proc+"environ", env+"\x00")
	write("usr/bin/fakectl", "test show")
	write(agent, prior)
	if err := os.Link(path(agent), path(proc+"exe")); err != nil {
		t.Fatal(err)
	}
	const mocks = `
uname() { if [[ $1 == -s ]]; then echo Linux; elif [[ -f arm ]]; then echo aarch64; else echo x86_64; fi; }
flock() { [[ ! -f busy ]]; }
timeout() { shift; "$@"; }
stat() {
  if [[ $2 == %a ]]; then printf '700\n'; else command stat "$@"; fi
}
fakectl() {
  [[ $2 == mmpanel-agent.service ]] || exit 91
  case "$1" in
   show)
    printf '%s\n' MainPID=1234 ActiveState=active SubState=running Type=simple Restart=always \
      RestartPreventExitStatus= NeedDaemonReload=no FragmentPath=./etc/systemd/system/mmpanel-agent.service \
      DropInPaths= 'ExecStart={ path=./usr/local/bin/mmpanel-agent ; argv[]=./usr/local/bin/mmpanel-agent agent --master https://panel.example.com ; }'
    ;;
   reset-failed) ;;
   restart)
    [[ -f scheduled && -f ./usr/local/bin/.mmpanel-agent-bootstrap/pending ]] || exit 92
    [[ ! -f fail_restart ]] || exit 93
    ln -fT ./usr/local/bin/mmpanel-agent ./proc/1234/exe
    echo restart >> operations
    ;;
   *) exit 94 ;;
  esac
}
fake_runner() {
  [[ ! -f fail_guard ]] || exit 95
  [[ $3 == --on-active=90s && $8 == ./usr/local/bin/.mmpanel-agent-bootstrap/watchdog ]] || exit 96
  printf '%s %s\n' "$9" "${10}" > scheduled
}
`
	source, err := os.ReadFile("agent_bootstrap.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer(
		"/usr/local/bin", "./usr/local/bin",
		"/usr/bin/systemctl", "./usr/bin/fakectl",
		"for dir in /usr /usr/local", "for dir in ./usr ./usr/local",
		"/etc", "./etc", "/proc/", "./proc/", "$EUID == 0", "1 == 1",
		"systemctl", "fakectl", "systemd-run", "fake_runner",
		"-x $agent", "-f $agent",
		"\r\n", "\n",
	).Replace(string(source))
	if strings.Contains(script, "systemctl") || strings.Contains(script, "systemd-run") ||
		!strings.Contains(script, "readonly bin=./usr/local/bin") || !strings.Contains(script, "proc=./proc/") ||
		!strings.Contains(script, "readonly service=./etc/systemd/") || !strings.Contains(script, "readonly envfile=./etc/") {
		t.Fatal("unsafe fixture")
	}
	write("fixture.sh", mocks+script)
	run := func(name, input, stdout, stderr string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bash, append([]string{"--noprofile", "--norc", name}, args...)...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "BASH_ENV=")
		cmd.Stdin = strings.NewReader(input)
		var out, diagnostic bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &diagnostic
		err := cmd.Run()
		if strings.Contains(out.String()+diagnostic.String(), token) {
			t.Fatal("Agent credentials leaked")
		}
		if (err == nil) != (stderr == "") || strings.TrimSpace(out.String()) != stdout || strings.TrimSpace(diagnostic.String()) != stderr {
			t.Fatalf("%s %s: stdout=%q stderr=%q expected %q/%q, %v", name, args[0], out.String(), diagnostic.String(), stdout, stderr, err)
		}
	}
	hash := func(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v))) }
	proof := hash(nonce + token)
	check := func(stdout, stderr string) { t.Helper(); run("fixture.sh", "", stdout, stderr, "check", nonce, proof) }
	check("amd64 1234", "")
	run("fixture.sh", "", "", "args", "check", "bad", proof)
	run("fixture.sh", "", "", "identity", "check", nonce, hash("other"))
	write(proc+"environ", env+"\x00MMPANEL_AGENT_UPDATE=0\x00")
	check("", "disabled")
	write(proc+"environ", env+"\x00")
	write(proc+"cmdline", cmdline+"-monitor-only\x00")
	check("", "preflight")
	write(proc+"cmdline", cmdline)
	write(envfile, "MMP_AGENT_TOKEN=wrong\n")
	check("", "identity")
	write(envfile, env+"\n")
	candidate := "\x7fELF\x02\x01" + strings.Repeat("\x00", 12) + "\x3e\x00" + "fixture"
	digest := hash(candidate)
	size := strconv.Itoa(len(candidate))
	install := func(input, stdout, stderr string) {
		t.Helper()
		run("fixture.sh", input, stdout, stderr, "install", nonce, proof, "amd64", "1234", digest, size)
	}
	run("fixture.sh", candidate, "", "preflight", "install", nonce, proof, "arm64", "1234", digest, size)
	run("fixture.sh", candidate, "", "preflight", "install", nonce, proof, "amd64", "9999", digest, size)
	install(candidate[:10], "", "upload")
	install(candidate+"x", "", "upload")
	install(strings.Repeat("x", len(candidate)), "", "upload")
	flag := func(s string) { t.Helper(); write(s, "") }
	clearFlag := func(s string) {
		t.Helper()
		if err := os.Remove(path(s)); err != nil {
			t.Fatal(err)
		}
	}
	flag("busy")
	install(candidate, "", "busy")
	clearFlag("busy")
	flag("fail_guard")
	install(candidate, "", "guard")
	clearFlag("fail_guard")
	if read(agent) != prior {
		t.Fatal("preflight or upload touched the installed binary")
	}
	install(candidate, "installed", "")
	if read(agent) != candidate || read(state+"agent.previous") != prior {
		t.Fatal("installation or backup failed")
	}
	install(candidate, "", "busy")
	run("fixture.sh", "", "", "rollback", "rollback", nonce, proof, hash("different"))
	run("fixture.sh", "", "", "confirm", "confirm", nonce, proof, hash("different"))
	run("fixture.sh", "", "rolledback", "", "rollback", nonce, proof, digest)
	if read(agent) != prior {
		t.Fatal("rollback did not restore backup")
	}

	// Simulate a lost SSH connection or restart error. Run the actual generated
	// timer payload with the same service stubs as above.
	watchdog := func() {
		t.Helper()
		write("timer.sh", mocks+read(state+"watchdog"))
		run("timer.sh", "", "", "", strings.Fields(read("scheduled"))...)
	}
	flag("fail_restart")
	install(candidate, "", "restart")
	clearFlag("fail_restart")
	watchdog()
	if read(agent) != prior {
		t.Fatal("watchdog failed to recover the previous binary")
	}
	install(candidate, "installed", "")
	run("fixture.sh", "", "confirmed", "", "confirm", nonce, proof, digest)
	watchdog()
	run("fixture.sh", "", "", "rollback", "rollback", nonce, proof, digest)
	if read(agent) != candidate || read(envfile) != env+"\n" || read(service) != "test unit" || strings.Count(read("operations"), "restart") != 4 {
		t.Fatal("stale rollback, extra restart, or service configuration changed")
	}
	flag("arm")
	check("arm64 1234", "")
	run("fixture.sh", candidate, "", "upload", "install", nonce, proof, "arm64", "1234", digest, size)
	arm := strings.Replace(candidate, "\x3e\x00", "\xb7\x00", 1)
	run("fixture.sh", arm, "installed", "", "install", nonce, proof, "arm64", "1234", hash(arm), size)
	// A manual change during the trial must supersede this transaction.
	write(agent, "operator replacement")
	run("fixture.sh", "", "", "rollback", "rollback", nonce, proof, hash(arm))
	if read(agent) != "operator replacement" {
		t.Fatal("rollback clobbered manual changes")
	}
}
