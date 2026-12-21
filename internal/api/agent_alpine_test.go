package api

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	alpineMaster     = "https://panel.example.test:8443"
	alpineToken      = "ae9cd491bd38af419a0f885a8201b682"
	alpineOtherToken = "9876543210abcdef9876543210abcdef"
)

type installerFixture struct {
	t    *testing.T
	root string
	sh   string
}

func newInstallerFixture(t *testing.T) installerFixture {
	t.Helper()
	sh := "/bin/sh"
	switch runtime.GOOS {
	case "windows":
		git, err := exec.LookPath("git")
		if err != nil {
			t.Skip("requires Git Bash")
		}
		sh = filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "sh.exe")
	case "linux":
	default:
		t.Skip("requires Linux or Git Bash")
	}
	if _, err := os.Stat(sh); err != nil {
		t.Skip("requires sh")
	}
	return installerFixture{t, t.TempDir(), sh}
}

func (f installerFixture) write(name, data string) {
	f.t.Helper()
	path := filepath.Join(f.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0755); err != nil {
		f.t.Fatal(err)
	}
}

func (f installerFixture) read(name string) string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func (f installerFixture) run(ok bool, args ...string) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.sh, append([]string{"fixture.sh"}, args...)...)
	cmd.Dir = f.root
	cmd.Env = append(os.Environ(), "BASH_ENV=", "ENV=", "CDPATH=")
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), alpineToken) || strings.Contains(string(out), alpineOtherToken) {
		f.t.Fatal("installer exposed the token")
	}
	if (err == nil) != ok || ctx.Err() != nil {
		f.t.Fatalf("installer success expected %v, got %v: %s", ok, err, out)
	}
}

// Keep file operations, validation, the generated start_pre and rollback real.
// Redirect all system paths into the fixture and replace privileged commands
// and the one execution of the synthetic ELF with POSIX shell functions.
func TestAlpineAgentInstaller(t *testing.T) {
	f := newInstallerFixture(t)
	const (
		agent = "usr/local/bin/mmpanel-agent"
		env   = "etc/mmpanel-agent.env"
		init  = "etc/init.d/mmpanel-agent"
	)
	elf := "\x7fELF\x02\x01" + strings.Repeat("\x00", 12)
	amd64, arm64 := elf+"\x3e\x00", elf+"\xb7\x00"
	f.write("etc/alpine-release", "3.22")
	f.write("etc/init.d/.keep", "")
	f.write("run/openrc/softlevel", "default")
	f.write("sbin/openrc-run", "#!/bin/sh\nexit 1\n")
	f.write("etc/runlevels/default/.keep", "")
	const mocks = `
PATH=/usr/bin:/bin
chmod() {
  command chmod "$@"
  mode_bits=$1; shift
  for file do echo "$mode_bits" > "${file##*/}.mode"; done
}
id() {
  case "$*" in
    -u) echo 0 ;;
    mmpanel-monitor) [ -f account ] ;;
    "-u mmpanel-monitor") [ -f account ] && echo 101 ;;
    *) exit 91 ;;
  esac
}
fake_adduser() { touch account; }
fake_deluser() { rm account; }
uname() { echo x86_64; }
sleep() { :; }
fake_supervisor() { exit 92; }
fake_help() { echo '  -monitor-only'; }
fake_curl() {
  echo "$*" >> downloads
  case "$*" in *"/bin/mmpanel -o "*) ;; *) exit 93;; esac
  while [ "$1" != -o ]; do shift; done
  cp candidate "$2"
}
fake_update() {
  [ "$3" = default ] || exit 94
  case "$1" in
    add) touch "etc/runlevels/default/$2" ;;
    del) rm -f "etc/runlevels/default/$2" ;;
    *) exit 95 ;;
  esac
}
fake_service() (
  case "$2" in
    status) [ -f "$1.running" ] ;;
    stop) rm -f "$1.running" ;;
    start)
      if [ -f fail_start ]; then rm fail_start; exit 96; fi
      RC_SVCNAME=$1
      . "./etc/init.d/$1"
      start_pre || exit 97
      [ "$supervisor" = supervise-daemon ] && [ -f "$command" ] &&
        [ "$MMPANEL_AGENT_UPDATE:$MMP_ALLOW_COMPONENTS" = 0:0 ] || exit 98
      echo "$command_user $command_args" > "$1.running"
      ;;
    *) exit 99 ;;
  esac
)
`
	script := strings.NewReplacer(
		"/usr/local/bin", "./usr/local/bin", "/etc/", "./etc/", "/run/", "./run/", "/sbin/", "./sbin/",
		`-L "/etc/runlevels/`, `-f "./etc/runlevels/`, // Git Bash may emulate symlinks by copying files.
		"rc-service", "fake_service", "rc-update", "fake_update", "supervise-daemon curl", "fake_supervisor fake_curl",
		"curl", "fake_curl", "adduser", "fake_adduser", "deluser", "fake_deluser",
		`"$binary/new" agent --help`, "fake_help agent --help", "\r\n", "\n",
	).Replace(alpineAgentScript)
	for _, path := range []string{"target=./usr/local/bin/", "envfile=./etc/", "init=./etc/", "lock=./run/", "fake_curl -", "fake_help agent"} {
		if !strings.Contains(script, path) {
			t.Fatalf("unsafe fixture: missing %s", path)
		}
	}
	f.write("fixture.sh", mocks+script)
	absent := func(names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := os.Lstat(filepath.Join(f.root, name)); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be absent, got %v", name, err)
			}
		}
	}
	run := func(ok bool, master, token string, flags ...string) {
		t.Helper()
		f.run(ok, append([]string{"--master", master, "--token", token}, flags...)...)
		absent("run/mmpanel-agent-install.lock", "sourced")
	}
	run(false, alpineMaster, alpineToken[:31])
	run(false, alpineMaster, alpineToken[:31]+"x")
	run(false, alpineMaster, alpineToken, "--unknown")
	for _, master := range []string{"http://panel.example.test", "https://host:0", "https://host:65536", "https://host/path", "https://host\nhttps://host"} {
		run(false, master, alpineToken)
	}
	absent("downloads", agent, env, init, "account")
	f.write("candidate", arm64)
	run(false, alpineMaster, alpineToken)
	absent(agent, env, init)
	f.write("candidate", amd64)
	run(true, alpineMaster+"/", alpineToken)
	if f.read(agent) != amd64 || f.read(env) != "MMP_AGENT_TOKEN="+alpineToken+"\n" ||
		f.read("mmpanel-agent.running") != "root agent --master "+alpineMaster+"\n" ||
		strings.Contains(f.read(init)+f.read("downloads"), alpineToken) {
		t.Fatal("incorrect Agent installation or token exposed outside env file")
	}
	if runtime.GOOS == "windows" {
		// NTFS does not store POSIX mode bits. Verify the last chmod for each file.
		if f.read("new.mode") != "755\n" || f.read("init.mode") != "755\n" || f.read("env.mode") != "600\n" {
			t.Fatal("incorrect Agent file permissions")
		}
	} else {
		for name, mode := range map[string]os.FileMode{agent: 0755, env: 0600, init: 0755} {
			if info, err := os.Stat(filepath.Join(f.root, name)); err != nil || info.Mode().Perm() != mode {
				t.Fatalf("expected %s mode %o, got %v (%v)", name, mode, info, err)
			}
		}
	}
	// Reinstall with changed contents for each file and fail the first start.
	// The prior service must be running again, with all three originals intact.
	oldEnv := f.read(env) + "MMPANEL_FILES_DISABLED=1\nBAD=$(touch sourced)\n"
	oldInit := f.read(init)
	f.write(env, oldEnv)
	f.write("candidate", amd64+"next")
	f.write("fail_start", "")
	run(false, "https://new.example.test", alpineOtherToken)
	absent("fail_start")
	if f.read(agent) != amd64 || f.read(env) != oldEnv || f.read(init) != oldInit ||
		f.read("mmpanel-agent.running") != "root agent --master "+alpineMaster+"\n" {
		t.Fatal("failed reinstall did not restore original files and running service")
	}
	f.read("etc/runlevels/default/mmpanel-agent")
	run(false, alpineMaster, alpineToken, "--monitor-only")
	absent("account", "etc/mmpanel-monitor.env")
	run(true, "https://[::1]:8443", alpineOtherToken)
	newEnv := strings.Replace(oldEnv, alpineToken, alpineOtherToken, 1)
	if f.read(env) != newEnv || f.read(agent) != amd64+"next" ||
		f.read("mmpanel-agent.running") != "root agent --master https://[::1]:8443\n" {
		t.Fatal("reinstall failed to rotate token and preserve local settings")
	}
	f.write("fail_start", "")
	run(false, alpineMaster, alpineToken, "--monitor-only")
	absent("fail_start", "account", "usr/local/bin/mmpanel-monitor", "etc/mmpanel-monitor.env", "etc/init.d/mmpanel-monitor")
	run(true, alpineMaster, alpineToken, "--monitor-only")
	if f.read("mmpanel-monitor.running") != "mmpanel-monitor agent --master "+alpineMaster+" --monitor-only\n" ||
		f.read("etc/mmpanel-monitor.env") != "MMP_AGENT_TOKEN="+alpineToken+"\n" || f.read(env) != newEnv ||
		strings.Contains(f.read("etc/init.d/mmpanel-monitor")+f.read("downloads"), alpineToken) {
		t.Fatal("monitor is not isolated from managed Agent")
	}
}

func TestAlpineBootstrapBlocksRemoteHTTP(t *testing.T) {
	f := newInstallerFixture(t)
	f.write("etc/alpine-release", "3.23")
	f.write("fixture.sh", `
curl() { touch attempted; exit 1; }
apk() { touch attempted; exit 1; }
id() { echo 0; }
`+strings.ReplaceAll(agentInstallCommand("http://panel.example.test", alpineToken, false), "/etc/", "./etc/"))
	f.run(false)
	if _, err := os.Stat(filepath.Join(f.root, "attempted")); !os.IsNotExist(err) {
		t.Fatal("plaintext Alpine installation must stop before downloading anything")
	}
}

// Run the copyable command and its HTTP response together, substituting
// argument recorders for both installers before invoking any shell.
func TestAgentInstallerDispatch(t *testing.T) {
	for _, tc := range []struct {
		file, systemd, args string
		monitor             bool
	}{
		{"/agent.sh", agentSh, "--master " + alpineMaster + " --token " + alpineToken, false},
		{"/monitor.sh", monitorScript, alpineMaster + " " + alpineToken, true},
	} {
		rec := httptest.NewRecorder()
		serveAgentInstaller(rec, tc.monitor)
		script := rec.Body.String()
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" ||
			!strings.HasPrefix(script, "#!/bin/sh\n") || !strings.Contains(script, alpineAgentScript) ||
			!strings.Contains(script, tc.systemd) {
			t.Fatalf("unexpected installer response for %s", tc.file)
		}
		script = strings.NewReplacer(
			tc.systemd, `echo "systemd $*" > invoked`,
			alpineAgentScript, `echo "alpine $*" > invoked`,
			"/etc/", "./etc/",
		).Replace(script)
		f := newInstallerFixture(t)
		f.write("response", script)
		cmd := agentInstallCommand(alpineMaster, alpineToken, tc.monitor)
		f.write("fixture.sh", `
PATH=/usr/bin:/bin
id() { echo 0; }
apk() { echo "$*" > packages; }
mktemp() { command mktemp ./install.XXXXXX; }
curl() {
  case "$*" in *" `+alpineMaster+tc.file+` -o "*) ;; *) exit 91;; esac
  while [ "$1" != -o ]; do shift; done
  cp response "$2"
  [ ! -f fail_download ]
}
`+strings.ReplaceAll(cmd, "/etc/", "./etc/"))
		f.run(true)
		if f.read("invoked") != "systemd "+tc.args+"\n" {
			t.Fatalf("wrong systemd arguments for %s", tc.file)
		}
		f.write("etc/alpine-release", "3.22")
		f.run(true)
		want := "--master " + alpineMaster + " --token " + alpineToken
		if tc.monitor {
			want = "--monitor-only " + want
		}
		if f.read("invoked") != "alpine "+want+"\n" ||
			!strings.Contains(f.read("packages"), "ca-certificates curl") {
			t.Fatalf("wrong Alpine dispatch or dependencies for %s", tc.file)
		}
		f.write("invoked", "")
		f.write("fail_download", "")
		f.run(false)
		if f.read("invoked") != "" {
			t.Fatalf("executed %s after failed download", tc.file)
		}
	}
}
