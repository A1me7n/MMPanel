package update

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// The original systemd entrypoint is never overwritten. Each candidate gets
// one boot attempt. Until both listeners are ready Active stays unchanged.
type Image struct {
	Version string `json:"version"`
	Digest  string `json:"sha256"`
}
type State struct {
	Active  *Image `json:"active,omitempty"`
	Pending *Image `json:"pending,omitempty"`
	Result  string `json:"result,omitempty"`
	Backup  string `json:"backup,omitempty"`
	At      int64  `json:"at,omitempty"`
}

func Dir(dbPath string) string { return filepath.Join(filepath.Dir(dbPath), ".updates") }

func Disabled() string {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return "在线安装适用于 Linux AMD64 和 ARM64 主控，当前可查看发布信息。"
	}
	if os.Geteuid() == 0 {
		return "主控正在以 root 身份运行。请改用独立的低权限服务账号后再启用在线安装。"
	}
	if os.Getenv("INVOCATION_ID") == "" || os.Getenv("MMPANEL_ONLINE_UPDATE") != "1" {
		return "请先在主控 systemd 服务启用在线安装，并确认配置了失败自动重启。"
	}
	return ""
}

var errState = errors.New("无法安全读取更新目录，请检查权限和更新记录")

func Read(dir string) (State, error) {
	var s State
	if info, err := os.Lstat(dir); os.IsNotExist(err) {
		return s, nil
	} else if err != nil || !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return s, errState
	}
	path := filepath.Join(dir, "state.json")
	if info, err := os.Lstat(path); os.IsNotExist(err) {
		return s, nil
	} else if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return s, errState
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return State{}, errState
	}
	for _, im := range []*Image{s.Active, s.Pending} {
		if im != nil && (!digestRE.MatchString(im.Digest) || !versionRE.MatchString(im.Version)) {
			return State{}, errState
		}
	}
	return s, nil
}

func (s State) save(dir string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, "state.json"))
}

func checkBuild(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return checkLinuxBuild(f, runtime.GOARCH)
}

func checkLinuxBuild(f io.ReaderAt, wantArch string) bool {
	info, err := buildinfo.Read(f)
	if err != nil || info.Path != "mmpanel/cmd/mmpanel" {
		return false
	}
	var arch, platform string
	for _, kv := range info.Settings {
		switch kv.Key {
		case "GOARCH":
			arch = kv.Value
		case "GOOS":
			platform = kv.Value
		}
	}
	return platform == "linux" && arch == wantArch
}

func (im Image) path(dir string) string { return filepath.Join(dir, "mmpanel-"+im.Digest) }
func (im Image) valid(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0700) || fi.Size() > maxBinary {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && fmt.Sprintf("%x", h.Sum(nil)) == im.Digest && checkBuild(path)
}

func (s Source) Stage(ctx context.Context, dir, base string, want Image, snapshot func(context.Context, string) error) error {
	if why := Disabled(); why != "" {
		return errors.New(why)
	}
	return s.stage(ctx, dir, base, want, snapshot)
}
func (s Source) stage(ctx context.Context, dir, base string, want Image, snapshot func(context.Context, string) error) error {
	return s.stageImage(ctx, dir, base, want, func() (string, error) {
		backup, err := os.MkdirTemp(filepath.Dir(dir), "before-update-")
		if err != nil {
			return "", err
		}
		if err = snapshot(ctx, filepath.Join(backup, "mmpanel.db")); err != nil {
			os.RemoveAll(backup)
			return "", err
		}
		return filepath.Base(backup) + "/mmpanel.db", nil
	})
}

func (s Source) stageImage(ctx context.Context, dir, base string, want Image, backup func() (string, error)) error {
	st, err := Read(dir)
	if err != nil {
		return err
	}
	if st.Pending != nil || !newer(want.Version, base) || !digestRE.MatchString(want.Digest) {
		return errors.New("更新请求已失效，请重新检查版本")
	}
	v, err := s.Latest(ctx)
	if err != nil {
		return err
	}
	if v.Version != want.Version || v.Digest != want.Digest {
		return errors.New("发布信息已变化，请重新检查并确认")
	}
	diskErr := errors.New("无法写入更新目录，请检查主控磁盘空间与权限")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return diskErr
	}
	f, err := os.CreateTemp(dir, ".download-")
	if err != nil {
		return diskErr
	}
	defer os.Remove(f.Name())
	err = s.download(ctx, v, f)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil || !checkBuild(f.Name()) || os.Chmod(f.Name(), 0700) != nil {
		return errors.New("文件不是当前架构可用的 MMPanel 程序")
	}
	if os.Rename(f.Name(), want.path(dir)) != nil {
		return diskErr
	}
	keep := false
	defer func() {
		if !keep && (st.Active == nil || st.Active.Digest != want.Digest) {
			os.Remove(want.path(dir))
		}
	}()
	if st.Backup, err = backup(); err != nil {
		return errors.New("更新前备份失败，已取消安装")
	}
	st.Pending = &want
	st.Result = "pending"
	st.At = time.Now().Unix()
	if ctx.Err() != nil || st.save(dir) != nil {
		return diskErr
	}
	keep = true
	return nil
}

// selectImage is called only by the immutable systemd entrypoint under
// LockMaster. A new invocation seeing "trying" implies the prior trial died.
func selectImage(dir, base string) (*Image, error) {
	s, err := Read(dir)
	if err != nil {
		return nil, err
	}
	changed := false
	if s.Active != nil && !newer(s.Active.Version, base) {
		s.Active = nil
		changed = true
	}
	if s.Pending != nil {
		switch {
		case !newer(s.Pending.Version, base):
			s.Result = "superseded"
			s.Pending = nil
		case s.Result == "pending" && s.Pending.valid(s.Pending.path(dir)):
			s.Result = "trying"
			if err := s.save(dir); err != nil {
				return nil, err
			}
			return s.Pending, nil
		default:
			s.Result = "failed"
			s.Pending = nil
		}
		changed = true
	}
	if s.Active != nil && !s.Active.valid(s.Active.path(dir)) {
		s.Active = nil
		s.Result = "failed"
		changed = true
	}
	if changed {
		s.At = time.Now().Unix()
		if err := s.save(dir); err != nil {
			return nil, err
		}
	}
	return s.Active, nil
}

func ready(dir, base, digest string) error {
	st, err := Read(dir)
	if err != nil {
		return err
	}
	if st.Pending == nil || st.Result != "trying" || st.Pending.Digest != digest || st.Pending.Version != base {
		return errors.New("主控版本与已确认的更新不符")
	}
	st.Active, st.Pending = st.Pending, nil
	st.Result = "success"
	st.At = time.Now().Unix()
	return st.save(dir)
}
