package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"golang.org/x/mod/semver"
)

const firstSelfUpdatingAgent = "0.21.0"

// IsLegacyAgent deliberately excludes malformed versions and newer Agents
// whose operator disabled updates. Never use SSH to bypass that setting.
func IsLegacyAgent(version string) bool {
	return versionRE.MatchString(version) && semver.IsValid("v"+version) && newer(firstSelfUpdatingAgent, version)
}

// BootstrapFile holds the verified descriptor until the SSH transfer ends.
// File is positioned at byte zero. The caller must call Close.
type BootstrapFile struct {
	File      *os.File
	Version   string
	Digest    string
	Size      int64
	Local     bool
	temporary string
}

func (b *BootstrapFile) Close() error {
	err := b.File.Close()
	if b.temporary != "" {
		err = errors.Join(err, os.Remove(b.temporary))
		b.temporary = ""
	}
	return err
}

// BootstrapImage targets exactly the controller version. Older Agents have
// no upgrade protocol, so the controller provides the complete binary.
func (s Source) BootstrapImage(ctx context.Context, arch, controllerVersion, currentVersion string) (*BootstrapFile, error) {
	if !IsLegacyAgent(currentVersion) || !newer(controllerVersion, currentVersion) || newer(firstSelfUpdatingAgent, controllerVersion) {
		return nil, errors.New("首次升级仅适用于版本低于 0.21.0 的旧版 Agent，主控需为 0.21.0 或更高版本")
	}
	if arch != "amd64" && arch != "arm64" {
		return nil, errors.New("首次升级仅支持 Linux AMD64 或 ARM64")
	}
	if ctx.Err() != nil {
		return nil, errors.New("准备升级程序已中断")
	}
	if runtime.GOOS == "linux" && arch == runtime.GOARCH {
		// A pathname returned by os.Executable may have been replaced after
		// startup. Pin the running inode, including during a controller trial.
		f, err := os.Open("/proc/self/exe")
		if err != nil {
			return nil, errors.New("无法读取正在运行的主控程序，已停止升级")
		}
		return localBootstrap(f, controllerVersion, arch)
	}
	// The public release for the same version must exist for other platforms.
	// Never accept a download location or a GitHub token from the request.
	s.Token = ""
	return s.releaseBootstrap(ctx, controllerVersion, arch)
}

var errBootstrapFile = errors.New("无法验证对应架构的 Linux MMPanel 程序，已停止升级")

func localBootstrap(f *os.File, version, arch string) (*BootstrapFile, error) {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < 1 || fi.Size() > maxBinary || !checkLinuxBuild(f, arch) {
		f.Close()
		return nil, errBootstrapFile
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, fi.Size()))
	if err != nil || n != fi.Size() {
		f.Close()
		return nil, errBootstrapFile
	}
	return &BootstrapFile{File: f, Version: version, Digest: fmt.Sprintf("%x", h.Sum(nil)), Size: n, Local: true}, nil
}

func (s Source) releaseBootstrap(ctx context.Context, version, arch string) (*BootstrapFile, error) {
	v, err := s.releaseForArch(ctx, arch, version)
	if err != nil {
		return nil, fmt.Errorf("需要主控同版本的 Linux %s 正式版。%w", arch, err)
	}
	f, err := os.CreateTemp("", "mmpanel-agent-*.bin")
	if err != nil {
		return nil, errors.New("无法暂存升级程序，请检查主控临时目录权限和空间")
	}
	image := &BootstrapFile{File: f, Version: v.Version, Digest: v.Digest, Size: v.Size, temporary: f.Name()}
	if err := s.download(ctx, v, f); err != nil {
		image.Close()
		return nil, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil || !checkLinuxBuild(f, arch) {
		image.Close()
		return nil, errBootstrapFile
	}
	return image, nil
}
