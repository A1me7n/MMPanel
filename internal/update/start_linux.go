package update

import (
	"errors"
	"log"
	"os"
	"syscall"
	"time"
)

// Start hands off to the verified unprivileged controller before opening
// SQLite. The new program inherits the process ID, not the CLOEXEC lock.
// A failed trial is discarded at the next systemd restart.
func Start(dbPath, version string) (func() error, error) {
	if Disabled() != "" {
		return nil, nil
	}
	return startImage(Dir(dbPath), version, "MMPANEL_BOOT_DIGEST")
}

func startImage(dir, version, marker string) (func() error, error) {
	if d := os.Getenv(marker); d != "" {
		os.Unsetenv(marker)
		st, err := Read(dir)
		if err != nil {
			return nil, err
		}
		if st.Active != nil && *st.Active == (Image{version, d}) && st.Pending == nil {
			return nil, nil
		}
		if st.Pending == nil || *st.Pending != (Image{version, d}) || st.Result != "trying" {
			return nil, errors.New("安装包版本与发布信息不一致")
		}
		return func() error { return ready(dir, version, d) }, nil
	}
	im, err := selectImage(dir, version)
	if err != nil {
		log.Print("更新记录不可用，继续使用基础版本")
		return nil, nil
	}
	if im == nil {
		return nil, nil
	}
	argv := append([]string{im.path(dir)}, os.Args[1:]...)
	err = syscall.Exec(argv[0], argv, append(os.Environ(), marker+"="+im.Digest))
	// If data lives on a noexec filesystem, undo a failed trial without
	// scheduling the same unexecutable image on every systemd retry.
	st, readErr := Read(dir)
	if readErr == nil && st.Pending != nil {
		return nil, err
	}
	if readErr == nil {
		st.Active = nil
		st.Result = "failed"
		st.At = time.Now().Unix()
		_ = st.save(dir)
	}
	log.Print("更新目录无法执行，继续使用基础版本")
	return nil, nil
}
