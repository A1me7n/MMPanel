package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Pin both the release and the decompressed Linux ELF. Keep existing
// installations in mind when updating this pin: Resume never downloads.
// https://github.com/cloudflare/cloudflared/releases/tag/2026.12.2
const connectorRelease = "2026.12.2"

type connectorAsset struct {
	arch    string
	machine uint16
	size    int64
	digest  string
}

var connectorAssets = map[string]connectorAsset{
	"amd64": {"amd64", 62, 40733367, "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2"},
	"arm64": {"arm64", 183, 38129246, "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947"},
}

var errConnectorFiles = errors.New("无法安全读写连接器目录，请检查主控数据目录权限和可用空间")

func (a connectorAsset) verify(r io.Reader) bool {
	var header [20]byte
	h := sha256.New()
	stream := io.TeeReader(io.LimitReader(r, a.size+1), h)
	if _, err := io.ReadFull(stream, header[:]); err != nil || !bytes.Equal(header[:6], []byte("\x7fELF\x02\x01")) ||
		binary.LittleEndian.Uint16(header[18:]) != a.machine {
		return false
	}
	n, err := io.Copy(io.Discard, stream)
	return err == nil && n+int64(len(header)) == a.size && hex.EncodeToString(h.Sum(nil)) == a.digest
}

func (a connectorAsset) installed(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || !connectorPrivate(fi, 0700) || fi.Size() != a.size {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return a.verify(f)
}

func connectorRedirect(req *http.Request, via []*http.Request) error {
	req.Header.Del("Authorization")
	req.Header.Del("Referer")
	u := req.URL
	if len(via) <= 3 && u.Scheme == "https" && u.User == nil && u.Port() == "" {
		switch u.Hostname() {
		case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
			return nil
		}
	}
	return http.ErrUseLastResponse
}

// Never include the redirect target, response body or a signed URL in errors.
func (a connectorAsset) download(ctx context.Context, path string, transport http.RoundTripper) error {
	url := "https://github.com/cloudflare/cloudflared/releases/download/" + connectorRelease + "/cloudflared-linux-" + a.arch
	client := http.Client{Transport: transport, Timeout: 95 * time.Second, CheckRedirect: connectorRedirect}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errors.New("无法创建连接器下载请求")
	}
	req.Header.Set("User-Agent", "MMPanel-Cloudflared")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("连接器下载失败，请检查主控到 GitHub 的网络后重试")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != a.size) {
		return errors.New("连接器下载响应异常，请稍后重试")
	}
	return writeConnectorFile(path, 0700, func(f *os.File) error {
		if !a.verify(io.TeeReader(resp.Body, f)) {
			return errors.New("连接器大小、架构或 SHA256 校验失败，已取消安装")
		}
		return ctx.Err()
	})
}

func writeConnectorFile(path string, mode os.FileMode, write func(*os.File) error) error {
	if info, err := os.Lstat(path); !os.IsNotExist(err) && (err != nil || !info.Mode().IsRegular()) {
		return errConnectorFiles
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return errConnectorFiles
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil && (f.Chmod(mode) != nil || f.Sync() != nil) {
		err = errConnectorFiles
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil || os.Rename(f.Name(), path) != nil {
		return errConnectorFiles
	}
	return nil
}
