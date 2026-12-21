package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// There is no URL or executable path in the RPC. Both machines derive the
// exact public release asset independently from the same closed catalog.
type ComponentImage struct {
	Name    string `json:"name"`
	Arch    string `json:"arch"`
	Musl    bool   `json:"musl,omitempty"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	AssetID int64  `json:"asset_id"`
}

func componentRepo(name string) string {
	switch name {
	case "xray":
		return "XTLS/Xray-core"
	case "sing-box":
		return "SagerNet/sing-box"
	}
	return ""
}

func (im ComponentImage) filename() string {
	if (im.Arch != "amd64" && im.Arch != "arm64") || !versionRE.MatchString(im.Version) || !semver.IsValid("v"+im.Version) {
		return ""
	}
	switch im.Name {
	case "xray":
		if im.Musl {
			return ""
		}
		if im.Arch == "amd64" {
			return "Xray-linux-64.zip"
		}
		return "Xray-linux-arm64-v8a.zip"
	case "sing-box":
		if im.Musl {
			return "sing-box-" + im.Version + "-linux-" + im.Arch + "-musl.tar.gz"
		}
		return "sing-box-" + im.Version + "-linux-" + im.Arch + ".tar.gz"
	}
	return ""
}

func (im ComponentImage) valid() bool {
	return im.filename() != "" && digestRE.MatchString(im.SHA256) && im.Size > 0 && im.Size <= maxBinary && im.AssetID > 0
}

func (im ComponentImage) UpgradeFrom(version string) bool {
	return im.valid() && (version == "" || versionRE.MatchString(version) && semver.IsValid("v"+version) && newer(im.Version, version))
}

var errComponentRelease = errors.New("官方稳定版缺少匹配的架构、版本或 SHA-256 摘要，已停止操作")

// Never write beyond the declared size. Read through EOF for the ZIP checksum
// and reject any trailing data, including on responses without Content-Length.
func copyComponentExact(dst io.Writer, r io.Reader, size, limit int64) error {
	if size < 1 || size > limit {
		return errComponentRelease
	}
	n, err := io.Copy(dst, io.LimitReader(r, size))
	if err != nil || n != size {
		return errComponentRelease
	}
	var extra [1]byte
	if _, err := io.ReadFull(r, extra[:]); err != io.EOF {
		return errComponentRelease
	}
	return nil
}

// Public upstream requests must never receive a private MMPanel release token.
func (s Source) componentData(ctx context.Context, name string, id, limit int64, dst io.Writer) error {
	repo := componentRepo(name)
	if repo == "" || limit < 1 || limit > maxBinary {
		return errComponentRelease
	}
	asset, accept := "latest", "application/vnd.github+json"
	if id > 0 {
		asset, accept = "assets/"+strconv.FormatInt(id, 10), "application/octet-stream"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+"/releases/"+asset, nil)
	if err != nil {
		return errComponentRelease
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "MMPanel-Components")
	client := http.Client{Transport: s.Transport, Timeout: 75 * time.Second, CheckRedirect: redirect}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("无法连接组件官方发布源")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errors.New("GitHub 暂未提供可用组件，请稍后再次检查")
	}
	if id > 0 {
		return copyComponentExact(dst, resp.Body, limit, maxBinary)
	}
	// Release metadata has a size cap but no declared asset size.
	n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
	if err != nil || n > limit {
		return errComponentRelease
	}
	return nil
}

func (s Source) LatestComponent(ctx context.Context, name, arch string, musl bool) (ComponentImage, error) {
	if componentRepo(name) == "" || (arch != "amd64" && arch != "arm64") {
		return ComponentImage{}, errComponentRelease
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	var raw bytes.Buffer
	if err := s.componentData(ctx, name, 0, 2<<20, &raw); err != nil {
		return ComponentImage{}, err
	}
	var doc struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
		Assets            []struct {
			Name, Digest, State string
			ID, Size            int64
		}
	}
	if json.Unmarshal(raw.Bytes(), &doc) != nil || doc.Draft || doc.Prerelease || !strings.HasPrefix(doc.Tag, "v") {
		return ComponentImage{}, errComponentRelease
	}
	im := ComponentImage{Name: name, Arch: arch, Musl: musl, Version: doc.Tag[1:]}
	if im.filename() == "" {
		return ComponentImage{}, errComponentRelease
	}
	for _, asset := range doc.Assets {
		if asset.Name != im.filename() {
			continue
		}
		digest, ok := strings.CutPrefix(asset.Digest, "sha256:")
		if im.AssetID != 0 || !ok || asset.State != "uploaded" {
			return ComponentImage{}, errComponentRelease
		}
		im.AssetID, im.Size, im.SHA256 = asset.ID, asset.Size, digest
		if !im.valid() {
			return ComponentImage{}, errComponentRelease
		}
	}
	if !im.valid() {
		return ComponentImage{}, errComponentRelease
	}
	return im, nil
}

// WriteComponent verifies the official archive in a trusted staging directory
// before extracting to dst. The caller must discard dst on any error.
func (s Source) WriteComponent(ctx context.Context, im ComponentImage, dir string, dst io.Writer) error {
	if !im.valid() || dir == "" || dst == nil {
		return errComponentRelease
	}
	// Re-resolve the release on the Agent before using a controller's asset ID.
	current, err := s.LatestComponent(ctx, im.Name, im.Arch, im.Musl)
	if err != nil || current != im {
		return errComponentRelease
	}
	archive, err := os.CreateTemp(dir, ".component-*")
	if err != nil {
		return errComponentRelease
	}
	defer os.Remove(archive.Name())
	defer archive.Close()

	hash := sha256.New()
	err = s.componentData(ctx, im.Name, im.AssetID, im.Size, io.MultiWriter(archive, hash))
	if err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != im.SHA256 {
		return errComponentRelease
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return im.unpack(archive, dst)
}

// Stream exactly one regular file. Never materialize archive paths,
// symlinks, scripts, or an extra file from either distribution.
func (im ComponentImage) unpack(archive io.ReaderAt, dst io.Writer) error {
	const maxExe = 192 << 20
	if im.Name == "xray" {
		z, err := zip.NewReader(archive, im.Size)
		if err != nil || len(z.File) > 256 {
			return errComponentRelease
		}
		var found *zip.File
		for _, file := range z.File {
			if file.Name != "xray" {
				continue
			}
			if !file.Mode().IsRegular() || found != nil {
				return errComponentRelease
			}
			found = file
		}
		if found == nil {
			return errComponentRelease
		}
		r, err := found.Open()
		if err != nil {
			return errComponentRelease
		}
		defer r.Close()
		return copyComponentExact(dst, r, int64(found.UncompressedSize64), maxExe)
	}
	gz, err := gzip.NewReader(io.NewSectionReader(archive, 0, im.Size))
	if err != nil {
		return errComponentRelease
	}
	defer gz.Close()
	stream := &io.LimitedReader{R: gz, N: (256 << 20) + 1}
	tr := tar.NewReader(stream)
	found := false
	for i := 0; i < 256; i++ {
		h, err := tr.Next()
		if err == io.EOF && found {
			// Tar can end before gzip has checked its trailer.
			if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
				return errComponentRelease
			}
			return nil
		}
		if err != nil {
			return errComponentRelease
		}
		if h.Name != strings.TrimSuffix(im.filename(), ".tar.gz")+"/sing-box" {
			continue
		}
		if h.Typeflag != tar.TypeReg || found {
			return errComponentRelease
		}
		if err := copyComponentExact(dst, tr, h.Size, maxExe); err != nil {
			return err
		}
		found = true
	}
	return errComponentRelease
}
