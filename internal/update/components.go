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
		if im.Arch == "amd64" {
			return "Xray-linux-64.zip"
		}
		return "Xray-linux-arm64-v8a.zip"
	case "sing-box":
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

// Public upstream requests must never receive a private MMPanel release token.
func (s Source) componentData(ctx context.Context, name string, id, limit int64) ([]byte, error) {
	repo := componentRepo(name)
	if repo == "" || limit < 1 || limit > maxBinary {
		return nil, errComponentRelease
	}
	asset, accept := "latest", "application/vnd.github+json"
	if id > 0 {
		asset, accept = "assets/"+strconv.FormatInt(id, 10), "application/octet-stream"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+"/releases/"+asset, nil)
	if err != nil {
		return nil, errComponentRelease
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "MMPanel-Components")
	client := http.Client{Transport: s.Transport, Timeout: 75 * time.Second, CheckRedirect: redirect}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("无法连接组件官方发布源")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("GitHub 暂未提供可用组件，请稍后再次检查")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errComponentRelease
	}
	return raw, nil
}

func (s Source) LatestComponent(ctx context.Context, name, arch string) (ComponentImage, error) {
	if componentRepo(name) == "" || (arch != "amd64" && arch != "arm64") {
		return ComponentImage{}, errComponentRelease
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := s.componentData(ctx, name, 0, 2<<20)
	if err != nil {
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
	if json.Unmarshal(raw, &doc) != nil || doc.Draft || doc.Prerelease || !strings.HasPrefix(doc.Tag, "v") {
		return ComponentImage{}, errComponentRelease
	}
	im := ComponentImage{Name: name, Arch: arch, Version: doc.Tag[1:]}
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

// Run on the Agent. Re-resolve the release before using its asset ID, even
// when an authenticated controller supplies a well-formed target and digest.
func (s Source) ComponentBinary(ctx context.Context, im ComponentImage) ([]byte, error) {
	if !im.valid() {
		return nil, errComponentRelease
	}
	current, err := s.LatestComponent(ctx, im.Name, im.Arch)
	if err != nil || current != im {
		return nil, errComponentRelease
	}
	raw, err := s.componentData(ctx, im.Name, im.AssetID, im.Size)
	if err != nil || int64(len(raw)) != im.Size || fmt.Sprintf("%x", sha256.Sum256(raw)) != im.SHA256 {
		return nil, errComponentRelease
	}
	return im.unpack(raw)
}

// Read exactly one regular file into memory. Never materialize archive paths,
// symlinks, scripts, or an extra file from either distribution.
func (im ComponentImage) unpack(raw []byte) ([]byte, error) {
	const maxExe = 192 << 20
	read := func(r io.Reader, n int64) ([]byte, error) {
		if n < 1 || n > maxExe {
			return nil, errComponentRelease
		}
		b, err := io.ReadAll(io.LimitReader(r, n+1))
		if err != nil || int64(len(b)) != n {
			return nil, errComponentRelease
		}
		return b, nil
	}
	if im.Name == "xray" {
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(z.File) > 256 {
			return nil, errComponentRelease
		}
		var found *zip.File
		for _, file := range z.File {
			if file.Name != "xray" {
				continue
			}
			if !file.Mode().IsRegular() || found != nil {
				return nil, errComponentRelease
			}
			found = file
		}
		if found == nil {
			return nil, errComponentRelease
		}
		r, err := found.Open()
		if err != nil {
			return nil, errComponentRelease
		}
		defer r.Close()
		return read(r, int64(found.UncompressedSize64))
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errComponentRelease
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 256<<20))
	var exe []byte
	for i := 0; i < 256; i++ {
		h, err := tr.Next()
		if err == io.EOF && len(exe) > 0 {
			return exe, nil
		}
		if err != nil {
			return nil, errComponentRelease
		}
		if h.Name != strings.TrimSuffix(im.filename(), ".tar.gz")+"/sing-box" {
			continue
		}
		if h.Typeflag != tar.TypeReg || exe != nil {
			return nil, errComponentRelease
		}
		exe, err = read(io.LimitReader(tr, h.Size), h.Size)
		if err != nil {
			return nil, err
		}
	}
	return nil, errComponentRelease
}
