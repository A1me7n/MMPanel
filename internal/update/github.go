// Package update downloads only full releases published by this project.
// The host, repository and binary name are deliberately not API inputs.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const releases = "https://api.github.com/repos/A1me7n/MMPanel/releases/"
const maxBinary = 96 << 20

var versionRE = regexp.MustCompile(`^[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$`)
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func newer(v, base string) bool {
	return versionRE.MatchString(v) && semver.IsValid("v"+v) && semver.Compare("v"+v, "v"+base) > 0
}

type Release struct {
	Version string `json:"version"`
	Notes   string `json:"notes"`
	Size    int64  `json:"size"`
	Digest  string `json:"sha256"`
	ID      int64  `json:"id"`
}

type Source struct {
	Transport http.RoundTripper
	Token     string
}

func redirect(r *http.Request, via []*http.Request) error {
	// Never pass even a read-only token to an asset host or signed CDN URL.
	r.Header.Del("Authorization")
	r.Header.Del("Referer")
	if len(via) > 3 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Port() != "" {
		return http.ErrUseLastResponse
	}
	switch r.URL.Hostname() {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	}
	return http.ErrUseLastResponse
}

func (s Source) get(ctx context.Context, path, accept string) (io.ReadCloser, error) {
	cl := http.Client{Transport: s.Transport, Timeout: 80 * time.Second, CheckRedirect: redirect}
	r, err := http.NewRequestWithContext(ctx, "GET", releases+path, nil)
	if err != nil {
		return nil, errors.New("无法创建更新请求")
	}
	r.Header.Set("Accept", accept)
	r.Header.Set("User-Agent", "MMPanel-Update")
	if s.Token != "" {
		r.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := cl.Do(r)
	if err != nil {
		return nil, errors.New("无法访问 GitHub，请检查主控网络或稍后重试")
	}
	if resp.StatusCode == 200 {
		return resp.Body, nil
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case 401:
		return nil, errors.New("GitHub 身份验证失败，请移除或更新已配置的 GitHub 令牌")
	case 403, 429:
		return nil, errors.New("GitHub 暂时拒绝请求，请检查请求额度或稍后重试")
	case 404:
		return nil, errors.New("未找到正式发布版或对应的安装包，请检查 GitHub 发布记录")
	}
	return nil, errors.New("GitHub 暂时无法提供更新，请稍后重试")
}

func (s Source) Latest(ctx context.Context) (Release, error) {
	return s.LatestForArch(ctx, runtime.GOARCH)
}

// A controller may manage machines with a different CPU architecture.
func (s Source) LatestForArch(ctx context.Context, arch string) (Release, error) {
	return s.releaseForArch(ctx, arch, "")
}

func (s Source) releaseForArch(ctx context.Context, arch, version string) (Release, error) {
	if arch != "amd64" && arch != "arm64" {
		return Release{}, errors.New("仅支持 Linux AMD64 和 ARM64 安装包")
	}
	path := "latest"
	if version != "" {
		if !versionRE.MatchString(version) || !semver.IsValid("v"+version) {
			return Release{}, errors.New("主控版本号无效")
		}
		path = "tags/v" + version
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rc, err := s.get(ctx, path, "application/vnd.github+json")
	if err != nil {
		return Release{}, err
	}
	defer rc.Close()
	var doc struct {
		Tag               string `json:"tag_name"`
		Body              string
		Draft, Prerelease bool
		Assets            []struct {
			Name, Digest, State string
			ID, Size            int64
		}
	}
	b, err := io.ReadAll(io.LimitReader(rc, 1<<20+1))
	verErr := errors.New("正式版信息无效，请检查版本号和发布附件")
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &doc) != nil || doc.Draft || doc.Prerelease || !strings.HasPrefix(doc.Tag, "v") || !semver.IsValid(doc.Tag) || !versionRE.MatchString(doc.Tag[1:]) {
		return Release{}, verErr
	}
	result := Release{Version: doc.Tag[1:], Notes: doc.Body}
	if version != "" && version != result.Version {
		return Release{}, errors.New("正式版与主控版本不一致，已停止升级")
	}
	if len(result.Notes) > 3000 {
		result.Notes = result.Notes[:3000] + "…"
	}
	for _, a := range doc.Assets {
		if a.Name != "mmpanel-linux-"+arch {
			continue
		}
		hash, ok := strings.CutPrefix(a.Digest, "sha256:")
		if !ok || a.State != "uploaded" || a.ID <= 0 || a.Size < 1 || a.Size > maxBinary || !digestRE.MatchString(hash) || result.ID != 0 {
			return Release{}, errors.New("安装包缺少有效的 GitHub SHA256 或大小异常，已阻止更新")
		}
		result.ID = a.ID
		result.Size = a.Size
		result.Digest = hash
	}
	if result.ID == 0 {
		return Release{}, errors.New("此正式版缺少对应 CPU 架构的 Linux 安装包")
	}
	return result, nil
}

func (s Source) download(ctx context.Context, v Release, dest io.Writer) error {
	rc, err := s.get(ctx, "assets/"+strconv.FormatInt(v.ID, 10), "application/octet-stream")
	if err != nil {
		return err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dest, h), io.LimitReader(rc, v.Size+1))
	if err != nil || n != v.Size || fmt.Sprintf("%x", h.Sum(nil)) != v.Digest {
		return errors.New("文件大小或 SHA256 校验失败，已保留当前版本")
	}
	return nil
}
func (r Release) NewerThan(base string) bool { return newer(r.Version, base) }
