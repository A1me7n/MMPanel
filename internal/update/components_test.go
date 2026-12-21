package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type componentTransport func(*http.Request) (*http.Response, error)

func (f componentTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestComponentReleaseAndFixedArchives(t *testing.T) {
	for _, name := range []string{"xray", "sing-box"} {
		for _, arch := range []string{"amd64", "arm64"} {
			im := ComponentImage{Name: name, Arch: arch, Version: "1.2.3", AssetID: 91}
			var buf bytes.Buffer
			content := []byte("fake component")
			if name == "xray" {
				z := zip.NewWriter(&buf)
				f, _ := z.Create("xray")
				f.Write(content)
				z.Close()
			} else {
				z := gzip.NewWriter(&buf)
				w := tar.NewWriter(z)
				w.WriteHeader(&tar.Header{Name: "sing-box-1.2.3-linux-" + arch + "/sing-box", Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(content))})
				w.Write(content)
				w.Close()
				z.Close()
			}
			im.Size = int64(buf.Len())
			im.SHA256 = fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
			asset := buf.String()
			meta := fmt.Sprintf(`{"tag_name":"v1.2.3","assets":[{"name":"%s","state":"uploaded","digest":"sha256:%s","size":%d,"id":91}]}`, im.filename(), im.SHA256, im.Size)
			src := Source{Token: "private", Transport: componentTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.Header.Get("Authorization") != "" {
					t.Fatal("untrusted release request")
				}
				var data string
				switch req.URL.Path {
				case "/repos/" + componentRepo(name) + "/releases/latest":
					data = meta
				case "/repos/" + componentRepo(name) + "/releases/assets/91":
					data = asset
				default:
					t.Fatal("unexpected release path")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
			})}
			exe, err := src.ComponentBinary(context.Background(), im)
			if err != nil || !bytes.Equal(content, exe) {
				t.Fatalf("release %s/%s: %v", name, arch, err)
			}
			asset = "x" + asset[1:]
			if _, err = src.ComponentBinary(context.Background(), im); err == nil {
				t.Fatal("bad digest accepted")
			}
			meta = strings.Replace(meta, "sha256:", "bad:", 1)
			if _, err = src.LatestComponent(context.Background(), name, arch); err == nil {
				t.Fatal("missing digest accepted")
			}
		}
	}
}

func TestComponentRejectUnsafeSelection(t *testing.T) {
	src := Source{Transport: componentTransport(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })}
	for _, bad := range []ComponentImage{{Name: "../xray", Arch: "amd64"}, {Name: "xray", Arch: "../arm64"}, {Name: "shell", Arch: "amd64"}} {
		if _, err := src.LatestComponent(context.Background(), bad.Name, bad.Arch); err == nil {
			t.Fatal("unsupported component accepted")
		}
	}
	im := ComponentImage{Name: "xray", Arch: "amd64", Version: "1.0.0", Size: 999, AssetID: 5, SHA256: strings.Repeat("a", 64)}
	if im.UpgradeFrom("2.0.0") || im.UpgradeFrom("1.0.0") || !im.UpgradeFrom("0.9.9") {
		t.Fatal("incorrect version guard")
	}
	for _, entry := range []string{"../xray", "other", "xray"} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		f, _ := z.Create(entry)
		f.Write([]byte("fake"))
		if entry == "xray" {
			z.Create(entry)
		}
		z.Close()
		if _, err := im.unpack(buf.Bytes()); err == nil {
			t.Fatal("unexpected payload accepted")
		}
	}
}
