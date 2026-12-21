package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

type componentTransport func(*http.Request) (*http.Response, error)

func (f componentTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type componentWriter func([]byte) (int, error)

func (w componentWriter) Write(p []byte) (int, error) { return w(p) }

func TestComponentDataLength(t *testing.T) {
	for _, invalid := range []int64{-1, 0, 4} {
		var dst bytes.Buffer
		if err := copyComponentExact(&dst, strings.NewReader("1234"), invalid, 3); err == nil || dst.Len() != 0 {
			t.Fatalf("read invalid declared size %d", invalid)
		}
	}
	for _, tc := range []struct {
		name string
		id   int64
		body io.Reader
		want string
	}{
		{"metadata", 0, strings.NewReader("{}"), "{}"},
		{"oversize metadata", 0, strings.NewReader("1234"), ""},
		{"fragmented asset", 91, iotest.OneByteReader(strings.NewReader("123")), "123"},
		{"asset with final EOF", 91, iotest.DataErrReader(strings.NewReader("123")), "123"},
		{"short asset", 91, strings.NewReader("12"), ""},
		{"long asset", 91, strings.NewReader("1234"), ""},
		{"error with final bytes", 91, iotest.DataErrReader(io.MultiReader(strings.NewReader("123"), iotest.ErrReader(io.ErrUnexpectedEOF))), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := Source{Transport: componentTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(tc.body)}, nil
			})}
			var got bytes.Buffer
			err := src.componentData(t.Context(), "xray", tc.id, 3, &got)
			if tc.want == "" {
				if err != errComponentRelease || tc.id > 0 && got.Len() > 3 {
					t.Fatalf("invalid response returned %q, %v", got.Bytes(), err)
				}
			} else if err != nil || got.String() != tc.want {
				t.Fatalf("got %q, %v, want %q", got.Bytes(), err, tc.want)
			}
		})
	}
}

func TestComponentReleaseAndFixedArchives(t *testing.T) {
	for _, variant := range []string{"xray", "sing-box", "sing-box-musl"} {
		name := strings.TrimSuffix(variant, "-musl")
		suffix := strings.TrimPrefix(variant, name)
		for _, arch := range []string{"amd64", "arm64"} {
			dir := t.TempDir()
			im := ComponentImage{Name: name, Arch: arch, Musl: suffix != "", Version: "1.2.3", AssetID: 91}
			var buf bytes.Buffer
			content := bytes.Repeat([]byte("fake component"), 8192)
			if name == "xray" {
				z := zip.NewWriter(&buf)
				f, _ := z.Create("xray")
				f.Write(content)
				z.Close()
			} else {
				z := gzip.NewWriter(&buf)
				w := tar.NewWriter(z)
				w.WriteHeader(&tar.Header{Name: "sing-box-1.2.3-linux-" + arch + suffix + "/sing-box", Typeflag: tar.TypeReg, Mode: 0755, Size: int64(len(content))})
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
					if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
						t.Fatalf("archive not staged in supplied directory: %v", err)
					}
					data = asset
				default:
					t.Fatal("unexpected release path")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
			})}
			write := func(dst io.Writer) error {
				t.Helper()
				err := src.WriteComponent(t.Context(), im, dir, dst)
				if files, e := os.ReadDir(dir); e != nil || len(files) != 0 {
					t.Fatalf("temporary archive retained: %v, %v", files, e)
				}
				return err
			}
			var exe bytes.Buffer
			dst := componentWriter(func(p []byte) (int, error) {
				if len(p) == len(content) {
					t.Fatal("executable written in one large buffer")
				}
				return exe.Write(p)
			})
			if err := write(dst); err != nil || !bytes.Equal(content, exe.Bytes()) {
				t.Fatalf("release %s/%s: %v", name, arch, err)
			}
			if err := write(componentWriter(func([]byte) (int, error) { return 0, io.ErrClosedPipe })); err == nil {
				t.Fatal("destination write failure ignored")
			}
			exe.Reset()
			for _, bad := range []string{asset[1:], asset + "x"} {
				asset = bad
				if err := write(&exe); err == nil || exe.Len() != 0 {
					t.Fatal("wrong size archive reached destination")
				}
			}
			// A valid archive with a different digest must never reach dst.
			asset = buf.String()
			badDigest := strings.Repeat("a", 64)
			meta = strings.Replace(meta, im.SHA256, badDigest, 1)
			im.SHA256 = badDigest
			if err := write(&exe); err == nil || exe.Len() != 0 {
				t.Fatal("wrong digest archive reached destination")
			}
			raw := buf.Bytes()
			if name == "xray" {
				// Corrupt the CRC-32 in the ZIP central directory.
				header := bytes.LastIndex(raw, []byte("PK\x01\x02"))
				if header < 0 {
					t.Fatal("missing ZIP central directory")
				}
				raw[header+16] ^= 1
			} else {
				// The gzip trailer starts with the CRC-32.
				raw[len(raw)-8] ^= 1
			}
			asset = buf.String()
			im.SHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
			meta = strings.Replace(meta, badDigest, im.SHA256, 1)
			if err := write(io.Discard); err == nil {
				t.Fatalf("%s archive with a bad checksum accepted", name)
			}
			meta = strings.Replace(meta, "sha256:", "bad:", 1)
			if _, err := src.LatestComponent(t.Context(), name, arch, im.Musl); err == nil {
				t.Fatal("missing digest accepted")
			}
		}
	}
}

func TestComponentRejectDuplicateTar(t *testing.T) {
	im := ComponentImage{Name: "sing-box", Arch: "amd64", Version: "1.2.3"}
	var buf, dst bytes.Buffer
	gz := gzip.NewWriter(&buf)
	w := tar.NewWriter(gz)
	for _, data := range []string{"first", "second"} {
		h := tar.Header{Name: "sing-box-1.2.3-linux-amd64/sing-box", Typeflag: tar.TypeReg, Size: int64(len(data))}
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	im.Size = int64(buf.Len())
	if err := im.unpack(bytes.NewReader(buf.Bytes()), &dst); err == nil || dst.String() != "first" {
		t.Fatalf("duplicate executable: got %q, %v", dst.Bytes(), err)
	}
}

func TestComponentRejectUnsafeSelection(t *testing.T) {
	src := Source{Transport: componentTransport(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })}
	for _, bad := range []ComponentImage{{Name: "../xray", Arch: "amd64"}, {Name: "xray", Arch: "../arm64"}, {Name: "shell", Arch: "amd64"}} {
		if _, err := src.LatestComponent(t.Context(), bad.Name, bad.Arch, false); err == nil {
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
		im.Size = int64(buf.Len())
		if err := im.unpack(bytes.NewReader(buf.Bytes()), io.Discard); err == nil {
			t.Fatal("unexpected payload accepted")
		}
	}
}
