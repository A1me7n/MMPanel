package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
)

func otherBootstrapArch() string {
	if runtime.GOARCH == "amd64" {
		return "arm64"
	}
	return "amd64"
}

func TestBootstrapVersionGate(t *testing.T) {
	for _, v := range []string{"0.9.9", "0.18.1", "0.20.99"} {
		if !IsLegacyAgent(v) {
			t.Fatal("legacy Agent not recognized", v)
		}
	}
	source := Source{Transport: mock(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid upgrade reached network")
		return nil, nil
	})}
	arch := otherBootstrapArch()
	for _, v := range []string{"0.21.0", "1.0.0", "0.18", "0.18.1-alpha", "v0.18.1", "00.1.9", "bad", ""} {
		if IsLegacyAgent(v) {
			t.Fatal("invalid legacy version accepted", v)
		}
		if _, err := source.BootstrapImage(t.Context(), arch, "0.22.0", v); err == nil {
			t.Fatal("SSH for non-legacy Agent", v)
		}
	}
	for _, v := range []string{"0.18.0", "0.20.0", "0.21.0-rc", "0.21.0/../../", ""} {
		if _, err := source.BootstrapImage(t.Context(), arch, v, "0.18.1"); err == nil {
			t.Fatal("unsafe controller version accepted", v)
		}
	}
	if _, err := source.BootstrapImage(t.Context(), "386", "0.21.0", "0.18.1"); err == nil {
		t.Fatal("unsupported arch accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.BootstrapImage(ctx, arch, "0.21.0", "0.18.1"); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func bootstrapSource(t *testing.T, arch, version, hash string, data []byte) Source {
	t.Helper()
	return Source{Transport: mock(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "" || r.Method != "GET" {
			t.Fatal("unexpected credentials or method")
		}
		switch r.URL.String() {
		case releases + "tags/v0.21.0":
			body := fmt.Sprintf(`{"tag_name":"v%s","assets":[{"name":"mmpanel-linux-%s","id":37,"size":%d,"digest":"sha256:%s","state":"uploaded"}]}`, version, arch, len(data), hash)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		case releases + "assets/37":
			if version != "0.21.0" {
				t.Fatal("downloaded a different version")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
		}
		t.Fatal("unexpected destination")
		return nil, nil
	})}
}

func TestBootstrapRejectsUnverifiedDownloads(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"TEMP", "TMP", "TMPDIR"} {
		t.Setenv(key, dir)
	}
	arch := otherBootstrapArch()
	data := []byte("not a Go executable")
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, tc := range []struct{ version, digest, reason string }{
		{"0.22.0", sum, "不一致"},
		{"0.21.0", strings.Repeat("f", 64), "SHA256"},
		{"0.21.0", sum, "无法验证"},
	} {
		s := bootstrapSource(t, arch, tc.version, tc.digest, data)
		s.Token = "not-forwarded"
		if _, err := s.BootstrapImage(t.Context(), arch, "0.21.0", "0.18.1"); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("unexpected verification result: %v", err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatal("temporary file retained", err)
		}
	}
}

func TestBootstrapLinuxImage(t *testing.T) {
	path := os.Getenv("MMPANEL_TEST_LINUX_BINARY")
	if path == "" {
		t.Skip("set MMPANEL_TEST_LINUX_BINARY to a local Linux build")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	arch := runtime.GOARCH
	for _, local := range []bool{true, false} {
		var image *BootstrapFile
		if local {
			f, errOpen := os.Open(path)
			if errOpen != nil {
				t.Fatal(errOpen)
			}
			image, err = localBootstrap(f, "0.21.0", arch)
		} else {
			s := bootstrapSource(t, arch, "0.21.0", sum, data)
			image, err = s.releaseBootstrap(t.Context(), "0.21.0", arch)
		}
		if err != nil {
			t.Fatal(err)
		}
		path := image.File.Name()
		h := sha256.New()
		n, err := io.Copy(h, image.File)
		if closeErr := image.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || local != image.Local || image.Version != "0.21.0" || image.Size != int64(len(data)) || image.Size != n || image.Digest != sum || fmt.Sprintf("%x", h.Sum(nil)) != sum {
			t.Fatal("wrong metadata or transfer bytes", err)
		}
		if _, err := os.Stat(path); (local && err != nil) || (!local && !os.IsNotExist(err)) {
			t.Fatal("unexpected cleanup result", err)
		}
	}
	other := otherBootstrapArch()
	s := bootstrapSource(t, other, "0.21.0", sum, data)
	if _, err := s.BootstrapImage(t.Context(), other, "0.21.0", "0.18.1"); err == nil {
		t.Fatal("wrong architecture accepted")
	}
}

func TestBootstrapCrossArchitecture(t *testing.T) {
	path := os.Getenv("MMPANEL_TEST_CROSS_ARCH_BINARY")
	if path == "" {
		t.Skip("set MMPANEL_TEST_CROSS_ARCH_BINARY to a Linux build for the other architecture")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	arch := otherBootstrapArch()
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	s := bootstrapSource(t, arch, "0.21.0", sum, data)
	s.Token = "not-forwarded"
	b, err := s.BootstrapImage(t.Context(), arch, "0.21.0", "0.18.1")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Local || b.Version != "0.21.0" || b.Size != int64(len(data)) || b.Digest != sum {
		t.Fatal("wrong cross-architecture release")
	}
}
