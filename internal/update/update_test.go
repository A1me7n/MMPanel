package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type mock func(*http.Request) (*http.Response, error)

func (f mock) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixture(t *testing.T, b []byte, version, token string) (Source, Image) {
	t.Helper()
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	var wantAuth []string
	if token != "" {
		wantAuth = []string{"Bearer " + token}
	}
	s := Source{Token: token, Transport: mock(func(r *http.Request) (*http.Response, error) {
		if !slices.Equal(r.Header.Values("Authorization"), wantAuth) || r.Method != "GET" {
			t.Fatal("bad request")
		}
		switch r.URL.String() {
		case releases + "latest":
			meta := fmt.Sprintf(`{"tag_name":"v%s","assets":[{"state":"uploaded","name":"mmpanel-linux-%s","id":23,"size":%d,"digest":"sha256:%s"}]}`, version, runtime.GOARCH, len(b), digest)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(meta))}, nil
		case releases + "assets/23":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}, nil
		}
		t.Fatal("unexpected destination")
		return nil, nil
	})}
	return s, Image{version, digest}
}

func TestPublicReleaseWithoutToken(t *testing.T) {
	b := []byte("public release")
	s, im := fixture(t, b, "1.1.0", "")
	v, err := s.Latest(t.Context())
	if err != nil || v.Version != im.Version || v.Digest != im.Digest {
		t.Fatal(err, v)
	}
	var got bytes.Buffer
	if err := s.download(t.Context(), v, &got); err != nil || !bytes.Equal(got.Bytes(), b) {
		t.Fatal("anonymous download failed", err)
	}
}

func TestReleaseValidation(t *testing.T) {
	for _, v := range []string{"0.15.0", "0.4.999", "0.17.0-beta.1", "0.16.0+local", "1.0", "01.0.0", "../../tmp"} {
		if newer(v, "0.15.0") {
			t.Fatalf("invalid version %q", v)
		}
	}
	if !newer("0.10.1", "0.9.4") {
		t.Fatal("lexical comparison")
	}
	for _, target := range []string{"http://release-assets.githubusercontent.com/file", "https://evil.example.org/", "https://objects.githubusercontent.com:8443/x", "https://api.github.com@evil.com/foo", "https://release-assets.githubusercontent.com/foo"} {
		u, _ := url.Parse(target)
		req := &http.Request{URL: u, Header: make(http.Header)}
		req.Header.Set("Authorization", "Bearer fake")
		req.Header.Set("Referer", "private")
		if (redirect(req, nil) == nil) != (target == "https://release-assets.githubusercontent.com/foo") || req.Header.Get("Authorization") != "" || req.Header.Get("Referer") != "" {
			t.Fatal(target)
		}
	}
	s, im := fixture(t, []byte("no-executable"), "1.1.0", "ephemeral")
	v, err := s.Latest(t.Context())
	if err != nil || v.Digest != im.Digest || !v.NewerThan("1.0.1") {
		t.Fatal(err, v)
	}
	v.Size--
	if s.download(t.Context(), v, io.Discard) == nil {
		t.Fatal("accepted wrong size")
	}
	v.Size++
	v.Digest = strings.Repeat("0", 64)
	if s.download(t.Context(), v, io.Discard) == nil {
		t.Fatal("accepted wrong digest")
	}
	dir := filepath.Join(t.TempDir(), "apps")
	fail := func(context.Context, string) error { t.Fatal("unexpected snapshot"); return nil }
	if err := s.stage(t.Context(), dir, "1.0.0", im, fail); err == nil {
		t.Fatal("accepted invalid executable")
	}
	if err := s.stage(t.Context(), dir, "1.0.0", Image{im.Version, v.Digest}, fail); err == nil || !strings.Contains(err.Error(), "变化") {
		t.Fatal("unreviewed release", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
		t.Fatal("unexpected state")
	}
}

func TestUpdateTrial(t *testing.T) {
	path := os.Getenv("MMPANEL_TEST_LINUX_BINARY")
	if path == "" {
		t.Skip("set MMPANEL_TEST_LINUX_BINARY to a local Linux build")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, im := fixture(t, b, "1.0.1", "ephemeral")
	for _, test := range []string{"ready", "crash", "tamper", "backup failed"} {
		t.Run(test, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, ".updates")
			snap := func(ctx context.Context, p string) error {
				if test == "backup failed" {
					return io.ErrShortWrite
				}
				return os.WriteFile(p, []byte("database"), 0600)
			}
			err := s.stage(t.Context(), dir, "1.0.0", im, snap)
			if test == "backup failed" {
				if err == nil {
					t.Fatal("no backup")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = s.stage(t.Context(), dir, "1.0.0", im, snap); err == nil {
				t.Fatal("duplicate stage")
			}
			if test == "tamper" {
				if err := os.WriteFile(im.path(dir), []byte("changed"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			picked, err := selectImage(dir, "1.0.0")
			if err != nil {
				t.Fatal(err)
			}
			if test != "tamper" && (picked == nil || *picked != im) {
				t.Fatal("no trial")
			}
			if test == "ready" {
				if ready(dir, "0.1.0", im.Digest) == nil {
					t.Fatal("version mismatch")
				}
				if err := ready(dir, im.Version, im.Digest); err != nil {
					t.Fatal(err)
				}
			}
			picked, err = selectImage(dir, "1.0.0")
			st, readErr := Read(dir)
			if err != nil || readErr != nil || st.Pending != nil {
				t.Fatal(err, readErr, st)
			}
			if test == "ready" {
				if picked == nil || *picked != im || st.Result != "success" {
					t.Fatal(st)
				}
			} else if picked != nil || st.Result != "failed" {
				t.Fatal(st)
			}
			if data, err := os.ReadFile(filepath.Join(parent, st.Backup)); err != nil || string(data) != "database" {
				t.Fatal("backup missing")
			}
		})
	}
}
