package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mmpanel/internal/store"
)

func TestPasswordResetCommand(t *testing.T) {
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "mmpanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB().Close()
	old, err := s.EnsureAdmin("ops")
	if err != nil {
		t.Fatal(err)
	}
	const next = "test-only-new-credential"
	for _, tc := range []struct {
		label string
		args  []string
		lines []string
		ok    bool
	}{
		{"plaintext-flag", []string{"--password", next}, nil, false},
		{"plaintext-arg", []string{next}, nil, false},
		{"wrong-admin", []string{"--admin", "wrong"}, nil, false},
		{"failed-read", nil, nil, false},
		{"cancel", nil, []string{""}, false},
		{"cancel-confirmation", nil, []string{next}, false},
		{"mismatch", nil, []string{next, "different"}, false},
		{"short", nil, []string{"12345", "12345"}, false},
		{"white-space", nil, []string{"      ", "      "}, false},
		{"long", nil, []string{strings.Repeat("界", 25), strings.Repeat("界", 25)}, false},
		{"valid", []string{"--admin", "ops"}, []string{next, next}, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var out bytes.Buffer
			i := 0
			err := runPasswordReset(append([]string{"--data", dir}, tc.args...), &out, func() ([]byte, error) {
				if i >= len(tc.lines) {
					return nil, errors.New("terminal closed")
				}
				i++
				return []byte(tc.lines[i-1]), nil
			})
			if (err == nil) != tc.ok {
				t.Fatalf("success=%v want=%v", err == nil, tc.ok)
			}
			text := out.String()
			if err != nil {
				text += err.Error()
			}
			if strings.Contains(text, old) || strings.Contains(text, next) {
				t.Fatal("credentials echoed")
			}
			expected := old
			if tc.ok {
				expected = next
				if !strings.Contains(text, "重置成功") || !strings.Contains(text, "ops") {
					t.Fatal("missing success or username")
				}
			}
			if _, ok := s.CheckLogin("ops", expected); !ok {
				t.Fatal("unexpected password")
			}
		})
	}
}

func TestPasswordResetNeverCreatesOrMigrates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mmpanel.db")
	var out bytes.Buffer
	unexpected := func() ([]byte, error) { t.Fatal("unexpected prompt"); return nil, nil }
	if err := runPasswordReset([]string{"--help"}, &out, unexpected); err != nil || !strings.Contains(out.String(), "--data") {
		t.Fatal("help")
	}
	if err := runPasswordReset([]string{"--data", dir}, &out, unexpected); err == nil {
		t.Fatal("missing DB")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("database created")
	}
	data := []byte("unrelated file")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runPasswordReset([]string{"--data", dir}, &out, unexpected); err == nil {
		t.Fatal("accepted unrelated file")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(data, after) {
		t.Fatal("modified unrelated file")
	}
}
