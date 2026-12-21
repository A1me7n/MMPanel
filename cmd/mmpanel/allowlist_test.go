package main

import (
	"net/netip"
	"path/filepath"
	"testing"

	"mmpanel/internal/store"
)

func TestDisableAllowlistCLI(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"--data", dir}, {"--data", ""}, {"--data", dir, "invalid"}, {"--wrong-option"}} {
		if err := runDisableAllowlist(args); err == nil {
			t.Fatalf("accepted invalid arguments %q", args)
		}
	}
	if err := runDisableAllowlist([]string{"--help"}); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(dir, "mmpanel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB().Close()
	if _, err := s.EnsureAdmin("owner"); err != nil {
		t.Fatal(err)
	}
	token, err := s.CreateSession(1)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := s.ReadAllowlist()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.2")
	if err := s.SaveAllowlist(true, []string{ip.String()}, policy.Revision, "owner", token, ip); err != nil {
		t.Fatal(err)
	}
	if err := runDisableAllowlist([]string{"--data", dir}); err != nil {
		t.Fatal(err)
	}
	if enabled, err := s.AllowlistEnabled(); err != nil || enabled {
		t.Fatal("recovery did not take effect")
	}
}
