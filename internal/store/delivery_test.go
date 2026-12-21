package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func deliveryFixture(t *testing.T) (*Store, *Subscription) {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "delivery.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	if _, err := st.DB().Exec("PRAGMA synchronous=OFF"); err != nil {
		t.Fatal(err)
	}
	s, err := st.CreateSub("Demo", []int64{})
	if err != nil {
		t.Fatal(err)
	}
	return st, s
}

func newDeliveryDevice(t *testing.T, st *Store, subID int64, name string) SubDevice {
	t.Helper()
	d := SubDevice{SubID: subID, Name: name, UUID: "private-uuid-" + name, Password: "private-password-" + name}
	if err := st.AddSubDevice(&d, SecurityEvent{Kind: "device_added"}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDeliveryDeviceLimitRevocationAndIsolation(t *testing.T) {
	st, s := deliveryFixture(t)
	other, err := st.CreateSub("Other", nil)
	if err != nil {
		t.Fatal(err)
	}
	external := Subscription{Name: "External", InboundIDs: "[]", ImportsOnly: true}
	if err := st.InsertSub(&external); err != nil {
		t.Fatal(err)
	}
	first := newDeliveryDevice(t, st, s.ID, "phone")
	token, err := st.SubDeviceToken(s.ID, first.ID)
	if err != nil || len(token) != 48 || token == s.Token {
		t.Fatal("missing independent device token")
	}
	got, err := st.DeviceByToken(token)
	if err != nil || got == nil || got.ID != first.ID || got.SubID != s.ID || got.Password != first.Password || got.UUID != first.UUID {
		t.Fatal("token lookup mismatch")
	}
	for _, id := range []int64{s.ID, external.ID, 999999} {
		if err := st.AddSubDevice(&SubDevice{SubID: id, Name: "phone"}, SecurityEvent{}); !errors.Is(err, ErrDeviceConflict) {
			t.Fatalf("unexpected device insertion for %d", id)
		}
	}
	if _, err := st.SubDeviceToken(other.ID, first.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cross-subscription device token")
	}
	if err := st.RevokeSubDevice(other.ID, first.ID, SecurityEvent{}); !errors.Is(err, ErrDeviceConflict) {
		t.Fatal("cross-subscription revoke")
	}
	for i := 1; i < 32; i++ {
		newDeliveryDevice(t, st, s.ID, fmt.Sprintf("device-%d", i))
	}
	if err := st.AddSubDevice(&SubDevice{SubID: s.ID, Name: "overflow"}, SecurityEvent{}); !errors.Is(err, ErrDeviceConflict) {
		t.Fatal("accepted 33rd active device")
	}
	newDeliveryDevice(t, st, other.ID, "phone")
	if err := st.DeleteSub(s.ID); !errors.Is(err, ErrDeviceConflict) {
		t.Fatal("deleted subscription with active devices")
	}
	if err := st.RevokeSubDevice(s.ID, first.ID, SecurityEvent{Kind: "device_revoked"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeSubDevice(s.ID, first.ID, SecurityEvent{}); !errors.Is(err, ErrDeviceConflict) {
		t.Fatal("repeated revocation succeeded")
	}
	if got, err := st.DeviceByToken(token); err != nil || got != nil {
		t.Fatal("revoked token still works")
	}
	var wiped bool
	if err := st.DB().QueryRow("SELECT token IS NULL AND uuid='' AND password='' FROM sub_devices WHERE id=?", first.ID).Scan(&wiped); err != nil || !wiped {
		t.Fatal("revoked credentials retained")
	}
	replacement := newDeliveryDevice(t, st, s.ID, "phone")
	nextToken, err := st.SubDeviceToken(s.ID, replacement.ID)
	if err != nil || replacement.ID == first.ID || nextToken == token {
		t.Fatal("revoked ID or link reused")
	}
	devs, err := st.SubDevices(s.ID)
	if err != nil || len(devs) != 33 || devs[0].ID != replacement.ID || devs[32].Revoked == 0 {
		t.Fatal("wrong device ordering")
	}
	events, err := st.ListSecurityEvents(40)
	if err != nil || len(events) != 35 {
		t.Fatalf("unexpected audit count: %d", len(events))
	}
	for _, obj := range []any{devs, events, got} {
		b, _ := json.Marshal(obj)
		if strings.Contains(string(b), "private-") || strings.Contains(string(b), token) || strings.Contains(string(b), nextToken) {
			t.Fatal("credential in summary or audit event")
		}
	}
}

func TestDeliveryAlertWindowsAndRetention(t *testing.T) {
	st, s := deliveryFixture(t)
	dev := newDeliveryDevice(t, st, s.ID, "tablet")
	other, err := st.CreateSub("Other", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1800000000)
	networks := []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48", "203.0.113.0/24", ""}
	note := func(subID, deviceID, seconds int64, net int, want bool) {
		t.Helper()
		send, err := st.NoteDelivery(subID, Delivery{DeviceID: deviceID, At: now + seconds, Client: "Clash", Format: "clash", Version: "v1", Nodes: 2, Network: networks[net]})
		if err != nil || send != want {
			t.Fatalf("device %d at +%d: send=%v err=%v", deviceID, seconds, send, err)
		}
	}
	count := func(subID, deviceID int64, want int) {
		t.Helper()
		var n int
		err := st.DB().QueryRow("SELECT count(*) FROM sub_deliveries WHERE sub_id=? AND device_id=?", subID, deviceID).Scan(&n)
		if err != nil || n != want {
			t.Fatalf("device %d count=%d want %d err=%v", deviceID, n, want, err)
		}
	}
	if err := st.UpdateSubAccess(s.ID, true, true, "auto", SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	note(s.ID, 0, -3602, 0, false)
	note(s.ID, dev.ID, -3602, 0, false)
	count(s.ID, 0, 0)
	count(s.ID, dev.ID, 0)
	if err := st.UpdateSubAccess(s.ID, false, true, "auto", SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	note(s.ID, 999999, -3602, 0, false)
	note(other.ID, dev.ID, -3602, 0, false)
	count(s.ID, 999999, 0)
	count(other.ID, dev.ID, 0)
	note(s.ID, 0, -3601, 3, false)
	note(s.ID, 0, 0, 0, false)
	note(s.ID, 0, 1, 1, false)
	note(s.ID, 0, 2, 1, false)
	note(s.ID, 0, 3, 4, false)
	note(s.ID, dev.ID, 4, 2, false)
	note(s.ID, 0, 5, 2, true)
	note(s.ID, 0, 6, 3, false)
	note(s.ID, dev.ID, 7, 0, false)
	note(s.ID, dev.ID, 8, 1, true)
	note(s.ID, dev.ID, 9, 3, false)
	if err := st.UpdateSubAccess(other.ID, false, false, "", SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		note(other.ID, 0, int64(i), i, false)
	}
	// At high volume, the daily notification marker outlives the ordinary
	// 100-row window. Recent data remains ordered and isolated per link.
	for i := range 120 {
		note(s.ID, 0, int64(i+10), i%3, false)
	}
	count(s.ID, 0, 101)
	count(s.ID, dev.ID, 4)
	log, err := st.Deliveries(s.ID)
	if err != nil || len(log) != 100 || log[0].At != now+129 || log[99].At != now+30 || log[0].Nodes != 2 || log[0].Version != "v1" {
		t.Fatal("recent history lost or ordered incorrectly")
	}
	for i := range 3 {
		note(s.ID, 0, 86410+int64(i), i, i == 2)
	}
	count(s.ID, 0, 100)
	events, err := st.ListSecurityEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Kind != "subscription_activity" {
			continue
		}
		n++
		if e.IP != "local" || strings.Contains(e.Detail, "/24") || strings.Contains(e.Detail, s.Token) {
			t.Fatal("network or token in activity audit")
		}
	}
	if n != 3 {
		t.Fatalf("expected three independent alerts, got %d", n)
	}
	if err := st.RevokeSubDevice(s.ID, dev.ID, SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	note(s.ID, dev.ID, 86413, 1, false)
	count(s.ID, dev.ID, 4)
	if err := st.DeleteSub(s.ID); err != nil {
		t.Fatal(err)
	}
	note(s.ID, 0, 86420, 0, false)
	count(s.ID, 0, 0)
	count(s.ID, dev.ID, 0)
	count(other.ID, 0, 3)
	if devs, err := st.SubDevices(s.ID); err != nil || len(devs) != 0 {
		t.Fatal("orphaned device after deletion")
	}
}

func TestDeliveryDeviceDeploymentScope(t *testing.T) {
	st, s := deliveryFixture(t)
	srv, err := st.CreateServer("Example", "node.example.org")
	if err != nil {
		t.Fatal(err)
	}
	add := func(name, core, proto string, port int) *Inbound {
		t.Helper()
		in, err := st.CreateInbound(&Inbound{ServerID: srv.ID, Enabled: true, Protocol: proto, Core: core, Name: name, Port: port, Params: "{}"})
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	one := add("A", "xray", "vless", 443)
	two := add("B", "sing-box", "hysteria2", 444)
	bad := add("C", "xray", "shadowsocks", 445)
	d := newDeliveryDevice(t, st, s.ID, "laptop")
	check := func(allowed ...int64) {
		t.Helper()
		input, err := st.DeploymentInputs(srv.ID)
		if err != nil || len(input.Devices) != len(allowed) || len(input.Devices[bad.ID]) != 0 {
			t.Fatalf("invalid device deployment scope, err=%v", err)
		}
		for _, id := range allowed {
			if len(input.Devices[id]) != 1 || input.Devices[id][0].ID != d.ID || input.Devices[id][0].Password != d.Password {
				t.Fatal("missing deployed credential")
			}
		}
	}
	check(one.ID, two.ID)
	s.InboundIDs = fmt.Sprintf("[%d]", one.ID)
	if err := st.UpdateSub(s); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSubAccess(s.ID, true, false, "", SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	check(one.ID)
	if err := st.RevokeSubDevice(s.ID, d.ID, SecurityEvent{}); err != nil {
		t.Fatal(err)
	}
	check()
}
