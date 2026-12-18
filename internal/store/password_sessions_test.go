package store

import (
	"path/filepath"
	"testing"
)

func TestUpdatePasswordRevokesOnlyOwnSessions(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.DB().Close() })
	old, err := st.EnsureAdmin("first")
	if err != nil {
		t.Fatal(err)
	}
	first, ok := st.CheckLogin("first", old)
	if !ok {
		t.Fatal("admin setup failed")
	}
	insert, err := st.DB().Exec("INSERT INTO admins(username,password_hash,created_at) SELECT 'second',password_hash,created_at FROM admins WHERE id=?", first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := insert.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	session := func(admin int64) string {
		t.Helper()
		token, err := st.CreateSession(admin)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	a, b, other := session(first), session(first), session(second)
	check := func(valid bool) {
		t.Helper()
		for _, token := range []string{a, b} {
			if id, ok := st.CheckSession(token); ok != valid || ok && id != first {
				t.Fatal("incorrect session state after password change")
			}
		}
		if id, ok := st.CheckSession(other); !ok || id != second {
			t.Fatal("another admin's session was affected")
		}
	}
	const next = "test-only-next-password"
	if err := st.UpdatePassword(first, old+"-incorrect", next); err == nil {
		t.Fatal("accepted invalid current password")
	}
	check(true)
	// If session deletion fails, neither the password nor the sessions may change.
	if _, err := st.DB().Exec(`CREATE TRIGGER fail_delete BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'test'); END`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePassword(first, old, next); err == nil {
		t.Fatal("unexpected success on failed revocation")
	}
	check(true)
	if _, err := st.DB().Exec("DROP TRIGGER fail_delete"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdatePassword(first, old, next); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, ok := st.CheckLogin("first", old); ok {
		t.Fatal("old password still works")
	}
	if id, ok := st.CheckLogin("first", next); !ok || id != first {
		t.Fatal("updated password rejected")
	}
}
