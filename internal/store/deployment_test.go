package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestDeploymentHistoryRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	open := func() *Store {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec("PRAGMA synchronous=OFF"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.DB().Close() })
		return st
	}
	st := open()
	server, err := st.CreateServer("test", "example.test")
	if err != nil {
		t.Fatal(err)
	}
	id := server.ID
	receipt := DeploymentReceipt{At: 100, Version: "v1", OK: true}
	snapshot := &Deployment{Address: server.Address, Version: "v1", AppliedAt: 100}
	if err := st.RecordDeployment(id, receipt, snapshot); err != nil {
		t.Fatal(err)
	}
	for i := int64(1); i <= 12; i++ {
		if err := st.RecordDeployment(id, DeploymentReceipt{At: 100 + i, Version: "v2", Error: "offline"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordDeployment(id, receipt, nil); err == nil {
		t.Fatal("accepted a success without a matching snapshot")
	}
	if err := st.DB().Close(); err != nil {
		t.Fatal(err)
	}
	st = open()
	inputs, err := st.DeploymentInputs(id)
	if err != nil {
		t.Fatal(err)
	}
	if inputs.Applied == nil || inputs.Applied.Version != "v1" || inputs.Applied.AppliedAt != 100 ||
		len(inputs.History) != 10 || inputs.History[0].At != 112 || inputs.History[9].At != 103 {
		t.Fatal("expected the last successful snapshot and the ten newest receipts after restart")
	}
	if err := st.DeleteServer(id); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDeployment(id, receipt, snapshot); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("late deployment receipt recreated a deleted server: %v", err)
	}
	if d, err := st.GetDeployment(id); err != nil || d != nil {
		t.Fatal("snapshot survived server deletion")
	}
	var n int
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM deployment_history").Scan(&n); err != nil || n != 0 {
		t.Fatal("orphaned deployment history")
	}
}
