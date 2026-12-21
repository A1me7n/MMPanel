package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeploymentTaskAndVersionRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tasks.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB().Close()
	if _, err := st.DB().Exec("PRAGMA synchronous=OFF"); err != nil {
		t.Fatal(err)
	}
	s, err := st.CreateServer("one", "test.invalid")
	if err != nil {
		t.Fatal(err)
	}
	id := s.ID
	for i := int64(1); i <= 12; i++ {
		version := fmt.Sprintf("v%d", i)
		task := DeploymentTask{ID: "deploy-" + version, Version: version, StartedAt: i}
		d := Deployment{Version: version, Inbounds: []Inbound{{ID: 1, Name: "entry", Params: "secret"}}, DeviceIDs: map[int64][]int64{1: {20}}}
		if err := st.StartDeployment(id, task, &d); err != nil {
			t.Fatal(err)
		}
		if n, late, last, err := st.DeploymentProgress(i); err != nil || n != 1 || late != 1 || last != i {
			t.Fatal("missing outstanding deployment", err)
		}
		if err := st.StartDeployment(id, DeploymentTask{ID: "deploy-2nd", Version: version}, &d); !errors.Is(err, ErrDeploymentChanged) {
			t.Fatal("duplicate in progress")
		}
		if got, err := st.PendingDeployment(id+1, task.ID); err != nil || got != nil {
			t.Fatal("cross-server task")
		}
		fetched, err := st.PendingDeployment(id, task.ID)
		if err != nil || fetched == nil || fetched.DeviceIDs[1][0] != 20 {
			t.Fatal("pending snapshot lost device bindings")
		}
		fetched.AppliedAt = i
		receipt := DeploymentReceipt{TaskID: task.ID, Version: version, At: i, OK: true}
		if err := st.RecordDeployment(id, receipt, fetched); err != nil {
			t.Fatal(err)
		}
		if n, late, last, err := st.DeploymentProgress(i); err != nil || n != 0 || late != 0 || last != i {
			t.Fatal("completed deployment still pending", err)
		}
		if err := st.RecordDeployment(id, receipt, fetched); !errors.Is(err, ErrDeploymentChanged) {
			t.Fatal("replayed receipt accepted")
		}
	}
	var private string
	if err := st.DB().QueryRow("SELECT group_concat(snapshot) FROM deployment_tasks").Scan(&private); err != nil || strings.Contains(private, "secret") {
		t.Fatal("settled tasks retained credentials")
	}
	for i := 0; i < 11; i++ {
		if err := st.RecordDeployment(id, DeploymentReceipt{At: 50, Version: "failure"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	in, err := st.DeploymentInputs(id)
	if err != nil || in.Task != nil || len(in.Versions) != 10 || in.Versions[0].Version != "v12" || in.Versions[9].Version != "v3" {
		t.Fatal("unexpected archive retention")
	}
	if err := st.StartDeployment(id, DeploymentTask{ID: "deploy-pending", Version: "v12"}, in.Applied); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteServer(id); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.DB().QueryRow("SELECT (SELECT COUNT(*) FROM deployment_tasks)+(SELECT COUNT(*) FROM deployment_versions)").Scan(&n); err != nil || n != 0 {
		t.Fatal("deleted server retained data")
	}
}
