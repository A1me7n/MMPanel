package api

import (
	"net/http"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

type sourceChange struct {
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

type sourceComparison struct {
	store.SourceVersion
	Changes store.SourceChanges `json:"changes"`
	Details []sourceChange      `json:"details"`
}

func sourceChangeName(name string) string {
	if strings.Contains(name, "://") || strings.Contains(strings.ToLower(name), "token=") {
		return "已隐藏链接名称"
	}
	return name
}

// Reuse the same identity matching as the actual swap. No link, fingerprint,
// address or credential is needed by the history dialog.
func sourceDifference(old []store.ImportedNode, next []store.SourceNode) (store.SourceChanges, []sourceChange) {
	var result store.SourceChanges
	var details []sourceChange
	pos := map[int64]int{}
	for i, n := range old {
		pos[n.ID] = i
	}
	last := -1
	for _, n := range next {
		i, ok := pos[n.ID]
		if !ok {
			result.Added++
			details = append(details, sourceChange{After: sourceChangeName(n.Name)})
			continue
		}
		delete(pos, n.ID)
		if i < last {
			result.Reordered = true
		}
		last = i
		if old[i].Link != n.Link || old[i].Name != n.Name {
			result.Updated++
			details = append(details, sourceChange{Before: sourceChangeName(old[i].Name), After: sourceChangeName(n.Name)})
		}
	}
	for _, n := range old {
		if _, ok := pos[n.ID]; ok {
			result.Removed++
			details = append(details, sourceChange{Before: sourceChangeName(n.Name)})
		}
	}
	return result, details
}

func (a *API) sourceSnapshot(x *store.SubscriptionSource, v store.SourceVersion) ([]sub.Imported, []bool, error) {
	rows, err := a.st.SourceArchive(x.ID, v.Revision)
	if err != nil || len(rows) != v.Count {
		return nil, nil, errSourceSave
	}
	nodes := make([]sub.Imported, len(rows))
	disabled := make([]bool, len(rows))
	seen := map[string]bool{}
	for i, row := range rows {
		n, err := sub.ParseImport(row.Link)
		if err != nil {
			return nil, nil, errSourceSave
		}
		key := n.Fingerprint()
		if seen[key] {
			return nil, nil, errSourceSave
		}
		seen[key] = true
		nodes[i], disabled[i] = n, row.Disabled
	}
	return nodes, disabled, nil
}

func (a *API) hSourceHistory(w http.ResponseWriter, r *http.Request) {
	x := a.startSource(w, r)
	if x == nil {
		return
	}
	defer a.sources.end(x.ID)
	current, err := a.st.SourceImports(x.ID)
	if err != nil {
		writeErr(w, 500, "读取当前节点失败")
		return
	}
	now := make([]sub.Imported, len(current))
	for i, n := range current {
		now[i], err = sub.ParseImport(n.Link)
		if err != nil {
			writeErr(w, 500, "当前节点无效")
			return
		}
	}
	versions := make([]sourceComparison, 0, len(x.History))
	for _, v := range x.History {
		nodes, _, err := a.sourceSnapshot(x, v)
		if err != nil {
			writeErr(w, 500, "读取历史版本失败")
			return
		}
		prior := make([]store.ImportedNode, len(nodes))
		for i, n := range nodes {
			prior[i] = store.ImportedNode{ID: int64(i + 1), Name: n.Name, Link: n.URI}
		}
		changes, details := sourceDifference(prior, matchSourceRows(prior, now, true))
		versions = append(versions, sourceComparison{SourceVersion: v, Changes: changes, Details: details})
	}
	writeJSON(w, map[string]any{"ok": true, "data": versions, "revision": x.Revision})
}

func (a *API) hRestoreSource(w http.ResponseWriter, r *http.Request) {
	req := readSource(w, r)
	if req == nil {
		return
	}
	if !req.Confirm || req.Revision == "" || req.Version == "" {
		writeErr(w, 400, "请先查看变更并确认恢复节点")
		return
	}
	x := a.startSource(w, r)
	if x == nil {
		return
	}
	defer a.sources.end(x.ID)
	for _, v := range x.History {
		if req.Revision != x.Revision || req.Version != v.Revision {
			continue
		}
		nodes, disabled, err := a.sourceSnapshot(x, v)
		if err != nil {
			writeErr(w, 500, "历史版本无效，当前节点已保留")
			return
		}
		current, err := a.st.SourceImports(x.ID)
		if err != nil {
			writeErr(w, 500, "读取当前节点失败")
			return
		}
		rows := matchSourceRows(current, nodes, true)
		for i := range rows {
			// Existing IDs retain their current flags. Deleted IDs are never
			// resurrected or silently reconnected to old manual selections.
			rows[i].Disabled = disabled[i]
		}
		x.Changes, _ = sourceDifference(current, rows)
		x.Skipped, x.RestoredFrom = v.Skipped, v.At
		// This is a local rollback. Do not rewind usage, policy, alerts, the
		// upstream refresh status or the next scheduled network request.
		sourceResponse(w, x, a.persistSource(x, rows))
		return
	}
	writeErr(w, 409, "当前节点或可恢复版本已变化，请重新查看历史")
}
