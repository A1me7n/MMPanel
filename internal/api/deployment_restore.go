package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"mmpanel/internal/store"
)

var errRestoreUnavailable = errors.New("历史节点已删除、协议不匹配或缺少当前凭据，无法安全还原。请手动编辑草稿")

func draftFromVersion(before []store.Inbound, listeners []store.DeploymentListener) ([]store.Inbound, []deploymentChange, error) {
	source := map[int64]store.DeploymentListener{}
	for _, l := range listeners {
		if _, dup := source[l.ID]; dup || l.ID <= 0 || l.Port < 1 || l.Port > 65535 || strings.TrimSpace(l.Name) == "" ||
			strings.ContainsAny(l.Name, "\x00\r\n") || (l.Core == "ext" && batchUnitUnsafe.MatchString(l.Name)) {
			return nil, nil, errRestoreUnavailable
		}
		source[l.ID] = l
	}
	after := slices.Clone(before)
	var enabled []store.Inbound
	var changes []deploymentChange
	for i, old := range before {
		l, want := source[old.ID]
		in := &after[i]
		in.Enabled = want
		if want {
			delete(source, old.ID)
			if old.Protocol != l.Protocol || old.Core != l.Core {
				return nil, nil, errRestoreUnavailable
			}
			in.Name, in.Port, in.Transport, in.Security = l.Name, l.Port, l.Transport, l.Security
			if in.Security == "reality" {
				spec := buildSpec(*in)
				if spec.PrivateKey == "" || spec.PublicKey == "" {
					return nil, nil, errRestoreUnavailable
				}
			}
			enabled = append(enabled, *in)
		}
		if old == *in {
			continue
		}
		kind := "changed"
		if !old.Enabled {
			kind = "added"
		} else if !in.Enabled {
			kind = "removed"
		}
		changes = append(changes, compareNode(old, *in, kind, false))
	}
	if len(source) != 0 || portConflict(enabled) != "" {
		return nil, nil, errRestoreUnavailable
	}
	return after, changes, nil
}

func (a *API) hDeploymentRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version      string `json:"version"`
		DraftVersion string `json:"draft_version"`
		Revision     string `json:"revision"`
		Confirm      bool   `json:"confirm"`
	}
	if !readAgentRequest(w, r, &body) {
		return
	}
	if body.Version == "" || body.DraftVersion == "" || body.Confirm != (body.Revision != "") {
		writeErr(w, 400, "请先预览历史版本并确认还原范围")
		return
	}
	id := idParam(r)
	item, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := item.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "服务器正在执行操作，请稍后再试")
		return
	}
	defer lock.Unlock()
	if c := a.hub.Get(id); c != nil && c.readOnly() {
		writeErr(w, 409, "仅监控模式不支持还原草稿")
		return
	}
	p, err := a.serverConfig(id)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	if p.snapshot.Version != body.DraftVersion {
		writeDeploymentError(w, errDraftChanged)
		return
	}
	var preview string
	var changes []deploymentChange
	event := requestEvent(r, "deploy_draft_restored", fmt.Sprintf("VPS %d", id))
	err = a.st.RestoreDeploymentDraft(id, body.Version, event, func(before []store.Inbound, source []store.DeploymentListener) ([]store.Inbound, error) {
		after, diff, err := draftFromVersion(before, source)
		if err != nil {
			return nil, err
		}
		preview = revision(id, body.Version, body.DraftVersion, before, source)
		changes = diff
		if !body.Confirm {
			return nil, nil
		}
		if preview != body.Revision || len(changes) == 0 {
			return nil, errDraftChanged
		}
		return after, nil
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 409, "版本不可用、服务器仅监控或任务仍待核对")
	case errors.Is(err, errRestoreUnavailable), errors.Is(err, store.ErrDeploymentChanged), errors.Is(err, errDraftChanged):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 500, "历史版本读取或草稿保存失败")
	default:
		writeJSON(w, map[string]any{"ok": true, "revision": preview, "changes": changes, "restored": body.Confirm})
	}
}
