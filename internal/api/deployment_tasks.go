package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
)

const deploymentPrefix = "deploy-"

var errDeploymentPending = errors.New("部署结果待核对，请先查询任务，暂不重复下发")

type AgentDeploymentResult struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	OK      bool   `json:"ok"`
	Msg     string `json:"msg,omitempty"`
}

// The task ID is random and scoped to an authenticated VPS. RecordDeployment
// consumes a pending ID once, atomically with the receipt and applied snapshot.
// Late messages never regenerate the payload from a newer draft.
func (a *API) reconcileDeployment(c *agentConn, reply AgentDeploymentResult) {
	if c.readOnly() || a.hub.Get(c.srvID) != c || !strings.HasPrefix(reply.ID, deploymentPrefix) || len(reply.ID) > 64 {
		return
	}
	d, err := a.st.PendingDeployment(c.srvID, reply.ID)
	if err != nil || d == nil || (c.canPreflight || reply.Version != "") && reply.Version != d.Version {
		return
	}
	receipt := store.DeploymentReceipt{At: time.Now().Unix(), TaskID: reply.ID, Version: d.Version}
	if err := deploymentResultError(d, reply.OK, reply.Msg); err != nil {
		receipt.Error = err.Error()
	} else {
		receipt.OK = true
		d.AppliedAt = receipt.At
	}
	if a.st.RecordDeployment(c.srvID, receipt, d) == nil {
		kind := "deploy_failed"
		if receipt.OK {
			kind = "deploy_verified"
		}
		a.st.AddSecurityEvent("local", kind, "Agent 回执", fmt.Sprintf("VPS %d · %s", c.srvID, reply.ID))
	}
}

func (a *API) hDeploymentTask(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskID  string `json:"task_id"`
		Dismiss bool   `json:"dismiss"`
		Confirm bool   `json:"confirm"`
	}
	if !readAgentRequest(w, r, &body) {
		return
	}
	if !strings.HasPrefix(body.TaskID, deploymentPrefix) || len(body.TaskID) > 64 || body.Dismiss && !body.Confirm {
		writeErr(w, 400, "请核对任务编号和确认选项")
		return
	}
	id := idParam(r)
	item, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := item.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "服务器正在执行操作，请稍后核对")
		return
	}
	defer lock.Unlock()
	d, err := a.st.PendingDeployment(id, body.TaskID)
	if err != nil {
		writeErr(w, 500, "无法读取部署任务")
		return
	}
	if d != nil {
		c := a.hub.Get(id)
		if c != nil && !c.readOnly() && c.canPreflight {
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			res, ok := c.requestOperation(ctx, msgOut{Type: "deployment-task", TaskID: body.TaskID, Version: d.Version})
			if ok && res.OK && res.LastTask != nil && res.LastTask.ID == body.TaskID {
				a.reconcileDeployment(c, *res.LastTask)
			} else if body.Dismiss && (!ok || res.OK || res.Msg != "") {
				writeErr(w, 409, "Agent 仍在执行或未响应，请稍后重新查询")
				return
			}
		}
		if body.Dismiss {
			if c == nil || c.readOnly() {
				writeErr(w, 409, "请等待完整管理 Agent 恢复连接，再核对实际配置")
				return
			}
			// A manual close can only record an unverified failure. Never infer
			// success from service health or publish a draft by closing a task.
			receipt := store.DeploymentReceipt{At: time.Now().Unix(), Version: d.Version, TaskID: body.TaskID, Error: "管理员已手工核对并关闭待确认任务，未收到成功回执"}
			if err := a.st.RecordDeployment(id, receipt, nil); err == nil {
				a.audit(r, "deploy_task_closed", fmt.Sprintf("VPS %d · %s", id, body.TaskID))
			} else if !errors.Is(err, store.ErrDeploymentChanged) {
				writeErr(w, 500, "无法关闭部署任务")
				return
			}
		}
	}
	inputs, err := a.st.DeploymentInputs(id)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	if inputs.Task != nil && inputs.Task.ID == body.TaskID {
		writeJSON(w, map[string]any{"ok": true, "task": inputs.Task})
		return
	}
	for _, receipt := range inputs.History {
		if receipt.TaskID == body.TaskID {
			writeJSON(w, map[string]any{"ok": true, "receipt": receipt})
			return
		}
	}
	writeErr(w, 404, "该服务器没有此任务记录")
}
