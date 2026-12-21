package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const FileLimit = 1 << 20

var fileDigest = regexp.MustCompile("^[a-f0-9]{64}$")

type FileRequest struct {
	Action   string `json:"action"`
	Path     string `json:"path"`
	Revision string `json:"revision,omitempty"`
	Data     []byte `json:"data,omitempty"`
}
type FileItem struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
	Size      int64  `json:"size"`
	Mode      string `json:"mode"`
	Modified  int64  `json:"modified"`
}
type FileReport struct {
	Truncated bool       `json:"truncated,omitempty"`
	Error     string     `json:"error,omitempty"`
	Items     []FileItem `json:"items,omitempty"`
	Data      []byte     `json:"data,omitempty"`
	Revision  string     `json:"revision,omitempty"`
	Previous  bool       `json:"previous,omitempty"`
	Text      bool       `json:"text,omitempty"`
}

func (q *FileRequest) Write() bool {
	return q.Action == "save" || q.Action == "restore" || q.Action == "mkdir"
}
func (q *FileRequest) Valid() bool {
	if q == nil || len(q.Path) > 512 || len(q.Data) > FileLimit || len(q.Revision) > 64 {
		return false
	}
	if q.Action == "list" && q.Path == "" {
		return q.Revision == "" && len(q.Data) == 0
	}
	if !ValidAgentPath(q.Path) {
		return false
	}
	switch q.Action {
	case "list", "read", "tail", "mkdir":
		return q.Revision == "" && len(q.Data) == 0
	case "save":
		return q.Revision == "new" || fileDigest.MatchString(q.Revision)
	case "restore":
		return fileDigest.MatchString(q.Revision) && len(q.Data) == 0
	}
	return false
}
func ValidAgentPath(p string) bool {
	if p == "" || !utf8.ValidString(p) || path.Clean(p) != p || strings.ContainsAny(p, "\\:") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return false
	}
	parts := strings.Split(p, "/")
	if len(parts) > 12 || len(p) > 512 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 140 || strings.HasPrefix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}
func (a *API) hAgentFiles(w http.ResponseWriter, r *http.Request) {
	id := idParam(r)
	c := a.hub.Get(id)
	p, ok := a.readAgentPermissions(w, id)
	if !ok {
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		writeJSON(w, map[string]any{"ok": true, "allowed": p.Files, "available": c != nil && c.files && !c.readOnly(), "online": c != nil, "secure": vpsScheme(r) != "", "totp": a.totpEnabled(), "revision": p.Revision})
		return
	}
	if !terminalOrigin(r) || !p.Files {
		writeErr(w, 403, "需要文件管理权限及 HTTPS 或本机入口")
		return
	}
	if c == nil || c.readOnly() || !c.files {
		writeErr(w, 409, "需要以安全连接接入的新版完整管理 Agent")
		return
	}
	var req struct {
		File           *FileRequest `json:"file"`
		Policy         string       `json:"policy"`
		Password, Code string
		Confirm        bool
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, FileLimit*2))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !req.File.Valid() {
		writeErr(w, 400, "请检查路径、操作和文件大小")
		return
	}
	q := req.File
	if req.Policy != p.Revision {
		writeErr(w, 409, "服务器或授权已变化，请重新打开")
		return
	}
	if q.Write() {
		if !req.Confirm {
			writeErr(w, 400, "请先确认文件变更")
			return
		}
		if _, ok := a.confirmAdmin(w, r, req.Password, req.Code, "file_change"); !ok {
			return
		}
	}
	gate, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := gate.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "该 VPS 正在操作，请稍后再试")
		return
	}
	defer lock.Unlock()
	current, err := a.st.AgentPermissions(id)
	if err != nil || !current.Files || current.Revision != req.Policy || a.hub.Get(id) != c {
		writeErr(w, 409, "服务器已变化，请重新读取")
		return
	}
	detail := fmt.Sprintf("VPS %d · %s", id, q.Action)
	if q.Write() {
		a.audit(r, "file_pending", detail)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	result, received := c.requestOperation(ctx, msgOut{Type: "file-op", FileRequest: q})
	f := result.FileReport
	if !received || f == nil || !result.OK || len(f.Items) > 500 || len(f.Data) > FileLimit || f.Error != "" {
		if q.Write() {
			a.audit(r, "file_failed", detail)
		}
		reason := "未得到有效回执，请重新读取文件后再操作"
		if received && f != nil {
			switch f.Error {
			case "changed":
				reason = "文件内容已变化，请重新打开后再编辑"
			case "limit":
				reason = "文件超过 1 MiB 或目录超过 500 项"
			case "path":
				reason = "只支持工作目录内的普通文件和文件夹"
			case "missing":
				reason = "文件或上一版本不存在"
			case "write":
				reason = "写入失败，请检查目录权限和磁盘空间"
			}
		}
		writeErr(w, 409, reason)
		return
	}
	for _, item := range f.Items {
		if q.Action != "list" || strings.Contains(item.Name, "/") || !ValidAgentPath(item.Name) || !ValidAgentPath(path.Join(q.Path, item.Name)) || item.Size < 0 {
			writeErr(w, 409, "目录包含无效条目，请检查 Agent")
			return
		}
	}
	if q.Write() {
		a.audit(r, "file_change", detail)
	} else if q.Action == "read" || q.Action == "tail" {
		a.audit(r, "file_read", detail)
	}
	writeJSON(w, map[string]any{"ok": true, "data": f})
}
