package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

func (a *API) registerImportRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/imports", a.auth(a.hListImports))
	m.HandleFunc("POST /api/imports/preview", a.auth(a.hImportPreview))
	m.HandleFunc("POST /api/imports", a.auth(a.hSaveImport))
	m.HandleFunc("PUT /api/imports/{id}", a.auth(a.hSaveImport))
	m.HandleFunc("POST /api/imports/{id}/link", a.auth(a.hImportLink))
	m.HandleFunc("DELETE /api/imports/{id}", a.auth(a.hDeleteImport))
}

type importSummary struct {
	sub.Imported
	ID            int64  `json:"id"`
	Enabled       bool   `json:"enabled"`
	SourceID      int64  `json:"source_id"`
	SourceName    string `json:"source_name"`
	SourceEnabled bool   `json:"source_enabled"`
}

func summarizeImport(x store.ImportedNode, parsed sub.Imported) importSummary {
	parsed.Name = x.Name
	return importSummary{Imported: parsed, ID: x.ID, Enabled: x.Enabled, SourceID: x.SourceID, SourceName: x.SourceName, SourceEnabled: x.SourceID == 0 || x.SourceEnabled}
}

func (a *API) hListImports(w http.ResponseWriter, r *http.Request) {
	rows, err := a.st.ListImports()
	if err != nil {
		writeErr(w, 500, "读取外部节点失败")
		return
	}
	list := make([]importSummary, 0, len(rows))
	for _, x := range rows {
		parsed, _ := sub.ParseImport(x.Link)
		list = append(list, summarizeImport(x, parsed))
	}
	writeJSON(w, map[string]any{"ok": true, "data": list})
}

type importRequest struct {
	Link    *string `json:"link"`
	Name    *string `json:"name"`
	Enabled *bool   `json:"enabled"`
}

func readImport(w http.ResponseWriter, r *http.Request) *importRequest {
	var req importRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "外部节点参数无效")
		return nil
	}
	return &req
}

func (a *API) hImportPreview(w http.ResponseWriter, r *http.Request) {
	req := readImport(w, r)
	if req == nil {
		return
	}
	if req.Link == nil {
		writeErr(w, 400, "请粘贴节点链接")
		return
	}
	parsed, err := sub.ParseImport(*req.Link)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": parsed})
}

func (a *API) lookupImport(w http.ResponseWriter, r *http.Request) *store.ImportedNode {
	x, err := a.st.GetImport(idParam(r))
	if err != nil {
		writeErr(w, 500, "读取外部节点失败")
		return nil
	}
	if x == nil || x.ID <= 0 {
		writeErr(w, 404, "外部节点不存在")
		return nil
	}
	return x
}

func (a *API) hSaveImport(w http.ResponseWriter, r *http.Request) {
	req := readImport(w, r)
	if req == nil {
		return
	}
	x := &store.ImportedNode{Enabled: true}
	if r.Method == http.MethodPut {
		x = a.lookupImport(w, r)
		if x == nil {
			return
		}
		if x.SourceID > 0 && (req.Name != nil || req.Link != nil || req.Enabled == nil) {
			writeErr(w, 409, "来自订阅源的节点只能单独启停，请在订阅源中管理链接")
			return
		}
	}
	if req.Link != nil {
		x.Link = *req.Link
	}
	parsed, err := sub.ParseImport(x.Link)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	x.Link = parsed.URI
	if req.Enabled != nil {
		x.Enabled = *req.Enabled
	}
	if req.Name != nil {
		x.Name = strings.TrimSpace(*req.Name)
	}
	if x.Name == "" {
		x.Name = parsed.Name
	}
	if !sub.ValidImportName(x.Name) {
		writeErr(w, 400, "节点名称应为不超过 128 字的单行文本")
		return
	}
	err = a.st.SaveImport(x, parsed.Fingerprint())
	if errors.Is(err, store.ErrDuplicateImport) {
		writeErr(w, 409, "此链接已导入，或节点已被删除。请刷新后查看外部节点")
		return
	}
	if err != nil {
		writeErr(w, 500, "无法保存外部节点")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": summarizeImport(*x, parsed)})
}

func (a *API) hImportLink(w http.ResponseWriter, r *http.Request) {
	x := a.lookupImport(w, r)
	if x == nil {
		return
	}
	parsed, err := sub.ParseImport(x.Link)
	if err != nil || !sub.ValidImportName(x.Name) {
		writeErr(w, 400, "此节点的链接或名称无效，请编辑更新")
		return
	}
	writeJSON(w, map[string]any{"ok": true, "link": parsed.Link(x.Name)})
}

func (a *API) hDeleteImport(w http.ResponseWriter, r *http.Request) {
	x := a.lookupImport(w, r)
	if x == nil {
		return
	}
	if x.SourceID > 0 {
		writeErr(w, 409, "请停用此节点或在订阅源中移除整组")
		return
	}
	if err := a.st.DeleteImport(idParam(r)); err != nil {
		writeErr(w, 500, "删除外部节点失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}
