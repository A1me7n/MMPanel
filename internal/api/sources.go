package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

const sourcePreviewTTL = 2 * time.Minute

var errExpiredPreview = errors.New("预览已过期或地址已变化，请重新预览")
var errSourceBusy = errors.New("正在处理订阅源，请稍后再试")
var errSourceSave = errors.New("保存订阅源失败，原数据已保留")

type sourceRuntime struct {
	mu       sync.Mutex
	active   map[int64]bool
	previews map[string]sourcePreview
	fetch    func(context.Context, string) ([]sub.Imported, int, error)
}

type sourcePreview struct {
	Usage    *store.SourceUsage `json:"usage,omitempty"`
	Host     string             `json:"host"`
	Count    int                `json:"count"`
	Skipped  int                `json:"skipped"`
	Nodes    []sub.Imported     `json:"nodes"`
	Checksum string             `json:"checksum"`
	address  [32]byte
	expires  time.Time
}

type sourceSummary struct {
	store.SubscriptionSource
	Host       string `json:"host"`
	Refreshing bool   `json:"refreshing"`
}

type sourceRequest struct {
	Policy   *store.SourcePolicy `json:"policy"`
	Alerts   *store.SourceAlerts `json:"alerts"`
	Revision string              `json:"revision"`
	Version  string              `json:"version"`
	Name     *string             `json:"name"`
	URL      string              `json:"url"`
	Checksum string              `json:"checksum"`
	Interval *int                `json:"interval_hours"`
	Enabled  *bool               `json:"enabled"`
	Confirm  bool                `json:"confirm"`
}

func (a *API) registerSourceRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/sources", a.auth(a.hListSources))
	m.HandleFunc("POST /api/sources/preview", a.auth(a.hPreviewSource))
	m.HandleFunc("POST /api/sources", a.auth(a.hSaveSource))
	m.HandleFunc("PUT /api/sources/{id}", a.auth(a.hSaveSource))
	m.HandleFunc("POST /api/sources/{id}/refresh", a.auth(a.hRefreshSource))
	m.HandleFunc("POST /api/sources/{id}/rules-preview", a.auth(a.hPreviewSourceRules))
	m.HandleFunc("GET /api/sources/{id}/history", a.auth(a.hSourceHistory))
	m.HandleFunc("POST /api/sources/{id}/restore", a.auth(a.hRestoreSource))
	m.HandleFunc("DELETE /api/sources/{id}", a.auth(a.hDeleteSource))
}

func (s *sourceRuntime) begin(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[id] || len(s.active) >= 3 {
		return false
	}
	if s.active == nil {
		s.active = map[int64]bool{}
	}
	s.active[id] = true
	return true
}

func (s *sourceRuntime) end(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
}

func (s *sourceRuntime) remember(p *sourcePreview) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.previews == nil {
		s.previews = map[string]sourcePreview{}
	}
	if len(s.previews) >= 4 {
		var first string
		for key, value := range s.previews {
			if first == "" || value.expires.Before(s.previews[first].expires) {
				first = key
			}
		}
		delete(s.previews, first)
	}
	var b [24]byte
	rand.Read(b[:])
	key := hex.EncodeToString(b[:])
	p.Checksum = key
	p.expires = time.Now().Add(sourcePreviewTTL)
	s.previews[key] = *p
	time.AfterFunc(sourcePreviewTTL, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.previews, key)
	})
}

// Consume the exact preview once. Refetching on save can silently replace the
// administrator's selection if the provider rotates links between requests.
func (s *sourceRuntime) consume(key, raw string) (sourcePreview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.previews[key]
	if !ok || !time.Now().Before(p.expires) || sha256.Sum256([]byte(raw)) != p.address {
		return sourcePreview{}, errExpiredPreview
	}
	delete(s.previews, key)
	return p, nil
}

func validSourceInterval(hours int) bool {
	switch hours {
	case 0, 1, 6, 12, 24, 48, 168:
		return true
	}
	return false
}

func sourceHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	return u.Host
}

func sourcePublicError(err error) error {
	for _, safe := range []error{errSourceURL, errSourceAddress, errSourceNetwork, errSourceRedirect, errSourceSize, errSourceContent, sub.ErrSourceCount, sub.ErrSourceEmpty, sub.ErrSourceFormat} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	return errSourceNetwork
}

func (a *API) fetchPreview(ctx context.Context, raw string) (sourcePreview, error) {
	var p sourcePreview
	if err := validateSourceURL(raw); err != nil {
		return p, sourcePublicError(err)
	}
	fetch := a.sources.fetch
	if fetch == nil {
		fetch = func(ctx context.Context, raw string) ([]sub.Imported, int, error) {
			var usage store.SourceUsage
			nodes, skipped, err := fetchSource(ctx, raw, &usage)
			if usage.CollectedAt > 0 {
				p.Usage = &usage
			}
			return nodes, skipped, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	nodes, skipped, err := fetch(ctx, raw)
	if err != nil {
		return p, sourcePublicError(err)
	}
	if len(nodes) > 256 {
		return p, sub.ErrSourceCount
	}
	seen := map[string]bool{}
	for _, in := range nodes {
		key := in.Fingerprint()
		if seen[key] {
			skipped++
			continue
		}
		seen[key] = true
		p.Nodes = append(p.Nodes, in)
	}
	if len(p.Nodes) == 0 {
		return p, errSourceContent
	}
	p.Count, p.Skipped = len(p.Nodes), skipped
	p.Host = sourceHost(raw)
	p.address = sha256.Sum256([]byte(raw))
	return p, nil
}

func readSource(w http.ResponseWriter, r *http.Request) *sourceRequest {
	req := new(sourceRequest)
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(req) != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "订阅源参数无效")
		return nil
	}
	req.URL = strings.TrimSpace(req.URL)
	return req
}

func (a *API) hPreviewSource(w http.ResponseWriter, r *http.Request) {
	req := readSource(w, r)
	if req == nil {
		return
	}
	if !a.sources.begin(-1) {
		writeErr(w, 409, errSourceBusy.Error())
		return
	}
	defer a.sources.end(-1)
	p, err := a.fetchPreview(a.sourceContext(r.Context(), r.Host), req.URL)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.sources.remember(&p)
	writeJSON(w, map[string]any{"ok": true, "data": p})
}

func (a *API) hListSources(w http.ResponseWriter, r *http.Request) {
	list, err := a.st.ListSources()
	if err != nil {
		writeErr(w, 500, "读取订阅源失败")
		return
	}
	out := make([]sourceSummary, 0, len(list))
	a.sources.mu.Lock()
	for _, x := range list {
		out = append(out, sourceSummary{SubscriptionSource: x, Host: sourceHost(x.URL), Refreshing: a.sources.active[x.ID]})
	}
	a.sources.mu.Unlock()
	writeJSON(w, map[string]any{"ok": true, "data": out})
}

func (a *API) startSource(w http.ResponseWriter, r *http.Request) *store.SubscriptionSource {
	id := idParam(r)
	if id <= 0 {
		writeErr(w, 404, "订阅源不存在")
		return nil
	}
	if !a.sources.begin(id) {
		writeErr(w, 409, errSourceBusy.Error())
		return nil
	}
	x, err := a.st.GetSource(id)
	if err != nil || x == nil {
		a.sources.end(id)
		if err != nil {
			writeErr(w, 500, "读取订阅源失败")
		} else {
			writeErr(w, 404, "订阅源不存在")
		}
		return nil
	}
	return x
}

func sourceResponse(w http.ResponseWriter, x *store.SubscriptionSource, err error) {
	if err != nil {
		switch err {
		case store.ErrDuplicateSource:
			writeErr(w, 409, "已添加相同的订阅地址，请刷新查看")
		case errExpiredPreview:
			writeErr(w, 409, err.Error())
		case errSourceSave:
			writeErr(w, 500, err.Error())
		default:
			writeErr(w, 400, sourcePublicError(err).Error())
		}
		return
	}
	writeJSON(w, map[string]any{"ok": true, "data": sourceSummary{SubscriptionSource: *x, Host: sourceHost(x.URL)}})
}

func (a *API) hSaveSource(w http.ResponseWriter, r *http.Request) {
	req := readSource(w, r)
	if req == nil {
		return
	}
	x := &store.SubscriptionSource{Enabled: true}
	if r.Method == http.MethodPut {
		x = a.startSource(w, r)
		if x == nil {
			return
		}
	} else if !a.sources.begin(0) {
		writeErr(w, 409, errSourceBusy.Error())
		return
	}
	defer a.sources.end(x.ID)
	if req.Policy != nil {
		if req.Revision != "" && req.Revision != x.Revision {
			writeErr(w, 409, "节点已变化，请重新预览发布规则")
			return
		}
		if err := normalizeSourcePolicy(req.Policy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		x.Policy = *req.Policy
	}
	if req.Alerts != nil {
		alerts := *req.Alerts
		if alerts.ExpireDays < 0 || alerts.ExpireDays > 365 || alerts.UsedPercent < 0 || alerts.UsedPercent > 100 {
			writeErr(w, 400, "到期提醒需为 0 至 365 天，用量提醒需为 0 至 100%")
			return
		}
		x.Alerts = alerts
		if alerts.ExpireDays == 0 {
			x.Notified.Expiry, x.Notified.Expired = 0, false
		}
		if alerts.UsedPercent == 0 {
			x.Notified.Quota, x.Notified.Exhausted = false, false
		}
	}
	if req.Name != nil {
		x.Name = strings.TrimSpace(*req.Name)
	}
	if !sub.ValidImportName(x.Name) || utf8.RuneCountInString(x.Name) > 64 || strings.Contains(x.Name, "://") {
		writeErr(w, 400, "请填写 1 到 64 字的订阅源名称，不要使用链接")
		return
	}
	if req.Interval != nil {
		x.IntervalHours = *req.Interval
	}
	if !validSourceInterval(x.IntervalHours) {
		writeErr(w, 400, "更新频率不受支持")
		return
	}
	wasEnabled := x.Enabled
	if req.Enabled != nil {
		x.Enabled = *req.Enabled
	}
	if x.ID == 0 || req.URL != "" && req.URL != x.URL || req.Checksum != "" {
		if err := validateSourceURL(req.URL); err != nil {
			writeErr(w, 400, sourcePublicError(err).Error())
			return
		}
		var p sourcePreview
		var err error
		if req.Checksum != "" {
			p, err = a.sources.consume(req.Checksum, req.URL)
		} else {
			p, err = a.fetchPreview(a.sourceContext(r.Context(), r.Host), req.URL)
		}
		if err == nil {
			err = a.applySource(x, req.URL, p)
		}
		sourceResponse(w, x, err)
		return
	}
	if !x.Enabled || x.IntervalHours == 0 {
		x.NextRefresh = 0
	} else if !wasEnabled || req.Interval != nil {
		x.NextRefresh = nextSourceTime(x, time.Now().Unix())
	}
	sourceResponse(w, x, a.persistSource(x, nil))
}

func (a *API) hDeleteSource(w http.ResponseWriter, r *http.Request) {
	req := readSource(w, r)
	if req == nil {
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "请确认移除订阅源及其所有节点")
		return
	}
	x := a.startSource(w, r)
	if x == nil {
		return
	}
	defer a.sources.end(x.ID)
	if err := a.st.DeleteSource(x.ID); err != nil {
		writeErr(w, 500, "移除订阅源失败")
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *API) hRefreshSource(w http.ResponseWriter, r *http.Request) {
	x := a.startSource(w, r)
	if x == nil {
		return
	}
	defer a.sources.end(x.ID)
	if !x.Enabled {
		writeErr(w, 409, "请先启用订阅源")
		return
	}
	sourceResponse(w, x, a.refreshSource(a.sourceContext(r.Context(), r.Host), x))
}

func (a *API) persistSource(x *store.SubscriptionSource, nodes []store.SourceNode) error {
	err := a.st.SaveSource(x, nodes)
	if errors.Is(err, store.ErrDuplicateSource) {
		return store.ErrDuplicateSource
	}
	if err != nil {
		return errSourceSave
	}
	return nil
}
