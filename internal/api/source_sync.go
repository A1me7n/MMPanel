package api

import (
	"context"
	"strings"
	"time"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

type sourceEndpoint struct {
	name, protocol, host, transport, security string
	port                                      int
}

func endpointOf(x sub.Imported) sourceEndpoint {
	return sourceEndpoint{x.Name, x.Protocol, strings.ToLower(x.Address), x.Transport, x.Security, x.Port}
}

// Exact URI fingerprints survive renames and reordering. A credential rotation
// can retain a manual selection only if the same named endpoint is unique in
// both snapshots. Never match by list position, display name alone or across
// providers. Newly assigned IDs cannot acquire an old manual selection.
func matchSourceRows(old []store.ImportedNode, current []sub.Imported, allowRotation bool) []store.SourceNode {
	exact := map[string]int64{}
	before := map[sourceEndpoint][]int64{}
	after := map[sourceEndpoint]int{}
	for _, row := range old {
		in, err := sub.ParseImport(row.Link)
		if err != nil {
			continue
		}
		exact[in.Fingerprint()] = row.ID
		endpoint := endpointOf(in)
		before[endpoint] = append(before[endpoint], row.ID)
	}
	out := make([]store.SourceNode, len(current))
	used := map[int64]bool{}
	for i, in := range current {
		key := in.Fingerprint()
		out[i] = store.SourceNode{ID: exact[key], Name: in.Name, Link: in.URI, Fingerprint: key}
		used[exact[key]] = true
		after[endpointOf(in)]++
	}
	if allowRotation {
		for i, in := range current {
			endpoint := endpointOf(in)
			candidates := before[endpoint]
			if out[i].ID == 0 && after[endpoint] == 1 && len(candidates) == 1 && !used[candidates[0]] {
				out[i].ID = candidates[0]
			}
		}
	}
	return out
}

func nextSourceTime(x *store.SubscriptionSource, now int64) int64 {
	if !x.Enabled || x.IntervalHours == 0 || !validSourceInterval(x.IntervalHours) {
		return 0
	}
	delay := time.Duration(x.IntervalHours) * time.Hour
	if x.Failures > 0 {
		// Back off from 15 minutes up to the shorter of six hours and the
		// configured normal interval. Manual sources are never polled.
		retry := 15 * time.Minute << min(x.Failures-1, 5)
		delay = min(delay, retry, 6*time.Hour)
	}
	return now + int64(delay/time.Second)
}

func (a *API) applySource(x *store.SubscriptionSource, raw string, p sourcePreview) error {
	var old []store.ImportedNode
	if x.ID > 0 {
		var err error
		old, err = a.st.SourceImports(x.ID)
		if err != nil {
			return errSourceSave
		}
	}
	rows := matchSourceRows(old, p.Nodes, x.URL == raw)
	x.Changes, _ = sourceDifference(old, rows)
	x.Usage = p.Usage
	x.RestoredFrom = 0
	x.URL = raw
	x.LastTry = time.Now().Unix()
	x.LastSuccess = x.LastTry
	x.Error = ""
	x.Failures = 0
	x.Skipped = p.Skipped
	x.NextRefresh = nextSourceTime(x, x.LastTry)
	return a.persistSource(x, rows)
}

func (a *API) refreshSource(ctx context.Context, x *store.SubscriptionSource) error {
	p, err := a.fetchPreview(ctx, x.URL)
	if err == nil {
		return a.applySource(x, x.URL, p)
	}
	x.Error = sourcePublicError(err).Error()
	x.LastTry = time.Now().Unix()
	x.Failures++
	x.NextRefresh = nextSourceTime(x, x.LastTry)
	if saveErr := a.persistSource(x, nil); saveErr != nil {
		return saveErr
	}
	return err
}

func sourceDue(x *store.SubscriptionSource, now int64) bool {
	return x != nil && x.Enabled && x.IntervalHours > 0 && validSourceInterval(x.IntervalHours) && x.NextRefresh > 0 && x.NextRefresh <= now
}

func (a *API) refreshDueSources(now int64) {
	if a.updating.Load() {
		return
	}
	rows, err := a.st.ListSources()
	if err != nil {
		return
	}
	var notices []string
	for _, row := range rows {
		checkAlerts := row.Enabled && (row.Alerts != (store.SourceAlerts{}) || row.Notified != (store.SourceNotice{}))
		if (!sourceDue(&row, now) && !checkAlerts) || !a.sources.begin(row.ID) {
			continue
		}
		func() {
			defer a.sources.end(row.ID)
			if !a.writes.TryRLock() {
				return
			}
			defer a.writes.RUnlock()
			if a.updating.Load() {
				return
			}
			// It may have been disabled, edited or refreshed since the list read.
			x, err := a.st.GetSource(row.ID)
			if err != nil || x == nil {
				return
			}
			if sourceDue(x, now) {
				_ = a.refreshSource(a.sourceContext(context.Background()), x)
				// The attempted update might have failed to commit.
				x, err = a.st.GetSource(row.ID)
				if err != nil || x == nil {
					return
				}
			}
			if message := a.claimSourceNotice(x, now); message != "" {
				notices = append(notices, message)
			}
		}()
	}
	for len(notices) > 0 {
		n := min(len(notices), 10)
		a.notify("MMPanel · 订阅源提醒\n" + strings.Join(notices[:n], "\n"))
		notices = notices[n:]
	}
}

func (a *API) sourceLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		a.refreshDueSources(now.Unix())
	}
}
