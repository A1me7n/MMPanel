package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"mmpanel/internal/store"
	"mmpanel/internal/sub"
)

// Never include credentials or rendered server configuration in this summary.
type publicationNode struct {
	ID       int64  `json:"id"`
	ServerID int64  `json:"server_id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Included bool   `json:"included"`
	Reason   string `json:"reason"`
	Imported bool   `json:"imported,omitempty"`
	SourceID int64  `json:"source_id,omitempty"`
}

type publication struct {
	Entries     []sub.Entry
	Nodes       []publicationNode
	Used        int64
	unsupported int
}

// Take one snapshot for the preview and all three format counts. Keep
// credentials separate from publicationNode, which is safe for the UI.
type subscriptionCandidate struct {
	node  publicationNode
	entry *sub.Entry
}

type subscriptionInputs struct {
	candidates []subscriptionCandidate
	used       int64
}

func (p *subscriptionInputs) add(node publicationNode, entry *sub.Entry) {
	p.candidates = append(p.candidates, subscriptionCandidate{node, entry})
}

func (a *API) publishSub(s *store.Subscription, format string) (publication, error) {
	all, err := a.collectSubscription(s)
	if err != nil {
		return publication{}, err
	}
	return all.forFormat(format), nil
}

type subscriptionLabels map[string]int

// Both subscription routes share the same built-in names and group names.
func newSubscriptionLabels() subscriptionLabels {
	return subscriptionLabels{
		"DIRECT": 1, "direct": 1, "REJECT": 1, "REJECT-DROP": 1, "PASS": 1, "COMPATIBLE": 1, "GLOBAL": 1,
		"♻️ 自动选择": 1, "🚀 节点选择": 1, "🐟 漏网之鱼": 1, "🛟 故障切换": 1,
	}
}

func (labels subscriptionLabels) unique(base string) string {
	name := base
	for labels[name] > 0 {
		labels[base]++
		suffix := fmt.Sprintf(" (%d)", labels[base])
		name = fmt.Sprintf("%.*s%s", 128-utf8.RuneCountInString(suffix), base, suffix)
	}
	labels[name] = 1
	return name
}

func (all subscriptionInputs) forFormat(format string) publication {
	p := publication{Nodes: make([]publicationNode, 0, len(all.candidates)), Used: all.used}
	labels := newSubscriptionLabels()
	for _, candidate := range all.candidates {
		node := candidate.node
		if candidate.entry != nil {
			entry := *candidate.entry
			if reason := sub.UnsupportedReason(entry, format); reason != "" {
				node.Reason = reason
				p.unsupported++
			} else {
				node.Name = labels.unique(node.Name)
				node.Included = true
				entry.Label = node.Name
				p.Entries = append(p.Entries, entry)
			}
		}
		p.Nodes = append(p.Nodes, node)
	}
	return p
}

type formatCount struct {
	Included int `json:"included"`
	Skipped  int `json:"skipped"`
}

func (all subscriptionInputs) counts(selected string, p publication) map[string]formatCount {
	counts := make(map[string]formatCount, 3)
	for _, f := range []string{"v2ray", "clash", "singbox"} {
		n := len(p.Entries)
		if f != selected {
			n = 0
			for _, c := range all.candidates {
				if c.entry != nil && sub.Supports(*c.entry, f) {
					n++
				}
			}
		}
		counts[f] = formatCount{Included: n, Skipped: len(all.candidates) - n}
	}
	return counts
}

// The current scope and enabled flag can revoke a node immediately. For an
// opted-in subscription, only a successful receipt may change its credentials.
func (a *API) collectSubscription(s *store.Subscription) (subscriptionInputs, error) {
	p, err := a.collectPublication(s)
	if err != nil || s.Strategy == "" {
		return p, err
	}
	roles, err := a.st.LineRoles()
	if err != nil {
		return p, err
	}
	weight := func(c subscriptionCandidate) int {
		switch roles[lineKey(c.node.Imported, c.node.ID)] {
		case "main":
			return -1
		case "backup":
			return 1
		}
		return 0
	}
	slices.SortStableFunc(p.candidates, func(a, b subscriptionCandidate) int { return weight(a) - weight(b) })
	return p, nil
}

func (a *API) collectPublication(s *store.Subscription) (subscriptionInputs, error) {
	var p subscriptionInputs
	if s.Device != nil && (s.ImportsOnly || !s.DeployedOnly) {
		return p, nil
	}
	if s.ImportsOnly {
		return a.publishImports(p, s)
	}
	var ids []int64
	if err := json.Unmarshal([]byte(s.InboundIDs), &ids); err != nil {
		return p, err
	}
	selected := map[int64]bool{}
	for _, id := range ids {
		selected[id] = true
	}
	all, err := a.st.ListInbounds(0)
	if err != nil {
		return p, err
	}
	addresses := map[int64]string{}
	confirmed := map[int64]store.Inbound{}
	authorized := map[int64]bool{}
	for _, in := range all {
		if len(ids) > 0 && !selected[in.ID] {
			continue
		}
		delete(selected, in.ID)
		node := publicationNode{ID: in.ID, ServerID: in.ServerID, Name: in.Name, Protocol: in.Protocol, Port: in.Port}
		if !in.Enabled {
			node.Reason = "已停用"
			p.add(node, nil)
			continue
		}
		if _, ok := addresses[in.ServerID]; !ok {
			addresses[in.ServerID] = ""
			if s.DeployedOnly {
				d, err := a.st.GetDeployment(in.ServerID)
				if err != nil {
					return p, err
				}
				if d != nil {
					addresses[in.ServerID] = d.Address
					for _, x := range d.Inbounds {
						if x.ServerID == in.ServerID && x.Enabled {
							confirmed[x.ID] = x
							if s.Device != nil {
								authorized[x.ID] = slices.Contains(d.DeviceIDs[x.ID], s.Device.ID) && store.SupportsSubDevice(x)
							}
						}
					}
				}
			} else {
				addr, err := a.st.NodeAddress(in.ServerID)
				if err != nil {
					return p, err
				}
				addresses[in.ServerID] = addr
			}
		}
		effective := in
		if s.DeployedOnly {
			x, ok := confirmed[in.ID]
			if !ok {
				node.Reason = "尚未成功部署"
				p.add(node, nil)
				continue
			}
			effective = x
			node.Name = x.Name
			node.Port = x.Port
			node.Protocol = x.Protocol
			if x.Name != in.Name || x.Port != in.Port || x.Protocol != in.Protocol || x.Params != in.Params || x.Security != in.Security || x.Transport != in.Transport {
				node.Reason = "沿用上次成功部署的版本"
			}
		}
		addr := strings.TrimSpace(addresses[in.ServerID])
		p.used += in.Up + in.Down
		if addr == "" {
			node.Reason = "服务器未填写地址"
			p.add(node, nil)
		} else {
			sp := nodeSpec(effective, addr)
			if s.Device != nil {
				if !authorized[in.ID] {
					node.Reason = "该设备尚未部署或节点不支持独立凭据"
					p.add(node, nil)
					continue
				}
				sp.Clients = nil
				sp.UUID = s.Device.UUID
				sp.Password = s.Device.Password
			}
			p.add(node, &sub.Entry{Spec: sp, Addr: addr, Label: effective.Name})
		}
	}
	for _, id := range ids {
		if selected[id] {
			p.add(publicationNode{ID: id, Name: fmt.Sprintf("节点 #%d", id), Reason: "已删除"}, nil)
			delete(selected, id)
		}
	}
	if s.Device != nil {
		return p, nil
	}
	return a.publishImports(p, s)
}

// An empty managed scope historically means "all". Imported links are always
// private until explicitly selected, even in dynamic or deployed-only feeds.
func (a *API) publishImports(p subscriptionInputs, s *store.Subscription) (subscriptionInputs, error) {
	if (s.ImportIDs == "" || s.ImportIDs == "[]") && (s.SourceIDs == "" || s.SourceIDs == "[]") {
		return p, nil
	}
	var ids, sources []int64
	if s.ImportIDs != "" {
		if err := json.Unmarshal([]byte(s.ImportIDs), &ids); err != nil {
			return p, err
		}
	}
	if s.SourceIDs != "" {
		if err := json.Unmarshal([]byte(s.SourceIDs), &sources); err != nil {
			return p, err
		}
	}
	if len(ids) > 256 || len(sources) > 16 {
		return p, fmt.Errorf("too many imported links")
	}
	rows, err := a.st.SelectedImports(s.ImportIDs, s.SourceIDs)
	if err != nil {
		return p, err
	}
	return collectImported(p, rows, ids, sources), nil
}

func collectImported(p subscriptionInputs, rows []store.ImportedNode, ids, sources []int64) subscriptionInputs {
	decisions := sourceDecisions(rows)
	byID := map[int64]*store.ImportedNode{}
	groups := map[int64][]int64{}
	for i := range rows {
		node := &rows[i]
		byID[node.ID] = node
		if node.SourceID > 0 {
			groups[node.SourceID] = append(groups[node.SourceID], node.ID)
		}
	}
	for _, sourceID := range sources {
		if len(groups[sourceID]) == 0 {
			p.add(publicationNode{SourceID: sourceID, Imported: true, Name: fmt.Sprintf("订阅源 #%d", sourceID), Reason: "已删除或暂无节点"}, nil)
		}
		ids = append(ids, groups[sourceID]...)
	}
	seen := map[int64]bool{}
	published := map[string]bool{}
	names := map[sourceLabel]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		x := byID[id]
		node := publicationNode{ID: id, Imported: true}
		if x == nil {
			node.Name = fmt.Sprintf("外部节点 #%d", id)
			node.Reason = "已删除"
			p.add(node, nil)
			continue
		}
		decision := decisions[id]
		in := decision.parsed
		key := in.Fingerprint()
		label := sourceLabel{x.SourceID, strings.ToLower(x.Name)}
		node.SourceID = x.SourceID
		node.Name, node.Protocol, node.Port = x.Name, in.Protocol, in.Port
		switch {
		case !x.SourceEnabled:
			node.Reason = "所属订阅源已停用"
		case !x.Enabled:
			node.Reason = "已停用"
		case decision.reason != "":
			node.Reason = decision.reason
		case published[key]:
			node.Reason = "相同连接已发布，自动去重"
		case x.SourcePolicy != nil && x.SourcePolicy.DedupeName && names[label]:
			node.Reason = "订阅源内重名，已按规则去重"
		default:
			published[key] = true
			names[label] = true
			node.Reason = "外部节点"
			entry := in.Entry(node.Name)
			p.add(node, &entry)
			continue
		}
		p.add(node, nil)
	}
	return p
}
