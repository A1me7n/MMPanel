package api

import (
	"encoding/json"
	"fmt"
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
	Entries []sub.Entry
	Nodes   []publicationNode
	Used    int64
}

// The current scope and enabled flag can revoke a node immediately. For an
// opted-in subscription, only a successful receipt may change its credentials.
func (a *API) publishSub(s *store.Subscription, format string) (publication, error) {
	p := publication{Nodes: []publicationNode{}}
	labels := map[string]bool{"DIRECT": true, "direct": true, "♻️ 自动选择": true, "🚀 节点选择": true, "🐟 漏网之鱼": true}
	if s.ImportsOnly {
		return a.publishImports(p, s, format, labels)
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
	for _, in := range all {
		if len(ids) > 0 && !selected[in.ID] {
			continue
		}
		delete(selected, in.ID)
		node := publicationNode{ID: in.ID, ServerID: in.ServerID, Name: in.Name, Protocol: in.Protocol, Port: in.Port}
		if !in.Enabled {
			node.Reason = "已停用"
			p.Nodes = append(p.Nodes, node)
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
				p.Nodes = append(p.Nodes, node)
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
		p.Used += in.Up + in.Down
		entry := sub.Entry{Spec: nodeSpec(effective, addr), Addr: addr, Label: effective.Name}
		switch {
		case addr == "":
			node.Reason = "服务器未填写地址"
		case !sub.Supports(entry, format):
			node.Reason = "所选格式无法完整导出此节点"
			if effective.Transport == "xhttp" {
				node.Reason = "所选格式无法导出 XHTTP，请用 V2Ray 格式导入 Xray"
			}
		default:
			// Name collisions make a generated group ambiguous on several clients.
			for n := 2; labels[entry.Label]; n++ {
				entry.Label = fmt.Sprintf("%s (%d)", effective.Name, n)
			}
			labels[entry.Label] = true
			node.Name = entry.Label
			node.Included = true
			p.Entries = append(p.Entries, entry)
		}
		p.Nodes = append(p.Nodes, node)
	}
	for _, id := range ids {
		if selected[id] {
			p.Nodes = append(p.Nodes, publicationNode{ID: id, Name: fmt.Sprintf("节点 #%d", id), Reason: "已删除"})
			delete(selected, id)
		}
	}
	return a.publishImports(p, s, format, labels)
}

// An empty managed scope historically means "all". Imported links are always
// private until explicitly selected, even in dynamic or deployed-only feeds.
func (a *API) publishImports(p publication, s *store.Subscription, format string, labels map[string]bool) (publication, error) {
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
			p.Nodes = append(p.Nodes, publicationNode{SourceID: sourceID, Imported: true, Name: fmt.Sprintf("订阅源 #%d", sourceID), Reason: "已删除或暂无节点"})
		}
		ids = append(ids, groups[sourceID]...)
	}
	seen := map[int64]bool{}
	published := map[string]bool{}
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
			p.Nodes = append(p.Nodes, node)
			continue
		}
		in, err := sub.ParseImport(x.Link)
		key := in.Fingerprint()
		node.SourceID = x.SourceID
		node.Name, node.Protocol, node.Port = x.Name, in.Protocol, in.Port
		switch {
		case !x.SourceEnabled:
			node.Reason = "所属订阅源已停用"
		case !x.Enabled:
			node.Reason = "已停用"
		case err != nil || !sub.ValidImportName(x.Name):
			node.Reason = "链接或名称无效，请更新"
		case format != "v2ray":
			node.Reason = "外部链接仅按原协议导出，请选 V2Ray 格式"
		case published[key]:
			node.Reason = "相同连接已发布，自动去重"
		default:
			published[key] = true
			for n := 2; labels[node.Name]; n++ {
				suffix := fmt.Sprintf(" (%d)", n)
				node.Name = fmt.Sprintf("%.*s%s", 128-utf8.RuneCountInString(suffix), x.Name, suffix)
			}
			labels[node.Name] = true
			node.Included = true
			node.Reason = "外部节点 · 保留原协议参数"
			p.Entries = append(p.Entries, sub.Entry{Label: node.Name, OriginalURI: in.Link(node.Name)})
		}
		p.Nodes = append(p.Nodes, node)
	}
	return p, nil
}
