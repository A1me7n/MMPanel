package api

import (
	"encoding/json"
	"fmt"
	"strings"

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
	labels := map[string]bool{"DIRECT": true, "direct": true, "♻️ 自动选择": true, "🚀 节点选择": true, "🐟 漏网之鱼": true}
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
	return p, nil
}
