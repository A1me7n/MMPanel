package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"mmpanel/internal/store"
)

func (a *API) mcpToken() string {
	t := a.st.GetSetting("mcp_token")
	if t != "" {
		return t
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	t = hex.EncodeToString(b)
	_ = a.st.SetSetting("mcp_token", t)
	return t
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (a *API) hMCP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	if tok != a.mcpToken() {
		writeErr(w, 401, "MCP token 无效")
		return
	}
	var req rpcReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "JSON-RPC 解析失败")
		return
	}
	res := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	switch req.Method {
	case "initialize":
		res["result"] = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "mmpanel", "version": Version},
		}
	case "notifications/initialized":
		writeJSON(w, map[string]any{"jsonrpc": "2.0"})
		return
	case "tools/list":
		res["result"] = map[string]any{"tools": mcpTools()}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &p)
		text, err := a.mcpCall(r, p.Name, p.Arguments)
		if err != nil {
			res["result"] = map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}}
		} else {
			res["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}}
		}
	default:
		res["error"] = map[string]any{"code": -32601, "message": "method not found: " + req.Method}
	}
	writeJSON(w, res)
}

func mcpTools() []any {
	s := func(props map[string]any, req ...string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": req}
	}
	num := map[string]any{"type": "number"}
	str := map[string]any{"type": "string"}
	return []any{
		map[string]any{"name": "overview", "description": "面板概览：服务器/入站/订阅数量与在线数", "inputSchema": s(map[string]any{})},
		map[string]any{"name": "list_servers", "description": "列出所有服务器（含在线状态、xray 是否运行）", "inputSchema": s(map[string]any{})},
		map[string]any{"name": "list_inbounds", "description": "列出所有入站（可只查某台服务器）", "inputSchema": s(map[string]any{"server_id": num})},
		map[string]any{"name": "create_inbound", "description": "在某台服务器上新建入站并自动生成密钥（vless/vmess/trojan/shadowsocks）", "inputSchema": s(map[string]any{
			"server_id": num, "name": str, "protocol": str, "port": num, "transport": str, "security": str}, "server_id", "protocol", "port")},
		map[string]any{"name": "deploy_server", "description": "把配置下发到某台服务器并重启 xray", "inputSchema": s(map[string]any{"server_id": num}, "server_id")},
		map[string]any{"name": "deploy_inbound", "description": "下发某个入站所在服务器的配置", "inputSchema": s(map[string]any{"inbound_id": num}, "inbound_id")},
		map[string]any{"name": "poll_traffic", "description": "立即拉取某台服务器的入站流量", "inputSchema": s(map[string]any{"server_id": num}, "server_id")},
		map[string]any{"name": "list_certs", "description": "列出证书库", "inputSchema": s(map[string]any{})},
		map[string]any{"name": "create_subscription", "description": "创建订阅（可指定入站 id 列表，空=全部）", "inputSchema": s(map[string]any{"name": str, "inbound_ids": map[string]any{"type": "array", "items": num}}, "name")},
	}
}

func numArg(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case float64:
		return int64(v)
	case string:
		var n int64
		fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

func strArg(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func (a *API) mcpCall(r *http.Request, name string, args map[string]any) (string, error) {
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	switch name {
	case "overview":
		srv, inb, sb := a.st.CountAll()
		return js(map[string]any{"servers": srv, "online": len(a.hub.OnlineIDs()), "inbounds": inb, "subscriptions": sb}), nil
	case "list_servers":
		list, err := a.st.ListServers()
		if err != nil {
			return "", err
		}
		return js(list), nil
	case "list_inbounds":
		list, err := a.st.ListInbounds(numArg(args, "server_id"))
		if err != nil {
			return "", err
		}
		return js(list), nil
	case "create_inbound":
		req := inboundReq{ServerID: numArg(args, "server_id"), Name: strArg(args, "name"), Protocol: strArg(args, "protocol"),
			Port: int(numArg(args, "port")), Transport: strArg(args, "transport"), Security: strArg(args, "security")}
		if req.Transport == "" {
			req.Transport = "tcp"
		}
		if req.Security == "" {
			req.Security = "none"
		}
		if req.Name == "" {
			req.Name = fmt.Sprintf("%s-%d", req.Protocol, req.Port)
		}
		p := fillDefaults(&req)
		pb, _ := json.Marshal(p)
		x := &store.Inbound{ServerID: req.ServerID, Name: req.Name, Protocol: req.Protocol, Port: req.Port,
			Transport: req.Transport, Security: req.Security, Params: string(pb), Enabled: true}
		if _, err := a.st.CreateInbound(x); err != nil {
			return "", err
		}
		return js(x), nil
	case "deploy_server":
		msg, err := a.deployServer(r, numArg(args, "server_id"))
		return msg, err
	case "deploy_inbound":
		in, err := a.st.GetInbound(numArg(args, "inbound_id"))
		if err != nil || in == nil {
			return "", fmt.Errorf("入站不存在")
		}
		msg, err := a.deployServer(r, in.ServerID)
		return msg, err
	case "poll_traffic":
		id := numArg(args, "server_id")
		c := a.hub.Get(id)
		if c == nil {
			return "", fmt.Errorf("服务器不在线")
		}
		res, err := c.traffic()
		if err != nil {
			return "", err
		}
		for n, v := range res.Traffic {
			_ = a.st.AddInboundTraffic(id, n, v["up"], v["down"])
		}
		return js(res.Traffic), nil
	case "list_certs":
		list, err := a.st.ListCerts()
		if err != nil {
			return "", err
		}
		return js(list), nil
	case "create_subscription":
		name := strArg(args, "name")
		var ids []int64
		if raw, ok := args["inbound_ids"].([]any); ok {
			for _, v := range raw {
				if f, ok := v.(float64); ok {
					ids = append(ids, int64(f))
				}
			}
		}
		s, err := a.st.CreateSub(name, ids)
		if err != nil {
			return "", err
		}
		return js(s), nil
	}
	return "", fmt.Errorf("未知工具: %s", name)
}
