package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func watchFailure(detail string) watchResult { return watchResult{State: "down", Detail: detail} }
func watchUnknown(detail string) watchResult { return watchResult{State: "unknown", Detail: detail} }
func watchSuccess(detail string) watchResult { return watchResult{State: "up", Detail: detail} }

func (c *watchConfig) validateHTTP() error {
	raw := c.URL
	if strings.HasPrefix(raw, "http://") {
		raw = "https://" + strings.TrimPrefix(raw, "http://")
	}
	u, err := sourceURL(raw)
	if err != nil || u.RawQuery != "" || u.ForceQuery || (u.Port() != "" && u.Port() != "443" && u.Port() != "80") {
		return errors.New("请填写公网 HTTP(S) 地址，仅限 80 或 443 端口，不含凭据、查询参数或锚点")
	}
	if c.Method != "GET" && c.Method != "HEAD" || c.Method == "HEAD" && c.Contains != "" || len(c.Contains) > 256 {
		return errors.New("支持 GET 和 HEAD，仅 GET 可匹配正文，关键字最多 256 字节")
	}
	if c.Expect == "" {
		c.Expect = "2xx"
	}
	if len(c.Expect) > 64 {
		return errors.New("期望状态码过长")
	}
	for _, x := range strings.Split(c.Expect, ",") {
		x = strings.TrimSpace(x)
		if len(x) != 3 || x[0] < '1' || x[0] > '5' || x[1:] != "xx" && (x[1] < '0' || x[1] > '9' || x[2] < '0' || x[2] > '9') {
			return errors.New("状态码用英文逗号分隔，例如 2xx,301,302")
		}
	}
	return nil
}

// No redirect following, session cookies, ambient proxy, or response body logging.
func (c watchConfig) probeHTTP(ctx context.Context, n sourceNetwork, challenge string) watchResult {
	if c.validateHTTP() != nil {
		return watchUnknown("请检查公网地址和检测条件")
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, c.URL, nil)
	if err != nil {
		return watchUnknown("请求配置无效")
	}
	req.Header.Set("User-Agent", "MMPanel-Health/"+Version)
	req.Header.Set("Accept-Encoding", "identity")
	if challenge != "" {
		req.Header.Set("X-MMPanel-Check", challenge)
	}
	res, err := n.publicRequest(req)
	if errors.Is(err, errSourceAddress) {
		return watchUnknown("仅允许公网地址，已阻止本机或受保护的目标")
	}
	if err != nil {
		return watchFailure("DNS 解析、连接或 TLS 验证失败")
	}
	defer res.Body.Close()
	code := strconv.Itoa(res.StatusCode)
	result := watchResult{State: "down", Code: res.StatusCode, Detail: "HTTP " + code + " 不符合预期"}
	for _, part := range strings.Split(c.Expect, ",") {
		if p := strings.TrimSpace(part); p == code || p == code[:1]+"xx" {
			result.State = "up"
			result.Detail = "HTTP " + code
			break
		}
	}
	if result.State == "up" && challenge != "" && res.Header.Get("X-MMPanel-Check") != challenge {
		result.State, result.Detail = "down", "回源标记不匹配，请核对缓存、访问策略和路由"
	}
	if result.State == "up" && c.Contains != "" {
		body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		if err != nil || !bytes.Contains(body, []byte(c.Contains)) {
			result.State, result.Detail = "down", "响应前 64 KiB 未找到指定关键字"
		}
	}
	return result
}

// A one-time marker verifies end-to-end routing without ever sending a subscription
// token, login cookie or Cloudflare token through a monitored hostname.
func watchEntry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if v := r.Header.Get("X-MMPanel-Check"); len(v) == 16 {
		if _, err := hex.DecodeString(v); err == nil {
			w.Header().Set("X-MMPanel-Check", v)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) probeWatch(ctx context.Context, c watchConfig) watchResult {
	switch c.Kind {
	case "node":
		return a.probeNode(ctx, c.Target)
	case "subscription":
		return a.probeSubscription(c)
	}
	n, err := publicNetwork()
	if err != nil {
		return watchUnknown("无法获取本机网络信息")
	}
	if c.Kind == "http" {
		return c.probeHTTP(a.sourceContext(ctx), n, "")
	}
	base, path := a.publishedURL("panel"), "/api/health"
	switch c.Kind {
	case "entry":
		if sub := a.publishedURL("sub"); sub != "" {
			base = sub
		}
		path = "/sub/health"
	case "tunnel":
		t := a.tunnel.Load()
		if t == nil {
			return watchUnknown("请先创建 Tunnel")
		}
		token := a.st.GetSetting("cf_api_token")
		if token == "" {
			return watchUnknown("未配置 Cloudflare 令牌")
		}
		state, err := tunnelState(ctx, token, t.Ref)
		if err != nil {
			return watchUnknown("无法读取 Tunnel 状态，请检查网络及令牌权限")
		}
		if state != "healthy" {
			return watchFailure("Tunnel 连接器异常 · " + state)
		}
		b := t.binding("panel")
		if b == nil {
			return watchUnknown("连接器在线，尚未绑定面板域名")
		}
		base = "https://" + b.Host
	case "panel":
	default:
		return watchUnknown("检测类型未知")
	}
	if !strings.HasPrefix(base, "https://") {
		return watchUnknown("请先在域名管理中设置 HTTPS 入口")
	}
	check := watchConfig{URL: strings.TrimSuffix(base, "/") + path, Method: "GET", Expect: "204"}
	result := check.probeHTTP(ctx, n, randID()+randID())
	if result.State == "up" {
		result.Detail = "已验证 HTTPS 回源"
		if c.Kind == "tunnel" {
			result.Detail = "连接器在线，面板回源正常"
		}
	}
	return result
}

func (a *API) probeSubscription(c watchConfig) watchResult {
	s, err := a.st.GetSub(c.Target)
	if err != nil || s == nil {
		return watchUnknown("订阅不存在或无法读取")
	}
	if s.Paused {
		return watchUnknown("订阅已暂停")
	}
	if s.ExpireAt > 0 && time.Now().Unix() > s.ExpireAt {
		return watchFailure("订阅已过期")
	}
	p, err := a.publishSub(s, c.Format)
	if err != nil {
		return watchFailure("无法生成订阅")
	}
	if s.TrafficLimit > 0 && p.Used >= s.TrafficLimit {
		return watchFailure("订阅流量已用完")
	}
	if len(p.Entries) == 0 {
		return watchFailure("当前格式没有可发布的节点")
	}
	body, _ := a.renderWithStrategy(p.Entries, s.Name, c.Format, s.TemplateID, s.Strategy)
	if len(bytes.TrimSpace(body)) == 0 {
		return watchFailure("导出内容为空")
	}
	return watchSuccess(fmt.Sprintf("%s 已生成 · %d 个节点", c.Format, len(p.Entries)))
}

func (a *API) probeNode(ctx context.Context, id int64) watchResult {
	in, err := a.st.GetInbound(id)
	if err != nil || in == nil || !in.Enabled {
		return watchUnknown("节点已停用或不存在")
	}
	data, code, reason := a.diagnoseNodes(ctx, in.ServerID, id)
	if code == http.StatusTooManyRequests {
		return watchResult{State: "busy"}
	}
	if reason != "" {
		return watchUnknown(reason)
	}
	rows, _ := data["data"].([]nodeCheck)
	if len(rows) != 1 {
		return watchUnknown("尚无有效部署记录")
	}
	connected := false
	for _, item := range rows[0].Checks {
		if item.State == "fail" {
			return watchFailure(item.Label + " 异常，请查看节点体检")
		}
		if item.Label == "实际连接" {
			connected = item.State == "pass"
		}
	}
	if !connected {
		return watchUnknown("未能验证实际连接，请检查部署记录、HTTPS 入口和主控客户端内核")
	}
	return watchSuccess("协议连接已验证")
}
