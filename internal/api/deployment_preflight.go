package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"mmpanel/internal/store"
)

// No configuration, paths, URLs, credentials or shell arguments go into this RPC.
type PreflightRequest struct {
	Ports      []DiagnosticPort `json:"ports"`
	Components []string         `json:"components"`
	LocalTLS   []string         `json:"local_tls,omitempty"`
}

type DeploymentComponent struct {
	Installed          bool   `json:"installed"`
	Version            string `json:"version,omitempty"`
	ServiceUnavailable bool   `json:"service_unavailable,omitempty"`
}

type PreflightReport struct {
	OS          string                         `json:"os"`
	Arch        string                         `json:"arch"`
	OpenRC      bool                           `json:"openrc,omitempty"`
	Components  map[string]DeploymentComponent `json:"components"`
	Certificate string                         `json:"certificate,omitempty"`
	Listeners   []string                       `json:"listeners"` // same order as request
}

type deploymentPreflight struct {
	Version string           `json:"version"`
	Blocked bool             `json:"blocked"`
	Checks  []diagnosticItem `json:"checks"`
}

func (f *deploymentPreflight) add(label, state, detail string) {
	f.Blocked = f.Blocked || state == "fail"
	f.Checks = append(f.Checks, diagnosticItem{label, state, detail})
}

func deploymentPorts(list []store.Inbound) []DiagnosticPort {
	var ports []DiagnosticPort
	for _, in := range list {
		for _, network := range listenerNetworks(in.Protocol) {
			port := DiagnosticPort{Port: in.Port, Network: strings.ToLower(network)}
			ports = append(ports, port)
			if in.Protocol == "shadowtls" {
				port.Port++
				ports = append(ports, port)
			}
		}
	}
	return ports
}

func (p *deploymentPlan) preflightRequest() PreflightRequest {
	req := PreflightRequest{Ports: deploymentPorts(p.snapshot.Inbounds), Components: []string{"xray"}}
	if p.singbox != nil {
		req.Components = append(req.Components, "sing-box")
	}
	if len(p.wireguard) > 0 {
		req.Components = append(req.Components, "wg", "wg-quick")
	}
	for _, proc := range p.external {
		if !slices.Contains(req.Components, proc.Bin) {
			req.Components = append(req.Components, proc.Bin)
		}
	}
	for _, in := range p.snapshot.Inbounds {
		if in.Security != "tls" || in.Core == "ext" || in.Protocol == "wireguard" {
			continue
		}
		sp := nodeSpec(in, p.snapshot.Address)
		if sp.CertName != "" {
			continue
		}
		name := sp.SNI
		if name == "" {
			name = sp.ServerName
		}
		if !slices.Contains(req.LocalTLS, name) {
			req.LocalTLS = append(req.LocalTLS, name)
		}
	}
	return req
}

var componentVersion = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){1,3}$`)
var platformWord = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)

func (p *deploymentPlan) preflight(ctx context.Context, c *agentConn) deploymentPreflight {
	out := deploymentPreflight{Version: p.snapshot.Version}
	switch {
	case p.task != nil:
		out.add("部署任务", "fail", "上次结果待核对，暂不重复下发")
	case p.blocked != "":
		out.add("草稿", "fail", p.blocked)
	case c == nil:
		out.add("Agent", "fail", "服务器离线，无法核对")
	case c.readOnly():
		out.add("Agent", "fail", "仅监控模式不支持部署")
	default:
		if len(p.certsAdded) > 0 {
			out.add("证书库", "pass", fmt.Sprintf("已核对 %d 份证书的有效期、密钥配对和域名", len(p.certsAdded)))
		}
		if !c.canPreflight {
			out.add("旧版 Agent", "unknown", "架构、组件版本、本机证书和端口占用均未确认。请升级 Agent 或手工核对后再部署。")
			return out
		}
		req := p.preflightRequest()
		if len(req.Ports) > MaxPreflightPorts {
			out.add("监听端口", "fail", "端口数量超出本次检查上限")
			return out
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, ok := c.requestOperation(ctx, msgOut{Type: "deployment-check", Preflight: &req})
		if !ok || !res.OK || res.Preflight == nil {
			out.add("Agent", "fail", "未收到有效预检回执，请检查连接后重新复核")
			return out
		}
		p.describePreflight(&out, req, res.Preflight)
	}
	return out
}

const MaxPreflightPorts = 1024

func (p *deploymentPlan) describePreflight(out *deploymentPreflight, req PreflightRequest, report *PreflightReport) {
	if !platformWord.MatchString(report.OS) || !platformWord.MatchString(report.Arch) || len(report.Listeners) != len(req.Ports) {
		out.add("Agent", "fail", "预检信息不完整，请重新复核")
		return
	}
	platform := report.OS + "/" + report.Arch
	if report.OS != "linux" {
		out.add("平台", "fail", platform+" 不支持本面板的 Linux 服务部署")
	} else if report.OpenRC {
		out.add("平台", "pass", platform+" · OpenRC")
	} else {
		out.add("平台", "pass", platform)
	}
	for _, name := range req.Components {
		component, ok := report.Components[name]
		switch {
		case !ok:
			out.add(name, "fail", "Agent 未返回该组件状态")
		case report.OpenRC && (name == "snell-server" || name == "snell-server-v5" || name == "shadow-tls"):
			out.add(name, "fail", "此独立服务需要 systemd，OpenRC 暂不支持自动部署")
		case report.OpenRC && component.ServiceUnavailable && (name == "xray" || name == "sing-box"):
			out.add(name, "fail", "请在节点安装对应的 OpenRC 服务脚本，并核对服务名和 rc-service 状态")
		case report.OpenRC && !component.Installed && (name == "xray" || name == "sing-box"):
			out.add(name, "fail", "未找到程序。可在「组件管理」授权安装，完成后再复核部署")
		case component.Installed:
			if componentVersion.MatchString(component.Version) {
				out.add(name, "pass", "已安装 · "+component.Version)
			} else {
				out.add(name, "unknown", "已安装，版本未确认")
			}
		case name == "snell-server" || name == "snell-server-v5" || name == "shadow-tls":
			if platform == "linux/amd64" {
				out.add(name, "warn", "尚未安装，部署时将尝试下载 Linux AMD64 版本")
			} else {
				out.add(name, "fail", "内置安装包只支持 Linux AMD64，请先自行安装适配版本")
			}
		default:
			out.add(name, "fail", "未安装或不可执行，请在节点安装后再复核")
		}
	}
	if len(req.LocalTLS) > 0 {
		switch report.Certificate {
		case "valid":
			out.add("本机默认证书", "pass", "证书和私钥配对，有效期和指定域名已核对")
		case "missing":
			out.add("本机默认证书", "fail", "证书或私钥不存在，请选择证书库证书或在节点补齐")
		case "invalid":
			out.add("本机默认证书", "fail", "请检查文件读取权限、密钥配对、有效期和 SNI")
		default:
			out.add("本机默认证书", "fail", "未能核对证书，请重新复核")
		}
	}
	previous := make(map[DiagnosticPort]bool)
	if p.applied != nil {
		for _, port := range deploymentPorts(p.applied.Inbounds) {
			previous[port] = true
		}
	}
	free := 0
	for i, port := range req.Ports {
		label := fmt.Sprintf("%s %d", strings.ToUpper(port.Network), port.Port)
		switch report.Listeners[i] {
		case "free":
			free++
		case "used":
			if previous[port] {
				out.add(label, "warn", "已有监听，与上次成功部署的端口一致，进程归属未确认")
			} else {
				out.add(label, "fail", "端口已被占用，请检查监听服务或更换端口")
			}
		default:
			out.add(label, "unknown", "无法完整读取本机监听表，请手工核对")
		}
	}
	if free > 0 {
		out.add("监听端口", "pass", fmt.Sprintf("%d 个 TCP / UDP 端口未检测到占用", free))
	}
}

func (p *deploymentPlan) checkBeforeSend(c *agentConn) error {
	if c == nil {
		return errors.New("该服务器不在线（Agent 未连接）")
	}
	report := p.preflight(context.Background(), c)
	for _, item := range report.Checks {
		if item.State == "fail" {
			return errors.New(item.Label + " · " + item.Detail)
		}
	}
	return nil
}

func (a *API) hDeploymentPreflight(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version string `json:"version"`
	}
	if !readAgentRequest(w, r, &body) {
		return
	}
	id := idParam(r)
	item, _ := a.deployments.LoadOrStore(id, &sync.Mutex{})
	lock := item.(*sync.Mutex)
	if !lock.TryLock() {
		writeErr(w, 409, "服务器正在执行操作，请稍后重新复核")
		return
	}
	defer lock.Unlock()
	p, err := a.serverConfig(id)
	if err != nil {
		writeDeploymentError(w, err)
		return
	}
	if body.Version != p.snapshot.Version {
		writeDeploymentError(w, errDraftChanged)
		return
	}
	out := p.preflight(r.Context(), a.hub.Get(id))
	writeJSON(w, map[string]any{"ok": true, "data": out})
}
