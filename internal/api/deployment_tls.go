package api

import (
	"encoding/json"
	"fmt"
	"strings"

	"mmpanel/internal/store"
	"mmpanel/internal/xray"
)

// MissingLocalTLS is a fixed failure category. No filesystem or command
// errors, node names, paths from the payload or certificate data are sent.
const MissingLocalTLS = " 配置校验失败，Agent 未找到本机默认证书或私钥"

// LocalTLSListeners inspects the actual rendered inputs to the validator,
// which are available both at the controller and on the Agent. In particular,
// a REALITY listener on the same machine does not use the default TLS key.
func LocalTLSListeners(core string, cfg map[string]any) []DiagnosticPort {
	var out []DiagnosticPort
	inbounds, _ := cfg["inbounds"].([]any)
	for _, raw := range inbounds {
		in, _ := raw.(map[string]any)
		var protocol string
		var portValue any
		switch core {
		case "sing-box":
			tls, _ := in["tls"].(map[string]any)
			if tls["enabled"] != true || tls["certificate_path"] != xray.DefaultCertPath || tls["key_path"] != xray.DefaultKeyPath {
				continue
			}
			protocol, _ = in["type"].(string)
			portValue = in["listen_port"]
		case "xray":
			stream, _ := in["streamSettings"].(map[string]any)
			if stream["security"] != "tls" {
				continue
			}
			tls, _ := stream["tlsSettings"].(map[string]any)
			certs, _ := tls["certificates"].([]any)
			if len(certs) != 1 {
				continue
			}
			pair, _ := certs[0].(map[string]any)
			if pair["certificateFile"] != xray.DefaultCertPath || pair["keyFile"] != xray.DefaultKeyPath {
				continue
			}
			protocol, _ = in["protocol"].(string)
			portValue = in["port"]
		default:
			continue
		}
		var port int64
		switch n := portValue.(type) {
		case int:
			port = int64(n)
		case json.Number:
			port, _ = n.Int64()
		}
		if port >= 1 && port <= 65535 {
			out = append(out, DiagnosticPort{Network: strings.Join(listenerNetworks(protocol), "/"), Port: int(port)})
		}
	}
	return out
}

func (p *deploymentPlan) failureDetail(receipt store.DeploymentReceipt) string {
	if receipt.OK || receipt.Version == "" || receipt.Version != p.snapshot.Version {
		return receipt.Error
	}
	reason := strings.TrimSuffix(receipt.Error, "，请手动核对后重新部署")
	core, cfg := "sing-box", p.singbox
	if strings.HasPrefix(reason, "xray ") {
		core, cfg = "xray", p.config
	}
	confirmed := reason == core+MissingLocalTLS
	if !confirmed && reason != core+" 配置校验失败，请检查节点日志" {
		return receipt.Error
	}
	listeners := LocalTLSListeners(core, cfg)
	if len(listeners) == 0 {
		return receipt.Error
	}
	var labels []string
	for _, port := range listeners {
		labels = append(labels, fmt.Sprintf("%s %d", port.Network, port.Port))
	}
	lead := core + " 配置校验失败，具体原因尚未确认。请优先核对"
	if confirmed {
		lead = reason + "。请核对"
	}
	return lead + strings.Join(labels, "、") + " 使用的节点机文件 " + xray.DefaultCertPath + " 和 " + xray.DefaultKeyPath + "。可在「编辑节点」选择与 SNI 匹配的证书，或确认本机证书和私钥配对且服务可读，再复核部署。"
}
