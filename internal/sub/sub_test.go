package sub

import (
	"bytes"
	"testing"

	"mmpanel/internal/xray"
)

func TestTransportExport(t *testing.T) {
	node := Entry{Spec: xray.InboundSpec{Protocol: "vless", Transport: "xhttp", Security: "reality", Port: 24444, Path: "/demo", UUID: "example"}, Addr: "example.test", Label: "Requires-XHTTP"}
	for _, format := range []string{"singbox", "sing-box", "surge", "loon", "qx", "quantumultx"} {
		body, _ := Render([]Entry{node}, "sample", format)
		if Supports(node, format) || bytes.Contains(body, []byte(node.Label)) {
			t.Errorf("incompatible XHTTP export in %s", format)
		}
	}
	if !Supports(node, "v2ray") {
		t.Fatal("V2Ray should export XHTTP")
	}
	node.Spec.Transport = "tcp"
	node.Spec.Flow = "xtls-rprx-vision"
	for _, format := range []string{"surge", "qx", "quantumultx"} {
		if Supports(node, format) {
			t.Errorf("incomplete Vision export in %s", format)
		}
	}
	for _, format := range []string{"v2ray", "singbox", "clash"} {
		if !Supports(node, format) {
			t.Errorf("missing Vision export in %s", format)
		}
	}
}
