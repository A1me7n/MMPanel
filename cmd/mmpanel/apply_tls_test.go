package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"mmpanel/internal/sb"
	"mmpanel/internal/xray"
)

func TestMissingLocalTLS(t *testing.T) {
	for _, tc := range []struct {
		core     string
		cfg      map[string]any
		expected bool
	}{
		{"sing-box", sb.BuildConfig([]xray.InboundSpec{{Protocol: "hysteria2", Port: 24444}}), true},
		{"xray", xray.BuildConfig([]xray.InboundSpec{{Protocol: "vless", Security: "tls", Port: 23456}}), true},
		{"sing-box", sb.BuildConfig([]xray.InboundSpec{{Protocol: "tuic", Port: 24444, CertName: "managed"}}), false},
		{"xray", xray.BuildConfig([]xray.InboundSpec{{Protocol: "vless", Security: "reality", Port: 23456}}), false},
		{"sing-box", map[string]any{"inbounds": []any{map[string]any{"listen_port": 24444, "tls": map[string]any{"enabled": true, "certificate_path": "/unexpected", "key_path": xray.DefaultKeyPath}}}}, false},
	} {
		raw, _ := json.Marshal(tc.cfg)
		var cfg map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&cfg); err != nil {
			t.Fatal(err)
		}
		for _, cause := range []error{nil, os.ErrPermission, os.ErrNotExist} {
			checked := false
			missing := missingLocalTLS(tc.core, cfg, func(path string) (os.FileInfo, error) {
				checked = true
				switch path {
				case xray.DefaultCertPath:
					return nil, nil
				case xray.DefaultKeyPath:
					return nil, cause
				default:
					t.Fatal("untrusted path")
				}
				return nil, errors.New("unexpected")
			})
			if checked != tc.expected || missing != (tc.expected && errors.Is(cause, os.ErrNotExist)) {
				t.Fatalf("unexpected file check: %s %v %t %t", tc.core, cause, checked, missing)
			}
		}
	}
}
