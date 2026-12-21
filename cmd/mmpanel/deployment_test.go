package main

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"mmpanel/internal/api"
)

func TestDeploymentAgentReadOnly(t *testing.T) {
	ports := []api.DiagnosticPort{{Network: "tcp", Port: 2345}, {Network: "udp", Port: 2345}, {Network: "tcp", Port: 5678}, {Network: "udp", Port: 9000}}
	proc := fstest.MapFS{
		"tcp":  &fstest.MapFile{Data: []byte(socketHeader + socketRow("127.0.0.1", 2345, "0A"))},
		"tcp6": &fstest.MapFile{Data: []byte(socketHeader + socketRow("::", 5678, "0A"))},
		"udp":  &fstest.MapFile{Data: []byte(socketHeader + socketRow("0.0.0.0", 9000, "07"))},
	}
	if got := deploymentListeners(proc, ports); !slices.Equal(got, []string{"used", "free", "used", "used"}) {
		t.Fatalf("listener states %v", got)
	}
	delete(proc, "udp")
	if deploymentListeners(proc, ports)[1] != "unknown" {
		t.Fatal("missing socket table treated as free")
	}
	if out := (agentServices{}).deploymentPreflight(&api.PreflightRequest{Components: []string{"/tmp/arbitrary"}}, "xray", "sing-box"); out != nil {
		t.Fatal("arbitrary binary name accepted")
	}
	var agent agentRuntime
	agent.rememberTask("deploy-1", "1234567890abcdef", true, "ok")
	if agent.findTask("deploy-1", "1234567890abcdef") == nil || agent.findTask("deploy-2", "1234567890abcdef") != nil || agent.findTask("deploy-1", "other") != nil {
		t.Fatal("incorrect task replay")
	}
}

func TestDeploymentAgentCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	pair := server.TLS.Certificates[0]
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "crt"), filepath.Join(dir, "key")
	names := []string{"127.0.0.1"}
	if deploymentLocalTLS(cert, key, names, time.Now()) != "missing" {
		t.Fatal("missing pair not detected")
	}
	data, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data}), 0600); err != nil {
		t.Fatal(err)
	}
	if deploymentLocalTLS(cert, key, names, time.Now()) != "valid" || deploymentLocalTLS(cert, key, []string{"wrong.example.test"}, time.Now()) != "invalid" ||
		deploymentLocalTLS(cert, key, names, server.Certificate().NotAfter) != "invalid" {
		t.Fatal("bad validity or hostname result")
	}
}
