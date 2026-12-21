package main

import (
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/crypto/ssh"
	"mmpanel/internal/api"
)

// The manual SSH option only uses public host metadata. The separate Agent
// terminal uses a locally authorised identity and the loopback listener.
func localTerminal() *api.VPSTerminal {
	port := 22
	if value := os.Getenv("MMP_SSH_PORT"); value != "" {
		var err error
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return nil
		}
	}
	const path = "/etc/ssh/ssh_host_ed25519_key.pub"
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	pub, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil || key.Type() != ssh.KeyAlgoED25519 {
		return nil
	}
	info := &api.VPSTerminal{Fingerprint: ssh.FingerprintSHA256(key), Port: port}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addresses {
		p, err := netip.ParsePrefix(a.String())
		ip := p.Addr().Unmap()
		if err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && len(info.Addresses) < 64 {
			info.Addresses = append(info.Addresses, ip.String())
		}
	}
	return info
}
