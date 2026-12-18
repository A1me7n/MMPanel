package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"

	"mmpanel/internal/api"
)

const (
	family4      = 1
	family6      = 2
	bothFamilies = family4 | family6
)

type socketStatus struct {
	external, loopback int
	v6Wildcard         bool
	ownership          *socketOwnership
}

func diagnoseListeners(ports []api.DiagnosticPort) []api.ListenerCheck {
	if runtime.GOOS != "linux" {
		return inspectListeners(ports, nil, nil)
	}
	return inspectListeners(ports, os.DirFS("/proc/net"), readFirewall)
}

// Work from one local snapshot per protocol. Never dial the listener or return
// addresses, command output, or unrelated entries from the socket tables.
func inspectListeners(ports []api.DiagnosticPort, proc fs.FS, read func() firewallSnapshot) []api.ListenerCheck {
	var checks []api.ListenerCheck
	sockets := make(map[api.DiagnosticPort]*socketStatus)
	known := make(map[string]int)
	for _, p := range ports[:min(len(ports), 64)] {
		if p.Port < 1 || p.Port > 65535 || (p.Network != "tcp" && p.Network != "udp") || sockets[p] != nil {
			continue
		}
		sockets[p] = &socketStatus{}
		known[p.Network] = 0
		checks = append(checks, api.ListenerCheck{Port: p.Port, Network: p.Network})
	}
	if len(checks) == 0 {
		return nil
	}
	var fw firewallSnapshot
	if proc != nil {
		for network := range known {
			for _, family := range []int{family4, family6} {
				if readSockets(proc, network, family, sockets) {
					known[network] |= family
				}
			}
		}
		fw = read()
	}
	for i, c := range checks {
		p := api.DiagnosticPort{Port: c.Port, Network: c.Network}
		s := sockets[p]
		checks[i].Listening, checks[i].ListenDetail = s.describe(known[c.Network])
		families := s.external
		if families == 0 {
			families = s.loopback
		}
		if families == 0 || s.v6Wildcard {
			families = bothFamilies
		}
		checks[i].Firewall, checks[i].FirewallDetail = fw.describe(p, families)
	}
	return checks
}

func (s socketStatus) describe(known int) (string, string) {
	switch s.external {
	case bothFamilies:
		return "pass", "IPv4 和 IPv6 均有非回环监听"
	case family4:
		return "pass", "检测到 IPv4 非回环监听"
	case family6:
		if s.v6Wildcard {
			return "pass", "检测到 IPv6 通配监听，能否同时接收 IPv4 需另行验证"
		}
		return "pass", "检测到 IPv6 非回环监听，请核对发布地址"
	}
	if known != bothFamilies {
		return "unknown", "无法完整读取本机监听表"
	}
	if s.loopback != 0 {
		return "fail", "仅监听本机回环地址，外部无法直连"
	}
	return "fail", "未检测到该协议的本机监听，请核对部署和服务状态"
}

func readSockets(proc fs.FS, network string, family int, sockets map[api.DiagnosticPort]*socketStatus) bool {
	name, state := network, "0A" // TCP_LISTEN
	if network == "udp" {
		state = "07" // unconnected UDP socket
	}
	if family == family6 {
		name += "6"
	}
	f, err := proc.Open(name)
	if err != nil {
		// Kernels without IPv6 support omit tcp6 and udp6.
		return family == family6 && os.IsNotExist(err)
	}
	defer f.Close()
	r := &io.LimitedReader{R: f, N: 16 << 20}
	rows := bufio.NewScanner(r)
	if !rows.Scan() || !strings.Contains(rows.Text(), "local_address") {
		return false
	}
	for rows.Scan() {
		fields := strings.Fields(rows.Text())
		if len(fields) < 4 {
			return false
		}
		if fields[3] != state {
			continue
		}
		addr, port, _ := strings.Cut(fields[1], ":")
		number, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			return false
		}
		s := sockets[api.DiagnosticPort{Port: int(number), Network: network}]
		if s == nil {
			continue
		}
		// /proc/net encodes each 32-bit word in native byte order.
		if family == family4 && len(addr) != 8 || family == family6 && len(addr) != 32 {
			return false
		}
		var raw [16]byte
		for i := 0; i < len(addr); i += 8 {
			word, err := strconv.ParseUint(addr[i:i+8], 16, 32)
			if err != nil {
				return false
			}
			binary.NativeEndian.PutUint32(raw[i/2:], uint32(word))
		}
		ip, _ := netip.AddrFromSlice(raw[:len(addr)/2])
		if s.ownership != nil {
			s.ownership.observe(ip, fields)
		}
		fam := family
		if ip.Is4In6() {
			fam = family4
		}
		if ip.Unmap().IsLoopback() {
			s.loopback |= fam
		} else {
			s.external |= fam
			s.v6Wildcard = s.v6Wildcard || (ip.Is6() && ip.IsUnspecified())
		}
	}
	return rows.Err() == nil && r.N > 0
}
