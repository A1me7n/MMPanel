package main

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"mmpanel/internal/api"
)

// Model only unconditional decisions on a protocol and destination port.
// An unsupported condition blocks inference for the affected traffic.
type firewallRule struct {
	protocol, ports, verdict string
}

type firewallPolicy struct {
	source, fallback string
	rules            []firewallRule
}

type firewallSnapshot [3][]firewallPolicy // indexed by family4 or family6

type firewallOutput struct{ buf bytes.Buffer }

func (out *firewallOutput) Write(p []byte) (int, error) {
	if out.buf.Len()+len(p) > 512<<10 {
		return 0, io.ErrShortWrite
	}
	return out.buf.Write(p)
}

func readFirewall() firewallSnapshot {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return loadFirewall(func(name string, args ...string) string {
		// Calls below are fixed. Never use an agent's inherited PATH, a shell,
		// or any request value when executing privileged inspection tools.
		path := "/usr/sbin/" + name
		if _, err := os.Stat(path); os.IsNotExist(err) {
			path = "/sbin/" + name
		}
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		var out firewallOutput
		cmd.Stdout = &out
		cmd.WaitDelay = 200 * time.Millisecond
		if cmd.Run() != nil {
			return ""
		}
		return out.buf.String()
	})
}

func loadFirewall(run func(string, ...string) string) (fw firewallSnapshot) {
	if status := run("ufw", "status", "verbose"); strings.HasPrefix(status, "Status: active\n") {
		return parseUFW(status)
	}
	for family, cmd := range map[int]string{family4: "iptables", family6: "ip6tables"} {
		if rules := run(cmd, "-S", "INPUT"); rules != "" {
			fw[family] = append(fw[family], parseIPTables(rules))
		}
	}
	if data := run("nft", "-n", "-j", "list", "ruleset"); data != "" {
		fw.addNFT(data)
	}
	return fw
}

func (fw firewallSnapshot) describe(p api.DiagnosticPort, families int) (string, string) {
	overall, details := "", []string{}
	for _, family := range []int{family4, family6} {
		if families&family == 0 {
			continue
		}
		label := "IPv4 "
		if family == family6 {
			label = "IPv6 "
		}
		state, source := "", ""
		for _, policy := range fw[family] {
			if source == "" {
				source = policy.source
			} else if !strings.Contains(source, policy.source) {
				source += "/" + policy.source
			}
			v := policy.check(p)
			if state != "" && state != v {
				state = "unknown"
				break
			}
			state = v
		}
		switch state {
		case "pass":
			label += source + " 规则允许入站"
		case "fail":
			label += source + " 规则拒绝入站"
		case "warn":
			label += source + " 默认拒绝入站，未见放行此端口"
		case "unknown":
			label += source + " 规则复杂，需手动核对"
		default:
			state = "unknown"
			label += "无法确认本机防火墙策略"
		}
		details = append(details, label)
		if overall == "" {
			overall = state
		} else if overall != state {
			overall = "warn"
		}
	}
	return overall, strings.Join(details, "。")
}

func (policy firewallPolicy) check(p api.DiagnosticPort) string {
	for _, r := range policy.rules {
		if r.protocol != "" && r.protocol != p.Network {
			continue
		}
		if r.ports == "" {
			return r.verdict
		}
		for item := range strings.SplitSeq(r.ports, ",") {
			first, last, span := strings.Cut(item, ":")
			if !span {
				last = first
			}
			lo, e1 := strconv.Atoi(first)
			hi, e2 := strconv.Atoi(last)
			if e1 != nil || e2 != nil || lo < 0 || lo > hi || hi > 65535 {
				return "unknown"
			}
			if lo <= p.Port && p.Port <= hi {
				return r.verdict
			}
		}
	}
	return policy.fallback
}

func firewallVerdict(action string) string {
	switch strings.ToLower(action) {
	case "allow", "accept":
		return "pass"
	case "deny", "drop", "reject":
		return "fail"
	}
	return "unknown"
}

func parseUFW(text string) (fw firewallSnapshot) {
	return parseUFWFor(text, "")
}

func parseUFWFor(text, ipv4 string) (fw firewallSnapshot) {
	policies := [3]firewallPolicy{}
	rows, hasV6 := false, false
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Default: ") && strings.Contains(line, "(incoming)") {
			state := firewallVerdict(strings.Fields(line)[1])
			if state == "fail" {
				state = "warn" // UFW's summary omits before/after chains.
			}
			for _, family := range []int{family4, family6} {
				policies[family] = firewallPolicy{source: "UFW", fallback: state}
			}
		}
		if !rows {
			rows = strings.HasPrefix(line, "--")
			continue
		}
		family := family4
		if strings.Contains(line, "(v6)") {
			hasV6, family = true, family6
			line = strings.ReplaceAll(line, "(v6)", "")
		}
		// Verbose output may include a profile name after its numeric port.
		if start := strings.Index(line, " ("); start > 0 {
			if _, tail, ok := strings.Cut(line[start:], ") "); ok {
				line = line[:start] + " " + tail
			}
		}
		f := strings.Fields(line)
		// Verbose UFW uses "address port/protocol" when the destination
		// is scoped. Without a target we can only narrow down the port.
		scoped := false
		if len(f) >= 5 && family == family4 && f[3] == "IN" {
			if dst, err := netip.ParseAddr(f[0]); err == nil && dst.Is4() {
				if ipv4 != "" && ipv4 != dst.String() {
					continue
				}
				f = f[1:]
				scoped = ipv4 == ""
			}
		}
		if len(f) >= 3 && (f[2] == "OUT" || f[2] == "FWD") {
			continue
		}
		r := firewallRule{verdict: "unknown"}
		if len(f) >= 3 && f[2] == "IN" {
			if f[0] != "Anywhere" {
				r.ports, r.protocol, _ = strings.Cut(f[0], "/")
			}
			if r.protocol != "" && r.protocol != "tcp" && r.protocol != "udp" {
				r = firewallRule{verdict: "unknown"}
			} else if !scoped && len(f) == 4 && f[3] == "Anywhere" {
				r.verdict = firewallVerdict(f[1])
			}
		}
		policies[family].rules = append(policies[family].rules, r)
	}
	if policies[family4].source != "" {
		fw[family4] = []firewallPolicy{policies[family4]}
		if hasV6 {
			fw[family6] = []firewallPolicy{policies[family6]}
		}
	}
	return fw
}

func parseIPTables(text string) firewallPolicy {
	policy := firewallPolicy{source: "iptables", fallback: "unknown"}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "-P" && f[1] == "INPUT" {
			policy.fallback = firewallVerdict(f[2])
			continue
		}
		if len(f) < 4 || f[0] != "-A" || f[1] != "INPUT" {
			policy.rules = append(policy.rules, firewallRule{verdict: "unknown"})
			continue
		}
		r := firewallRule{verdict: "unknown"}
		ignore, complex := false, len(f)%2 != 0
		for i := 2; i+1 < len(f); i += 2 {
			v := f[i+1]
			switch f[i] {
			case "-p":
				r.protocol = v
				if v == "all" {
					r.protocol = ""
				}
			case "-m":
				if v != "tcp" && v != "udp" && v != "multiport" && v != "conntrack" && v != "state" {
					complex = true
				}
			case "--dport", "--dports":
				r.ports = v
			case "-i":
				ignore = v == "lo"
				complex = true
			case "--ctstate", "--state":
				ignore = v == "RELATED,ESTABLISHED" || v == "ESTABLISHED,RELATED" || v == "ESTABLISHED"
				complex = true
			case "-j":
				r.verdict = firewallVerdict(v)
			case "--reject-with":
			default:
				complex = true
			}
		}
		if strings.Contains(line, "!") {
			r, ignore = firewallRule{verdict: "unknown"}, false
		} else if complex {
			r.verdict = "unknown"
		}
		if !ignore {
			policy.rules = append(policy.rules, r)
		}
	}
	return policy
}
