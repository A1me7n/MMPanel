package main

import (
	"encoding/json"
	"strconv"
)

// Restrict nft inference to simple base input chains. JSON avoids parsing
// user-controlled comments as rules or assuming a particular table name.
func (fw *firewallSnapshot) addNFT(data string) {
	var doc struct {
		Nftables []struct {
			Chain *struct{ Family, Table, Name, Hook, Policy string }
			Rule  *struct {
				Family, Table, Chain string
				Expr                 []map[string]json.RawMessage
			}
		}
	}
	if json.Unmarshal([]byte(data), &doc) != nil {
		return
	}
	type key struct{ family, table, chain string }
	chains := map[key]firewallPolicy{}
	for _, item := range doc.Nftables {
		if c := item.Chain; c != nil && c.Hook == "input" {
			chains[key{c.Family, c.Table, c.Name}] = firewallPolicy{source: "nft", fallback: firewallVerdict(c.Policy)}
		}
	}
	for _, item := range doc.Nftables {
		if r := item.Rule; r != nil {
			k := key{r.Family, r.Table, r.Chain}
			if policy, ok := chains[k]; ok {
				policy.rules = append(policy.rules, nftRule(r.Expr))
				chains[k] = policy
			}
		}
	}
	for k, policy := range chains {
		if k.family == "ip" || k.family == "inet" {
			fw[family4] = append(fw[family4], policy)
		}
		if k.family == "ip6" || k.family == "inet" {
			fw[family6] = append(fw[family6], policy)
		}
	}
}

func nftRule(expr []map[string]json.RawMessage) firewallRule {
	r := firewallRule{verdict: "unknown"}
	for _, e := range expr {
		if len(e) != 1 {
			return r
		}
		for op, value := range e {
			switch op {
			case "counter":
			case "accept", "drop", "reject":
				r.verdict = firewallVerdict(op)
				return r
			case "match":
				var match struct {
					Op   string
					Left struct {
						Payload struct{ Protocol, Field string }
					}
					Right uint16
				}
				if json.Unmarshal(value, &match) != nil || match.Op != "==" || match.Left.Payload.Field != "dport" || r.protocol != "" {
					return r
				}
				switch match.Left.Payload.Protocol {
				case "tcp", "udp":
					r.protocol = match.Left.Payload.Protocol
					r.ports = strconv.Itoa(int(match.Right))
				default:
					return r
				}
			default:
				return r
			}
		}
	}
	return r
}
