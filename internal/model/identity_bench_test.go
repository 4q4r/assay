package model

// Profiling harness for the 2026-12-09 whole-project profiling pass
// (finding P2-2): measures identityKey churn over 10k representative
// nodes — varied scheme/host/port/credential/params — with no production
// logic involved.

import (
	"fmt"
	"testing"
)

func BenchmarkIdentityKey10k(b *testing.B) {
	const n = 10000
	schemes := [...]string{"vless", "trojan", "vmess", "ss"}
	ports := [...]int{443, 8443, 2053, 8080}
	nodes := make([]*Node, 0, n)
	for i := range n {
		params := map[string]string{
			"security": "reality",
			"type":     "tcp",
			"sni":      fmt.Sprintf("sni-%04d.example.com", i%997),
			"pbk":      "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE",
			"sid":      fmt.Sprintf("%04x", i%65536),
			"fp":       "chrome",
		}
		if i%3 == 0 {
			params["path"] = fmt.Sprintf("/ws/%d", i)
		}
		if i%5 == 0 {
			params["host"] = fmt.Sprintf("cdn-%02d.example.com", i%50)
		}
		nodes = append(nodes, &Node{
			Scheme: schemes[i%len(schemes)],
			Host:   fmt.Sprintf("h%05d.example.com", i%4000),
			Port:   ports[i%len(ports)],
			UUID:   fmt.Sprintf("uuid-%06d-%04x", i, i%65536),
			Params: params,
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for range b.N {
		for _, nd := range nodes {
			sink += len(identityKey(nd.Scheme, nd.Host, nd.Port, nd.UUID, nd.Params))
		}
	}
	if sink == 0 {
		b.Fatal("identityKey produced no keys")
	}
}
