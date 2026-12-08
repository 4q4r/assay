package render_test

import (
	"fmt"
	"os"
	"testing"

	"assay/internal/model"
	"assay/internal/render"
	"assay/internal/store"
)

// benchCorpus builds a production-shaped corpus of n nodes (mix of vless
// reality/tls/ws/xhttp/grpc, trojan, vmess, ss, hysteria2, plus ~5%
// unrenderable poison links) or loads a read-only corpus snapshot when
// ASSAY_BENCH_CORPUS is set (never checked into the repo).
func benchCorpus(b *testing.B, n int) []*model.Node {
	b.Helper()
	if path := os.Getenv("ASSAY_BENCH_CORPUS"); path != "" {
		nodes, err := store.ReadNodes(path)
		if err != nil {
			b.Fatalf("read ASSAY_BENCH_CORPUS %s: %v", path, err)
		}
		if len(nodes) == 0 {
			b.Fatalf("ASSAY_BENCH_CORPUS %s is empty", path)
		}
		return nodes
	}
	variants := []struct {
		scheme string
		params map[string]string
	}{
		{"vless", map[string]string{"type": "tcp", "security": "reality", "sni": "d.example", "pbk": validatePBK, "sid": "0102", "fp": "chrome"}},
		{"vless", map[string]string{"type": "ws", "security": "tls", "sni": "w.example", "path": "/ws", "host": "w.example"}},
		{"vless", map[string]string{"type": "grpc", "security": "reality", "sni": "g.example", "pbk": validatePBK, "serviceName": "svc"}},
		{"vless", map[string]string{"type": "xhttp", "security": "tls", "sni": "x.example", "path": "/xh", "mode": "auto"}},
		{"trojan", map[string]string{"type": "tcp", "security": "tls", "sni": "t.example"}},
		{"vmess", map[string]string{"type": "ws", "security": "tls", "path": "/vm", "sni": "v.example"}},
		{"ss", map[string]string{"type": "tcp", "method": "aes-256-gcm", "password": "pw"}},
		{"hysteria2", map[string]string{"sni": "hy.example"}},
		// Poison links (~11% of synthetic templates; real corpus ~2-5%):
		{"vless", map[string]string{"type": "ws", "security": "reality", "sni": "p.example", "pbk": validatePBK}},
	}
	nodes := make([]*model.Node, n)
	for i := range n {
		v := variants[i%len(variants)]
		nodes[i] = model.NewNode("bench", v.scheme, fmt.Sprintf("uuid-%d", i),
			fmt.Sprintf("n%d.example.com", i), 443, v.params)
	}
	return nodes
}

// BenchmarkValidateOutboundCorpus measures per-link pre-batch render
// validation across a production-shaped corpus (owner profiling rule
// 2026-11-27).
func BenchmarkValidateOutboundCorpus(b *testing.B) {
	corpus := benchCorpus(b, 10000)
	knobs := render.Config{TCPMaxSeg: 1360, TLSFingerprint: "chrome"}
	b.ReportAllocs()
	b.ResetTimer()
	var refused int
	for range b.N {
		refused = 0
		for _, n := range corpus {
			if err := render.ValidateOutbound(n, knobs); err != nil {
				refused++
			}
		}
	}
	b.ReportMetric(float64(len(corpus)), "nodes/op")
	if refused < 0 {
		b.Fatal("unreachable")
	}
}
