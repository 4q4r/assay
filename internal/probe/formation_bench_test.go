package probe

import (
	"context"
	"fmt"
	"testing"
	"time"

	"assay/internal/model"
)

func BenchmarkEffectiveBatchSize(b *testing.B) {
	opts := Options{
		Threads:          20,
		BatchConcurrency: 10,
		portBandSize:     func() int { return 500 },
	}
	b.ReportAllocs()
	var sink int
	for range b.N {
		eff, _, _, _ := effectiveBatchSize(opts, 1000)
		sink += eff
	}
	if sink == 0 {
		b.Fatal("unreachable")
	}
}

// BenchmarkWaveBatchFormationAndSettle measures port-aware batch formation,
// worker dispatch, and settleWave accounting over a 1,000-node wave using an
// in-process loopback SOCKS fixture (hermetic).
func BenchmarkWaveBatchFormationAndSettle(b *testing.B) {
	site := healthySite(&testing.T{})
	b.Cleanup(site.Close)
	socks := newSocksServer(&testing.T{}, site.Listener.Addr().String())
	b.Cleanup(func() { _ = socks.Close() })

	nodes := make([]*model.Node, 1000)
	for i := range nodes {
		nodes[i] = model.NewNode("bench", "vless", fmt.Sprintf("uuid-%d", i),
			fmt.Sprintf("b%d.example.com", i), 443,
			map[string]string{"security": "tls", "type": "tcp"})
	}
	bf := func(_ context.Context, batch []*model.Node) (BatchSocksInstance, error) {
		addrs := make([]string, len(batch))
		for i := range addrs {
			addrs[i] = socks.Addr()
		}
		return &fakeBatchInstance{addrs: addrs}, nil
	}
	opts := Options{
		Timeout:          2 * time.Second,
		Threads:          20,
		BatchSize:        1000,
		BatchConcurrency: 10,
		URL:              site.URL,
		Attempts:         1,
		ExitProbe:        falsePtr(),
		TCPPrefilter:     prefilterOff(),
		portBandSize:     func() int { return 500 },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		var rep WaveReport
		opts.Report = &rep
		res, err := RunWithBatchFactory(context.Background(), nodes, nil, bf, opts, "")
		if err != nil {
			b.Fatal(err)
		}
		if len(res) != len(nodes) || rep.Probed != len(nodes) {
			b.Fatalf("unexpected wave outcome: res=%d probed=%d", len(res), rep.Probed)
		}
	}
}
