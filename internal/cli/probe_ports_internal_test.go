package cli

// Port-aware batch formation and real multi-inbound port reservation end to end
// through runProbe (owner ruling 2026-11-30, item 3). Drives the real
// checker.StartTempXrayBatch reservation ledger with the cli fake core in
// serve_all mode (every inbound port of a batch is really bound).

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/store"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allocTestBand reserves a contiguous slice of 2*pairs ports from the cli
// suite's disjoint 21800-21999 test band.
func allocTestBand(pairs int) (int, int) {
	lo := nextCoreTestPort()
	hi := lo + 1
	for i := 1; i < pairs; i++ {
		hi = nextCoreTestPort() + 1
	}
	return lo, hi
}

func probePortsFixture(
	t *testing.T, nodeCount, threads, batchConc, bandLo, bandHi int,
) (*config.Config, paths) {
	t.Helper()
	dir := t.TempDir()
	toml := fmt.Sprintf(`
data_dir = %q

[core]
xray_bin = %q

[probe]
url = "http://127.0.0.1:9/"
batch_size = 1000
threads = %d
batch_concurrency = %d
attempts = 1
timeout = "1s"
tcp_prefilter = false
instance_port_band = "%d-%d"
`, dir, cliFakeBinaryAll(t), threads, batchConc, bandLo, bandHi)
	tomlPath := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(tomlPath, []byte(toml), 0o644))
	cfg, err := config.Load(tomlPath)
	require.NoError(t, err)
	p := newPaths(cfg)
	require.NoError(t, os.MkdirAll(p.dataDir, 0o750))
	nodes := make([]*model.Node, 0, nodeCount)
	for i := range nodeCount {
		n := model.NewNode("src", "vless", fmt.Sprintf("uuid-%d", i),
			fmt.Sprintf("n%d.example.com", i), 443,
			map[string]string{"type": "tcp", "security": "tls"})
		nodes = append(nodes, n)
	}
	require.NoError(t, store.WriteNodes(p.filtered, nodes))
	// runProbe re-points the process-wide instance port band from the config;
	// restore the default afterwards so later tests in this binary never
	// inherit a 6- or 8-port band.
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })
	return cfg, p
}

// TestProbeWavePortAwareFormationWaitsAndNeverLeaks drives real multi-inbound
// boots where 3 concurrent workers demand 6 ports (chunks of 2) while 4 of the
// 8 band ports are held by foreign listeners (leaving only 4 bindable ports):
// the 3rd worker WAITS on the reservation ledger instead of failing or
// halving, every candidate is really probed, and zero ports remain held after
// the wave.
func TestProbeWavePortAwareFormationWaitsAndNeverLeaks(t *testing.T) {
	bandLo, bandHi := allocTestBand(4) // 8 contiguous ports
	// Occupy the top 4 ports as foreign listeners: 4 bindable ports remain.
	var lc net.ListenConfig
	for p := bandLo + 4; p <= bandHi; p++ {
		ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
	}

	cfg, _ := probePortsFixture(t, 12, 3, 2, bandLo, bandHi)
	out := &syncBuffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(out)

	require.NoError(t, runProbe(cmd, cfg, 0, false, nil, nil))
	wave := out.String()

	assert.Contains(t, wave,
		"probe batch formation: 6 batches of up to 2 nodes (configured batch_size 1000 clamped to 8-port band across 3 workers)")
	assert.Contains(t, wave, "probe port waits:",
		"3 workers needing 2 ports each over 4 free ports must wait and report the wait")
	assert.Contains(t, wave,
		"probe complete: 0/12 alive — really probed 12 of 12 candidates; "+
			"pre-filter-dropped 0 (none; failed verdict, never probed); carried over without a verdict 0; skipped 0")
	assert.NotContains(t, wave, "adaptive halving")
	assert.NotContains(t, wave, "halving floor")
	assert.Zero(t, checker.ReservedInstancePorts(), "every batch released its ports")
}

// TestProbeWavePermanentPortShortageCarriesOverWithoutVerdict: when foreign
// listeners hold all but 1 port of a 6-port band and formation needs 2-node
// chunks (share 3, width 2 → 2), every chunk fails fast on ErrPortBandExhausted
// and carries over as no-port with ZERO verdicts written to the store.
func TestProbeWavePermanentPortShortageCarriesOverWithoutVerdict(t *testing.T) {
	bandLo, bandHi := allocTestBand(3) // 6 contiguous ports
	var lc net.ListenConfig
	for p := bandLo + 1; p <= bandHi; p++ {
		ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err)
		t.Cleanup(func() { _ = ln.Close() })
	}

	cfg, p := probePortsFixture(t, 6, 2, 2, bandLo, bandHi)
	out := &syncBuffer{}
	cmd := &cobra.Command{}
	cmd.SetOut(out)

	require.NoError(t, runProbe(cmd, cfg, 0, false, nil, nil))
	wave := out.String()

	assert.Contains(t, wave,
		"probe carry-over: 6 nodes carried over without a verdict (no real probe outcome this wave; stored state unchanged): no-port 6, instance-boot 0, wave-ended 0")
	assert.Contains(t, wave,
		"probe complete: 0/0 alive — really probed 0 of 6 candidates; "+
			"pre-filter-dropped 0 (none; failed verdict, never probed); carried over without a verdict 6; skipped 0")
	_, statErr := os.Stat(p.probeResults)
	require.ErrorIs(t, statErr, os.ErrNotExist, "no verdict written when every node carried over as no-port")
	assert.Zero(t, checker.ReservedInstancePorts())
}
