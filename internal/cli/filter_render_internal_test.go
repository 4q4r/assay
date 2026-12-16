package cli

// Unrenderable links are dropped before batching (owner ruling 2026-11-30,
// item 2). The filter stage runs the production outbound renderer in
// validation mode over every node it would otherwise keep: a refused link
// becomes a filter drop of its own class with the refusal class as detail,
// so it can never reach a probe batch and can never drive a halving ladder.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/fetch"
	"assay/internal/probe"
	"assay/internal/store"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// filterRenderFixture seeds one source carrying renderable links, a
// warnings-only link, and one link per poison class measured in the
// 2026-11-30 journal, over a private instance port band and the cli fake
// core (so the production batch factory can really run).
func filterRenderFixture(t *testing.T) (*config.Config, paths) {
	t.Helper()
	dir := t.TempDir()
	bandLo, bandHi := nextCoreTestPort(), nextCoreTestPort()
	toml := fmt.Sprintf(`
data_dir = %q

[core]
xray_bin = %q

[probe]
url = "http://127.0.0.1:9/"
batch_size = 1
threads = 1
attempts = 1
timeout = "1s"
tcp_prefilter = false
instance_port_band = "%d-%d"
`, dir, cliFakeBinary(t), bandLo, bandHi)
	tomlPath := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(tomlPath, []byte(toml), 0o644))
	cfg, err := config.Load(tomlPath)
	require.NoError(t, err)
	p := newPaths(cfg)
	require.NoError(t, os.MkdirAll(filepath.Join(p.cacheDir, "src-a"), 0o750))
	links := []string{
		"vless://uuid-1@a.example.com:443?security=reality&sni=a.example&pbk=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE&sid=0001&fp=chrome#good-reality",
		"vless://uuid-b@deb.example.com:443?security=tls&type=ws#good-tls-ws",
		"vless://uuid-w@w.example.com:443?security=tls&type=tcp&unknownParam=x#warnings-only",
		"vless://uuid-p@p.example.com:443?security=reality&sni=p.example&pbk=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI&sid=0002&type=ws#poison-reality-on-ws",
		"vless://uuid-q@q.example.com:443?security=tls&type=http#poison-type-http",
		"vless://uuid-r@r.example.com:443?security=reality&sni=r.example&sid=0003#poison-reality-no-pbk",
	}
	require.NoError(t, os.WriteFile(filepath.Join(p.cacheDir, "src-a", "links.txt"),
		[]byte(strings.Join(links, "\n")+"\n"), 0o600))
	manifest := fetchManifest{Sources: map[string][]fetch.FetchedFile{
		"src-a": {{Source: "src-a", Path: "links.txt"}},
	}}
	//nolint:musttag // fetchManifest has JSON tags; musttag false positive (same as the fused fixture)
	mb, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, store.WriteManifest(p.manifest, mb))
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })
	return cfg, p
}

func TestRunFilterDropsUnrenderableLinksWithReasonBreakdown(t *testing.T) {
	cfg, p := filterRenderFixture(t)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	require.NoError(t, runParse(cmd, cfg))

	nodes, err := store.ReadNodes(p.nodes)
	require.NoError(t, err)
	require.Len(t, nodes, 6, "parse output stays the source truth: every link is parsed")

	out.Reset()
	require.NoError(t, runFilter(cmd, cfg, 0))

	kept, err := store.ReadNodes(p.filtered)
	require.NoError(t, err)
	hosts := make([]string, 0, len(kept))
	for _, n := range kept {
		hosts = append(hosts, n.Host)
	}
	assert.Equal(t, []string{"a.example.com", "deb.example.com", "w.example.com"}, hosts,
		"the three renderable links are kept, in order; the warnings-only link passes")

	var line string
	for l := range strings.SplitSeq(out.String(), "\n") {
		if strings.HasPrefix(l, "filter complete:") {
			line = l
		}
	}
	assert.Equal(t, fmt.Sprintf(
		"filter complete: 3 kept, 3 dropped map[unrenderable:3] "+
			"(unrenderable: map[reality-network:1 reality-no-pbk:1 transport-type:1]) → %s", p.filtered), line,
		"one line: the drop class with its per-reason breakdown")
}

// TestProbeWaveNeverHalvesOnRenderRefusal: through the PRODUCTION batch
// factory (the real renderer + the fake core) the filtered set boots every
// batch — zero batch failures, zero halving lines — while the same nodes
// WITHOUT the filter-stage drop drive the ladder to its floor.
func TestProbeWaveNeverHalvesOnRenderRefusal(t *testing.T) {
	cfg, p := filterRenderFixture(t)
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	require.NoError(t, runParse(cmd, cfg))
	require.NoError(t, runFilter(cmd, cfg, 0))

	out.Reset()
	require.NoError(t, runProbe(cmd, cfg, 0, false, nil, nil))
	wave := out.String()
	assert.NotContains(t, wave, "failed as a batch", "no batch fails: nothing unrenderable reaches a batch")
	assert.NotContains(t, wave, "adaptive halving")
	assert.NotContains(t, wave, "halving floor")
	assert.Contains(t, wave, "probe complete: 0/3 alive — really probed 3 of 3 candidates; "+
		"pre-filter-dropped 0 (none; failed verdict, never probed); carried over without a verdict 0; skipped 0",
		"every filtered candidate is really probed")

	// Contrast: the unfiltered parse output through the same factory.
	all, err := store.ReadNodes(p.nodes)
	require.NoError(t, err)
	var log bytes.Buffer
	opts := probeOptions(cfg, false)
	opts.TCPPrefilter = func() *bool { v := false; return &v }()
	opts.Progress = &log
	_, err = probe.RunWithBatchFactory(context.Background(), all,
		newProbeFactory(cfg, p), newProbeBatchFactory(cfg, p), opts, "")
	require.NoError(t, err)
	assert.Equal(t, 3, strings.Count(log.String(), "halving floor 20 reached"),
		"without the filter-stage drop each poison link fails its batch and reaches the floor")
	assert.Contains(t, log.String(), "tcp/xhttp/grpc", "the reality-on-ws refusal is the cause")
	assert.Contains(t, log.String(), "no pbk")
	assert.Contains(t, log.String(), `type="http"`)
}
