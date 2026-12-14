package cli

// Owner ruling «А» (2026-11-30): the cheap TCP pre-filter dial IS a check.
// A candidate whose endpoint fails the dial gets a real FAILED verdict in
// that wave and must follow the SAME store path as a real probe failure
// through every consumer — selection admission, prune, the known-alive set
// — while staying distinguishable by its failure kind and never reaching
// the probe timeout calibration. These pins run the REAL probe stage
// (runProbe, the cli fake core, a private instance port band) over a
// previously-alive fixture and then read the store files.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"assay/internal/checker"
	"assay/internal/config"
	"assay/internal/geo"
	"assay/internal/model"
	"assay/internal/probe"
	"assay/internal/prune"
	"assay/internal/store"
	"assay/internal/testutil"
	"assay/internal/timeoutcal"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rulingARefusedPort returns a loopback port that by construction refuses
// connections for the rest of the test, and is not in exclude. Exclusions keep
// multi-node fixtures' scheme|host|port identities pairwise distinct:
// geo-base stores ONE record per identity, so two roles sharing an endpoint
// would collapse into a single tag. The platform arm (a held bind on linux and
// windows, a closed documented test-band port elsewhere) lives in
// internal/testutil: it removes the freed-port window the old
// bind-close-verify helper left for this package's own :0 listeners (the
// 2026-12-12 CI flake), and the refusal is re-verified here so an arm that
// does not hold fails at the fixture. The shared gate is deliberately stricter
// than the loop it replaced: a dial timeout counts as "not provably refused"
// and disqualifies the candidate, where the former local helper accepted any
// dial failure, a dropped SYN included, as a refusal. The exclusive arm
// additionally proves that no competing bind can take the port; the closed-band
// arm proves the port lies in the documented band.
func rulingARefusedPort(t *testing.T, exclude ...int) int {
	t.Helper()
	skip := make(map[int]bool, len(exclude))
	for _, port := range exclude {
		skip[port] = true
	}
	for range 32 {
		port, exclusive, release, err := testutil.AcquireRefusedEndpoint()
		require.NoError(t, err, "%s arm: obtain a refused loopback endpoint", testutil.RefusedArm)
		if release != nil {
			t.Cleanup(release)
		}
		if skip[port] {
			continue
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		if refused, why := testutil.DialRefused("127.0.0.1", port); !refused {
			t.Fatalf("%s endpoint %s did not refuse a connect (%s)", testutil.RefusedArm, addr, why)
		}
		if exclusive {
			var lc net.ListenConfig
			if ln, lerr := lc.Listen(context.Background(), "tcp", addr); lerr == nil {
				_ = ln.Close()
				t.Fatalf("%s endpoint %s accepted a second bind — the port is not exclusive", testutil.RefusedArm, addr)
			}
			return port
		}
		require.GreaterOrEqual(t, port, testutil.RefusedBandLow,
			"%s arm: the closed port is in the documented test band", testutil.RefusedArm)
		require.LessOrEqual(t, port, testutil.RefusedBandHigh,
			"%s arm: the closed port is in the documented test band", testutil.RefusedArm)
		return port
	}
	t.Fatal("no verifiably refused loopback port")
	return 0
}

// rulingAFixture is one hermetic probe-stage data dir: the cli fake core as
// the core binary, a private instance port band, and a seeded store.
type rulingAFixture struct {
	t     *testing.T
	cfg   *config.Config
	p     paths
	site  *httptest.Server
	band  [2]int
	nodes map[string]*model.Node
	geo   map[string]*model.GeoRecord
	stamp string // the fixed "previous PASS" timestamp of every seeded node
}

func (f *rulingAFixture) node(role string, port int) *model.Node {
	t := f.t
	t.Helper()
	n := model.NewNode("plug-a", "vless", "uuid-ra-"+role, "127.0.0.1", port,
		map[string]string{"security": "tls", "type": "tcp"})
	f.nodes[role] = n
	f.geo[role] = &model.GeoRecord{
		Tag: "pool-de-" + role, Source: "plug-a", Scheme: n.Scheme, Host: n.Host, Port: n.Port,
		IP: "203.0.113.10", Country: "de", City: "Berlin", ASN: "AS51167", ASName: "CONTABO",
		ISP: "Contabo GmbH", GeoSource: "self-report",
		FirstSeen: f.stamp, LastSeen: f.stamp, LastProbe: f.stamp,
		RTTMs: 120, Alive: true,
	}
	return n
}

// newRulingAFixture seeds every node with a previous PASS (journal and
// geo record) older than skip_fresh_within but inside geo.ttl: selectable
// by its old PASS before the wave.
func newRulingAFixture(t *testing.T) *rulingAFixture {
	t.Helper()
	dir := t.TempDir()
	f := &rulingAFixture{
		t: t, nodes: map[string]*model.Node{}, geo: map[string]*model.GeoRecord{},
		stamp: time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second).Format(time.RFC3339),
	}
	f.site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	t.Cleanup(f.site.Close)
	// Two allocations from the package's disjoint test-port sequence bound a
	// private three-port band (P, P+1, P+2): never the live daemon's 18xxx.
	f.band[0] = nextCoreTestPort()
	f.band[1] = nextCoreTestPort()
	toml := fmt.Sprintf(`
data_dir = %q

[core]
xray_bin = %q

[probe]
url = %q
batch_size = 1
threads = 1
attempts = 1
timeout = "2s"
skip_fresh_within = "1h"
tcp_prefilter_timeout = "1s"
instance_port_band = "%d-%d"

[geo]
ttl = "24h"
`, dir, cliFakeBinary(t), f.site.URL, f.band[0], f.band[1])
	tomlPath := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(tomlPath, []byte(toml), 0o644))
	cfg, err := config.Load(tomlPath)
	require.NoError(t, err)
	f.cfg = cfg
	f.p = newPaths(cfg)
	// Restore the default 500-port band after runProbe mutates the process-wide
	// port band so later tests in this binary never inherit a 3-port band.
	t.Cleanup(func() { _ = checker.SetPortBand(18500, 18999) })
	return f
}

// seed writes the store the probe stage reads: filtered.jsonl, the journal
// (a previous PASS per node), geo-base.jsonl, and the known-alive set.
func (f *rulingAFixture) seed(knownAlive map[string]store.KnownAliveRecord) {
	t := f.t
	t.Helper()
	roles := make([]*model.Node, 0, len(f.nodes))
	records := make([]*model.GeoRecord, 0, len(f.nodes))
	passes := make([]store.ProbeResult, 0, len(f.nodes))
	stamp, err := time.Parse(time.RFC3339, f.stamp)
	require.NoError(t, err)
	for role, n := range f.nodes {
		roles = append(roles, n)
		records = append(records, f.geo[role])
		checkedAt := stamp
		if role == "sf" {
			// The skip_fresh_within role: its PASS is INSIDE the window.
			checkedAt = time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
		}
		// The store's own invariant: a record's last_probe IS the CheckedAt
		// of the journal verdict that last touched it.
		f.geo[role].LastProbe = checkedAt.Format(time.RFC3339)
		passes = append(passes, store.ProbeResult{
			Key: n.Key, Host: n.Host, Alive: true, Status: "passed",
			Checks: 2, TotalChecks: 2, RTTMs: 120, CheckedAt: checkedAt,
		})
	}
	require.NoError(t, store.WriteNodes(f.p.filtered, roles))
	require.NoError(t, store.WriteGeoSorted(f.p.geoBase, records))
	require.NoError(t, store.AppendProbeResults(f.p.probeResults, passes))
	if knownAlive != nil {
		require.NoError(t, store.WriteKnownAlive(f.p.knownAlive, knownAlive))
	}
}

// wave runs the real probe stage over the data dir and returns its output.
func (f *rulingAFixture) wave(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	require.NoError(t, runProbe(cmd, f.cfg, 0, false, nil, nil))
	return out.String()
}

// journalLines returns the raw journal lines keyed by node key.
func (f *rulingAFixture) journalLines(t *testing.T) map[string]string {
	t.Helper()
	return rulingALinesByKey(t, f.p.probeResults, func(line string) (string, error) {
		var r store.ProbeResult
		err := json.Unmarshal([]byte(line), &r)
		return r.Key, err
	})
}

// geoLines returns the raw geo-base lines keyed by tag.
func (f *rulingAFixture) geoLines(t *testing.T) map[string]string {
	t.Helper()
	return rulingALinesByKey(t, f.p.geoBase, func(line string) (string, error) {
		var r model.GeoRecord
		err := json.Unmarshal([]byte(line), &r)
		return r.Tag, err
	})
}

func rulingALinesByKey(t *testing.T, path string, keyOf func(string) (string, error)) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	out := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, err := keyOf(line)
		require.NoError(t, err)
		out[key] = line
	}
	return out
}

// assertLivenessUntouched requires the entire row to survive an unprobed
// wave, including bookkeeping: old evidence cannot count as a new PASS.
func assertLivenessUntouched(t *testing.T, role, before, after string) {
	t.Helper()
	assert.Equal(t, before, after, "role %s: unprobed geo row stays byte-identical", role)
}

var rulingACompleteLine = regexp.MustCompile(
	`(?m)^probe complete: (\d+)/(\d+) alive — really probed (\d+) of (\d+) candidates; ` +
		`pre-filter-dropped (\d+) \((.*); failed verdict, never probed\); ` +
		`carried over without a verdict (\d+); skipped (\d+) → (.+)$`)

// requireCompleteLine pins the wave summary line (ruling (f), plus the
// controller's 2026-12-02 addition): the alive ratio counts really-probed
// nodes only, the pre-filter drop is a separate, explicit number, and the
// cheap-dial drop carries its per-reason split on the SAME line, so a mass
// refusal wave reads at a glance. reasons is the expected split text
// ("refused 1", or "none" when nothing was dropped).
func requireCompleteLine(
	t *testing.T, out string, probed, candidates, dropped, carried, skipped int, reasons string,
) {
	t.Helper()
	m := rulingACompleteLine.FindStringSubmatch(out)
	require.NotNil(t, m, "probe complete line missing; output:\n%s", out)
	numGroups := []string{m[1], m[2], m[3], m[4], m[5], m[7], m[8]}
	got := make([]int, 0, len(numGroups))
	for _, g := range numGroups {
		n, err := strconv.Atoi(g)
		require.NoError(t, err)
		got = append(got, n)
	}
	assert.Equal(t, []int{0, probed, probed, candidates, dropped, carried, skipped}, got)
	assert.Equal(t, reasons, m[6], "the per-reason split of the cheap-dial drop")
	assert.Equal(t, probed+dropped+carried+skipped, candidates,
		"the four rows sum to the candidate count")
}

// TestPrefilterVerdictFollowsProbeFailurePath: one real wave (the fake core
// refuses every CONNECT) over four previously-alive nodes:
//   - PF: the endpoint refuses the pre-filter dial — a pre-filter verdict;
//   - RD: the endpoint answers the dial, the probe fails — a real failure;
//   - KA: known-alive inside its TTL on a dead endpoint — skipped, not dialled;
//   - SF: a fresh PASS on a dead endpoint — skipped (skip_fresh_within).
//
// PF and RD must land on the same path: journal death, geo death, rejected by
// selection, consumed by prune. KA and SF keep their old PASS untouched and
// stay selectable.
func TestPrefilterVerdictFollowsProbeFailurePath(t *testing.T) {
	f := newRulingAFixture(t)
	_, sitePortStr, err := net.SplitHostPort(f.site.Listener.Addr().String())
	require.NoError(t, err)
	sitePort, err := strconv.Atoi(sitePortStr)
	require.NoError(t, err)
	// Endpoint identities must be pairwise distinct: geo-base keeps ONE
	// record per scheme|host|port identity (the store's merge contract), so
	// two roles sharing a port would collapse into a single tag and flake
	// the per-role geo assertions. Exclude every endpoint already handed
	// out (plus the site's): the OS may otherwise reuse a just-closed
	// ephemeral port for the next refused-port probe (measured: ~0.05% of
	// three-port draws locally; the CI flake of 2026-12-12 / run
	// 48995608121 failed exactly this way at the pool-de-pf geo line).
	deadA := rulingARefusedPort(t, sitePort)
	deadB := rulingARefusedPort(t, sitePort, deadA)
	deadC := rulingARefusedPort(t, sitePort, deadA, deadB)
	seenPorts := map[int]bool{}
	for _, port := range []int{deadA, deadB, deadC, sitePort} {
		require.False(t, seenPorts[port],
			"fixture endpoints share port %d: geo-base keeps ONE record per identity, so two roles would collapse into one tag", port)
		seenPorts[port] = true
	}
	pf := f.node("pf", deadA)
	rd := f.node("rd", sitePort)
	ka := f.node("ka", deadB)
	f.node("sf", deadC)
	now := time.Now().UTC()
	f.seed(map[string]store.KnownAliveRecord{
		ka.Key: {Key: ka.Key, Host: ka.Host, LastSeen: now.Add(-10 * time.Minute), LastStatus: "passed"},
	})

	journalBefore := f.journalLines(t)
	geoBefore := f.geoLines(t)

	out := f.wave(t)

	// (f) the summary line, with the cheap-dial drop reason on the same line.
	requireCompleteLine(t, out, 1, 4, 1, 0, 2, "refused 1")
	assert.Contains(t, out, "probe carry-over: 0 nodes carried over without a verdict "+
		"(no real probe outcome this wave; stored state unchanged): no-port 0, instance-boot 0, wave-ended 0")

	// The journal: PF carries the pre-filter verdict, RD the real failure.
	journalAfter := f.journalLines(t)
	var pfRec, rdRec store.ProbeResult
	require.NoError(t, json.Unmarshal([]byte(journalAfter[pf.Key]), &pfRec))
	require.NoError(t, json.Unmarshal([]byte(journalAfter[rd.Key]), &rdRec))
	assert.False(t, pfRec.Alive)
	assert.Equal(t, "failed", pfRec.Status)
	assert.Equal(t, probe.FailureKindPrefilter, pfRec.FailureKind, "distinguishable: its own kind")
	assert.Contains(t, pfRec.Reason, "tcp pre-filter: refused", "the drop reason travels in Reason")
	assert.False(t, rdRec.Alive)
	assert.Equal(t, "failed", rdRec.Status)
	assert.NotEmpty(t, rdRec.FailureKind, "RD carries its real probe failure kind")
	assert.NotEqual(t, probe.FailureKindPrefilter, rdRec.FailureKind, "RD is a real probe failure, not a pre-filter verdict")
	for _, role := range []string{"ka", "sf"} {
		key := f.nodes[role].Key
		assert.Equal(t, journalBefore[key], journalAfter[key],
			"role %s: a skipped node's record is untouched", role)
	}
	assert.NotEqual(t, journalBefore[pf.Key], journalAfter[pf.Key], "the old PASS is superseded")

	// The geo base: both deaths are stamped the same way.
	geoAfter := f.geoLines(t)
	var pfGeo, rdGeo model.GeoRecord
	require.NoError(t, json.Unmarshal([]byte(geoAfter["pool-de-pf"]), &pfGeo))
	require.NoError(t, json.Unmarshal([]byte(geoAfter["pool-de-rd"]), &rdGeo))
	for name, g := range map[string]model.GeoRecord{"pf": pfGeo, "rd": rdGeo} {
		assert.False(t, g.Alive, "%s: geo death", name)
		probeAt, err := time.Parse(time.RFC3339, g.LastProbe)
		require.NoError(t, err)
		assert.WithinDuration(t, now, probeAt, time.Minute, "%s: last_probe is this wave's", name)
		assert.Zero(t, g.RTTMs)
		assert.Zero(t, g.SpeedBPS)
	}
	for _, role := range []string{"ka", "sf"} {
		assertLivenessUntouched(t, role, geoBefore["pool-de-"+role], geoAfter["pool-de-"+role])
	}

	// (e) the calibration counts really-probed nodes only.
	cal, err := timeoutcal.Load(f.p.dataDir)
	require.NoError(t, err)
	require.NotEmpty(t, cal.Probe.Global.History)
	assert.Equal(t, 1, cal.Probe.Global.History[len(cal.Probe.Global.History)-1].N,
		"one really-probed sample: the pre-filter verdict is not a probe")

	// Consumer 1 — prune: same wave behaviour as a real failure (a fresh
	// death is kept until dead_after).
	var pruneOut bytes.Buffer
	pruneCmd := &cobra.Command{}
	pruneCmd.SetOut(&pruneOut)
	require.NoError(t, runPruneStage(pruneCmd, f.cfg, nil))
	assert.Contains(t, pruneOut.String(), "prune: nothing to remove (4 records checked")

	// Consumer 2 — selection: PF and RD are rejected; KA and SF keep their
	// old PASS and stay selectable.
	var selectOut bytes.Buffer
	selectCmd := &cobra.Command{}
	selectCmd.SetOut(&selectOut)
	require.NoError(t, runSelect(selectCmd, f.cfg, nil))
	sel, err := store.ReadSelection(f.p.selection)
	require.NoError(t, err)
	selected := map[string]bool{}
	for _, sn := range sel.Nodes {
		selected[sn.Key] = true
	}
	assert.False(t, selected[pf.Key], "a pre-filter verdict is not selectable")
	assert.False(t, selected[rd.Key], "a real probe failure is not selectable")
	assert.True(t, selected[ka.Key], "a known-alive skip keeps its old PASS and stays selectable")
	assert.True(t, selected[f.nodes["sf"].Key], "a fresh skip keeps its old PASS and stays selectable")
	assert.Len(t, sel.Nodes, 2)

	// Consumer 1 again — prune consumes the pre-filter death exactly like
	// the real one once dead_after has passed.
	records, err := store.ReadGeo(f.p.geoBase)
	require.NoError(t, err)
	identities := map[string]bool{}
	for _, n := range f.nodes {
		identities[model.GeoIdentityOf(n.Scheme, n.Host, n.Port)] = true
	}
	kept, removed, report := prune.Select(records, identities, prune.Options{
		DeadAfter: 48 * time.Hour, TTL: 24 * time.Hour, Now: time.Now().UTC().Add(49 * time.Hour),
	})
	removedTags := map[string]bool{}
	for _, r := range removed {
		removedTags[r.Tag] = true
	}
	assert.Equal(t, 2, report.RemovedDead, "exactly the two deaths")
	assert.True(t, removedTags["pool-de-pf"], "the pre-filter death is consumed by prune")
	assert.True(t, removedTags["pool-de-rd"], "the real death is consumed by prune")
	assert.Len(t, kept, 2)
}

// TestCarryOverNoPortKeepsNodeSelectable: the no-port carry-over (the
// infrastructure class): with the instance band fully occupied the node is
// never probed, writes nothing, and keeps its old PASS and its place in the
// selection.
func TestCarryOverNoPortKeepsNodeSelectable(t *testing.T) {
	f := newRulingAFixture(t)
	_, sitePortStr, err := net.SplitHostPort(f.site.Listener.Addr().String())
	require.NoError(t, err)
	sitePort, err := strconv.Atoi(sitePortStr)
	require.NoError(t, err)
	np := f.node("np", sitePort) // answers the pre-filter dial; needs an instance port
	f.seed(nil)

	// Occupy every port of the fixture's band: no instance can boot.
	var holders []net.Listener
	for p := f.band[0]; p <= f.band[1]; p++ {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err)
		holders = append(holders, ln)
	}
	t.Cleanup(func() {
		for _, ln := range holders {
			_ = ln.Close()
		}
	})

	journalBefore := f.journalLines(t)
	geoBefore := f.geoLines(t)

	out := f.wave(t)

	requireCompleteLine(t, out, 0, 1, 0, 1, 0, "none")
	assert.Contains(t, out, "probe carry-over: 1 nodes carried over without a verdict "+
		"(no real probe outcome this wave; stored state unchanged): no-port 1, instance-boot 0, wave-ended 0")
	assert.Contains(t, out, "[probe].instance_port_band", "the remedy is named")
	assert.Equal(t, journalBefore, f.journalLines(t), "no verdict: the journal is untouched")
	assertLivenessUntouched(t, "np", geoBefore["pool-de-np"], f.geoLines(t)["pool-de-np"])

	var selectOut bytes.Buffer
	selectCmd := &cobra.Command{}
	selectCmd.SetOut(&selectOut)
	require.NoError(t, runSelect(selectCmd, f.cfg, nil))
	sel, err := store.ReadSelection(f.p.selection)
	require.NoError(t, err)
	require.Len(t, sel.Nodes, 1)
	assert.Equal(t, np.Key, sel.Nodes[0].Key, "the carried-over node keeps its old PASS and stays selectable")
}

// TestKnownAliveSetIgnoresBothFailureKinds documents the consumer-3 trace
// (ruling (d)): at base a real probe failure does NOT evict a known-alive
// entry — updateKnownAliveSet only reads alive results — so the pre-filter
// verdict must not either. Same path, pinned; changing it is an owner
// decision (report section 10).
func TestKnownAliveSetIgnoresBothFailureKinds(t *testing.T) {
	now := time.Now().UTC()
	rdKey, pfKey := "real-failure-key", "prefilter-verdict-key"
	ka := map[string]store.KnownAliveRecord{
		rdKey: {Key: rdKey, Host: "rd.example.com", LastSeen: now.Add(-time.Minute), LastStatus: "passed", AliveStreak: 3},
		pfKey: {Key: pfKey, Host: "pf.example.com", LastSeen: now.Add(-time.Minute), LastStatus: "passed", AliveStreak: 5},
	}
	results := []store.ProbeResult{
		{Key: rdKey, Alive: false, Status: "failed", FailureKind: "dial-fail", CheckedAt: now},
		{Key: pfKey, Alive: false, Status: "failed", FailureKind: probe.FailureKindPrefilter, CheckedAt: now},
	}
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	require.NoError(t, updateKnownAliveSet(cmd, probe.Options{KnownAliveTTL: 2 * time.Hour}, ka,
		map[string]bool{rdKey: true, pfKey: true}, results, now))

	assert.Equal(t, 3, ka[rdKey].AliveStreak, "a real probe failure does not evict or touch the entry (base behaviour)")
	assert.Equal(t, 5, ka[pfKey].AliveStreak, "the pre-filter verdict follows the same path: no eviction")
	assert.Contains(t, ka, rdKey)
	assert.Contains(t, ka, pfKey)
}

func TestUnprobedWavePreservesCalibrationBytes(t *testing.T) {
	for _, mode := range []string{"infrastructure-carry", "prefilter-drop"} {
		t.Run(mode, func(t *testing.T) {
			f := newRulingAFixture(t)
			port := rulingARefusedPort(t)
			if mode == "infrastructure-carry" {
				port = f.site.Listener.Addr().(*net.TCPAddr).Port
				for p := f.band[0]; p <= f.band[1]; p++ {
					ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp",
						net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
					require.NoError(t, err)
					t.Cleanup(func() { _ = ln.Close() })
				}
			}
			f.node("unprobed", port)
			f.seed(nil)
			require.True(t, f.cfg.Probe.CalibrationEnabled)
			require.NoError(t, timeoutcal.Update(f.p.dataDir, "probe", timeoutcal.Observation{
				Key: "global", Total: 100, RTTsMs: []float64{100, 200}, At: time.Now().UTC(),
			}))
			path := filepath.Join(f.p.dataDir, "timeout-calibration.json")
			before, err := os.ReadFile(path)
			require.NoError(t, err)
			out := f.wave(t)
			if mode == "infrastructure-carry" {
				requireCompleteLine(t, out, 0, 1, 0, 1, 0, "none")
			} else {
				requireCompleteLine(t, out, 0, 1, 1, 0, 0, "refused 1")
			}
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, before, after, "a wave with no real probes must not write a calibration observation")
		})
	}
}

func TestFlushClassifierPreservesFreshPassBesideCarriedFailure(t *testing.T) {
	f := newRulingAFixture(t)
	port := f.site.Listener.Addr().(*net.TCPAddr).Port
	a, b := f.node("sibling-a", port), f.node("sibling-b", port)
	if a.Key > b.Key {
		a, b = b, a
	}
	nodes := []*model.Node{a, b}
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-time.Hour)
	previous := &model.GeoRecord{
		Tag: "pool-de-sibling", Source: a.Source, Scheme: a.Scheme, Host: a.Host, Port: a.Port,
		Country: "de", Alive: true, LastProbe: old.Format(time.RFC3339), RTTMs: 150,
	}
	require.NoError(t, store.WriteNodes(f.p.filtered, nodes))
	require.NoError(t, store.WriteGeoSorted(f.p.geoBase, []*model.GeoRecord{previous}))
	require.NoError(t, store.AppendProbeResults(f.p.probeResults, []store.ProbeResult{
		{Key: b.Key, Host: b.Host, Alive: false, Status: "failed", CheckedAt: old},
	}))
	aliveAddr, stop := replaySocksServer(t, f.site.Listener.Addr().String())
	defer stop()
	factory := func(_ context.Context, n *model.Node) (checker.SocksInstance, error) {
		if n.Key == b.Key {
			return nil, errors.New("fixture: sibling failed to boot")
		}
		return &replayBatchInstance{addrs: []string{aliveAddr}}, nil
	}
	off := false
	var report probe.WaveReport
	results, err := probe.Run(t.Context(), nodes, factory, probe.Options{
		Timeout: time.Second, Threads: 1, URL: f.site.URL, Attempts: 1,
		ExitProbe: &off, TCPPrefilter: &off, Now: func() time.Time { return now }, Report: &report,
	}, f.p.probeResults)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.True(t, results[0].Alive)
	require.Equal(t, 1, report.CarriedOver)
	journalBefore := f.journalLines(t)[b.Key]
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	clf := geo.NewClassifier(geo.ClassifyInput{DataDir: f.p.dataDir})
	flushClassifier(clf, cmd, nodes, now, 0, nil, results)
	records, err := store.ReadGeo(f.p.geoBase)
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.True(t, records[0].Alive, "historical failure of carried B cannot overwrite fresh PASS of A")
	assert.Equal(t, now.Format(time.RFC3339), records[0].LastProbe)
	assert.Equal(t, journalBefore, f.journalLines(t)[b.Key], "carried historical journal row stays unchanged")
	require.NoError(t, runSelect(cmd, f.cfg, nil))
	selection, err := store.ReadSelection(f.p.selection)
	require.NoError(t, err)
	require.Len(t, selection.Nodes, 1)
	assert.Equal(t, a.Key, selection.Nodes[0].Key)
}
