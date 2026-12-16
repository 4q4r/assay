// Package config loads and validates the single source of truth for the
// pipeline: a TOML file (owner convention: everything in config, never env
// vars). Unknown keys fail loudly — no silent-ignore configuration drift.
package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	toml "github.com/pelletier/go-toml/v2"

	"assay/internal/mimicry/capability"
	"assay/internal/platform"
)

// Source is one upstream node feed descriptor (D9): repo id + discovery
// method. Since W10 this is a PROGRAMMATIC type only — the [sources.*]
// config table is gone (the ingest layer is Lua plugins; the host's
// github_files helper builds Source values from plugin arguments). Raw URLs
// are never pinned; discovery resolves current paths every wave.
type Source struct {
	Repo      string   `toml:"repo"`
	Discovery string   `toml:"discovery"` // "github-contents" | "manifest"
	Manifest  string   `toml:"manifest"`  // for discovery="manifest": manifest file path in repo
	Include   []string `toml:"include"`   // path patterns the discovery must fetch
}

// PluginsConfig points the pipeline at the Lua plugins dir (W10: the source
// ingest layer is plugin-based; sources are .lua files, not config tables).
type PluginsConfig struct {
	// Dir is the watched plugins directory. Empty = <data_dir>/plugins. The
	// embedded defaults materialize into it on FIRST RUN only; owner edits
	// and removals persist. A removed/re-named plugin = source disabled.
	Dir string `toml:"dir"`
	// RunTimeout bounds ONE plugin's entire fetch run (the Lua chunk + the
	// discover call, network included). Execution is bound by context
	// cancellation via gopher-lua LState.SetContext, terminating runaway scripts.
	// a spinning plugin (`while true do end`) cannot be interrupted from
	// inside the VM — the run timeout abandons it instead: the wave logs
	// LOUD, continues with the healthy plugins, and the abandoned goroutine
	// + Lua state leak (one per wave for a persistently hanging plugin — the
	// documented trade-off; the daemon-level WatchdogSec covers the hang
	// class honestly). Nil = unset → DefaultPluginRunTimeout (120s); an
	// explicit "0s" means UNBOUNDED (owner ruling: no artificial floor — a
	// legitimately slow plugin may take as long as it takes). Negative
	// values are structurally invalid.
	RunTimeout *Duration `toml:"run_timeout"`
	// MaxConsecutiveFailures is the plugin circuit breaker (round-7 item 6,
	// owner spec: «автоотключение неотвечающих плагинов, 5 ошибок по
	// дефолту отключают его»): N consecutive FAILURE events (a run-timeout
	// abandonment or a loud run error) auto-disable the plugin — it is
	// excluded from subsequent waves and stays disabled until a successful
	// run resets the counter or the file is edited (a watchdog reload =
	// owner touched it = fresh chance). Nil = unset →
	// DefaultMaxConsecutiveFailures (5); an explicit 0 means UNLIMITED —
	// the breaker is OFF (same owner no-floor/ceiling ruling class as
	// run_timeout "0s"). Negative values are structurally invalid.
	MaxConsecutiveFailures *int `toml:"max_consecutive_failures"`
	// MaxDuplicatePercent is the per-plugin duplicate threshold: percent of
	// nodes that have the same key as nodes from other plugins. Nil = unset
	// (disabled by default); an explicit 0 means DISABLED; a positive value
	// enables the check. Negative values are structurally invalid. No upper
	// bound (owner ruling).
	MaxDuplicatePercent *float64 `toml:"max_duplicate_percent"`
	// MinLivePercent is the per-plugin minimum live nodes threshold: percent
	// of nodes that are alive after probing. Nil = unset (disabled by
	// default); an explicit 0 means DISABLED; a positive value enables the
	// check. Negative values are structurally invalid. No upper bound (owner
	// ruling).
	MinLivePercent *float64 `toml:"min_live_percent"`
}

// FetchConfig controls the fetch-stage client shared by pipeline discovery
// and the plugins' github_files helper.
type FetchConfig struct {
	Timeout     Duration `toml:"timeout"`
	Retries     int      `toml:"retries"`
	Concurrency int      `toml:"concurrency"`
	GitHubToken string   `toml:"github_token"` // optional, raises api.github.com rate limits
	// CacheMaxAge is the Gap-0 freshness window: a cached source body file
	// younger than this skips the network fetch for that file entirely
	// ("cache fresh, skipping"). Nil = unset → DefaultCacheMaxAge; an
	// explicit "0s" means always fetch. Negative values are structurally
	// invalid (sign correctness — W6 knobs carry no range bounds).
	CacheMaxAge *Duration `toml:"cache_max_age"`
	// APIBase overrides the GitHub API host (mirror support); empty = the
	// api.github.com default.
	APIBase string `toml:"api_base"`
	// RawBase overrides the raw-content host (mirror support); empty = the
	// raw.githubusercontent.com default.
	RawBase string `toml:"raw_base"`
}

// FilterConfig controls the ingest security filter stage.
type FilterConfig struct {
	// SourceCap limits how many nodes one source may contribute per wave.
	// 0 = unlimited. The --source-cap CLI flag overrides it when set.
	SourceCap int `toml:"source_cap"`
	// Protocols is the scheme allowlist (acceptance policy). Default: every
	// rendered protocol — vless,vmess,trojan,ss,hysteria2 (round-7 owner
	// ruling 14c). The reality/tls security requirement and the
	// allow_insecure=false default below still apply on top.
	Protocols []string `toml:"protocols"`
	// AllowInsecure admits links carrying allowInsecure/insecure=1|true
	// instead of dropping them. Default false (denial in filter). The
	// renderer has no allowInsecure capability on core 26.3.27 — the feature
	// was removed upstream (migrated to pinnedPeerCertSha256) — so an
	// admitted link only loses the param (rendered as a loud drop-report
	// entry, never silently).
	AllowInsecure bool `toml:"allow_insecure"`
}

// ProbeConfig controls the real-xray probe wave (W14): every probed node
// gets a temporary single-node xray instance (the SAME infrastructure the
// check stage uses — one factory, no drift), so liveness and speed
// measurement uniformly cover every rendered protocol, hysteria2 included.
// The xray binary is [activate].xray_bin (one knob, shared with check).
type ProbeConfig struct {
	Timeout Duration `toml:"timeout"`
	// Threads is the parallel temp-instance worker count (each worker owns
	// one node's probe; instance BOOTs are serialized by the factory's boot
	// mutex, the HTTP phase runs fully parallel). Default 12 (wave3: lowered
	// from 32 — 12 concurrent batches keep the boot ceiling saturated while
	// bounding the instantaneous process count).
	Threads int `toml:"threads"`
	// Attempts is the HTTP GET count per node per wave. Default 3 (checker
	// parity): all attempts success = `passed`, some = `semi-passed`, none =
	// `failed`. 0 = unset → the default; negative values are structurally
	// invalid.
	Attempts int    `toml:"attempts"`
	URL      string `toml:"url"`
	// Speedtest opts every wave's probe into the throughput measurement: a
	// sample download from SpeedtestURL through the node's temp instance →
	// bytes/time → speed_bps. ROUND-8 OWNER RULING (supersedes the W10
	// default-ON): the default is FALSE — refresh waves are probe-only.
	// «Только спидтест выключи». nil = unset → false; an explicit true keeps
	// speed-testing every wave; the dedicated weekly speedtest wave
	// ([maintain].speedtest_interval) carries -S semantics regardless of
	// this knob.
	Speedtest *bool `toml:"speedtest"`
	// SpeedtestURL is the sample the speedtest downloads (default: the
	// Cloudflare 25 MB down endpoint).
	SpeedtestURL     string   `toml:"speedtest_url"`
	SpeedtestTimeout Duration `toml:"speedtest_timeout"`
	// SkipFreshWithin skips re-probing nodes whose latest result is `passed`
	// and NEWER than this window (0s = probe everything, the default).
	// Negative values are structurally invalid.
	SkipFreshWithin Duration `toml:"skip_fresh_within"`
	// BatchSize is the number of nodes sharing one xray process in batch
	// probe mode (0 = unset → DefaultProbeBatchSize). Negative values are
	// structurally invalid. No upper bound (owner ruling).
	BatchSize int `toml:"batch_size"`
	// BatchConcurrency is the number of nodes probed concurrently inside
	// one batch (0 = unset → DefaultProbeBatchConcurrency). Negative values
	// are structurally invalid. No upper bound (owner ruling).
	BatchConcurrency int `toml:"batch_concurrency"`
	// CalibrationEnabled turns dynamic timeout calibration on/off (default true).
	CalibrationEnabled bool `toml:"calibration_enabled"`
	// CalibrationBase is the base timeout in seconds used when no calibration
	// state exists yet (default 10).
	CalibrationBase float64 `toml:"calibration_base"`
	// CalibrationMargin is the safety margin in seconds added to p95 (default 1).
	CalibrationMargin float64 `toml:"calibration_margin"`
	// Granularity selects the calibration key granularity: "global", "country"
	// (default), or "city". The fallback chain city -> country -> global ->
	// base protects against sparse data.
	Granularity string `toml:"granularity"`
	// TCPPrefilter gates the wave-1 TCP pre-filter stage: before any temp
	// xray boot, every unique node endpoint gets ONE plain TCP dial
	// (bounded by tcp_prefilter_timeout, DNS included); a failed dial means
	// no TCP listener — an xray TCP transport cannot connect either — so the
	// node is excluded from THIS wave with a per-reason drop report and its
	// previous probe results stay untouched. UDP-transport nodes (hysteria2,
	// kcp/mkcp/quic transports) bypass — a TCP dial says nothing about a UDP
	// transport. Default TRUE (owner-approved probe-optimization program,
	// 2026-11-06: the pool is ~95% dead and every skipped endpoint saves a
	// full xray boot); an explicit false keeps the stage off (zero dials,
	// byte-identical to the pre-stage behavior). Tri-state like
	// [geo].unlock_probes: nil (absent) materializes as true in
	// applyProbeDefaults.
	TCPPrefilter *bool `toml:"tcp_prefilter"`
	// TCPPrefilterWorkers is the pre-filter's concurrent-dial count (a plain
	// SYN handshake is cheap — no core instance). 0 = unset →
	// DefaultProbePrefilterWorkers. Negative values are structurally
	// invalid; no upper bound (owner ruling).
	TCPPrefilterWorkers int `toml:"tcp_prefilter_workers"`
	// TCPPrefilterTimeout bounds ONE pre-filter TCP dial, DNS resolution
	// included. 0 = unset → DefaultProbePrefilterTimeout. Negative values
	// are structurally invalid; no upper bound (owner ruling).
	TCPPrefilterTimeout Duration `toml:"tcp_prefilter_timeout"`
	// InstancePortBand is the 127.0.0.1 scan band temp probe instances draw
	// their socks inbound ports from, "min-max" inclusive (default
	// "18500-18999" — the production band is unchanged). The LIVE daemon's
	// waves AND a locally-run CLI batch share that band by default, and two
	// processes booting temp instances into one band contend for ports
	// (the cross-process contention class behind the "no free port in
	// [18500,18999]" journal failures): repoint ONE of them here so their
	// boot windows never overlap. Structural validation only — the band
	// must parse as min-max with 1 <= min <= max <= 65535; values carry no
	// range recommendation (the owner's no-floor/ceiling ruling).
	InstancePortBand string `toml:"instance_port_band"`
	// TCPControl is the control-dial endpoint list (host:port) the daemon's
	// wave-independent control sampler dials every tcp_control_interval.
	// Absent (nil) → the default ["1.1.1.1:443", "8.8.8.8:443"]; an
	// explicit empty list `tcp_control = []` DISABLES the control guard
	// entirely, restoring plain ruling «А» semantics (every pre-filter
	// refusal is a failed verdict again). Non-nil empty vs nil is
	// distinguished by the TOML decoder, so the disable path needs no
	// extra flag.
	TCPControl []string `toml:"tcp_control"`
	// TCPControlInterval is the sampler cadence: every interval each
	// control endpoint gets one dial. 0 = unset → DefaultProbeControlInterval.
	// Negative values are structurally invalid.
	TCPControlInterval Duration `toml:"tcp_control_interval"`
	// TCPControlTimeout bounds ONE control dial (DNS resolution included).
	// 0 = unset → DefaultProbeControlTimeout. Negative values are
	// structurally invalid.
	TCPControlTimeout Duration `toml:"tcp_control_timeout"`
	// TCPControlLANCeiling is the inclusive latency ceiling of a LAN-band
	// refusal: a refused control dial with latency <= ceiling is treated as
	// LAN-side rejection (the Q7 measured bands: local RST ~0.14 ms,
	// gateway RST ~1.7 ms, observed refusal ~2.3-2.5 ms, WAN RTT 49-61 ms).
	// 0 = unset → DefaultProbeControlLANCeiling. Negative values are
	// structurally invalid.
	TCPControlLANCeiling Duration `toml:"tcp_control_lan_ceiling"`
}

// TCPPrefilterEnabled resolves the tri-state knob: nil (absent) = true — the
// owner default (the TCP pre-filter runs on every wave); an explicit false
// keeps the stage off. applyProbeDefaults materializes the absent case, so
// loaded configs and hand-built configs agree.
func (p ProbeConfig) TCPPrefilterEnabled() bool {
	return p.TCPPrefilter == nil || *p.TCPPrefilter
}

// ControlEndpoints resolves the control-dial endpoint list. nil (absent —
// also a hand-built zero struct) returns the default list; a non-nil empty
// list stays empty and disables the guard entirely.
func (p ProbeConfig) ControlEndpoints() []string {
	if p.TCPControl == nil {
		return DefaultProbeControlEndpoints()
	}
	return slices.Clone(p.TCPControl)
}

// ControlInterval resolves the control sampler cadence (0 = unset → the
// default; Load already materializes it).
func (p ProbeConfig) ControlInterval() time.Duration {
	if p.TCPControlInterval.Duration <= 0 {
		return DefaultProbeControlInterval
	}
	return p.TCPControlInterval.Duration
}

// ControlTimeout resolves the per-dial control timeout (0 = unset → the
// default; Load already materializes it).
func (p ProbeConfig) ControlTimeout() time.Duration {
	if p.TCPControlTimeout.Duration <= 0 {
		return DefaultProbeControlTimeout
	}
	return p.TCPControlTimeout.Duration
}

// ControlLANCeiling resolves the inclusive LAN-band refusal ceiling (0 =
// unset → the default; Load already materializes it).
func (p ProbeConfig) ControlLANCeiling() time.Duration {
	if p.TCPControlLANCeiling.Duration <= 0 {
		return DefaultProbeControlLANCeiling
	}
	return p.TCPControlLANCeiling.Duration
}

// IsSpeedtest resolves the speedtest default: OFF unless explicitly enabled
// (round-8 owner ruling «Только спидтест выключи» — supersedes the former
// W10 true default). The dedicated weekly speedtest wave is unaffected: the
// scheduler passes -S explicitly for it (probeOptions ORs the wave flag).
func (p ProbeConfig) IsSpeedtest() bool {
	return p.Speedtest != nil && *p.Speedtest
}

// ParsePortBand parses an inclusive "min-max" port band. Structural checks
// only: the grammar is min-max with two integers and 1 <= min <= max <=
// 65535; values carry no recommendation (the owner's no-floor/ceiling
// ruling). The error names the knob for the loud config-load failure.
func ParsePortBand(band string) (int, int, error) {
	const name = "probe.instance_port_band"
	minRaw, maxRaw, ok := strings.Cut(band, "-")
	if !ok {
		return 0, 0, fmt.Errorf("%s: %q is not a min-max band", name, band)
	}
	minPort, err := strconv.Atoi(minRaw)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: min port %q is not an integer", name, minRaw)
	}
	maxPort, err := strconv.Atoi(maxRaw)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: max port %q is not an integer", name, maxRaw)
	}
	if minPort < 1 || maxPort > 65535 || minPort > maxPort {
		return 0, 0, fmt.Errorf("%s: [%d,%d] is not a valid band — need 1 <= min <= max <= 65535", name, minPort, maxPort)
	}
	return minPort, maxPort, nil
}

// GeoConfig controls the exit-classification knobs (W11 self-report design;
// W16 adds the HTTPS third hop; since the classification merge the pass
// rides the probe wave): every alive node asks geo endpoints THROUGH ITS
// OWN TUNNEL, so the requests originate from thousands of distinct node IPs and
// per-source budgets never pool — the old aggregate batch clamp
// (endpoint/batch_size/per_minute, retired loud) is gone in principle. The
// failure ladder per node: (1) HTTP ip-api self-report, (2) HTTPS self-geo
// via [geo].https_url (default ipinfo.io/json), (3) the through-tunnel DoH
// view (o-o.myaddr TXT → the exit network's resolver IP → ip-api single-IP
// lookup through the same tunnel) via [geo].doh_url, (4) unknown.
type GeoConfig struct {
	// DoHURL is the DoH endpoint the fallback queries THROUGH the tunnel.
	// Must be https (DoH is a TLS protocol — structural check, not a range
	// bound). Default: DefaultDoHURL.
	DoHURL string `toml:"doh_url"`
	// HTTPSURL is the hop-2 HTTPS self-geo endpoint: a keyless URL that
	// answers "who is asking" over TLS (default ipinfo.io/json — free tier,
	// rate-limited per source IP like ip-api, and every node is its own
	// source). Structural https check only — ANY https endpoint is accepted
	// verbatim (owner ruling: a plain string knob, no allowlist). Default:
	// DefaultGeoHTTPSURL.
	HTTPSURL      string `toml:"https_url"`
	ExitIPEchoURL string `toml:"exit_ip_echo_url"`
	// TTL is the legacy geo-freshness knob of the REMOVED geo stage's
	// exit-IP cache (classification now refreshes every wave — the 24h
	// freshness gates are gone). Still live for `assay check` (GeoTTL).
	TTL Duration `toml:"ttl"`
	// MaxTTL was the rate-limit retry-sleep cap of the REMOVED geo-stage
	// batch fallback (the local-machine ip-api overlay is gone with the
	// stage). Retained for config compatibility; classification honors the
	// 429 X-Ttl by falling through to the HTTPS/DoH rungs instead.
	MaxTTL Duration `toml:"max_ttl"`
	// Timeout is the per-node FLOOR (minimum effective timeout) of ONE
	// through-tunnel classification request. The effective per-request
	// timeout is RTT-adaptive (owner order 2026-11-08):
	// clamp(adaptiveRTTMultiplier x probe RTT, Timeout,
	// adaptiveTimeoutCeiling) — see geo.classifyTimeout. A node with no
	// usable probe RTT (rttMs <= 0 or NaN) fails safe to this floor.
	Timeout Duration `toml:"timeout"`
	// SelfReportConcurrency is the maximum number of concurrent temp
	// instances during geo self-report (each is a full xray process; 0 =
	// unset → DefaultGeoSelfReportConcurrency). Negative values are
	// structurally invalid. No upper bound (owner ruling).
	SelfReportConcurrency int `toml:"self_report_concurrency"`
	// UnlockProbes gates the merged classification pass (owner order
	// 2026-11-07 «сразу на чеке»): every node the probe stage proves ALIVE
	// gets the FULL battery — the ip-api self-report ladder (country/city/
	// ISP/AS + hosting/proxy flags) plus the unlock battery v2 (cftrace
	// echo, 3-source consensus, DNS-over-TCP, media probes, hijack
	// detection, OK_FLAKY retry, STUN for hysteria2) — THROUGH THE SAME HOT
	// xray instance the probe just passed, before that instance is torn
	// down; the geo-base records refresh every wave. The separate geo and
	// unlock stages with their 24h freshness gates are REMOVED (merged into
	// the probe batch lifecycle). Default TRUE (owner ruling 2026-11-06
	// stands); an explicit false is the escape hatch = probe-only wave
	// (zero classification requests; the geo-base keeps its last state).
	// Tri-state like auto_restart: nil (absent) materializes as true in
	// applyGeoDefaults.
	UnlockProbes *bool `toml:"unlock_probes"`
}

// UnlockProbesEnabled resolves the tri-state knob: nil (absent) = true —
// the owner default-flip ruling (unlock probes run by default); an
// explicit false keeps the stage off. applyGeoDefaults materializes the
// absent case, so loaded configs and hand-built configs agree.
func (g GeoConfig) UnlockProbesEnabled() bool {
	return g.UnlockProbes == nil || *g.UnlockProbes
}

// SelectConfig controls the ranking caps (D5/D7; W19 unbounded flip):
// countries unlimited; every cap knob defaults to UNBOUNDED — absent/0 means
// ALL alive nodes go active (the owner order «259 живых, значит 259
// раскидываются по балансирам стран и городов»), the unknown-geo group
// included. An explicit positive value keeps its D7 cap semantics; the
// city-expansion threshold is moot when the selection is unbounded.
type SelectConfig struct {
	// PerCountryCap caps one country's active nodes (the old K). 0 =
	// UNLIMITED (W19 default) — every alive node of every country lands in
	// the render. Negative values are structurally invalid.
	PerCountryCap int `toml:"per_country_cap"`
	// SoftCap is the global selection cap. 0 = UNBOUNDED (W19 default): all
	// alive nodes go active. Negative values are structurally invalid.
	SoftCap int `toml:"soft_cap"`
	// CityExpandThreshold fires the D7 expansion (cap grows to cover city
	// diversity). 0 = expansion OFF (W19 default — moot when the selection
	// is unbounded anyway). Only meaningful with an explicit soft_cap.
	CityExpandThreshold int `toml:"city_expand_threshold"`
	// Ceiling bounds the D7 expansion. 0 = UNBOUNDED (W19 default — the
	// expansion is bounded only by the alive count). Only meaningful with
	// an explicit soft_cap. Negative values are structurally invalid.
	Ceiling int `toml:"ceiling"`
	// TieBandRTTTolerance widens/narrows the city tie-break band: a candidate
	// joins the head's band when its RTT ≤ head·tolerance. 0 → the
	// DefaultTieBandRTTTolerance; negative values are structurally invalid.
	// Deliberately unbounded (owner ruling — the analyst's 1.0–3.0 range is
	// rejected).
	TieBandRTTTolerance float64 `toml:"tie_band_rtt_tolerance"`
	// OnlyClean filters the candidate pool to nodes whose geo record has
	// hosting_flag=false AND proxy_flag=false (clean IPs only). Nil/unset =
	// false (no filtering); explicit true = filter. When enabled, all
	// selected nodes are clean, so render skips the redundant clean-*
	// balancers and renders only the common (all) balancers.
	OnlyClean *bool `toml:"only_clean"`
}

// PoolRoute is one owner-configured routing rule that steers traffic into the
// pool (D2 trust wall: pool participates only in explicit routes). Balancer
// is the route target: a rendered `pool_*` balancer tag or a direct
// `pool-<cc>-NN` outbound tag (D5 single-node city); render refuses any other
// target loud (D6).
type PoolRoute struct {
	Balancer string   `toml:"balancer"`
	Domains  []string `toml:"domains"`
}

// RenderConfig controls the own live-config rendering (D3: one render
// target — <data>/rendered/live.json; the retired template/output_dir/
// stats_port/pool_inbound_tags surface parse-and-warns per S4, see
// retiredKeys).
type RenderConfig struct {
	PoolRoutes []PoolRoute `toml:"pool_routes"`
	// ObservatoryInterval is the Plan-A pool observatory probeInterval — a
	// STRING PASSTHROUGH rendered verbatim when set, so any duration spelling
	// the core accepts works. ABSENT (empty, the W19 default) = ADAPTIVE: the
	// render computes the interval from the active count (max(60s,
	// ceil(N×200ms)) — probes/sec ≤ 5, code-owned budget, no new knob).
	// Deliberately unbounded (owner ruling — the ≥30s recommendation is
	// rejected); garbage values fail the xray -test gate loud.
	ObservatoryInterval string `toml:"observatory_interval"`
	// TCPMaxSeg is the sockopt.tcpMaxSeg value emitted MANDATORILY on every
	// rendered streamSettings (the owner-calibrated anti-TSPU clamp — the
	// emission never becomes optional, only the value is configurable).
	// Negative values are structurally invalid; otherwise unbounded.
	TCPMaxSeg int `toml:"tcp_max_seg"`
	// TLSFingerprint is the uTLS client fingerprint on tls/reality settings
	// (default firefox). NO allowlist — a bad value fails the xray -test gate
	// loud and safe.
	TLSFingerprint string `toml:"tls_fingerprint"`
	// BalancerTolerance is the leastLoad tolerance on country AND city pool
	// balancers (default 0.2). Deliberately unbounded (owner ruling).
	BalancerTolerance float64 `toml:"balancer_tolerance"`
}

// ActivateConfig controls the -test gate, backup, and atomic replace (the
// own-core lifecycle; the retired target/xray_bin/asset_dir/service_name/
// backup_dir surface parse-and-warns per S4, see retiredKeys).
type ActivateConfig struct {
	// TestTimeout bounds the `xray run -test` child process. Nil = unset →
	// DefaultTestTimeout (30s); an explicit "0s" means NO deadline (current
	// behavior, documented). Negative values are structurally invalid.
	TestTimeout *Duration `toml:"test_timeout"`
	// BackupKeep caps backup retention: after a successful new backup write,
	// only the BackupKeep newest .bak-<ts> files are kept (0 = unlimited,
	// the default). Deletion failures are loud — rollback depth is never
	// silently reduced. Negative values are structurally invalid.
	BackupKeep int `toml:"backup_keep"`
}

// MaintainConfig controls the W4 maintenance wave (DESIGN.md §4.9).
type MaintainConfig struct {
	// PruneDeadAfter removes a geo-base record that is not alive and whose
	// last_probe is older than this window (default 48h).
	PruneDeadAfter Duration `toml:"prune_dead_after"`
	// RefreshInterval is the refresh-wave recheck period (default 1h since
	// W10, floor 5m). install is unaffected — the watch daemon reads the
	// config live, so a period change needs no re-install.
	RefreshInterval Duration `toml:"refresh_interval"`
	// SpeedtestInterval is the speedtest-wave recheck period — a TRI-STATE
	// pointer (round-8): absent (nil) → DefaultSpeedtestInterval (168h, the
	// weekly wave exists and carries -S); an explicit "0s" → 0 = the
	// speedtest wave is DISABLED entirely (the scheduler never schedules
	// one — the owner's «выключи» made real at the schedule level); a
	// positive value below the 5m floor fails loud. Negative values are
	// structurally invalid.
	SpeedtestInterval *Duration `toml:"speedtest_interval"`
	// StatsTimeout bounds one `xray api statsquery` exec — the single knob
	// behind BOTH the pipeline's stage timeout and the stats package's inner
	// fallback guard (the old 5s/10s inconsistency is gone). Default 10s;
	// negative values are structurally invalid.
	StatsTimeout Duration `toml:"stats_timeout"`
	// PruneBackupKeep caps the geo-base .bak-<ts> retention the same way
	// activate.backup_keep caps activation backups (0 = unlimited, the
	// default; deletion failures are loud). Resolves parked item M3.
	PruneBackupKeep int `toml:"prune_backup_keep"`
	// MemoryGateMinAvail is the host-memory floor for the wave's heavy-alloc
	// stages (fetch/parse/filter): when MemAvailable is below it, the stage
	// WAITS in a bounded loop instead of pushing the box into swap thrash
	// (the 2026-11-18 incident: a maintain wave drove MemAvailable low
	// enough that host-wide swap thrash killed every TLS handshake on the
	// box until the wave's heavy phases passed). TRI-STATE pointer: absent
	// (nil) → DefaultMemoryGateMinAvail (1.5Gi); an explicit zero means
	// unset (the W6 zero-means-default convention, never "off" — the gate's
	// off switch is memory_gate_max_wait = "0s"). Binary units only
	// (Ki/Mi/Gi/Ti, 1024-based; see ByteSize).
	MemoryGateMinAvail *ByteSize `toml:"memory_gate_min_avail"`
	// MemoryGateMaxWait bounds one stage's memory-gate wait: when the floor
	// is not met within this budget, the wave SKIPS its remaining heavy
	// stages loudly for this cycle (the next wave is scheduled normally;
	// the last-good config keeps serving — D7). TRI-STATE pointer: absent
	// (nil) → DefaultMemoryGateMaxWait (30m); an explicit "0s" → 0 = the
	// gate is DISABLED entirely (the owner's escape hatch, the same
	// schedule-level «выключи» semantics as speedtest_interval). Negative
	// values are structurally invalid.
	MemoryGateMaxWait *Duration `toml:"memory_gate_max_wait"`
}

// DefaultSpeedtestInterval is the speedtest-wave default: weekly (168h).
const DefaultSpeedtestInterval = 168 * time.Hour

// Memory-gate defaults (the 2026-11-18 swap-thrash incident): during a
// maintain wave the host dipped low enough on available memory that
// host-wide swap thrash killed every TLS handshake on the box until the
// wave's heavy phases passed. The gate holds a heavy stage (fetch/parse/
// filter) while MemAvailable is under the floor, waiting up to the wait
// budget before skipping the wave's remaining heavy stages for the cycle.
const (
	// DefaultMemoryGateMinAvail is the [maintain].memory_gate_min_avail
	// default: 1.5 GiB (3 << 29 bytes). Sized under the incident's observed
	// thrash window (daemon RSS 686M-1.6G + swap peaks 284-686M on a 15G
	// host already loaded by browsers/VMs).
	DefaultMemoryGateMinAvail uint64 = 3 << 29
	// DefaultMemoryGateMaxWait is the [maintain].memory_gate_max_wait
	// default: 30 minutes of bounded waiting per stage before the wave
	// skips its remaining heavy stages for this cycle. An explicit "0s"
	// disables the gate entirely (the escape hatch).
	DefaultMemoryGateMaxWait = 30 * time.Minute
)

// SpeedtestWavePeriod resolves the schedule-level speedtest-wave period:
// nil (unset — a hand-built struct without defaults) and an explicit "0s"
// both resolve to 0 = no speedtest wave; a loaded/configless config always
// carries the materialized DefaultSpeedtestInterval for the absent case
// (applyMaintainDefaults). Zero-alloc view over the pointer.
func (m MaintainConfig) SpeedtestWavePeriod() time.Duration {
	if m.SpeedtestInterval == nil {
		return 0
	}
	return m.SpeedtestInterval.Duration
}

// SpeedtestWaveEnabled reports whether the speedtest wave exists on the
// schedule: false for nil (unset) and explicit "0s", true for any positive
// period (a loaded config without the key materializes 168h here).
func (m MaintainConfig) SpeedtestWaveEnabled() bool {
	return m.SpeedtestWavePeriod() > 0
}

// SelfUpdateConfig controls the watch daemon's self-update detection: it
// watches its own binary on disk and, on a confirmed change, restarts via
// systemd at the next wave boundary.
type SelfUpdateConfig struct {
	// Enabled turns binary-change detection on/off. Default: true.
	Enabled bool `toml:"enabled"`
	// CheckInterval is how often the daemon stat-checks its own binary in
	// addition to fsnotify (default 30s).
	CheckInterval Duration `toml:"check_interval"`
}

// HTTPConfig carries settings shared by every pipeline HTTP client (fetch
// discovery/downloads and geo enrichment) — one knob per concern, so the
// User-Agent exists in exactly one place.
type HTTPConfig struct {
	// UserAgent is THE pipeline User-Agent string (all three historical
	// hardcoded sites read this one knob). Default: DefaultUserAgent —
	// today's exact string.
	UserAgent string `toml:"user_agent"`
}

// IntervalFloor is the minimum recheck period for both maintenance waves:
// faster loops would hammer the sources, the probe origin, and the live
// client for no selection benefit.
const IntervalFloor = 5 * time.Minute

// W6 knob defaults — the single literal for every default value, referenced
// by the consumers (render/fetch/geo/stats/activate fallbacks included) so
// the default can never drift between layers. Defaults preserve today's
// behavior byte-for-byte (owner binding ruling on the W6 wave).
const (
	DefaultAPIBase             = "https://api.github.com"
	DefaultRawBase             = "https://raw.githubusercontent.com"
	DefaultUserAgent           = "assay (pipeline; contact: owner)"
	DefaultCacheMaxAge         = 6 * time.Hour
	DefaultTestTimeout         = 30 * time.Second
	DefaultStatsTimeout        = 10 * time.Second
	DefaultTLSFingerprint      = "firefox"
	DefaultTCPMaxSeg           = 1440
	DefaultBalancerTolerance   = 0.2
	DefaultTieBandRTTTolerance = 1.2
	// DefaultDoHURL is the [geo].doh_url default: the DoH endpoint the geo
	// fallback queries through the tunnel (the same endpoint the checker's
	// doh-via-exit view uses — one DoH host across the pipeline).
	DefaultDoHURL = "https://dns.google/resolve"
	// DefaultGeoHTTPSURL is the [geo].https_url default (the W16 hop-2
	// HTTPS self-geo): ipinfo.io/json is keyless, serves the caller's own
	// geo over TLS, and is free-tier rate-limited per source IP — the same
	// no-aggregate-limit argument as the W11 self-report (every node is its
	// own source). Field surface verified live 2026-10-29.
	DefaultGeoHTTPSURL = "https://ipinfo.io/json"
	// DefaultGeoExitIPEchoURL is the [geo].exit_ip_echo_url default: an
	// HTTPS endpoint that echoes the caller's exit IP (keyless, TLS-only).
	DefaultGeoExitIPEchoURL = "https://icanhazip.com"
	// DefaultPluginRunTimeout bounds one plugin's whole fetch run (the
	// [plugins].run_timeout default): generous enough for a nested
	// multi-subscription fetch, small enough that a hung plugin wastes one
	// wave slot, not the whole schedule.
	DefaultPluginRunTimeout = 120 * time.Second
	// DefaultMaxConsecutiveFailures is the plugin circuit breaker default
	// (round-7 item 6, owner spec): 5 consecutive failures auto-disable a
	// plugin. 0 (explicit) = unlimited — the breaker is OFF.
	DefaultMaxConsecutiveFailures = 5
	// DefaultRefreshInterval is the W10 owner ruling: the refresh wave
	// rechecks hourly (was 6h in the timer era).
	DefaultRefreshInterval = time.Hour
	// DefaultProbeThreads is the W14 probe default: parallel temp-instance
	// workers (batches in flight). 12 saturates the factory's
	// boot-serialization ceiling (~10 boots/sec) while keeping the
	// instantaneous process count bounded (12 concurrent real xray processes
	// max). The owner's explicit value in prod config (20) is untouched.
	DefaultProbeThreads = 12
	// DefaultProbeAttempts is the W14 probe default (checker parity): all
	// attempts success = `passed`, some = `semi-passed`, none = `failed`.
	DefaultProbeAttempts = 3
	// DefaultProbeSpeedtestURL is the W14 speedtest sample: the Cloudflare
	// 25 MB down endpoint, downloaded through each node's tunnel.
	DefaultProbeSpeedtestURL = "https://speed.cloudflare.com/__down?bytes=25000000"
	// DefaultProbeBatchSize is the default number of nodes sharing one xray
	// process in batch probe mode (0 in config → this default). Big-batch
	// model: one temp xray holds 1000 inbound+outbound pairs — boot ≈0.225s,
	// RSS ≈49MB (+13.3kB/pair), fds ≈ N+6 (spike-verified on the box's xray
	// 26.3.27) — so a wave boots a handful of processes instead of hundreds.
	// A batch that fails AS A BATCH retries at half its size (adaptive
	// halving, floor 20 = the pre-big-batch default, code-level constant).
	DefaultProbeBatchSize = 1000
	// DefaultProbeBatchConcurrency is the default number of nodes probed
	// concurrently inside one batch (0 in config → this default).
	DefaultProbeBatchConcurrency = 10
	// DefaultProbePrefilterWorkers is the wave-1 TCP pre-filter's concurrent
	// dial count (0 in config → this default). A plain SYN handshake is
	// cheap — no core instance (the xray-knife prescan reference runs 512).
	DefaultProbePrefilterWorkers = 256
	// DefaultProbePrefilterTimeout bounds ONE pre-filter TCP dial, DNS
	// resolution included (0 in config → this default).
	DefaultProbePrefilterTimeout = time.Second
	// DefaultProbeControlInterval is the [probe].tcp_control_interval
	// default: each control endpoint is dialed every 2s by the daemon's
	// wave-independent control sampler.
	DefaultProbeControlInterval = 2 * time.Second
	// DefaultProbeControlTimeout bounds ONE control dial (DNS included).
	DefaultProbeControlTimeout = time.Second
	// DefaultProbeControlLANCeiling is the inclusive LAN-band refusal
	// ceiling: refused control dials at or below 10 ms are LAN-side (Q7
	// measured bands: local RST p50 0.135 ms, gateway RST p50 1.708 ms,
	// observed refusal p50 2.27-2.54 ms, WAN RTT 49-61 ms).
	DefaultProbeControlLANCeiling = 10 * time.Millisecond
	// DefaultProbeInstancePortBand is the temp-instance scan band the probe
	// stage draws its socks inbound ports from ([probe].instance_port_band
	// default, verbatim — the production 18xxx scan is unchanged). The knob
	// exists so a second process on the same machine (a locally-run CLI
	// batch against the live daemon's waves) can take a disjoint band; see
	// ProbeConfig.InstancePortBand.
	DefaultProbeInstancePortBand = "18500-18999"
	// DefaultGeoSelfReportConcurrency is the default number of concurrent
	// temp instances during geo self-report (0 in config → this default).
	DefaultGeoSelfReportConcurrency = 8
	// DefaultGeoMaxTTL caps the rate-limit retry sleep (the X-Ttl honor on a
	// 429 batch fallback) when [geo].max_ttl is unset.
	DefaultGeoMaxTTL = 30 * time.Second
	// DefaultMaxTTL is an alias for DefaultGeoMaxTTL.
	DefaultMaxTTL = DefaultGeoMaxTTL
)

// ResourceConfig describes the machine resource envelope the pipeline may
// spend on concurrent work (temp xray instances, geo self-report workers,
// probe threads). A zero value means "auto-detect": MaxCPUCores falls back
// to runtime.NumCPU() and MaxRAMMB to the host's total RAM. HeadroomPct
// reserves that percentage of the detected/declared RAM for the OS and other
// processes (default 10 when unset).
type ResourceConfig struct {
	// MaxCPUCores caps the CPU side of the wave budget (concurrent workers).
	// 0 = auto-detect (runtime.NumCPU()). Negative values are structurally
	// invalid.
	MaxCPUCores int `toml:"max_cpu_cores"`
	// MaxRAMMB caps the RAM side of the wave budget (MB). 0 = auto-detect
	// (host total RAM). Negative values are structurally invalid.
	MaxRAMMB int `toml:"max_ram_mb"`
	// HeadroomPct reserves this percentage of RAM for the OS/other processes
	// (default 10). 0 = default. Negative values are structurally invalid.
	HeadroomPct int `toml:"headroom_pct"`
}

// CoreConfig is the self-held core's own config surface (the 2026-11-10
// pivot, D1–D8): the daemon supervises ITS OWN xray process with its own
// proxy inbounds, so the knobs that describe that process live here. The
// inbounds themselves are rendered by the core-manager wave — this task
// carries the config surface only.
//
// The inbound bind address is the binding constant CoreBindAddress
// (127.0.0.1, D2/N1: no LAN exposure without an explicit later decision) —
// there is no bind knob on purpose.
type CoreConfig struct {
	// XrayBin is the SINGLE core-binary knob (S1): a path to the xray
	// binary every consumer (probe/check temp-instance fleets, the batch
	// pre-filter, the activation -test gate, the core manager) resolves.
	// Empty = the owner-ruling resolution (CoreXrayBin, never stored),
	// context-aware: INTERACTIVE — the user-local ~/.local/bin/xray first
	// (assay's own install and auto-update target), then an existing system
	// xray (bound, auto-update inert per S5), else the user-local install
	// target. WINDOWS SERVICE — the managed core <data>/bin/xray first (the
	// install placement leg guarantees it), then an existing system xray;
	// the user-local spot is never consulted there (the SYSTEM profile's
	// systemprofile tree is poison) and a missing core fails the manager's
	// service gate loud, naming `assay install`. An explicit value wins in
	// every context and makes core auto-update inert with a one-time loud
	// INFO (S5).
	XrayBin string `toml:"xray_bin"`
	// AutoUpdate is the managed-core auto-update switch, default ON (D4,
	// managed core only per S5). The default is pre-seeded by Load and
	// configless BEFORE decode (SelfUpdate.Enabled precedent), so an
	// explicit false survives decode and sticks.
	AutoUpdate bool `toml:"auto_update"`
	// UpdateInterval is the auto-update check cadence (default 24h;
	// checked each maintenance wave). 0 = unset → the default.
	UpdateInterval Duration `toml:"update_interval"`
	// SocksPort is the own socks5 inbound port (default 10810 — it must
	// NOT collide with the owner's hand-managed client on 10808/10809;
	// config.example documents the distinction). 0 = unset → the default.
	SocksPort int `toml:"socks_port"`
	// HTTPPort is the own http inbound port (default 10811). 0 = unset →
	// the default.
	HTTPPort int `toml:"http_port"`
	// APIPort is the own stats/API port (default 15491; the owner's
	// hand-managed client keeps 15490). 0 = unset → the default.
	APIPort int `toml:"api_port"`
	// PerCountryInbounds turns the D2 option on: one socks inbound per
	// alive-country balancer (tags in-<cc>) next to the base inbounds.
	// Default false (the zero value — there is no default application).
	PerCountryInbounds bool `toml:"per_country_inbounds"`
	// RollbackStrikes is the D8 self-healing counter: K consecutive failed
	// post-activation health checks → restore the newest pre-activate
	// backup → -test gate → core restart. Default 3; 0 = unset → the
	// default. No upper bound (owner ruling).
	RollbackStrikes int `toml:"rollback_strikes"`
	// Loglevel is the generated config's xray loglevel (default "warning",
	// S7 — access stays "none" by default per the 272k-lines/8h journald
	// flood history; the knob tunes the core's log level only).
	Loglevel string `toml:"loglevel"`
}

// CoreBindAddress is the binding constant for every own inbound's bind
// address (D2/N1): loopback only. A constant, not a knob — LAN exposure is
// a later explicit decision.
const CoreBindAddress = "127.0.0.1"

// Core defaults — the single literal for every [core] default value,
// referenced by applyCoreDefaults so the defaults can never drift between
// layers (the W6 convention).
const (
	// DefaultCoreSocksPort is the own socks5 inbound port (D2; distinct
	// from the owner's hand-managed client on 10808).
	DefaultCoreSocksPort = 10810
	// DefaultCoreHTTPPort is the own http inbound port (D2; distinct from
	// the owner's hand-managed client on 10809).
	DefaultCoreHTTPPort = 10811
	// DefaultCoreAPIPort is the own stats/API port (spec Config surface;
	// the owner's hand-managed client keeps 15490).
	DefaultCoreAPIPort = 15491
	// DefaultCoreUpdateInterval is the managed-core auto-update check
	// cadence (D4).
	DefaultCoreUpdateInterval = 24 * time.Hour
	// DefaultCoreRollbackStrikes is the D8 strike count: K consecutive
	// failed health checks trigger the rollback.
	DefaultCoreRollbackStrikes = 3
	// DefaultCoreLoglevel is the generated config's loglevel (S7).
	DefaultCoreLoglevel = "warning"
)

// UserLocalBinDir resolves the user-local bin dir (~/.local/bin) — the
// owner-ruling install and auto-update target for the core binary (2026-11-11
// ruling, revised 2026-11-12: «запись в локал не требует судо» — the
// user-local tree needs no elevation). A var, not a const func: test suites
// inject fixture dirs through it. "" = the home dir could not be resolved
// (the resolution then degrades to the system paths only).
var UserLocalBinDir = func() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "bin")
}

// UserLocalXrayBin is the user-local core binary path — ~/.local/bin/xray
// through the injectable dir seam (the file name comes from the platform
// binname table: xray.exe on windows); "" when no home dir resolves.
func UserLocalXrayBin() string {
	dir := UserLocalBinDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, platform.CoreBinaryName(runtime.GOOS))
}

// ManagedCoreBin is the MANAGED core binary path — <data>/bin/xray[.exe]
// (the D4 layout): the spot `assay install`'s windows placement leg fills
// and the windows service context binds FIRST (the user-local spot is
// never consulted there — the SYSTEM profile's systemprofile tree is
// poison, docs/landmines-crossplatform.md §1). Also the degenerate no-home
// fallback of the interactive resolution.
func ManagedCoreBin(dataDir string) string {
	return filepath.Join(dataDir, "bin", platform.CoreBinaryName(runtime.GOOS))
}

// ServiceContextDetected reports whether the process runs in the WINDOWS
// service context — svc.IsWindowsService(), the same process-token check
// the service entrypoint gates on (cmd/assay svc_windows.go). Injectable
// seam: the test suites pin the guard without a Windows machine; production
// never reassigns it.
var ServiceContextDetected = detectWindowsServiceContext

// DefaultSystemXrayPaths is the standard-path scan list of the core-binary
// resolution: an existing system xray at the FIRST of these paths binds
// when no user-local binary exists. A var, not a const: slices are not
// constant expressions, and the test suites inject fixture dirs through it.
// Initialized from the platform §4.2 table (linux pair byte-identical to
// the pre-S0 literal; darwin adds the homebrew prefix; windows is empty).
var DefaultSystemXrayPaths = platform.SystemXrayPaths(runtime.GOOS)

// isRegularExecutable reports whether path exists as a regular file with
// any execute bit set.
func isRegularExecutable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// ResolveCoreXrayBin resolves the SINGLE binary knob (S1) in the
// owner-ruling order, context-aware:
//
//   - an explicit [core].xray_bin override when set (every context;
//     ~-expansion stays the caller's discipline);
//   - in the WINDOWS SERVICE context (ServiceContextDetected — the SCM runs
//     us as LocalSystem): the user-local spot is NEVER consulted —
//     os.UserHomeDir there resolves to the SYSTEM profile
//     (C:\Windows\system32\config\systemprofile), whose .local\bin is the
//     poison spot the production incident bound (a nonexistent path
//     fork/exec failed on at every bootstrap + crash-supervision retry,
//     docs/landmines-crossplatform.md §1). Order: the EXISTING managed core
//     at <data>/bin (the D4 layout `assay install`'s windows placement leg
//     guarantees) → an EXISTING system xray at the first standard path
//     (real system-wide installs are fine) → the managed spot again as the
//     canonical fill target — the manager's service gate refuses LOUD on
//     that state, naming `assay install`.
//   - INTERACTIVE (linux/darwin/interactive windows — unchanged): the
//     EXISTING user-local ~/.local/bin/xray (assay's own binary — the
//     install and auto-update target); else an EXISTING system xray (bound,
//     never updated); else the user-local path again — the canonical
//     install target the next resolution pass fills; the managed spot only
//     as the degenerate no-home fallback.
func ResolveCoreXrayBin(xrayBin, dataDir string) string {
	if xrayBin != "" {
		return xrayBin
	}
	if ServiceContextDetected() {
		if managed := ManagedCoreBin(dataDir); isRegularExecutable(managed) {
			return managed
		}
		for _, sys := range DefaultSystemXrayPaths {
			if isRegularExecutable(sys) {
				return sys
			}
		}
		return ManagedCoreBin(dataDir)
	}
	if user := UserLocalXrayBin(); user != "" && isRegularExecutable(user) {
		return user
	}
	for _, sys := range DefaultSystemXrayPaths {
		if isRegularExecutable(sys) {
			return sys
		}
	}
	if user := UserLocalXrayBin(); user != "" {
		return user
	}
	return ManagedCoreBin(dataDir)
}

// CoreXrayBin resolves the SINGLE binary knob (S1) through
// ResolveCoreXrayBin. Callers keep their ExpandHome discipline for
// ~-prefixed overrides. dataDir only feeds the degenerate no-home fallback.
func (c *Config) CoreXrayBin() string {
	return ResolveCoreXrayBin(c.Core.XrayBin, c.DataDir)
}

// Config is the pipeline configuration root.
type Config struct {
	DataDir    string           `toml:"data_dir"`
	Resources  ResourceConfig   `toml:"resources"`
	Resource   ResourceConfig   `toml:"resource"`
	Core       CoreConfig       `toml:"core"`
	Plugins    PluginsConfig    `toml:"plugins"`
	Fetch      FetchConfig      `toml:"fetch"`
	Filter     FilterConfig     `toml:"filter"`
	Probe      ProbeConfig      `toml:"probe"`
	Geo        GeoConfig        `toml:"geo"`
	Select     SelectConfig     `toml:"select"`
	Render     RenderConfig     `toml:"render"`
	Activate   ActivateConfig   `toml:"activate"`
	Maintain   MaintainConfig   `toml:"maintain"`
	HTTP       HTTPConfig       `toml:"http"`
	SelfUpdate SelfUpdateConfig `toml:"self_update"`
	Rotate     RotateConfig     `toml:"rotate"`
	// Configless marks the built-in-defaults resolution (SourceConfigless):
	// the W12 stage boundary's key since the external mode died (the retired
	// template/target emptiness used to carry it). Never decoded from any
	// file (toml:"-"); set ONLY by the configless constructor — a file-loaded
	// or hand-built config always renders/activates.
	Configless bool `toml:"-"`
}

// Duration wraps time.Duration for TOML string values like "30s", "24h".
type Duration struct {
	time.Duration
}

// UnmarshalText parses Go duration strings.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// MarshalText renders the duration back to a TOML string.
func (d *Duration) MarshalText() ([]byte, error) {
	return []byte(d.String()), nil
}

// ByteSize wraps a byte count for TOML string values like "1.5Gi", "512Mi",
// "64Ki", or a bare byte count ("4096"). The accepted units are binary
// (1024-based) only — Ki/Mi/Gi/Ti/Pi/Ei with an optional trailing "B" —
// plus bare bytes; decimal SI units (KB/MB/GB) are deliberately rejected so
// a decimal/binary unit mix-up can never gate on a lie. Values in this repo
// gate REAL host memory (the memory gate's MemAvailable floor), where the
// kernel reports binary-magnitude quantities.
type ByteSize struct {
	Bytes uint64
}

// UnmarshalText parses a binary-unit byte-size string; anything else fails
// loud (structural check — bad values refuse the load, missing keys take
// the defaults).
func (b *ByteSize) UnmarshalText(text []byte) error {
	v, err := parseByteSize(string(text))
	if err != nil {
		return err
	}
	b.Bytes = v
	return nil
}

// MarshalText renders the byte count back to a compact TOML string.
func (b ByteSize) MarshalText() ([]byte, error) {
	return []byte(FormatByteSize(b.Bytes)), nil
}

// byteSizeUnits is the binary-unit suffix table (1024-based). The "GiB"
// spelling (an optional trailing "B") folds onto the same entries via the
// suffix scan below.
var byteSizeUnits = map[string]uint64{
	"Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40, "Pi": 1 << 50, "Ei": 1 << 60,
}

// byteSizeSuffixes lists the accepted suffixes, longest first so the scan
// prefers "GiB" over "i"-less cuts ("B" alone must not swallow "KiB").
var byteSizeSuffixes = []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "B"}

// maxFloatExactByteSize bounds the fractional-mantissa path: float64
// represents integers exactly only up to 2^53, so a fractional byte-size
// resolving above this must use an integer mantissa (loud, not lossy).
const maxFloatExactByteSize = uint64(1) << 53

// parseByteSize parses one byte-size value: a non-negative decimal mantissa
// with an optional binary unit suffix, or a bare byte count. Fractional
// mantissas are allowed ("0.5Gi") and must resolve to whole bytes. Parse
// errors are structural — the caller fails the load loud.
func parseByteSize(s string) (uint64, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return 0, errors.New("empty byte-size value")
	}
	mult := uint64(1)
	mantissa := v
	for _, suffix := range byteSizeSuffixes {
		if rest, ok := strings.CutSuffix(v, suffix); ok {
			mantissa = strings.TrimSpace(rest)
			if suffix != "B" {
				key := suffix
				if strings.HasSuffix(suffix, "B") {
					key = suffix[:len(suffix)-1] // the "KiB" spelling → the "Ki" table entry
				}
				mult = byteSizeUnits[key]
			}
			break
		}
	}
	if mantissa == "" {
		return 0, fmt.Errorf("byte-size %q: missing numeric value", s)
	}
	return scaleByteMantissa(mantissa, mult, s)
}

// scaleByteMantissa parses the numeric mantissa and scales it by the unit
// multiplier: whole numbers parse exactly through ParseUint; fractions
// resolve through float64 and must land on whole bytes within float64's
// exact-integer range (louder than silently rounding a memory floor).
func scaleByteMantissa(mantissa string, mult uint64, orig string) (uint64, error) {
	if strings.ContainsRune(mantissa, '.') || strings.ContainsAny(mantissa, "eE") {
		f, err := strconv.ParseFloat(mantissa, 64)
		if err != nil || f < 0 {
			return 0, fmt.Errorf("byte-size %q: invalid numeric value", orig)
		}
		bytes := f * float64(mult)
		if bytes != math.Trunc(bytes) {
			return 0, fmt.Errorf("byte-size %q: fractional value does not resolve to whole bytes", orig)
		}
		if bytes > math.MaxUint64 {
			return 0, fmt.Errorf("byte-size %q: value overflows uint64", orig)
		}
		if bytes > float64(maxFloatExactByteSize) {
			return 0, fmt.Errorf("byte-size %q: fractional mantissa exceeds exact float64 range — use an integer value", orig)
		}
		return uint64(bytes), nil
	}
	whole, err := strconv.ParseUint(mantissa, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("byte-size %q: invalid numeric value", orig)
	}
	if mult > 1 && whole > math.MaxUint64/mult {
		return 0, fmt.Errorf("byte-size %q: value overflows uint64", orig)
	}
	return whole * mult, nil
}

// FormatByteSize renders a byte count in the largest binary unit that keeps
// at least one significant digit. ONE formatter owns the knob spelling in
// both the TOML marshal and the memory gate's loud lines ("1.5Gi",
// "512.0Mi", "64Ki", "4096B") so a log line and the config value can never
// drift apart.
func FormatByteSize(b uint64) string {
	switch {
	case b >= 1<<30:
		return strconv.FormatFloat(float64(b)/(1<<30), 'f', 1, 64) + "Gi"
	case b >= 1<<20:
		return strconv.FormatFloat(float64(b)/(1<<20), 'f', 1, 64) + "Mi"
	case b >= 1<<10:
		return strconv.FormatUint(b/(1<<10), 10) + "Ki"
	default:
		return strconv.FormatUint(b, 10) + "B"
	}
}

// Load reads, migration-checks, strict-decodes, defaults, and validates the
// config file. Retired S4 keys parse-and-warn: the re-homed values always
// land on Config.Core here, but the warning LINES belong to the resolve
// funnel — callers that must surface them use LoadWithWarnings (or
// Resolve, whose Resolved.Warnings every command prints).
func Load(path string) (*Config, error) {
	cfg, _, err := loadFile(path)
	return cfg, err
}

// LoadWithWarnings is Load plus the S4 retired-key warning lines (exactly
// one per retired key present in the file). The CLI's install-style
// resolution builds Resolved values directly, so it needs the lines without
// going through config.Resolve's tiers.
func LoadWithWarnings(path string) (*Config, []string, error) {
	return loadFile(path)
}

// loadFile is the single decode path behind Load and LoadWithWarnings: one
// lenient probe decode (removed-section refusal + retired-key detection and
// pruning), one strict decode, one defaults application, one retired-key
// application — no fallback chains.
func loadFile(path string) (*Config, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read config: %w", err)
	}
	// ONE lenient probe decode drives both the removed-section refusal and
	// the S4 retired-key pruning. A probe failure means invalid TOML — the
	// strict decode below fails loud with its own parse error, so the probe
	// result is simply not used in that case.
	probe := map[string]any{}
	var rotateRaw map[string]any
	if perr := toml.NewDecoder(strings.NewReader(string(raw))).Decode(&probe); perr == nil {
		if err := checkRemovedSections(probe); err != nil {
			return nil, nil, fmt.Errorf("config %s: %w", path, err)
		}
		// The raw [rotate] table tells the defaults pass which keys the
		// document actually set: a present key is never overwritten, so an
		// explicit zero (e.g. max_replay_body = "0" = replay bodyless
		// requests only) survives to validation instead of silently
		// becoming the default. Keys are folded to the decoder's
		// case-insensitive form first, so [Rotate] / STATE_FILE are seen.
		rotateRaw, err = foldRotateRaw(probe)
		if err != nil {
			return nil, nil, fmt.Errorf("config %s: %w", path, err)
		}
	}
	// S4: the retired keys are detected from the RAW TOML key paths and
	// PRUNED before the strict decode — their struct fields are deleted
	// (D3), so an unpruned key would fail the strict decode as unknown and
	// the daemon would refuse to start on a retired key. With the keys
	// pruned, the strict decode stays byte-identical for every clean config
	// (no findings → no re-encode), and only a retired-key config takes the
	// pruned re-encode path.
	findings, coreTable := pruneRetiredKeys(probe)
	strictSource := raw
	if len(findings) > 0 {
		pruned, merr := toml.Marshal(probe)
		if merr != nil {
			return nil, nil, fmt.Errorf("re-encode config %s: %w", path, merr)
		}
		strictSource = pruned
	}
	cfg := &Config{
		SelfUpdate: SelfUpdateConfig{Enabled: true, CheckInterval: Duration{Duration: 30 * time.Second}},
		Probe:      ProbeConfig{CalibrationEnabled: true},
		// AutoUpdate default ON (D4) is pre-seeded BEFORE decode so an
		// explicit false survives (the SelfUpdate.Enabled precedent).
		Core: CoreConfig{AutoUpdate: true},
		// rotate.silent_swap defaults ON (D9); pre-seeded before decode so
		// an explicit false survives, matching the AutoUpdate precedent.
		Rotate: RotateConfig{SilentSwap: true},
	}
	dec := toml.NewDecoder(strings.NewReader(string(strictSource)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		// A strict-decode failure must NAME the offending key, not just say
		// "strict mode". Only the key paths are rendered: the annotated
		// StrictMissingError.String() echoes the surrounding document lines,
		// which may carry passwords, Authorization headers or request
		// bodies — §17.2 forbids logging those values.
		if strict, ok := errors.AsType[*toml.StrictMissingError](err); ok {
			return nil, nil, fmt.Errorf("parse config %s: %w%s", path, err, formatStrictKeys(strict))
		}
		return nil, nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	syncResourceConfig(cfg)
	applyDefaults(cfg, false, rotateRaw)
	// The retired keys are applied AFTER defaults so a re-homed value lands
	// on top of the [core] default it replaces, and BEFORE validate so the
	// [core] validation sees the re-homed values.
	warnings := applyRetiredFindings(cfg, coreTable, findings)
	syncResourceConfig(cfg)
	if err := validate(cfg); err != nil {
		return nil, nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, warnings, nil
}

// formatStrictKeys renders the unknown-key paths of a strict-decode failure,
// one per line. It deliberately never prints document source: the annotated
// StrictMissingError text echoes up to three surrounding lines, which may
// carry secret values (§17.2). An unknown key in a table array is reported
// without its element index (the decoder exposes no index).
func formatStrictKeys(strict *toml.StrictMissingError) string {
	var b strings.Builder
	for i := range strict.Errors {
		b.WriteString("\n  ")
		b.WriteString(strings.Join(strict.Errors[i].Key(), "."))
	}
	return b.String()
}

// checkRemovedSections fails LOUD on removed layouts, naming the exact
// migration path. Two removed generations live here:
//   - [sources.*] (W10): the ingest layer is Lua plugins — no silent fallback
//     chain from the old section;
//   - [geo] batch knobs (W11): the per-node self-report (since the
//     classification merge, part of the probe pass) rides each node's own
//     tunnel, so geo.endpoint / geo.batch_size / geo.per_minute are
//     dead — requests originate from thousands of distinct node IPs and the
//     aggregate limit they clamped cannot pool. The self-report is automatic
//     (no knob); the surviving knobs are ttl / timeout / doh_url.
func checkRemovedSections(probe map[string]any) error {
	if _, ok := probe["sources"]; ok {
		return errors.New(
			"the [sources.*] section was removed — the source-ingest layer is now Lua plugins " +
				"(W10). Delete every [sources.<id>] table and use the [plugins] section " +
				"([plugins] dir = \"...\", default <data_dir>/plugins). The built-in sample " +
				"plugin (sample.lua) materializes into the plugins " +
				"dir on first run — edit or add .lua files there; a new provider is a new " +
				".lua file, no Go rebuild")
	}
	if probeTable, ok := probe["probe"].(map[string]any); ok {
		dead := make([]string, 0, 5)
		for _, key := range []string{"path", "db_path", "check_preset", "url_success_threshold", "max_passed"} {
			if _, present := probeTable[key]; present {
				dead = append(dead, "probe."+key)
			}
		}
		if len(dead) > 0 {
			return fmt.Errorf(
				"%s: removed — the probe wave no longer shells out to xray-knife (W14): every "+
					"probed node now gets a temporary single-node xray instance (the SAME "+
					"infrastructure the check stage uses), so liveness and the speedtest "+
					"uniformly cover every rendered protocol, hysteria2 included. Migration: "+
					"delete the dead key(s); the temp instances use [core].xray_bin (there is "+
					"no separate prober binary or database anymore); panel grading moved to the "+
					"`assay check` command (per-site verdicts through real tunnels); early "+
					"stop is gone — selection caps live at the select stage",
				strings.Join(dead, ", "))
		}
	}
	if geoTable, ok := probe["geo"].(map[string]any); ok {
		dead := make([]string, 0, 3)
		for _, key := range []string{"endpoint", "batch_size", "per_minute"} {
			if _, present := geoTable[key]; present {
				dead = append(dead, "geo."+key)
			}
		}
		if len(dead) > 0 {
			return fmt.Errorf(
				"%s: removed — the classification pass (merged into the probe wave) "+
					"self-reports per node: every alive node asks "+
					"ip-api (http://ip-api.com/json/, no ip parameter) through its own tunnel, so "+
					"requests come from thousands of distinct node IPs and the aggregate per-source "+
					"limit these batch knobs clamped can never pool (W11). The self-report is "+
					"automatic — there is no replacement knob. Delete the dead key(s) from your "+
					"[geo] table (keep ttl and timeout; the DoH fallback endpoint is [geo].doh_url, "+
					"default %s)",
				strings.Join(dead, ", "), DefaultDoHURL)
		}
	}
	return nil
}

// applyDefaults materializes every documented default. rotateRaw is the raw
// [rotate] table from the file's lenient decode (nil on the configless path
// or when the document has no [rotate] section): the rotate defaults fill
// only keys the document did not set, so an explicit zero survives. Every
// other section keeps the blind-seeding convention.
func applyDefaults(c *Config, configless bool, rotateRaw map[string]any) {
	syncResourceConfig(c)
	applyResourceDefaults(&c.Resources)
	applyResourceDefaults(&c.Resource)
	applyCoreDefaults(c)
	applyPluginsDefaults(c)
	applyFetchDefaults(&c.Fetch)
	applyFilterDefaults(&c.Filter)
	applyProbeDefaults(&c.Probe)
	applyGeoDefaults(&c.Geo)
	applySelectDefaults(&c.Select)
	applyRenderDefaults(&c.Render, configless)
	applyActivateDefaults(&c.Activate, configless)
	applyMaintainDefaults(&c.Maintain)
	applyHTTPDefaults(&c.HTTP)
	applySelfUpdateDefaults(&c.SelfUpdate)
	applyRotateDefaults(c, rotateRaw)
}

// applyCoreDefaults materializes the [core] defaults: update_interval 24h,
// socks/http/api ports 10810/10811/15491, rollback_strikes 3, loglevel
// "warning". AutoUpdate needs NO application here — true is pre-seeded by
// Load/configless before decode so an explicit false survives (the
// SelfUpdate.Enabled precedent); PerCountryInbounds defaults to false as
// the zero value. An explicit 0 on a numeric knob means unset (the W6
// convention), never "off".
func applyCoreDefaults(c *Config) {
	if c.Core.UpdateInterval.Duration == 0 {
		c.Core.UpdateInterval.Duration = DefaultCoreUpdateInterval
	}
	if c.Core.SocksPort == 0 {
		c.Core.SocksPort = DefaultCoreSocksPort
	}
	if c.Core.HTTPPort == 0 {
		c.Core.HTTPPort = DefaultCoreHTTPPort
	}
	if c.Core.APIPort == 0 {
		c.Core.APIPort = DefaultCoreAPIPort
	}
	if c.Core.RollbackStrikes == 0 {
		c.Core.RollbackStrikes = DefaultCoreRollbackStrikes
	}
	if c.Core.Loglevel == "" {
		c.Core.Loglevel = DefaultCoreLoglevel
	}
}

// retiredKey is one S4-retired knob of the external-client mode (the
// 2026-11-10 self-held-core pivot): a key old configs may still carry that
// must never refuse the daemon start (S4 parse-and-warn). Rehome names the
// [core] knob receiving the value when S4 re-homes it ("" = plain retire);
// reason is the migration note carried verbatim in the warning line.
type retiredKey struct {
	table  string
	key    string
	rehome string
	reason string
}

// retiredKeys is the S4 enumeration, in spec order. The mechanism is
// FIELD-INDEPENDENT since the external-mode removal (D3/T6): the keys are
// detected from the RAW TOML key paths (pruneRetiredKeys over the lenient
// probe decode) and PRUNED before the strict decode, whose struct no longer
// carries the retired fields. A retired key is therefore never an unknown
// field to the strict decode — the daemon never refuses to start on one
// (S4) — and a retired value with a type the re-home cannot carry (say,
// render.stats_port = "abc") warns honestly instead of failing the load,
// exactly the parse-and-warn contract.
var retiredKeys = []retiredKey{
	{
		table: "activate", key: "target",
		reason: "the external activation target is retired (the self-held core renders its own live config)",
	},
	{
		table: "activate", key: "xray_bin", rehome: "xray_bin",
		reason: "the single binary knob is core.xray_bin (S1)",
	},
	{
		table: "activate", key: "asset_dir",
		reason: "the managed core dir owns the assets",
	},
	{
		table: "activate", key: "service_name",
		reason: "no foreign systemd unit is restarted anymore (D3)",
	},
	{
		table: "render", key: "template",
		reason: "the own live config is fully generated",
	},
	{
		table: "render", key: "output_dir",
		reason: "the live config is fixed at <data>/rendered/live.json",
	},
	{
		table: "render", key: "stats_port", rehome: "api_port",
		reason: "the own stats/API port is core.api_port",
	},
	{
		table: "render", key: "pool_inbound_tags",
		reason: "inbound tags are generated",
	},
	{
		table: "maintain", key: "auto_restart",
		reason: "core restarts are the core manager's job",
	},
	{
		table: "activate", key: "backup_dir",
		reason: "backups live at the fixed <data>/backups — the D8 rollback " +
			"restores the newest config.json.bak-<ts> from exactly there, so a " +
			"movable backup dir would break the remedy silently",
	},
}

// retiredFinding is one retired key discovered in the raw TOML: the table
// row it matched and the raw value it carried (the type the re-home must
// carry honestly — a wrong-typed value warns instead of re-homing).
type retiredFinding struct {
	rk    retiredKey
	value any
}

// pruneRetiredKeys walks the lenient probe decode's RAW key paths against
// the S4 table: every retired key present in its section is recorded as a
// finding and DELETED from the probe map (the pruned map is what the strict
// decode sees, so the deleted struct fields can never surface as unknown).
// The raw [core] table is returned alongside because the re-home precedence
// ("the new knob wins when set explicitly") reads explicitness off the RAW
// file, not off the decoded defaults.
func pruneRetiredKeys(probe map[string]any) ([]retiredFinding, map[string]any) {
	coreTable, _ := probe["core"].(map[string]any)
	findings := make([]retiredFinding, 0, len(retiredKeys))
	for _, rk := range retiredKeys {
		table, ok := probe[rk.table].(map[string]any)
		if !ok {
			continue
		}
		value, present := table[rk.key]
		if !present {
			continue
		}
		delete(table, rk.key)
		findings = append(findings, retiredFinding{rk: rk, value: value})
	}
	return findings, coreTable
}

// applyRetiredFindings implements the S4 parse-and-warn application over the
// pruned findings: for every retired key PRESENT in the file it produces
// exactly one loud warning line, and where S4 re-homes the value it lands on
// [core] — unless the new knob is set explicitly in the raw file, in which
// case [core] wins and the warning says so honestly (a warning claiming a
// re-home that did not happen would be a lie). Runs AFTER defaults so a
// re-homed value lands on top of the [core] default it replaces, and BEFORE
// validate so the [core] validation sees the re-homed values. Warning lines
// go to the resolve warning sink (Resolved.Warnings); the re-home itself
// applies on every decode path so Config.Core is always correct.
func applyRetiredFindings(c *Config, coreTable map[string]any, findings []retiredFinding) []string {
	warnings := make([]string, 0, len(findings))
	for _, f := range findings {
		switch {
		case f.rk.rehome != "" && !retiredKeySet(coreTable, f.rk.rehome) && rehomeCarries(f.rk.rehome, f.value):
			applyRetiredValue(c, f.rk.rehome, f.value)
			warnings = append(warnings, fmt.Sprintf(
				"retired config key %s.%s — value re-homed to core.%s (%s); delete the old key from your config",
				f.rk.table, f.rk.key, f.rk.rehome, f.rk.reason))
		case f.rk.rehome != "":
			warnings = append(warnings, fmt.Sprintf(
				"retired config key %s.%s — ignored, core.%s keeps its own value (%s); delete the old key from your config",
				f.rk.table, f.rk.key, f.rk.rehome, f.rk.reason))
		default:
			warnings = append(warnings, fmt.Sprintf(
				"retired config key %s.%s — %s; the key is ignored, delete it from your config",
				f.rk.table, f.rk.key, f.rk.reason))
		}
	}
	return warnings
}

// rehomeCarries reports whether the raw value's type is one the re-home can
// actually carry (the raw-path detection reads the value BEFORE any struct
// type-checks it, so a wrong-typed retired value must not claim a re-home —
// the warning would lie).
func rehomeCarries(knob string, value any) bool {
	switch knob {
	case "api_port":
		_, ok := value.(int64)
		return ok
	case "xray_bin":
		_, ok := value.(string)
		return ok
	}
	return false
}

// retiredKeySet reports whether the raw [core] table explicitly carries the
// knob (the re-home yields to an explicit new-surface value).
func retiredKeySet(coreTable map[string]any, knob string) bool {
	if coreTable == nil {
		return false
	}
	_, set := coreTable[knob]
	return set
}

// applyRetiredValue carries one re-homed value onto its [core] knob. The
// value's type was vetted by rehomeCarries, so the assertions here mirror
// it exactly.
func applyRetiredValue(c *Config, knob string, value any) {
	switch knob {
	case "api_port":
		if port, ok := value.(int64); ok {
			c.Core.APIPort = int(port)
		}
	case "xray_bin":
		if bin, ok := value.(string); ok {
			c.Core.XrayBin = bin
		}
	}
}

// applyPluginsDefaults resolves the plugins dir default: <data_dir>/plugins,
// and the run timeout default (nil = unset → DefaultPluginRunTimeout; an
// explicit "0s" stays 0 = unbounded). The threshold knobs (max_duplicate_percent,
// min_live_percent) stay nil by default — disabled unless explicitly set.
func applyPluginsDefaults(c *Config) {
	if c.Plugins.Dir == "" {
		c.Plugins.Dir = filepath.Join(c.DataDir, "plugins")
	}
	if c.Plugins.RunTimeout == nil {
		c.Plugins.RunTimeout = &Duration{Duration: DefaultPluginRunTimeout}
	}
	if c.Plugins.MaxConsecutiveFailures == nil {
		def := DefaultMaxConsecutiveFailures
		c.Plugins.MaxConsecutiveFailures = &def
	}
	// MaxDuplicatePercent and MinLivePercent: nil stays nil (disabled by default).
	// An explicit 0 in the config means disabled; a positive value enables the check.
	// No default application — the owner must opt in.
}

// defaultProtocols is the protocol acceptance allowlist applied when
// [filter].protocols is unset: EVERY rendered protocol (round-7 owner
// ruling 14c — the former vless/vmess/trojan-only default disabled hysteria
// without the owner's word). The security filter (reality/tls requirement,
// allow_insecure=false default) still applies ON TOP: protocol breadth is
// not a license for insecure links.
var defaultProtocols = []string{"vless", "vmess", "trojan", "ss", "hysteria2"}

func applyFilterDefaults(f *FilterConfig) {
	if len(f.Protocols) == 0 {
		f.Protocols = append([]string(nil), defaultProtocols...)
	}
}

func applyFetchDefaults(f *FetchConfig) {
	if f.Timeout.Duration == 0 {
		f.Timeout.Duration = 30 * time.Second
	}
	if f.Retries == 0 {
		f.Retries = 3
	}
	if f.Concurrency == 0 {
		f.Concurrency = 4
	}
	if f.CacheMaxAge == nil {
		f.CacheMaxAge = &Duration{Duration: DefaultCacheMaxAge}
	}
	if f.APIBase == "" {
		f.APIBase = DefaultAPIBase
	}
	if f.RawBase == "" {
		f.RawBase = DefaultRawBase
	}
}

func applyProbeDefaults(p *ProbeConfig) {
	if p.Timeout.Duration == 0 {
		p.Timeout.Duration = 10 * time.Second
	}
	if p.Threads == 0 {
		p.Threads = DefaultProbeThreads
	}
	if p.Attempts == 0 {
		p.Attempts = DefaultProbeAttempts
	}
	if p.URL == "" {
		p.URL = "https://cloudflare.com/cdn-cgi/trace"
	}
	if p.SpeedtestURL == "" {
		p.SpeedtestURL = DefaultProbeSpeedtestURL
	}
	if p.SpeedtestTimeout.Duration == 0 {
		p.SpeedtestTimeout.Duration = 30 * time.Second
	}
	// SkipFreshWithin: no default application — 0s IS the default (probe
	// everything); an explicit 0s and an absent key are the same behavior.
	if p.BatchSize == 0 {
		p.BatchSize = DefaultProbeBatchSize
	}
	if p.BatchConcurrency == 0 {
		p.BatchConcurrency = DefaultProbeBatchConcurrency
	}
	if p.CalibrationBase == 0 {
		p.CalibrationBase = 10
	}
	if p.CalibrationMargin == 0 {
		p.CalibrationMargin = 1
	}
	if p.Granularity == "" {
		p.Granularity = "country"
	}
	applyProbeBandDefault(p)
	if p.TCPPrefilterWorkers == 0 {
		p.TCPPrefilterWorkers = DefaultProbePrefilterWorkers
	}
	if p.TCPPrefilterTimeout.Duration == 0 {
		p.TCPPrefilterTimeout.Duration = DefaultProbePrefilterTimeout
	}
	// TCPPrefilter: nil (absent) materializes TRUE — the owner-approved
	// probe-optimization default (the stage runs on every wave);
	// TCPPrefilterEnabled() treats a nil pointer the same way, so hand-built
	// configs agree with loaded ones. An explicit false survives defaults
	// and keeps the stage off with zero dials.
	if p.TCPPrefilter == nil {
		v := true
		p.TCPPrefilter = &v
	}
	applyProbeControlDefaults(p)
}

// applyProbeControlDefaults materializes the [probe].tcp_control* defaults
// (extracted to keep applyProbeDefaults under the cyclop limit). TCPControl:
// absent (nil) materializes the default endpoint list; an explicit
// `tcp_control = []` decodes as a non-nil empty slice and survives defaults —
// the documented disable path (nil vs empty is the tri-state, no extra flag).
func applyProbeControlDefaults(p *ProbeConfig) {
	if p.TCPControl == nil {
		p.TCPControl = DefaultProbeControlEndpoints()
	}
	if p.TCPControlInterval.Duration == 0 {
		p.TCPControlInterval.Duration = DefaultProbeControlInterval
	}
	if p.TCPControlTimeout.Duration == 0 {
		p.TCPControlTimeout.Duration = DefaultProbeControlTimeout
	}
	if p.TCPControlLANCeiling.Duration == 0 {
		p.TCPControlLANCeiling.Duration = DefaultProbeControlLANCeiling
	}
}

// DefaultProbeControlEndpoints is the default [probe].tcp_control endpoint
// list (host:port). A fresh slice per call so callers cannot mutate the
// default.
func DefaultProbeControlEndpoints() []string {
	return []string{"1.1.1.1:443", "8.8.8.8:443"}
}

// applyProbeBandDefault materializes the [probe].instance_port_band default
// (extracted to keep applyProbeDefaults under the cyclop limit): absent →
// the production band verbatim (the scan behavior is byte-identical to
// pre-knob configs; the knob only ever MOVES the band, never changes what
// the default does).
func applyProbeBandDefault(p *ProbeConfig) {
	if p.InstancePortBand == "" {
		p.InstancePortBand = DefaultProbeInstancePortBand
	}
}

func applyGeoDefaults(g *GeoConfig) {
	if g.DoHURL == "" {
		g.DoHURL = DefaultDoHURL
	}
	if g.HTTPSURL == "" {
		g.HTTPSURL = DefaultGeoHTTPSURL
	}
	if g.ExitIPEchoURL == "" {
		g.ExitIPEchoURL = DefaultGeoExitIPEchoURL
	}
	if g.TTL.Duration == 0 {
		g.TTL.Duration = 24 * time.Hour
	}
	if g.Timeout.Duration == 0 {
		g.Timeout.Duration = 8 * time.Second
	}
	if g.SelfReportConcurrency == 0 {
		g.SelfReportConcurrency = DefaultGeoSelfReportConcurrency
	}
	if g.MaxTTL.Duration == 0 {
		g.MaxTTL.Duration = DefaultGeoMaxTTL
	}
	// UnlockProbes: nil (absent) materializes TRUE — the owner default-flip
	// ruling (unlock probes run by default); UnlockProbesEnabled() treats a
	// nil pointer the same way, so hand-built configs agree with loaded ones.
	// An explicit false survives defaults and keeps the stage off.
	if g.UnlockProbes == nil {
		v := true
		g.UnlockProbes = &v
	}
}

func applySelectDefaults(s *SelectConfig) {
	// W19 owner flip: NO default refills remain on the cap knobs — 0 IS the
	// default (UNBOUNDED: every alive node goes active; per-country K
	// unlimited, no ceiling, no city expansion). An explicit positive value
	// keeps the D7 cap semantics (rank.effectiveCap).
	if s.TieBandRTTTolerance == 0 {
		s.TieBandRTTTolerance = DefaultTieBandRTTTolerance
	}
}

func applyRenderDefaults(r *RenderConfig, _ bool) {
	// ObservatoryInterval: NO default application (W19) — empty = ADAPTIVE:
	// the render computes max(60s, ceil(active×200ms)) from the selection
	// size so sustained observatory probes stay ≤ 5/s regardless of pool
	// growth. An explicit value renders verbatim (xray -test gate remains
	// the loud backstop for garbage spellings).
	if r.TCPMaxSeg == 0 {
		r.TCPMaxSeg = DefaultTCPMaxSeg
	}
	if r.TLSFingerprint == "" {
		r.TLSFingerprint = DefaultTLSFingerprint
	}
	if r.BalancerTolerance == 0 {
		r.BalancerTolerance = DefaultBalancerTolerance
	}
}

func applyActivateDefaults(a *ActivateConfig, _ bool) {
	if a.TestTimeout == nil {
		a.TestTimeout = &Duration{Duration: DefaultTestTimeout}
	}
	// BackupKeep: no default application — 0 IS the default (unlimited).
}

func applyMaintainDefaults(m *MaintainConfig) {
	if m.PruneDeadAfter.Duration == 0 {
		m.PruneDeadAfter.Duration = 48 * time.Hour
	}
	if m.RefreshInterval.Duration == 0 {
		m.RefreshInterval.Duration = DefaultRefreshInterval
	}
	// SpeedtestInterval is tri-state: nil (absent) materializes the weekly
	// default; an explicit "0s" STAYS 0 = the speedtest wave is disabled
	// (round-8 owner ruling — the schedule-level «выключи»).
	if m.SpeedtestInterval == nil {
		m.SpeedtestInterval = &Duration{Duration: DefaultSpeedtestInterval}
	}
	if m.StatsTimeout.Duration == 0 {
		m.StatsTimeout.Duration = DefaultStatsTimeout
	}
	// Memory gate (the 2026-11-18 swap-thrash incident): an absent OR zero
	// floor materializes the 1.5Gi default (the W6 zero-means-unset
	// convention — the gate's off switch is max_wait = "0s", not a zero
	// floor); an absent max_wait materializes 30m, an explicit "0s" STAYS 0
	// = the gate is disabled entirely (the same schedule-level escape hatch
	// as speedtest_interval).
	if m.MemoryGateMinAvail == nil || m.MemoryGateMinAvail.Bytes == 0 {
		m.MemoryGateMinAvail = &ByteSize{Bytes: DefaultMemoryGateMinAvail}
	}
	if m.MemoryGateMaxWait == nil {
		m.MemoryGateMaxWait = &Duration{Duration: DefaultMemoryGateMaxWait}
	}
	// PruneBackupKeep: no default application — 0 IS the default (unlimited).
}

func applyHTTPDefaults(h *HTTPConfig) {
	if h.UserAgent == "" {
		h.UserAgent = DefaultUserAgent
	}
}

func applySelfUpdateDefaults(s *SelfUpdateConfig) {
	// Enabled default (true) is pre-set in Load/configless before decode so
	// an explicit false survives; nothing to do here.
	if s.CheckInterval.Duration == 0 {
		s.CheckInterval.Duration = 30 * time.Second
	}
}

func applyResourceDefaults(r *ResourceConfig) {
	if r.HeadroomPct == 0 {
		r.HeadroomPct = 10
	}
}

// syncResourceConfig keeps the singular and plural resource fields in sync so
// either spelling works (ResourceConfig lives under both [resources] and
// [resource] for compatibility with callers/tests).
func syncResourceConfig(c *Config) {
	rZero := c.Resources.MaxCPUCores == 0 && c.Resources.MaxRAMMB == 0 && c.Resources.HeadroomPct == 0
	sZero := c.Resource.MaxCPUCores == 0 && c.Resource.MaxRAMMB == 0 && c.Resource.HeadroomPct == 0
	if rZero && !sZero {
		c.Resources = c.Resource
	}
	if sZero && !rZero {
		c.Resource = c.Resources
	}
	if !rZero && !sZero {
		// both set: prefer resources
		c.Resource = c.Resources
	}
}

// EffectiveCPUCores resolves MaxCPUCores: 0 = auto-detect (runtime.NumCPU()).
func (r ResourceConfig) EffectiveCPUCores() int {
	if r.MaxCPUCores > 0 {
		return r.MaxCPUCores
	}
	n := runtime.NumCPU()
	return max(n, 1)
}

// EffectiveRAMMB resolves MaxRAMMB: 0 = auto-detect (host total RAM in MB).
func (r ResourceConfig) EffectiveRAMMB() int {
	if r.MaxRAMMB > 0 {
		return r.MaxRAMMB
	}
	return detectTotalRAMMB()
}

// HeadroomFraction returns the reserved fraction (HeadroomPct/100).
func (r ResourceConfig) HeadroomFraction() float64 {
	if r.HeadroomPct <= 0 {
		return 0.10
	}
	return float64(r.HeadroomPct) / 100.0
}

// UsableRAMMB returns the RAM available to the pipeline after headroom.
func (r ResourceConfig) UsableRAMMB() int {
	total := r.EffectiveRAMMB()
	usable := int(float64(total) * (1 - r.HeadroomFraction()))
	return max(usable, 1)
}

func validate(c *Config) error {
	if err := validateBasics(c); err != nil {
		return err
	}
	if err := validateCore(c.Core); err != nil {
		return err
	}
	if err := validateResource(c.Resources); err != nil {
		return err
	}
	if err := validateResource(c.Resource); err != nil {
		return err
	}
	if err := validateSelect(c.Select); err != nil {
		return err
	}
	if err := validateFilter(c.Filter); err != nil {
		return err
	}
	if err := validateGeo(c.Geo); err != nil {
		return err
	}
	if err := validateMaintain(c.Maintain); err != nil {
		return err
	}
	if err := validateRender(c.Render); err != nil {
		return err
	}
	if err := validateActivate(c.Activate); err != nil {
		return err
	}
	if err := validateFetchCacheAge(c.Fetch); err != nil {
		return err
	}
	if err := validatePlugins(c.Plugins); err != nil {
		return err
	}
	if err := validateProbe(c.Probe); err != nil {
		return err
	}
	if err := validateRotate(c); err != nil {
		return err
	}
	return validateNonNegative("probe.skip_fresh_within", c.Probe.SkipFreshWithin.Duration)
}

// validateFetchCacheAge keeps the optional fetch freshness window
// sign-correct (nil = unset, the default applies later).
func validateFetchCacheAge(f FetchConfig) error {
	if f.CacheMaxAge == nil {
		return nil
	}
	return validateNonNegative("fetch.cache_max_age", f.CacheMaxAge.Duration)
}

// validateProbe carries the W14 structural checks: a negative attempt/worker
// count (including the TCP pre-filter knobs) or timeout is sign-invalid
// (0 = unset → default, the W6 convention). No range bounds (owner ruling).
func validateProbe(p ProbeConfig) error {
	if err := validateNonNegative("probe.attempts", p.Attempts); err != nil {
		return err
	}
	if err := validateNonNegative("probe.threads", p.Threads); err != nil {
		return err
	}
	if err := validateNonNegative("probe.batch_size", p.BatchSize); err != nil {
		return err
	}
	if err := validateNonNegative("probe.batch_concurrency", p.BatchConcurrency); err != nil {
		return err
	}
	if err := validateNonNegative("probe.tcp_prefilter_workers", p.TCPPrefilterWorkers); err != nil {
		return err
	}
	if err := validateNonNegative("probe.tcp_prefilter_timeout", p.TCPPrefilterTimeout.Duration); err != nil {
		return err
	}
	if err := validateProbeControl(p); err != nil {
		return err
	}
	return validateProbePortBand(p)
}

// validateProbeControl checks the [probe].tcp_control* surface: sign checks
// on the three duration knobs (0 = unset → default) and a structural
// host:port check on every explicit endpoint (the empty list is valid — it
// disables the guard).
func validateProbeControl(p ProbeConfig) error {
	if err := validateNonNegative("probe.tcp_control_interval", p.TCPControlInterval.Duration); err != nil {
		return err
	}
	if err := validateNonNegative("probe.tcp_control_timeout", p.TCPControlTimeout.Duration); err != nil {
		return err
	}
	if err := validateNonNegative("probe.tcp_control_lan_ceiling", p.TCPControlLANCeiling.Duration); err != nil {
		return err
	}
	for i, ep := range p.TCPControl {
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("probe.tcp_control[%d] = %q: must be host:port", i, ep)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("probe.tcp_control[%d] = %q: port must be 1-65535", i, ep)
		}
	}
	return nil
}

// validateProbePortBand checks the [probe].instance_port_band grammar
// (extracted to keep validateProbe under the cyclop limit). Only a
// non-empty band is validated: applyProbeDefaults materializes the default
// on every Load path, so an empty value here can only come from a
// hand-built config — and an unset knob is not a load failure.
func validateProbePortBand(p ProbeConfig) error {
	if p.InstancePortBand == "" {
		return nil
	}
	if _, _, err := ParsePortBand(p.InstancePortBand); err != nil {
		return err
	}
	return nil
}

// validatePlugins carries the structural checks for the [plugins] section:
// every tunable knob is sign-checked (negative = invalid) and otherwise
// unbounded (owner ruling). Extracted from validate to keep its cyclomatic
// complexity under the cyclop limit.
func validatePlugins(p PluginsConfig) error {
	if p.RunTimeout != nil {
		if err := validateNonNegative("plugins.run_timeout", p.RunTimeout.Duration); err != nil {
			return err
		}
	}
	if p.MaxConsecutiveFailures != nil {
		if err := validateNonNegative("plugins.max_consecutive_failures", *p.MaxConsecutiveFailures); err != nil {
			return err
		}
	}
	if p.MaxDuplicatePercent != nil {
		if err := validateNonNegative("plugins.max_duplicate_percent", *p.MaxDuplicatePercent); err != nil {
			return err
		}
	}
	if p.MinLivePercent != nil {
		if err := validateNonNegative("plugins.min_live_percent", *p.MinLivePercent); err != nil {
			return err
		}
	}
	return nil
}

// validateNonNegative is the W6 structural check: a negative number is
// sign-invalid, period. It is NOT a range bound — every non-negative value is
// accepted, per the owner ruling that rejected all floor/ceiling validation.
func validateNonNegative(name string, v any) error {
	const reason = "negative is structurally invalid, not a range bound"
	switch n := v.(type) {
	case time.Duration:
		if n < 0 {
			return fmt.Errorf("%s must be >= 0 (%s), got %s", name, reason, n)
		}
	case int:
		if n < 0 {
			return fmt.Errorf("%s must be >= 0 (%s), got %d", name, reason, n)
		}
	case float64:
		if n < 0 {
			return fmt.Errorf("%s must be >= 0 (%s), got %g", name, reason, n)
		}
	}
	return nil
}

func validateMaintain(m MaintainConfig) error {
	if m.PruneDeadAfter.Duration < 0 {
		return fmt.Errorf("maintain.prune_dead_after must be >= 0 (0 = default 48h), got %s", m.PruneDeadAfter.Duration)
	}
	if m.RefreshInterval.Duration < IntervalFloor {
		return fmt.Errorf("maintain.refresh_interval must be >= %s (too-fast rechecks hammer sources, probes, "+
			"and the client), got %s", IntervalFloor, m.RefreshInterval.Duration)
	}
	// speedtest_interval (tri-state, round-8): 0 = the wave is DISABLED —
	// the floor does not apply to the explicit disable; any positive value
	// below the floor stays loud. Negative values are structurally invalid.
	if m.SpeedtestInterval != nil {
		if err := validateNonNegative("maintain.speedtest_interval", m.SpeedtestInterval.Duration); err != nil {
			return err
		}
		if d := m.SpeedtestInterval.Duration; d > 0 && d < IntervalFloor {
			return fmt.Errorf("maintain.speedtest_interval must be >= %s or exactly 0s (0 = no speedtest wave), got %s",
				IntervalFloor, d)
		}
	}
	// W6: sign correctness only. stats_timeout carries no floor — an owner
	// who wants a 1s stats poll gets one. The 5m IntervalFloor above applies
	// ONLY to refresh_interval/speedtest_interval (W5, owner-approved).
	if err := validateNonNegative("maintain.stats_timeout", m.StatsTimeout.Duration); err != nil {
		return err
	}
	// Memory gate: memory_gate_max_wait is sign-checked (negative = invalid,
	// 0 = the gate disabled entirely); memory_gate_min_avail is a uint64 and
	// cannot carry a sign — its parse already rejects negatives loud.
	if m.MemoryGateMaxWait != nil {
		if err := validateNonNegative("maintain.memory_gate_max_wait", m.MemoryGateMaxWait.Duration); err != nil {
			return err
		}
	}
	return validateNonNegative("maintain.prune_backup_keep", m.PruneBackupKeep)
}

// parseableSchemes are the schemes the parser can normalize; the filter
// allowlist may only reference these. Since W14 ALL of them are accepted by
// default (round-7 owner ruling 14c).
var parseableSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true,
	"hysteria2": true,
}

func validateFilter(f FilterConfig) error {
	if f.SourceCap < 0 {
		return fmt.Errorf("filter.source_cap must be >= 0 (0 = unlimited), got %d", f.SourceCap)
	}
	for _, p := range f.Protocols {
		if !parseableSchemes[p] {
			return fmt.Errorf("filter.protocols: scheme %q is not parseable (allowed: vless, vmess, trojan, ss, hysteria2)", p)
		}
	}
	return nil
}

func validateBasics(c *Config) error {
	if c.DataDir == "" {
		return errors.New("data_dir is required")
	}
	return nil
}

func validateResource(r ResourceConfig) error {
	if err := validateNonNegative("resources.max_cpu_cores", r.MaxCPUCores); err != nil {
		return err
	}
	if err := validateNonNegative("resources.max_ram_mb", r.MaxRAMMB); err != nil {
		return err
	}
	return validateNonNegative("resources.headroom_pct", r.HeadroomPct)
}

func validateSelect(s SelectConfig) error {
	// W19 doctrine: 0 = UNBOUNDED is legal on every cap knob; only sign
	// correctness is structural (owner no-floor/no-ceiling ruling — the
	// former per_country_cap 1..10 range is gone with the flip).
	if s.PerCountryCap < 0 {
		return fmt.Errorf("select.per_country_cap must be >= 0 (0 = unlimited), got %d", s.PerCountryCap)
	}
	if s.SoftCap < 0 {
		return fmt.Errorf("select.soft_cap must be >= 0 (0 = unbounded), got %d", s.SoftCap)
	}
	if s.Ceiling < 0 {
		return fmt.Errorf("select.ceiling must be >= 0 (0 = unbounded), got %d", s.Ceiling)
	}
	if s.CityExpandThreshold < 0 {
		return fmt.Errorf("select.city_expand_threshold must be >= 0 (0 = expansion off), got %d", s.CityExpandThreshold)
	}
	if s.Ceiling > 0 && s.SoftCap > 0 && s.Ceiling < s.SoftCap {
		return fmt.Errorf("select.ceiling (%d) must be >= soft_cap (%d)", s.Ceiling, s.SoftCap)
	}
	return validateNonNegative("select.tie_band_rtt_tolerance", s.TieBandRTTTolerance)
}

func validateGeo(g GeoConfig) error {
	// DoH is a TLS protocol: a plain-http doh_url is a config error (the
	// dns.google/resolve default and every real DoH endpoint serve TLS-only).
	// Structural scheme check, not a range bound.
	if !strings.HasPrefix(g.DoHURL, "https://") {
		return fmt.Errorf("geo.doh_url must use https (DoH is a TLS protocol), got %q", g.DoHURL)
	}
	// The W16 hop-2 endpoint rides TLS by definition (the rung's whole point
	// is an HTTPS self-geo). Structural scheme check ONLY — any https URL is
	// accepted verbatim (owner ruling: no allowlist, plain string knob).
	if !strings.HasPrefix(g.HTTPSURL, "https://") {
		return fmt.Errorf("geo.https_url must use https (the self-geo endpoint answers over TLS), got %q", g.HTTPSURL)
	}
	if g.ExitIPEchoURL != "" && !strings.HasPrefix(g.ExitIPEchoURL, "https://") {
		return fmt.Errorf("geo.exit_ip_echo_url must use https (the echo endpoint answers over TLS), got %q", g.ExitIPEchoURL)
	}
	if err := validateNonNegative("geo.self_report_concurrency", g.SelfReportConcurrency); err != nil {
		return err
	}
	return validateNonNegative("geo.max_ttl", g.MaxTTL.Duration)
}

// validateCore carries the [core] port checks (the re-home of the retired
// render.stats_port validation, T6 disposition 3): every own inbound port
// must be a VALID TCP PORT — 1..65535 is the structural definition of the
// port domain, not a policy range (owner discipline: no artificial floors or
// ceilings on knobs). 0 never reaches here — the default materializes first
// — and the defaults are valid by construction.
func validateCore(c CoreConfig) error {
	for _, p := range []struct {
		name string
		port int
	}{
		{"core.socks_port", c.SocksPort},
		{"core.http_port", c.HTTPPort},
		{"core.api_port", c.APIPort},
	} {
		if p.port < 1 || p.port > 65535 {
			return fmt.Errorf("%s must be a valid TCP port, got %d", p.name, p.port)
		}
	}
	return nil
}

func validateRender(r RenderConfig) error {
	if err := validateNonNegative("render.tcp_max_seg", r.TCPMaxSeg); err != nil {
		return err
	}
	if err := validateNonNegative("render.balancer_tolerance", r.BalancerTolerance); err != nil {
		return err
	}
	for i, route := range r.PoolRoutes {
		if route.Balancer == "" {
			return fmt.Errorf("render.pool_routes[%d]: balancer is required", i)
		}
		if len(route.Domains) == 0 {
			return fmt.Errorf("render.pool_routes[%d]: at least one domain is required", i)
		}
	}
	return nil
}

// validateActivate covers the W6 [activate] knobs: sign correctness only —
// test_timeout has no floor (0s = no deadline is a documented mode) and
// backup_keep has no ceiling.
func validateActivate(a ActivateConfig) error {
	if a.TestTimeout != nil {
		if err := validateNonNegative("activate.test_timeout", a.TestTimeout.Duration); err != nil {
			return err
		}
	}
	return validateNonNegative("activate.backup_keep", a.BackupKeep)
}

// detectTotalRAMMB best-effort reads host total RAM in MB. Falls back to
// 4096 MB when the platform or /proc is unavailable (no new dependencies).
func detectTotalRAMMB() int {
	// Linux: /proc/meminfo MemTotal (kB).
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "MemTotal:" {
				// fields[1] is kB
				var kb int
				_, _ = fmt.Sscanf(fields[1], "%d", &kb)
				if kb > 0 {
					return kb / 1024
				}
			}
		}
	}
	return 4096
}

// ExpandHome replaces a leading ~ with the user home directory. Both the
// "~/" spelling and the native-separator spelling ("~\\..." on Windows) are
// recognized: a default built with filepath.Join("~/data", ...) carries the
// platform separator after the tilde, and a path left unexpanded because of
// that would fail every containment check that compares it with the expanded
// data dir.
func ExpandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// ---------------------------------------------------------------------------
// [rotate] rotation proxy (spec §11, §18.2)
// ---------------------------------------------------------------------------

// Rotate defaults and bounds. The values are the documented ones from spec
// §11.1, §7.5, §6.5.4, §6.5.5 and §11.2; keys without a stated default keep
// their type's zero value.
const (
	rotateDefaultBind              = "127.0.0.1"
	rotateDefaultSlots             = 8
	rotateDefaultMaxConns          = 256
	rotateDefaultMaxRetries        = 3
	rotateDefaultInternalPort      = 10812
	rotateDefaultInternalUDPPort   = 10813
	rotateDefaultInterceptPort     = 443
	rotateDefaultAcquireTimeout    = 5 * time.Second
	rotateDefaultDialTimeout       = 10 * time.Second
	rotateDefaultHandshakeTimeout  = 10 * time.Second
	rotateDefaultIdleTimeout       = 2 * time.Minute
	rotateDefaultRetryDeadline     = 45 * time.Second
	rotateDefaultMaxReplayBody     = 1 << 20
	rotateDefaultInspectBody       = 64 << 10
	rotateDefaultOpaqueRetryBuffer = 16 << 10
	rotateDefaultProbeMaxParallel  = 2
	rotateDefaultProbeAttempts     = 3
	rotateDefaultProbeConcurrency  = 2
	rotateDefaultProbeRatePerSec   = 1
	rotateDefaultProbeTimeout      = 10 * time.Second
	rotateDefaultProbeResponseBody = 64 << 10
	rotateDefaultClockSkew         = 5 * time.Second
	rotateDefaultMaxClockSkew      = 24 * time.Hour
	rotateDefaultMaxFlows          = 8
	rotateDefaultMaxUDPPayload     = 1400
	rotateMaxSlots                 = 64
	rotateMaxConnsCeiling          = 4096
	rotatePortMin                  = 1
	rotatePortMax                  = 65535
	rotateRetryDeadlineFloor       = time.Second
	rotateMaxRetriesCap            = 10
	rotateMaxReplayBodyCap         = 16 << 20
	rotateOpaqueRetryBufferCap     = 64 << 10
	rotateExprMaxNodes             = 64
	rotateExprMaxDepth             = 8
	rotateExprMaxChildren          = 16
	rotateExprMaxRegexBytes        = 1024
	rotateExprMaxBodyLiteral       = 4 << 10
	rotateRequestMaxBody           = 64 << 10
	rotateRequestMaxResponseBody   = 16 << 20
	rotateMinUDPPayload            = 1200
	rotateMaxUDPPayload            = 1452
	rotateMaxChainSteps            = 8
	rotateMaxProbeAttempts         = 10
	rotateStatusMin                = 100
	rotateStatusMax                = 599
)

// rotateExprMaxMilliseconds caps ttfb_ms_gt and total_ms_gt at the largest
// value whose millisecond conversion still fits time.Duration.
const rotateExprMaxMilliseconds = int64(math.MaxInt64) / int64(time.Millisecond)

// Rotation enum spellings. Constants keep the validation, the defaults and
// the reference checks on one spelling.
const (
	rotateKindCycle   = "cycle"
	rotateKindFixed   = "fixed"
	rotateKindProbe   = "probe"
	rotateKindExtract = "extract"
	rotateKindChain   = "chain"

	rotateFromTrigger = "trigger"
	rotateFromRequest = "request"

	rotateOnMissingFallback = "fallback"
	rotateOnMissingEvict    = "evict"

	rotateOnExhaustedEvict = "evict"
	rotateOnExhaustedCool  = "cool"

	rotateOnFailureEvict = "evict"

	rotateReplayPassthrough = "passthrough"
	rotateReplayProfile     = "profile"
	rotateReplayFail        = "fail"

	rotateSourceHeader = "header"
	rotateSourceBody   = "body"

	rotateScopeNode   = "node"
	rotateScopePool   = "pool"
	rotateScopeGlobal = "global"

	rotatePoolAll     = "all"
	rotatePoolAny     = "any"
	rotateOrderRTT    = "rtt"
	rotateOrderSpeed  = "speed"
	rotateOrderStable = "stable"
)

// rotateHostnameRE accepts DNS hostnames: dot-separated labels of letters,
// digits and inner hyphens.
var rotateHostnameRE = regexp.MustCompile(
	`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`,
)

// rotatePolicyNameRE is the documented return-policy name alphabet.
var rotatePolicyNameRE = regexp.MustCompile(`^[a-z0-9_-]+$`)

// rotatePolicyKinds is the closed set of return-policy kinds (§11.2).
var rotatePolicyKinds = map[string]bool{
	rotateKindCycle:   true,
	rotateKindFixed:   true,
	rotateKindProbe:   true,
	rotateKindExtract: true,
	rotateKindChain:   true,
}

// rotatePoolServices is the closed pool-service set (§11.2).
var rotatePoolServices = map[string]bool{
	rotatePoolAll: true,
	"clean":       true,
	"chatgpt":     true,
	"netflix":     true,
	"youtube":     true,
}

// rotatePoolOrders is the closed pool ordering set (§11.2).
var rotatePoolOrders = map[string]bool{
	rotateOrderRTT:    true,
	rotateOrderSpeed:  true,
	rotateOrderStable: true,
}

// rotateExtractFormats is the closed extract parsing set (§6.5.5).
var rotateExtractFormats = map[string]bool{
	"duration":    true,
	"retry_after": true,
	"unix":        true,
	"rfc3339":     true,
	"http_date":   true,
}

// rotateTransportErrors is the closed transport-error classifier set (§8.2).
var rotateTransportErrors = map[string]bool{
	"timeout": true,
	"reset":   true,
	"tls":     true,
	"dns":     true,
	"refused": true,
	"eof":     true,
}

// rotateProfiles is the closed mimicry profile set (§15.11).
var rotateProfiles = map[string]bool{
	"chrome":  true,
	"firefox": true,
	"safari":  true,
	"edge":    true,
}

// RotateConfig is the [rotate] table: the client-facing rotation proxy that
// runs inside `assay watch`. Every switch is a plain bool — false is a
// meaningful, safe value and there is no hidden third state; only a
// trigger's silent_swap is an optional override (*bool, absence inherits).
type RotateConfig struct {
	Enabled            bool                 `toml:"enabled"`
	Bind               string               `toml:"bind"`
	HTTPPort           int                  `toml:"http_port"`
	Slots              int                  `toml:"slots"`
	MaxConns           int                  `toml:"max_conns"`
	InternalPort       int                  `toml:"internal_port"`
	InternalUDPPort    int                  `toml:"internal_udp_port"`
	AcquireTimeout     Duration             `toml:"acquire_timeout"`
	DialTimeout        Duration             `toml:"dial_timeout"`
	HandshakeTimeout   Duration             `toml:"handshake_timeout"`
	IdleTimeout        Duration             `toml:"idle_timeout"`
	MaxSessionAge      Duration             `toml:"max_session_age"`
	MaxSessionRequests int                  `toml:"max_session_requests"`
	ExhaustionWait     Duration             `toml:"exhaustion_wait"`
	SilentSwap         bool                 `toml:"silent_swap"`
	MaxRetries         int                  `toml:"max_retries"`
	RetryDeadline      Duration             `toml:"retry_deadline"`
	MaxReplayBody      ByteSize             `toml:"max_replay_body"`
	InspectBody        ByteSize             `toml:"inspect_body"`
	OpaqueRetryBuffer  ByteSize             `toml:"opaque_retry_buffer"`
	Intercept          bool                 `toml:"intercept"`
	InterceptPorts     []int                `toml:"intercept_ports"`
	InterceptBypass    []string             `toml:"intercept_bypass"`
	AllowNonLoopback   bool                 `toml:"allow_non_loopback"`
	Username           string               `toml:"username"`
	Password           string               `toml:"password"`
	ProbeMaxParallel   int                  `toml:"probe_max_parallel"`
	StateFile          string               `toml:"state_file"`
	Mimicry            RotateMimicryConfig  `toml:"mimicry"`
	Control            RotateControlConfig  `toml:"control"`
	QUIC               RotateQUICConfig     `toml:"quic"`
	Pool               RotatePoolConfig     `toml:"pool"`
	ReturnPolicies     []ReturnPolicyConfig `toml:"return_policy"`
	Triggers           []TriggerConfig      `toml:"trigger"`
}

// RotateMimicryConfig is the [rotate.mimicry] block: browser-faithful TLS/h2
// on assay-originated flows. profile has NO default (§15.11).
type RotateMimicryConfig struct {
	Enabled         bool     `toml:"enabled"`
	Profile         string   `toml:"profile"`
	H2              bool     `toml:"h2"`
	OnReplayFailure string   `toml:"on_replay_failure"`
	OriginAffinity  bool     `toml:"origin_affinity"`
	AffinityWindow  Duration `toml:"affinity_window"`
	BluntMimicry    bool     `toml:"blunt_mimicry"`
}

// RotateControlConfig is the loopback Unix-socket control surface (§12.2).
type RotateControlConfig struct {
	Socket    string `toml:"socket"`
	TokenFile string `toml:"token_file"`
}

// RotateQUICConfig is the opt-in CONNECT-UDP listener (§15.8).
type RotateQUICConfig struct {
	Enabled       bool   `toml:"enabled"`
	Bind          string `toml:"bind"`
	Port          int    `toml:"port"`
	Host          string `toml:"host"`
	MaxFlows      int    `toml:"max_flows"`
	MaxUDPPayload int    `toml:"max_udp_payload"`
}

// RotatePoolConfig is the [rotate.pool] selector: the same service predicates
// the render uses, expressed for the rotation engine.
type RotatePoolConfig struct {
	Service          string   `toml:"service"`
	Services         []string `toml:"services"`
	ServiceMode      string   `toml:"service_mode"`
	Return           string   `toml:"return"`
	Countries        []string `toml:"countries"`
	ExcludeCountries []string `toml:"exclude_countries"`
	Cities           []string `toml:"cities"`
	ExcludeCities    []string `toml:"exclude_cities"`
	Order            string   `toml:"order"`
	Limit            int      `toml:"limit"`
	MinSpeedBPS      int64    `toml:"min_speed_bps"`
	MaxRTTMS         int      `toml:"max_rtt_ms"`
}

// ReturnPolicyConfig is one [[rotate.return_policy]] entry. The kind-specific
// knobs live in the embedded ProbePolicyConfig/ChainPolicyConfig and the
// nested Extract/Request/Match tables. Embedded structs flatten in TOML, so
// the strict decoder does NOT reject another kind's key: a kind = "fixed"
// policy carrying steps decodes and the unused value is simply ignored (no
// §11.2 rule requires cross-kind rejection).
type ReturnPolicyConfig struct {
	ProbePolicyConfig
	ChainPolicyConfig

	Name      string               `toml:"name"`
	Kind      string               `toml:"kind"`
	Cooldown  Duration             `toml:"cooldown"`
	Jitter    Duration             `toml:"jitter"`
	Min       Duration             `toml:"min"`
	Max       Duration             `toml:"max"`
	From      string               `toml:"from"`
	OnMissing string               `toml:"on_missing"`
	Fallback  string               `toml:"fallback"`
	Extract   *ExtractPolicyConfig `toml:"extract"`
	Request   *ProbeRequestConfig  `toml:"request"`
	Match     *RawExpr             `toml:"match"`
}

// ProbePolicyConfig carries the probe knobs (§6.5.4).
type ProbePolicyConfig struct {
	InitialDelay Duration `toml:"initial_delay"`
	Attempts     int      `toml:"attempts"`
	Backoff      Duration `toml:"backoff"`
	BackoffMax   Duration `toml:"backoff_max"`
	Concurrency  int      `toml:"concurrency"`
	RatePerSec   float64  `toml:"rate_per_sec"`
	OnExhausted  string   `toml:"on_exhausted"`
}

// ChainPolicyConfig carries the chain knobs (§6.5.2).
type ChainPolicyConfig struct {
	Steps     []string `toml:"steps"`
	OnFailure string   `toml:"on_failure"`
}

// ExtractPolicyConfig is the [rotate.return_policy.extract] table (§6.5.5).
type ExtractPolicyConfig struct {
	Source       string   `toml:"source"`
	Name         string   `toml:"name"`
	JSONPath     string   `toml:"json_path"`
	Regex        string   `toml:"regex"`
	Format       string   `toml:"format"`
	Scope        string   `toml:"scope"`
	Gate         string   `toml:"gate"`
	Min          Duration `toml:"min"`
	Max          Duration `toml:"max"`
	ClockSkew    Duration `toml:"clock_skew"`
	MaxClockSkew Duration `toml:"max_clock_skew"`
}

// ProbeRequestConfig is the bounded request shared by probes and
// from = "request" extracts (§6.5.4, §17.5).
type ProbeRequestConfig struct {
	URL             string            `toml:"url"`
	Method          string            `toml:"method"`
	Headers         map[string]string `toml:"headers"`
	Body            string            `toml:"body"`
	Timeout         Duration          `toml:"timeout"`
	MaxResponseBody ByteSize          `toml:"max_response_body"`
	FollowRedirects bool              `toml:"follow_redirects"`
}

// TriggerConfig is one [[rotate.trigger]] entry. SilentSwap is a tri-state:
// nil inherits the global [rotate].silent_swap (D9).
type TriggerConfig struct {
	Name       string   `toml:"name"`
	Return     string   `toml:"return"`
	SilentSwap *bool    `toml:"silent_swap"`
	When       *RawExpr `toml:"when"`
}

// RawExpr is the decoded §8.2 expression tree. Presence is carried by nil
// versus non-nil: a slice key that is absent is nil while an explicitly
// empty array is non-nil, and a pointer key absent is nil while an explicit
// zero value is a real pointer. Exactly one key is set per node; the config
// validator enforces the limits and compiles every RE2 pattern at load, and
// rotate.Compile re-parses the already validated tree.
type RawExpr struct {
	All              []RawExpr        `toml:"all"`
	Any              []RawExpr        `toml:"any"`
	Not              *RawExpr         `toml:"not"`
	StatusIn         []int            `toml:"status_in"`
	Header           *PredicateConfig `toml:"header"`
	Cookie           *PredicateConfig `toml:"cookie"`
	BodyContains     *string          `toml:"body_contains"`
	BodyMatches      *string          `toml:"body_matches"`
	TTFBMSGT         *int             `toml:"ttfb_ms_gt"`
	TotalMSGT        *int             `toml:"total_ms_gt"`
	SessionAgeGT     *Duration        `toml:"session_age_gt"`
	RequestsGT       *int             `toml:"requests_gt"`
	TransportErrorIn []string         `toml:"transport_error_in"`
}

// PredicateConfig is one header/cookie predicate: name plus exactly one of
// value_equals, value_matches or present (§8.2).
type PredicateConfig struct {
	Name         string  `toml:"name"`
	ValueEquals  *string `toml:"value_equals"`
	ValueMatches *string `toml:"value_matches"`
	Present      *bool   `toml:"present"`
}

// operatorCount reports how many operator/predicate keys this node carries;
// the grammar requires exactly one.
func (e *RawExpr) operatorCount() int {
	n := 0
	if e.All != nil {
		n++
	}
	if e.Any != nil {
		n++
	}
	if e.Not != nil {
		n++
	}
	if e.StatusIn != nil {
		n++
	}
	if e.Header != nil {
		n++
	}
	if e.Cookie != nil {
		n++
	}
	if e.BodyContains != nil {
		n++
	}
	if e.BodyMatches != nil {
		n++
	}
	if e.TTFBMSGT != nil {
		n++
	}
	if e.TotalMSGT != nil {
		n++
	}
	if e.SessionAgeGT != nil {
		n++
	}
	if e.RequestsGT != nil {
		n++
	}
	if e.TransportErrorIn != nil {
		n++
	}
	return n
}

// applyRotateDefaults materializes the documented [rotate] defaults. raw is
// the decoded [rotate] table: a key the document sets is never overwritten,
// so an explicit zero (max_replay_body = "0" = replay bodyless requests
// only, max_retries = 0 = no retries, probe_max_parallel = 0, clock_skew =
// "0s") reaches validation instead of silently becoming the default. A nil
// raw — the configless path or a document without [rotate] — seeds every
// key blind. silent_swap is pre-seeded before decode so an explicit false
// survives.
func applyRotateDefaults(c *Config, raw map[string]any) {
	r := &c.Rotate
	applyRotateListenerDefaults(r, raw)
	applyRotateSessionDefaults(r, raw)
	applyRotateBufferDefaults(r, raw)
	applyRotateFileDefaults(c, r)
	applyRotateProtocolDefaults(r, raw)
	for i := range r.ReturnPolicies {
		applyRotatePolicyDefaults(&r.ReturnPolicies[i], rotateRawPolicy(raw, i))
	}
}

// foldRotateRaw captures the document's [rotate] table for the defaults pass
// and folds every key to the form the decoder matches case-insensitively, so
// [Rotate], [rotate.control] SOCKET or STATE_FILE are seen by the presence
// checks (go-toml v2 resolves struct tags through unmarshaler.lookupFold:
// ASCII A–Z fold, strings.ToLower for a non-ASCII key). Without the fold an
// explicit value written in another case decodes into its field and is then
// silently replaced by the default. A nil table — no [rotate] section — keeps
// the blind-seeding behavior.
func foldRotateRaw(probe map[string]any) (map[string]any, error) {
	var spellings []string
	for key := range probe {
		if foldRotateKey(key) == "rotate" {
			spellings = append(spellings, key)
		}
	}
	slices.Sort(spellings)
	if len(spellings) == 0 {
		return nil, nil
	}
	if len(spellings) > 1 {
		return nil, rotateFoldError("rotate", spellings[0], spellings[1], "table")
	}
	tbl, _ := probe[spellings[0]].(map[string]any)
	if tbl == nil {
		return nil, nil
	}
	return foldRotateTable("rotate", tbl)
}

// foldRotateTable folds one raw rotate table to lowercase keys, recursing into
// every nested table and table-array element. path names the table for the
// error message.
func foldRotateTable(path string, tbl map[string]any) (map[string]any, error) {
	keys := make([]string, 0, len(tbl))
	for key := range tbl {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	folded := make(map[string]any, len(tbl))
	spelling := make(map[string]string, len(tbl))
	for _, key := range keys {
		lower := foldRotateKey(key)
		if first, ok := spelling[lower]; ok {
			return nil, rotateFoldError(path, first, key, "field")
		}
		spelling[lower] = key
		value, err := foldRotateValue(path+"."+lower, lower, tbl[key])
		if err != nil {
			return nil, err
		}
		folded[lower] = value
	}
	return folded, nil
}

// foldRotateValue folds the tables nested under one key: a sub-table, or the
// table elements of a table array. A request headers table is left as written:
// it decodes into map[string]string and the decoder keeps those keys exact, so
// folding them would diverge from the decode.
func foldRotateValue(path, key string, value any) (any, error) {
	switch val := value.(type) {
	case map[string]any:
		if key == "headers" {
			return val, nil
		}
		return foldRotateTable(path, val)
	case []any:
		elems := make([]any, len(val))
		for i, elem := range val {
			tbl, ok := elem.(map[string]any)
			if !ok {
				elems[i] = elem
				continue
			}
			folded, err := foldRotateTable(path+"["+strconv.Itoa(i)+"]", tbl)
			if err != nil {
				return nil, err
			}
			elems[i] = folded
		}
		return elems, nil
	default:
		return value, nil
	}
}

// foldRotateKey lowercases a TOML key exactly the way the go-toml v2 decoder
// resolves struct tags (unmarshaler.lookupFold): ASCII bytes fold A–Z, and a
// key carrying a non-ASCII byte falls back to strings.ToLower.
func foldRotateKey(key string) string {
	for i := range len(key) {
		if key[i] >= 0x80 {
			return strings.ToLower(key)
		}
	}
	b := []byte(key)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// rotateFoldError is the loud refusal for two spellings that fold together.
// The decoder resolves them to one field in an order the Go maps it decodes
// through do not define, so the effective value would be document-order
// dependent — the loader refuses instead of guessing.
func rotateFoldError(where, a, b, noun string) error {
	return fmt.Errorf(
		"%s: %q and %q differ only by case and decode into the same %s, "+
			"so the effective value is ambiguous — keep exactly one spelling",
		where, a, b, noun,
	)
}

// rotateHas reports whether the raw table sets key. A nil table — the
// configless path or a document without the section — reports false for
// every key, preserving the blind-seeding behavior.
func rotateHas(raw map[string]any, key string) bool {
	if raw == nil {
		return false
	}
	_, ok := raw[key]
	return ok
}

// rotateSubTable returns the raw sub-table at key (nil when absent).
func rotateSubTable(raw map[string]any, key string) map[string]any {
	tbl, _ := raw[key].(map[string]any)
	return tbl
}

// rotateRawPolicy returns the raw i-th [[rotate.return_policy]] table (nil
// when the raw form is unavailable).
func rotateRawPolicy(raw map[string]any, i int) map[string]any {
	list, _ := raw["return_policy"].([]any)
	if i < 0 || i >= len(list) {
		return nil
	}
	tbl, _ := list[i].(map[string]any)
	return tbl
}

// applyRotateListenerDefaults seeds the listener shape and probe capacity.
func applyRotateListenerDefaults(r *RotateConfig, raw map[string]any) {
	if !rotateHas(raw, "bind") {
		r.Bind = rotateDefaultBind
	}
	if !rotateHas(raw, "slots") {
		r.Slots = rotateDefaultSlots
	}
	if !rotateHas(raw, "max_conns") {
		r.MaxConns = rotateDefaultMaxConns
	}
	if !rotateHas(raw, "internal_port") {
		r.InternalPort = rotateDefaultInternalPort
	}
	if !rotateHas(raw, "internal_udp_port") {
		r.InternalUDPPort = rotateDefaultInternalUDPPort
	}
	if !rotateHas(raw, "probe_max_parallel") {
		r.ProbeMaxParallel = rotateDefaultProbeMaxParallel
	}
	if !rotateHas(raw, "intercept_ports") {
		r.InterceptPorts = []int{rotateDefaultInterceptPort}
	}
}

// applyRotateSessionDefaults seeds the §7.5 session and retry deadlines.
func applyRotateSessionDefaults(r *RotateConfig, raw map[string]any) {
	if !rotateHas(raw, "acquire_timeout") {
		r.AcquireTimeout.Duration = rotateDefaultAcquireTimeout
	}
	if !rotateHas(raw, "dial_timeout") {
		r.DialTimeout.Duration = rotateDefaultDialTimeout
	}
	if !rotateHas(raw, "handshake_timeout") {
		r.HandshakeTimeout.Duration = rotateDefaultHandshakeTimeout
	}
	if !rotateHas(raw, "idle_timeout") {
		r.IdleTimeout.Duration = rotateDefaultIdleTimeout
	}
	if !rotateHas(raw, "max_retries") {
		r.MaxRetries = rotateDefaultMaxRetries
	}
	if !rotateHas(raw, "retry_deadline") {
		r.RetryDeadline.Duration = rotateDefaultRetryDeadline
	}
}

// applyRotateBufferDefaults seeds the §9.2 replay buffers.
func applyRotateBufferDefaults(r *RotateConfig, raw map[string]any) {
	if !rotateHas(raw, "max_replay_body") {
		r.MaxReplayBody.Bytes = rotateDefaultMaxReplayBody
	}
	if !rotateHas(raw, "inspect_body") {
		r.InspectBody.Bytes = rotateDefaultInspectBody
	}
	if !rotateHas(raw, "opaque_retry_buffer") {
		r.OpaqueRetryBuffer.Bytes = rotateDefaultOpaqueRetryBuffer
	}
}

// applyRotateFileDefaults keeps the state and control artifacts under the
// data dir. An empty value means "use the documented default" — the §11.1
// annotated example spells all three keys as "" — the same empty-means-inherit
// rule [rotate.quic].bind follows. A non-empty value stays authoritative.
func applyRotateFileDefaults(c *Config, r *RotateConfig) {
	if r.StateFile == "" {
		r.StateFile = filepath.Join(c.DataDir, "rotate", "return-state.json")
	}
	if r.Control.Socket == "" {
		r.Control.Socket = filepath.Join(c.DataDir, "rotate", "control.sock")
	}
	if r.Control.TokenFile == "" {
		r.Control.TokenFile = filepath.Join(c.DataDir, "rotate", "control.token")
	}
}

// applyRotateProtocolDefaults seeds the mimicry fallback, the QUIC listener
// limits and the pool selector.
func applyRotateProtocolDefaults(r *RotateConfig, raw map[string]any) {
	if !rotateHas(rotateSubTable(raw, "mimicry"), "on_replay_failure") {
		r.Mimicry.OnReplayFailure = rotateReplayPassthrough
	}
	rawQUIC := rotateSubTable(raw, "quic")
	if !rotateHas(rawQUIC, "max_flows") {
		r.QUIC.MaxFlows = rotateDefaultMaxFlows
	}
	if !rotateHas(rawQUIC, "max_udp_payload") {
		r.QUIC.MaxUDPPayload = rotateDefaultMaxUDPPayload
	}
	rawPool := rotateSubTable(raw, "pool")
	if !rotateHas(rawPool, "service") {
		r.Pool.Service = rotatePoolAll
	}
	if !rotateHas(rawPool, "service_mode") {
		r.Pool.ServiceMode = rotatePoolAll
	}
	if !rotateHas(rawPool, "order") {
		r.Pool.Order = rotateOrderRTT
	}
	if !rotateHas(rawPool, "return") {
		r.Pool.Return = rotateKindCycle
	}
}

// applyRotatePolicyDefaults materializes the kind-scoped defaults §6.5.4 and
// §6.5.5 state; nothing is invented for a knob the spec leaves unset, and a
// value the policy table sets is never overwritten.
func applyRotatePolicyDefaults(p *ReturnPolicyConfig, raw map[string]any) {
	switch p.Kind {
	case rotateKindProbe:
		if !rotateHas(raw, "attempts") {
			p.Attempts = rotateDefaultProbeAttempts
		}
		if !rotateHas(raw, "concurrency") {
			p.Concurrency = rotateDefaultProbeConcurrency
		}
		if !rotateHas(raw, "rate_per_sec") {
			p.RatePerSec = rotateDefaultProbeRatePerSec
		}
	case rotateKindExtract:
		if !rotateHas(raw, "from") {
			p.From = rotateFromTrigger
		}
		rawExtract := rotateSubTable(raw, "extract")
		if p.Extract != nil {
			if !rotateHas(rawExtract, "clock_skew") {
				p.Extract.ClockSkew.Duration = rotateDefaultClockSkew
			}
			if !rotateHas(rawExtract, "max_clock_skew") {
				p.Extract.MaxClockSkew.Duration = rotateDefaultMaxClockSkew
			}
		}
	}
	rawRequest := rotateSubTable(raw, "request")
	if p.Request != nil {
		if !rotateHas(rawRequest, "timeout") {
			p.Request.Timeout.Duration = rotateDefaultProbeTimeout
		}
		if !rotateHas(rawRequest, "max_response_body") {
			p.Request.MaxResponseBody.Bytes = rotateDefaultProbeResponseBody
		}
	}
}

// rotateHasProbeExtract reports whether any return policy needs the mimicry
// profile or the reserved probe capacity (§11.2).
func rotateHasProbeExtract(r *RotateConfig) bool {
	for i := range r.ReturnPolicies {
		switch r.ReturnPolicies[i].Kind {
		case rotateKindProbe, rotateKindExtract:
			return true
		}
	}
	return false
}

// validateRotate enforces every §11.2 rule as a hard error naming the TOML
// key. Listener/QUIC checks run only for an active listener (a disabled
// section is inert, §11.3); every other rule always applies.
func validateRotate(c *Config) error {
	if err := validateRotateStatic(c); err != nil {
		return err
	}
	return validateRotateActivation(c)
}

// validateRotateStatic carries every rule that also applies to a disabled
// section (a 0-value [rotate] must stay valid for old configs).
func validateRotateStatic(c *Config) error {
	r := &c.Rotate
	if err := validateRotateSizing(r); err != nil {
		return err
	}
	if err := validateRotateTimeouts(r); err != nil {
		return err
	}
	if err := validateRotateBuffers(r); err != nil {
		return err
	}
	if err := validateRotatePaths(c); err != nil {
		return err
	}
	if err := validateRotateBind(r); err != nil {
		return err
	}
	if err := validateRotatePool(r); err != nil {
		return err
	}
	names, err := validateRotatePolicyDeclarations(r)
	if err != nil {
		return err
	}
	if err := validateRotateTriggerDeclarations(r); err != nil {
		return err
	}
	if err := validateRotatePolicyKnobs(r); err != nil {
		return err
	}
	if err := validateRotatePolicyRefs(r, names); err != nil {
		return err
	}
	if err := validateRotateTriggers(r, names); err != nil {
		return err
	}
	return validateRotateMimicry(r, rotateHasProbeExtract(r))
}

// validateRotateActivation carries the listener checks that only matter for
// an enabled section (§11.3: a disabled [rotate] is inert).
func validateRotateActivation(c *Config) error {
	r := &c.Rotate
	if r.Intercept && r.HTTPPort == 0 {
		return errors.New("rotate.intercept = true requires rotate.http_port != 0 (there is no listener to intercept)")
	}
	if r.QUIC.Enabled && !r.Enabled {
		return errors.New("rotate.quic.enabled = true requires rotate.enabled = true")
	}
	if !r.Enabled {
		return nil
	}
	if err := validateRotateListener(c); err != nil {
		return err
	}
	return validateRotateQUIC(c)
}

// validateRotateSizing carries the slot and connection bounds.
func validateRotateSizing(r *RotateConfig) error {
	if r.Slots < 1 || r.Slots > rotateMaxSlots {
		return fmt.Errorf("rotate.slots must be within 1..%d", rotateMaxSlots)
	}
	if r.MaxConns < r.Slots {
		return errors.New("rotate.max_conns must be >= rotate.slots")
	}
	if r.MaxConns > rotateMaxConnsCeiling {
		return fmt.Errorf("rotate.max_conns must be <= %d", rotateMaxConnsCeiling)
	}
	if r.ProbeMaxParallel < 0 {
		return errors.New("rotate.probe_max_parallel must be >= 0")
	}
	if rotateHasProbeExtract(r) && (r.ProbeMaxParallel < 1 || r.ProbeMaxParallel >= r.Slots) {
		return errors.New("rotate.probe_max_parallel must be within 1..slots-1 when a probe or extract policy exists")
	}
	return nil
}

// validateRotateTimeouts carries the §7.5 deadline rules.
func validateRotateTimeouts(r *RotateConfig) error {
	for _, knob := range []struct {
		name string
		val  time.Duration
	}{
		{"rotate.acquire_timeout", r.AcquireTimeout.Duration},
		{"rotate.dial_timeout", r.DialTimeout.Duration},
		{"rotate.handshake_timeout", r.HandshakeTimeout.Duration},
		{"rotate.idle_timeout", r.IdleTimeout.Duration},
	} {
		if knob.val <= 0 {
			return fmt.Errorf("%s must be > 0", knob.name)
		}
	}
	if r.MaxSessionAge.Duration < 0 {
		return errors.New("rotate.max_session_age must be >= 0")
	}
	if r.MaxSessionRequests < 0 {
		return errors.New("rotate.max_session_requests must be >= 0")
	}
	if r.ExhaustionWait.Duration < 0 || r.ExhaustionWait.Duration > r.AcquireTimeout.Duration {
		return errors.New("rotate.exhaustion_wait must be >= 0 and <= rotate.acquire_timeout")
	}
	if r.RetryDeadline.Duration < rotateRetryDeadlineFloor {
		return fmt.Errorf("rotate.retry_deadline must be >= %s", rotateRetryDeadlineFloor)
	}
	return nil
}

// validateRotateBuffers carries the buffer and replay bounds (§9.2).
func validateRotateBuffers(r *RotateConfig) error {
	if r.MaxReplayBody.Bytes > rotateMaxReplayBodyCap {
		return fmt.Errorf("rotate.max_replay_body must be <= %d bytes (16 MiB)", rotateMaxReplayBodyCap)
	}
	if r.InspectBody.Bytes > r.MaxReplayBody.Bytes {
		return errors.New("rotate.inspect_body must be <= rotate.max_replay_body")
	}
	if r.OpaqueRetryBuffer.Bytes > rotateOpaqueRetryBufferCap {
		return fmt.Errorf("rotate.opaque_retry_buffer must be <= %d bytes (64 KiB)", rotateOpaqueRetryBufferCap)
	}
	if r.MaxRetries < 0 || r.MaxRetries > rotateMaxRetriesCap {
		return fmt.Errorf("rotate.max_retries must be within 0..%d", rotateMaxRetriesCap)
	}
	return nil
}

// validateRotatePaths keeps the state file and the control surface inside the
// data dir, and the control socket a .sock Unix path (§11.2 Control/State).
func validateRotatePaths(c *Config) error {
	r := &c.Rotate
	if err := validateRotatePathUnderDataDir(c.DataDir, "rotate.state_file", r.StateFile); err != nil {
		return err
	}
	if strings.Contains(r.Control.Socket, "://") {
		return errors.New("rotate.control.socket must be a unix socket path, not a TCP address")
	}
	if !strings.HasSuffix(r.Control.Socket, ".sock") {
		return errors.New("rotate.control.socket must end in .sock")
	}
	if err := validateRotatePathUnderDataDir(c.DataDir, "rotate.control.socket", r.Control.Socket); err != nil {
		return err
	}
	return validateRotatePathUnderDataDir(c.DataDir, "rotate.control.token_file", r.Control.TokenFile)
}

// validateRotatePathUnderDataDir rejects a path that escapes the data dir.
// Both sides are home-expanded first: data_dir may be spelled with "~"
// while the state/control path is absolute under the expanded dir, and the
// two spellings still name the same location.
func validateRotatePathUnderDataDir(dataDir, key, p string) error {
	rel, err := filepath.Rel(filepath.Clean(ExpandHome(dataDir)), filepath.Clean(ExpandHome(p)))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s must be under the assay data dir", key)
	}
	return nil
}

// validateRotateBind enforces the loopback default, the opt-in and the
// both-or-neither listener auth (§17.1).
func validateRotateBind(r *RotateConfig) error {
	if (r.Username == "") != (r.Password == "") {
		if r.Username == "" {
			return errors.New("rotate.username must be set when rotate.password is set")
		}
		return errors.New("rotate.password must be set when rotate.username is set")
	}
	if rotateIsLoopbackBind(r.Bind) {
		return nil
	}
	if !r.AllowNonLoopback {
		return errors.New("rotate.bind must be loopback unless rotate.allow_non_loopback = true")
	}
	if r.Username == "" {
		return errors.New("rotate.username and rotate.password are required when rotate.bind is non-loopback")
	}
	return nil
}

// rotateIsLoopbackBind reports whether a bind target is loopback-only.
func rotateIsLoopbackBind(bind string) bool {
	if bind == "localhost" {
		return true
	}
	ip := net.ParseIP(bind)
	return ip != nil && ip.IsLoopback()
}

// validateRotatePool carries the pool selector rules (§11.2 Pool selector).
func validateRotatePool(r *RotateConfig) error {
	p := &r.Pool
	if !rotatePoolServices[p.Service] {
		return errors.New("rotate.pool.service must be one of all, clean, chatgpt, netflix, youtube")
	}
	for _, s := range p.Services {
		if !rotatePoolServices[s] {
			return errors.New("rotate.pool.services entries must be one of all, clean, chatgpt, netflix, youtube")
		}
	}
	if p.ServiceMode != rotatePoolAll && p.ServiceMode != rotatePoolAny {
		return errors.New("rotate.pool.service_mode must be all or any")
	}
	if !rotatePoolOrders[p.Order] {
		return errors.New("rotate.pool.order must be rtt, speed or stable")
	}
	if p.Limit < 0 {
		return errors.New("rotate.pool.limit must be >= 0")
	}
	if p.MinSpeedBPS < 0 {
		return errors.New("rotate.pool.min_speed_bps must be >= 0")
	}
	if p.MaxRTTMS < 0 {
		return errors.New("rotate.pool.max_rtt_ms must be >= 0")
	}
	if err := validateRotateCountries("rotate.pool.countries", p.Countries); err != nil {
		return err
	}
	if err := validateRotateCountries("rotate.pool.exclude_countries", p.ExcludeCountries); err != nil {
		return err
	}
	if err := validateRotateNonEmptyStrings("rotate.pool.cities", p.Cities); err != nil {
		return err
	}
	return validateRotateNonEmptyStrings("rotate.pool.exclude_cities", p.ExcludeCities)
}

// validateRotateCountries accepts ISO-3166 alpha-2 codes and the documented
// "unknown" bucket.
func validateRotateCountries(key string, values []string) error {
	for _, v := range values {
		if strings.EqualFold(v, "unknown") {
			continue
		}
		if len(v) != 2 || !rotateIsASCIILetter(v[0]) || !rotateIsASCIILetter(v[1]) {
			return fmt.Errorf("%s entries must be ISO-3166 alpha-2 or \"unknown\"", key)
		}
	}
	return nil
}

// rotateIsASCIILetter reports whether b is an ASCII letter.
func rotateIsASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// validateRotateNonEmptyStrings rejects empty list entries.
func validateRotateNonEmptyStrings(key string, values []string) error {
	if slices.Contains(values, "") {
		return fmt.Errorf("%s entries must be non-empty", key)
	}
	return nil
}

// validateRotatePolicyDeclarations checks names, uniqueness and kinds, and
// returns the name → index table the reference checks use.
func validateRotatePolicyDeclarations(r *RotateConfig) (map[string]int, error) {
	names := make(map[string]int, len(r.ReturnPolicies))
	for i := range r.ReturnPolicies {
		p := &r.ReturnPolicies[i]
		base := fmt.Sprintf("rotate.return_policy[%d]", i)
		if p.Name == "" {
			return nil, fmt.Errorf("%s.name must be non-empty", base)
		}
		if !rotatePolicyNameRE.MatchString(p.Name) {
			return nil, fmt.Errorf("%s.name must match [a-z0-9_-]+", base)
		}
		if _, dup := names[p.Name]; dup {
			return nil, fmt.Errorf("%s.name: duplicate return policy %q", base, p.Name)
		}
		if !rotatePolicyKinds[p.Kind] {
			return nil, fmt.Errorf("%s.kind must be one of cycle, fixed, probe, extract, chain", base)
		}
		names[p.Name] = i
	}
	return names, nil
}

// validateRotateTriggerDeclarations checks trigger names and uniqueness.
func validateRotateTriggerDeclarations(r *RotateConfig) error {
	seen := make(map[string]struct{}, len(r.Triggers))
	for i := range r.Triggers {
		t := &r.Triggers[i]
		base := fmt.Sprintf("rotate.trigger[%d]", i)
		if t.Name == "" {
			return fmt.Errorf("%s.name must be non-empty", base)
		}
		if _, dup := seen[t.Name]; dup {
			return fmt.Errorf("%s.name: duplicate trigger name %q", base, t.Name)
		}
		seen[t.Name] = struct{}{}
		if t.When == nil {
			return fmt.Errorf("%s.when is required", base)
		}
	}
	return nil
}

// validateRotatePolicyKnobs dispatches the per-kind knob rules.
func validateRotatePolicyKnobs(r *RotateConfig) error {
	for i := range r.ReturnPolicies {
		p := &r.ReturnPolicies[i]
		base := fmt.Sprintf("rotate.return_policy[%d]", i)
		var err error
		switch p.Kind {
		case rotateKindFixed:
			err = validateRotateFixed(base, p)
		case rotateKindProbe:
			err = validateRotateProbe(base, p, r)
		case rotateKindExtract:
			err = validateRotateExtract(base, p)
		case rotateKindChain:
			err = validateRotateChainShape(base, p)
		case rotateKindCycle:
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// validateRotateFixed carries the fixed-policy clamps (§6.5.3).
func validateRotateFixed(base string, p *ReturnPolicyConfig) error {
	if p.Cooldown.Duration < 0 {
		return fmt.Errorf("%s.cooldown must be >= 0", base)
	}
	if p.Jitter.Duration < 0 {
		return fmt.Errorf("%s.jitter must be >= 0", base)
	}
	if p.Min.Duration < 0 {
		return fmt.Errorf("%s.min must be >= 0", base)
	}
	if p.Max.Duration < 0 {
		return fmt.Errorf("%s.max must be >= 0", base)
	}
	if p.Max.Duration > 0 && p.Max.Duration < p.Min.Duration {
		return fmt.Errorf("%s.max must be >= %s.min", base, base)
	}
	if p.Jitter.Duration > p.Cooldown.Duration {
		return fmt.Errorf("%s.jitter must be <= %s.cooldown", base, base)
	}
	return nil
}

// validateRotateProbe carries the probe-policy rules (§6.5.4).
func validateRotateProbe(base string, p *ReturnPolicyConfig, r *RotateConfig) error {
	if p.Request == nil || p.Request.URL == "" {
		return fmt.Errorf("%s.request is required for kind = \"probe\"", base)
	}
	if p.Match == nil {
		return fmt.Errorf("%s.match is required for kind = \"probe\"", base)
	}
	if err := validateRawExpr(base+".match", p.Match, r.Intercept); err != nil {
		return err
	}
	if p.Attempts < 1 || p.Attempts > rotateMaxProbeAttempts {
		return fmt.Errorf("%s.attempts must be within 1..%d", base, rotateMaxProbeAttempts)
	}
	if p.InitialDelay.Duration < 0 {
		return fmt.Errorf("%s.initial_delay must be >= 0", base)
	}
	if p.Backoff.Duration < 0 {
		return fmt.Errorf("%s.backoff must be >= 0", base)
	}
	if p.BackoffMax.Duration < p.Backoff.Duration {
		return fmt.Errorf("%s.backoff_max must be >= %s.backoff", base, base)
	}
	if p.Concurrency < 1 || p.Concurrency > r.ProbeMaxParallel {
		return fmt.Errorf("%s.concurrency must be within 1..rotate.probe_max_parallel", base)
	}
	if p.RatePerSec <= 0 {
		return fmt.Errorf("%s.rate_per_sec must be > 0", base)
	}
	switch p.OnExhausted {
	case rotateOnExhaustedEvict, rotateOnExhaustedCool:
	default:
		return fmt.Errorf("%s.on_exhausted must be evict or cool", base)
	}
	return validateRotateRequest(base+".request", p.Request)
}

// validateRotateExtract carries the extract-policy rules of §6.5.5.
func validateRotateExtract(base string, p *ReturnPolicyConfig) error {
	if p.From != rotateFromTrigger && p.From != rotateFromRequest {
		return fmt.Errorf("%s.from must be \"trigger\" or \"request\"", base)
	}
	e := p.Extract
	if e == nil {
		return fmt.Errorf("%s.extract is required for kind = \"extract\"", base)
	}
	if err := validateRotateExtractSelector(base, e); err != nil {
		return err
	}
	if err := validateRotateExtractTiming(base, e); err != nil {
		return err
	}
	if err := validateRotateExtractRequest(base, p); err != nil {
		return err
	}
	return validateRotateOnMissing(base, p)
}

// validateRotateExtractSelector validates the selector, source, pattern and
// format of an extract table.
func validateRotateExtractSelector(base string, e *ExtractPolicyConfig) error {
	selectors := 0
	if e.Name != "" {
		selectors++
	}
	if e.JSONPath != "" {
		selectors++
	}
	if e.Regex != "" {
		selectors++
	}
	if selectors != 1 {
		return fmt.Errorf("%s.extract must set exactly one of name, json_path, regex", base)
	}
	switch e.Source {
	case rotateSourceHeader:
		if e.Name == "" {
			return fmt.Errorf("%s.extract: source \"header\" requires the name selector", base)
		}
	case rotateSourceBody:
		if e.JSONPath == "" && e.Regex == "" {
			return fmt.Errorf("%s.extract: source \"body\" requires json_path or regex", base)
		}
	default:
		return fmt.Errorf("%s.extract.source must be \"header\" or \"body\"", base)
	}
	if e.Regex != "" {
		if len(e.Regex) > rotateExprMaxRegexBytes {
			return fmt.Errorf("%s.extract.regex must be <= %d bytes", base, rotateExprMaxRegexBytes)
		}
		if _, err := regexp.Compile(e.Regex); err != nil {
			return fmt.Errorf("%s.extract.regex: invalid RE2 pattern: %w", base, err)
		}
	}
	if !rotateExtractFormats[e.Format] {
		return fmt.Errorf("%s.extract.format must be duration, retry_after, unix, rfc3339 or http_date", base)
	}
	return validateRotateExtractScope(base, e)
}

// validateRotateExtractScope validates the mandatory scope and its gate.
func validateRotateExtractScope(base string, e *ExtractPolicyConfig) error {
	if e.Scope == "" {
		return fmt.Errorf("%s.extract.scope is required (node, pool or global)", base)
	}
	switch e.Scope {
	case rotateScopeNode:
	case rotateScopePool, rotateScopeGlobal:
		if e.Gate == "" {
			return fmt.Errorf("%s.extract.gate is required when scope = %q", base, e.Scope)
		}
	default:
		return fmt.Errorf("%s.extract.scope must be node, pool or global", base)
	}
	return nil
}

// validateRotateExtractTiming validates the duration clamps and clock skew.
func validateRotateExtractTiming(base string, e *ExtractPolicyConfig) error {
	if e.Min.Duration < 0 {
		return fmt.Errorf("%s.extract.min must be >= 0", base)
	}
	if e.Max.Duration < 0 {
		return fmt.Errorf("%s.extract.max must be >= 0", base)
	}
	if e.Max.Duration > 0 && e.Max.Duration < e.Min.Duration {
		return fmt.Errorf("%s.extract.max must be >= %s.extract.min", base, base)
	}
	if e.ClockSkew.Duration < 0 {
		return fmt.Errorf("%s.extract.clock_skew must be >= 0", base)
	}
	if e.MaxClockSkew.Duration <= e.ClockSkew.Duration {
		return fmt.Errorf("%s.extract.max_clock_skew must exceed %s.extract.clock_skew", base, base)
	}
	return nil
}

// validateRotateExtractRequest validates the request leg of from = "request".
func validateRotateExtractRequest(base string, p *ReturnPolicyConfig) error {
	if p.From != rotateFromRequest {
		return nil
	}
	if p.Request == nil || p.Request.URL == "" {
		return fmt.Errorf("%s.request.url is required when from = \"request\"", base)
	}
	return validateRotateRequest(base+".request", p.Request)
}

// validateRotateOnMissing validates the on_missing fallback clause.
func validateRotateOnMissing(base string, p *ReturnPolicyConfig) error {
	switch p.OnMissing {
	case rotateOnMissingEvict:
	case rotateOnMissingFallback:
		if p.Fallback == "" {
			return fmt.Errorf("%s.fallback must be set when on_missing = \"fallback\"", base)
		}
	default:
		return fmt.Errorf("%s.on_missing must be fallback or evict", base)
	}
	return nil
}

// validateRotateChainShape carries the chain step-count rule; the reference
// checks run once the whole policy table is known.
func validateRotateChainShape(base string, p *ReturnPolicyConfig) error {
	if len(p.Steps) < 1 || len(p.Steps) > rotateMaxChainSteps {
		return fmt.Errorf("%s.steps must have 1..%d entries", base, rotateMaxChainSteps)
	}
	return nil
}

// validateRotateRequest carries the shared bounded-request rules (§17.5).
func validateRotateRequest(base string, req *ProbeRequestConfig) error {
	parsed, err := url.Parse(req.URL)
	if err != nil {
		return fmt.Errorf("%s.url does not parse: %w", base, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%s.url: scheme %q is not allowed (http or https only)", base, parsed.Scheme)
	}
	if len(req.Body) > rotateRequestMaxBody {
		return fmt.Errorf("%s.body must be <= %d bytes", base, rotateRequestMaxBody)
	}
	if req.Timeout.Duration <= 0 {
		return fmt.Errorf("%s.timeout must be > 0", base)
	}
	if req.MaxResponseBody.Bytes < 1 || req.MaxResponseBody.Bytes > rotateRequestMaxResponseBody {
		return fmt.Errorf("%s.max_response_body must be within 1..%d bytes (16 MiB)", base, rotateRequestMaxResponseBody)
	}
	return nil
}

// validateRotatePolicyRefs resolves pool/trigger/step/fallback references and
// the chain/extract cross-policy rules (§11.2 Policy refs, Extract).
func validateRotatePolicyRefs(r *RotateConfig, names map[string]int) error {
	if r.Pool.Return != rotateKindCycle {
		if _, ok := names[r.Pool.Return]; !ok {
			return fmt.Errorf("rotate.pool.return: unknown return policy %q", r.Pool.Return)
		}
	}
	referenced := rotateTriggerReturnSet(r)
	for i := range r.ReturnPolicies {
		p := &r.ReturnPolicies[i]
		base := fmt.Sprintf("rotate.return_policy[%d]", i)
		if p.Kind == rotateKindChain {
			if err := validateRotateChainRefs(base, p, names, r.ReturnPolicies); err != nil {
				return err
			}
		}
		if p.Kind == rotateKindExtract && p.From == rotateFromTrigger && !referenced[p.Name] {
			return fmt.Errorf("%s.from = \"trigger\" requires a trigger with return = %q", base, p.Name)
		}
		if p.Fallback != "" {
			idx, ok := names[p.Fallback]
			if !ok || r.ReturnPolicies[idx].Kind != rotateKindFixed {
				return fmt.Errorf("%s.fallback must name a fixed policy", base)
			}
		}
	}
	return nil
}

// rotateTriggerReturnSet is the set of policies some trigger overrides with.
func rotateTriggerReturnSet(r *RotateConfig) map[string]bool {
	refs := make(map[string]bool, len(r.Triggers))
	for i := range r.Triggers {
		if name := r.Triggers[i].Return; name != "" {
			refs[name] = true
		}
	}
	return refs
}

// validateRotateChainRefs resolves a chain's steps and on_failure (§6.5.2).
func validateRotateChainRefs(
	base string,
	p *ReturnPolicyConfig,
	names map[string]int,
	policies []ReturnPolicyConfig,
) error {
	for _, step := range p.Steps {
		idx, ok := names[step]
		if !ok {
			return fmt.Errorf("%s.steps: unknown return policy %q", base, step)
		}
		switch policies[idx].Kind {
		case rotateKindFixed, rotateKindProbe:
		case rotateKindExtract:
			if policies[idx].From != rotateFromRequest {
				return fmt.Errorf("%s.steps: extract step %q must use from = \"request\"", base, step)
			}
		default:
			return fmt.Errorf("%s.steps: %q is a %s policy; chain steps must be fixed, probe or extract",
				base, step, policies[idx].Kind)
		}
	}
	if p.OnFailure == rotateOnFailureEvict {
		return nil
	}
	idx, ok := names[p.OnFailure]
	if p.OnFailure == "" || !ok || policies[idx].Kind != rotateKindFixed {
		return fmt.Errorf("%s.on_failure must be \"evict\" or a fixed policy", base)
	}
	return nil
}

// validateRotateTriggers validates the trigger expressions and return
// overrides (§8.2, §11.2).
func validateRotateTriggers(r *RotateConfig, names map[string]int) error {
	for i := range r.Triggers {
		t := &r.Triggers[i]
		base := fmt.Sprintf("rotate.trigger[%d]", i)
		if err := validateRawExpr(base+".when", t.When, r.Intercept); err != nil {
			return err
		}
		if t.Return == "" || t.Return == rotateKindCycle {
			continue
		}
		if _, ok := names[t.Return]; !ok {
			return fmt.Errorf("%s.return: unknown return policy %q", base, t.Return)
		}
	}
	return nil
}

// validateRotateMimicry carries the mimicry rules (§11.2, §15.11).
func validateRotateMimicry(r *RotateConfig, hasProbeExtract bool) error {
	m := &r.Mimicry
	if m.Profile != "" && !rotateProfiles[m.Profile] {
		return errors.New("rotate.mimicry.profile must be chrome, firefox, safari or edge (or empty for capture-only)")
	}
	if (hasProbeExtract || m.OnReplayFailure == rotateReplayProfile) && m.Profile == "" {
		return errors.New("rotate.mimicry.profile must be set when a probe or extract return policy exists " +
			"or rotate.mimicry.on_replay_failure = \"profile\"")
	}
	if m.Enabled && !r.Intercept {
		return errors.New("rotate.mimicry.enabled = true requires rotate.intercept = true")
	}
	if m.Enabled && !capability.Supported {
		return errors.New("rotate.mimicry.enabled = true requires a build with the mimicry wrapper " +
			"(-tags nomimicry rejects it)")
	}
	if m.H2 && !m.Enabled {
		return errors.New("rotate.mimicry.h2 = true requires rotate.mimicry.enabled = true")
	}
	switch m.OnReplayFailure {
	case rotateReplayPassthrough, rotateReplayProfile, rotateReplayFail:
	default:
		return errors.New("rotate.mimicry.on_replay_failure must be passthrough, profile or fail")
	}
	if m.AffinityWindow.Duration < 0 {
		return errors.New("rotate.mimicry.affinity_window must be >= 0")
	}
	return nil
}

// validateRotateListener carries the active-listener rules (§11.2 Listener,
// Interception).
func validateRotateListener(c *Config) error {
	if err := validateRotateListenerPort(c); err != nil {
		return err
	}
	return validateRotateIntercept(&c.Rotate)
}

// validateRotateListenerPort validates the client-facing port and every
// documented collision (§11.2, §11.3).
func validateRotateListenerPort(c *Config) error {
	r := &c.Rotate
	if r.HTTPPort == 0 {
		return errors.New("rotate.http_port must be set when rotate.enabled = true")
	}
	if !rotateInRange(r.HTTPPort) {
		return fmt.Errorf("rotate.http_port must be within %d..%d", rotatePortMin, rotatePortMax)
	}
	if r.HTTPPort == r.InternalPort {
		return errors.New("rotate.http_port must differ from rotate.internal_port")
	}
	if r.HTTPPort == r.InternalUDPPort {
		return errors.New("rotate.http_port must differ from rotate.internal_udp_port")
	}
	if r.QUIC.Enabled && r.HTTPPort == r.QUIC.Port {
		return errors.New("rotate.http_port must differ from rotate.quic.port")
	}
	if err := validateRotateCoreCollision(r.HTTPPort, "rotate.http_port", c.Core); err != nil {
		return err
	}
	if err := validateRotateReservedCollision(r.HTTPPort, "rotate.http_port"); err != nil {
		return err
	}
	return validateRotateInternalPorts(c)
}

// validateRotateIntercept validates the MITM opt-in surface.
func validateRotateIntercept(r *RotateConfig) error {
	if !r.Intercept {
		return nil
	}
	if len(r.InterceptPorts) == 0 {
		return errors.New("rotate.intercept_ports must be non-empty when rotate.intercept = true")
	}
	for _, port := range r.InterceptPorts {
		if !rotateInRange(port) {
			return fmt.Errorf("rotate.intercept_ports entries must be within %d..%d", rotatePortMin, rotatePortMax)
		}
	}
	for _, glob := range r.InterceptBypass {
		if _, err := path.Match(glob, ""); err != nil {
			return errors.New("rotate.intercept_bypass entries must be valid host globs")
		}
	}
	return nil
}

// validateRotateInternalPorts keeps the loopback in-rot ports distinct.
func validateRotateInternalPorts(c *Config) error {
	r := &c.Rotate
	if r.InternalPort == r.InternalUDPPort {
		return errors.New("rotate.internal_port must differ from rotate.internal_udp_port")
	}
	if !rotateInRange(r.InternalPort) {
		return fmt.Errorf("rotate.internal_port must be within %d..%d", rotatePortMin, rotatePortMax)
	}
	if !rotateInRange(r.InternalUDPPort) {
		return fmt.Errorf("rotate.internal_udp_port must be within %d..%d", rotatePortMin, rotatePortMax)
	}
	if err := validateRotateCoreCollision(r.InternalPort, "rotate.internal_port", c.Core); err != nil {
		return err
	}
	if err := validateRotateReservedCollision(r.InternalPort, "rotate.internal_port"); err != nil {
		return err
	}
	if err := validateRotateCoreCollision(r.InternalUDPPort, "rotate.internal_udp_port", c.Core); err != nil {
		return err
	}
	return validateRotateReservedCollision(r.InternalUDPPort, "rotate.internal_udp_port")
}

// validateRotateCoreCollision rejects a port colliding with the [core] ports.
func validateRotateCoreCollision(port int, key string, core CoreConfig) error {
	for _, other := range []struct {
		port int
		name string
	}{
		{core.SocksPort, "core.socks_port"},
		{core.HTTPPort, "core.http_port"},
		{core.APIPort, "core.api_port"},
	} {
		if port == other.port {
			return fmt.Errorf("%s must differ from %s (%d)", key, other.name, other.port)
		}
	}
	return nil
}

// rotateReservedPorts are the owner's documented reserved ports (§11.3).
var rotateReservedPorts = []struct {
	port int
	name string
}{
	{10808, "the owner's reserved SOCKS port 10808"},
	{10809, "the owner's reserved HTTP port 10809"},
	{15490, "the owner's reserved API port 15490"},
}

// validateRotateReservedCollision rejects a collision with a reserved port.
func validateRotateReservedCollision(port int, key string) error {
	for _, reserved := range rotateReservedPorts {
		if port == reserved.port {
			return fmt.Errorf("%s must differ from %s", key, reserved.name)
		}
	}
	return nil
}

// rotateInRange reports whether v is a valid TCP/UDP port.
func rotateInRange(v int) bool {
	return v >= rotatePortMin && v <= rotatePortMax
}

// validateRotateQUIC carries the QUIC listener rules (§11.2 QUIC).
func validateRotateQUIC(c *Config) error {
	r := &c.Rotate
	q := &r.QUIC
	if !q.Enabled {
		return nil
	}
	if err := validateRotateQUICAddress(c, q); err != nil {
		return err
	}
	if err := validateRotateQUICLimits(r, q); err != nil {
		return err
	}
	bind := q.Bind
	if bind == "" {
		bind = r.Bind
	}
	if !rotateIsLoopbackBind(bind) && (!r.AllowNonLoopback || r.Username == "") {
		return errors.New("rotate.quic.bind: a non-loopback bind requires rotate.allow_non_loopback = true " +
			"and listener auth")
	}
	return nil
}

// validateRotateQUICAddress validates the QUIC port and host name.
func validateRotateQUICAddress(c *Config, q *RotateQUICConfig) error {
	r := &c.Rotate
	if q.Port == 0 {
		return errors.New("rotate.quic.port must be set when rotate.quic.enabled = true")
	}
	if !rotateInRange(q.Port) {
		return fmt.Errorf("rotate.quic.port must be within %d..%d", rotatePortMin, rotatePortMax)
	}
	if q.Port == r.HTTPPort {
		return errors.New("rotate.quic.port must differ from rotate.http_port")
	}
	if q.Port == r.InternalPort {
		return errors.New("rotate.quic.port must differ from rotate.internal_port")
	}
	if q.Port == r.InternalUDPPort {
		return errors.New("rotate.quic.port must differ from rotate.internal_udp_port")
	}
	if err := validateRotateCoreCollision(q.Port, "rotate.quic.port", c.Core); err != nil {
		return err
	}
	if err := validateRotateReservedCollision(q.Port, "rotate.quic.port"); err != nil {
		return err
	}
	if q.Host == "" {
		return errors.New("rotate.quic.host must be set when rotate.quic.enabled = true")
	}
	if !rotateValidHost(q.Host) {
		return errors.New("rotate.quic.host must be a DNS name or IP literal without scheme, port or path")
	}
	return nil
}

// validateRotateQUICLimits validates the per-flow and datagram bounds.
func validateRotateQUICLimits(r *RotateConfig, q *RotateQUICConfig) error {
	if q.MaxFlows < 1 || q.MaxFlows > r.Slots {
		return errors.New("rotate.quic.max_flows must be within 1..rotate.slots")
	}
	if q.MaxUDPPayload < rotateMinUDPPayload || q.MaxUDPPayload > rotateMaxUDPPayload {
		return fmt.Errorf("rotate.quic.max_udp_payload must be within %d..%d", rotateMinUDPPayload, rotateMaxUDPPayload)
	}
	return nil
}

// rotateValidHost accepts a DNS hostname or an IP literal without scheme,
// port or path.
func rotateValidHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "/: \t") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return rotateHostnameRE.MatchString(host)
}

// validateRawExpr validates one decoded §8.2 tree: exactly one operator or
// predicate per node, 1..16 children for all/any, 64 nodes, depth 8, and
// every RE2 pattern compiled at load.
func validateRawExpr(name string, e *RawExpr, intercept bool) error {
	nodes := 0
	return walkRawExpr(name, e, 1, &nodes, intercept)
}

// walkRawExpr is the recursive node walk shared by triggers and probe
// matchers.
func walkRawExpr(name string, e *RawExpr, depth int, nodes *int, intercept bool) error {
	*nodes++
	if *nodes > rotateExprMaxNodes {
		return fmt.Errorf("%s: expression exceeds %d nodes", name, rotateExprMaxNodes)
	}
	if depth > rotateExprMaxDepth {
		return fmt.Errorf("%s: expression depth exceeds %d", name, rotateExprMaxDepth)
	}
	if ops := e.operatorCount(); ops != 1 {
		return fmt.Errorf("%s: node must carry exactly one operator or predicate, got %d", name, ops)
	}
	switch {
	case e.All != nil:
		return walkRawChildren(name+".all", e.All, depth, nodes, intercept)
	case e.Any != nil:
		return walkRawChildren(name+".any", e.Any, depth, nodes, intercept)
	case e.Not != nil:
		return walkRawExpr(name+".not", e.Not, depth+1, nodes, intercept)
	}
	return validateRawPredicate(name, e, intercept)
}

// walkRawChildren validates an all/any child list and recurses.
func walkRawChildren(name string, children []RawExpr, depth int, nodes *int, intercept bool) error {
	if len(children) < 1 || len(children) > rotateExprMaxChildren {
		return fmt.Errorf("%s must have 1..%d children, got %d", name, rotateExprMaxChildren, len(children))
	}
	for i := range children {
		if err := walkRawExpr(fmt.Sprintf("%s[%d]", name, i), &children[i], depth+1, nodes, intercept); err != nil {
			return err
		}
	}
	return nil
}

// validateRawPredicate validates the single predicate a leaf node carries.
func validateRawPredicate(name string, e *RawExpr, intercept bool) error {
	switch {
	case e.StatusIn != nil:
		return validateStatusIn(name+".status_in", e.StatusIn, intercept)
	case e.Header != nil:
		return validatePredicate(name+".header", e.Header, intercept)
	case e.Cookie != nil:
		return validatePredicate(name+".cookie", e.Cookie, intercept)
	case e.BodyContains != nil:
		return validateBodyContains(name+".body_contains", *e.BodyContains, intercept)
	case e.BodyMatches != nil:
		return validateBodyMatches(name+".body_matches", *e.BodyMatches, intercept)
	case e.TTFBMSGT != nil:
		return validatePositiveGT(name+".ttfb_ms_gt", *e.TTFBMSGT, intercept)
	case e.TotalMSGT != nil:
		return validatePositiveGT(name+".total_ms_gt", *e.TotalMSGT, intercept)
	case e.SessionAgeGT != nil:
		if e.SessionAgeGT.Duration < 0 {
			return fmt.Errorf("%s.session_age_gt must be >= 0", name)
		}
	case e.RequestsGT != nil:
		if *e.RequestsGT < 0 {
			return fmt.Errorf("%s.requests_gt must be >= 0", name)
		}
	case e.TransportErrorIn != nil:
		return validateTransportErrors(name+".transport_error_in", e.TransportErrorIn)
	}
	return nil
}

// requireRotateIntercept enforces §8.3: every HTTP-layer predicate needs the
// explicit MITM opt-in, even for plain-HTTP-only deployments.
func requireRotateIntercept(name string, intercept bool) error {
	if !intercept {
		return fmt.Errorf("%s requires rotate.intercept = true", name)
	}
	return nil
}

// validateStatusIn validates the status_in predicate (§8.2).
func validateStatusIn(name string, values []int, intercept bool) error {
	if err := requireRotateIntercept(name, intercept); err != nil {
		return err
	}
	if len(values) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	for _, v := range values {
		if v < rotateStatusMin || v > rotateStatusMax {
			return fmt.Errorf("%s entries must be within %d..%d", name, rotateStatusMin, rotateStatusMax)
		}
	}
	return nil
}

// validatePredicate validates a header/cookie predicate (§8.2).
func validatePredicate(name string, p *PredicateConfig, intercept bool) error {
	if err := requireRotateIntercept(name, intercept); err != nil {
		return err
	}
	if p.Name == "" {
		return fmt.Errorf("%s.name must be non-empty", name)
	}
	ops := 0
	if p.ValueEquals != nil {
		ops++
	}
	if p.ValueMatches != nil {
		ops++
	}
	if p.Present != nil {
		ops++
	}
	if ops != 1 {
		return fmt.Errorf("%s must carry exactly one of value_equals, value_matches, present", name)
	}
	if p.ValueMatches != nil {
		if len(*p.ValueMatches) > rotateExprMaxRegexBytes {
			return fmt.Errorf("%s.value_matches must be <= %d bytes", name, rotateExprMaxRegexBytes)
		}
		if _, err := regexp.Compile(*p.ValueMatches); err != nil {
			return fmt.Errorf("%s.value_matches: invalid RE2 pattern: %w", name, err)
		}
	}
	return nil
}

// validateBodyContains validates the body_contains literal cap (§8.2).
func validateBodyContains(name, value string, intercept bool) error {
	if err := requireRotateIntercept(name, intercept); err != nil {
		return err
	}
	if len(value) > rotateExprMaxBodyLiteral {
		return fmt.Errorf("%s must be <= %d bytes", name, rotateExprMaxBodyLiteral)
	}
	return nil
}

// validateBodyMatches validates the body_matches pattern cap and RE2 syntax.
func validateBodyMatches(name, pattern string, intercept bool) error {
	if err := requireRotateIntercept(name, intercept); err != nil {
		return err
	}
	if len(pattern) > rotateExprMaxRegexBytes {
		return fmt.Errorf("%s must be <= %d bytes", name, rotateExprMaxRegexBytes)
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("%s: invalid RE2 pattern: %w", name, err)
	}
	return nil
}

// validatePositiveGT validates the integer-greater-than predicates.
func validatePositiveGT(name string, value int, intercept bool) error {
	if err := requireRotateIntercept(name, intercept); err != nil {
		return err
	}
	if value <= 0 {
		return fmt.Errorf("%s must be > 0", name)
	}
	if int64(value) > rotateExprMaxMilliseconds {
		return fmt.Errorf("%s must be <= %d", name, rotateExprMaxMilliseconds)
	}
	return nil
}

// validateTransportErrors validates the transport_error_in classifier set.
func validateTransportErrors(name string, values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	for _, v := range values {
		if !rotateTransportErrors[v] {
			return fmt.Errorf("%s entries must be timeout, reset, tls, dns, refused or eof", name)
		}
	}
	return nil
}
