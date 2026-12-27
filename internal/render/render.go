// Package render implements the xray client-config renderer: pool outbounds
// + per-country/city leastLoad balancers + owner pool routes + Plan A
// observatory under the hard gates L1 (never an observatory whose selector
// can match zero tags) and L2 (balancers require coverage). Every link
// auth/transport param passes through 1:1 (L9); every pool outbound gets
// sockopt.tcpMaxSeg 1440 and client fingerprint firefox. Phase 3 adds the
// service-quality balancer tree (pool_clean / pool_chatgpt / pool_netflix /
// pool_youtube with country and city variants) rendered ONLY when qualifying
// nodes exist — membership rides the Phase-1 unlock evidence (GeoRecord
// RiskScore/MediaUnlocks) joined through model.GeoIdentity; nodes without
// evidence never enter an unlock pool (fail-closed). Since the self-held-core
// pivot (D3) there is ONE render target: the fully generated own live config
// (RenderOwnConfig) — the foreign template merge is gone.
package render

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/pool"
)

// PoolRoute is one owner-configured routing rule into the pool (D2: the pool
// only carries explicitly routed traffic). Balancer is the route TARGET: a
// rendered `pool_*` balancer tag — a country (pool_<cc>), a city
// (pool_<cc>_<city>), the unknown-geo pseudo-location (pool_unknown, W16),
// the pool-wide balancer (pool_all, W16), a service-quality pool (Phase 3:
// pool_clean / pool_chatgpt / pool_netflix / pool_youtube, their
// pool_<cc>_<svc> country and pool_<cc>_<city>_<svc> city variants) — or a
// direct `pool-<cc>-NN` outbound tag (D5: a single-node city renders no city
// balancer; unknown-geo nodes are pool-xx-NN). A rendered-target prefix that
// was not rendered degrades the rule to block with a warning (no live nodes
// there); any other target fails the render loud (D6 namespace wall).
type PoolRoute struct {
	Balancer string   `toml:"balancer"`
	Domains  []string `toml:"domains"`
}

// materialParams are link parameters that change transport behavior when they
// cannot be rendered: early-data sizing, and the xhttp `extra` JSON-object
// passthrough (hardening fields like noGRPCHeader/xmux live there). Their
// silent loss must fail the render, not warn (review finding 5; W5 M-2 adds
// extra).
var materialParams = map[string]bool{
	"ed":            true,
	"early-data":    true,
	"extra":         true,
	"obfs":          true, // hysteria2 salamander/gecko obfs — no xray equivalent (W7 item 10)
	"obfs-password": true, // ditto; dropping either silently changes the wire format
}

// networkAliases maps every link spelling of a renderable transport onto its
// canonical xray network name (TransportProtocol.Build normalizes the same
// set; verified against Xray-core v26.3.27 source and `xray run -test`).
// Canonical xray network names the renderer emits.
const (
	networkTCP         = "tcp"
	networkWS          = "ws"
	networkHTTPUpgrade = "httpupgrade"
	networkGRPC        = "grpc"
	networkKCP         = "kcp"
	networkXHTTP       = "xhttp"
)

// networkAliases maps every link spelling of a renderable transport onto its
// canonical xray network name (TransportProtocol.Build normalizes the same
// set; verified against Xray-core v26.3.27 source and `xray run -test`).
var networkAliases = map[string]string{
	"tcp": networkTCP, "raw": networkTCP,
	"ws": networkWS, "websocket": networkWS,
	"httpupgrade": networkHTTPUpgrade,
	"grpc":        networkGRPC,
	"kcp":         networkKCP, "mkcp": networkKCP,
	"xhttp": networkXHTTP, "splithttp": networkXHTTP,
}

// removedNetworks are transports the 26.3.27 core REJECTS at config build
// (PrintRemovedFeatureError) — rendering them would fail the -test gate, so
// the renderer refuses them loud with the migration note instead.
var removedNetworks = map[string]string{
	"http": "the HTTP/2 transport was removed from xray 26.3.27 (migrated to XHTTP stream-one H2 & H3)",
	"h2":   "the HTTP/2 transport was removed from xray 26.3.27 (migrated to XHTTP stream-one H2 & H3)",
	"h3":   "the H3 transport was removed from xray 26.3.27 (migrated to XHTTP stream-one H3)",
	"quic": "the QUIC transport was removed from xray 26.3.27 (migrated to XHTTP stream-one H3)",
}

// realityNetworks mirrors the core's REALITY restriction ("REALITY only
// supports RAW, XHTTP and gRPC for now" — StreamConfig.Build).
var realityNetworks = map[string]bool{networkTCP: true, networkXHTTP: true, networkGRPC: true}

// wsEarlyDataHeader is the FIXED early-data header of the xray websocket
// transport (dialer.go: header.Set("Sec-WebSocket-Protocol", ...)); xray has
// no config field for it, so an ehs link param may only carry this value.
const wsEarlyDataHeader = "Sec-WebSocket-Protocol"

// tcpHTTPObfuscation renders the canonical http-obfs request header block for
// tcp type=http links (host/path from the link; the standard header set every
// major client emits — validated with `xray run -test` on 26.3.27).
func tcpHTTPObfuscation(host, path string) map[string]any {
	// The canonical http-obfs UA string (v2ray-family default, byte-exact).
	const ua = "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36"
	headers := map[string]any{
		"User-Agent":      []any{ua},
		"Accept-Encoding": []any{"gzip, deflate"},
		"Connection":      []any{"keep-alive"},
		"Pragma":          "no-cache",
	}
	if host != "" {
		headers["Host"] = []any{host}
	}
	request := map[string]any{"version": "1.1", "method": "GET", "path": []any{path}}
	if path == "" {
		request["path"] = []any{"/"}
	}
	return map[string]any{"type": "http", "request": map[string]any{
		"version": request["version"], "method": request["method"],
		"path": request["path"], "headers": headers,
	}}
}

// appendEarlyData appends ed=<n> to a ws/httpupgrade path exactly the way the
// core consumes it (both transports parse the ed query parameter OUT of the
// configured path — WebSocketConfig.Build / HttpUpgradeConfig.Build).
func appendEarlyData(path, ed string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "ed=" + ed
}

// Config carries the render knobs. Zero-value fields fall back to the W6
// defaults (config.Default*) so direct callers keep the historical shape
// byte-for-byte; config.Load always fills them with the same values (one
// literal per default — no layer drift).
type Config struct {
	// ObservatoryInterval is the Plan-A pool observatory probeInterval — a
	// STRING PASSTHROUGH rendered verbatim when set, so any duration spelling
	// the core accepts works. ABSENT (empty, the W19 default) = ADAPTIVE: the
	// render computes the interval from the active count (max(60s,
	// ceil(N×200ms)) — probes/sec ≤ 5, code-owned budget, no new knob).
	// Deliberately unbounded (owner ruling — the ≥30s recommendation is
	// rejected); garbage values fail the xray -test gate loud.
	ObservatoryInterval string
	// TCPMaxSeg is the sockopt.tcpMaxSeg value emitted MANDATORILY on every
	// rendered streamSettings (the owner-calibrated anti-TSPU clamp — the
	// emission never becomes optional, only the value is configurable).
	// Negative values are structurally invalid; otherwise unbounded.
	TCPMaxSeg int
	// TLSFingerprint is the uTLS client fingerprint on tls/reality settings
	// (default firefox). NO allowlist — a bad value fails the xray -test gate
	// loud and safe.
	TLSFingerprint string
	// BalancerTolerance is the leastLoad tolerance on country AND city pool
	// balancers (default 0.2). Deliberately unbounded (owner ruling).
	BalancerTolerance float64
	// Rotation carries the rotation-surface inputs (design §4.3):
	// when non-nil and Enabled, RenderOwnConfig emits the loopback in-rot HTTP
	// inbound with one account per slot, one leastLoad balancer per slot whose
	// selector matches no outbound and whose fallback is block (a balancer
	// override is the only way it picks), one user-scoped rule per slot
	// between the api rule and the pool routes, and, whenever enabled, the
	// observatory block even when the pool is empty — the slot leastLoad
	// strategy needs the observatory feature at core build (the block fallback
	// itself does not), and an empty pool is a normal post-wave state. The
	// renderer never reads files: the caller supplies every slot credential,
	// and an incomplete set fails the render loud (no fallback passwords).
	Rotation *RotationRender
}

// RotationRender is the render-local rotation input. Enabled false must render
// byte-identically to a nil Rotation. When enabled, both the HTTP slot inbound
// and the SOCKS5 UDP relay inbound are rendered.
type RotationRender struct {
	Enabled         bool
	InternalPort    int
	InternalUDPPort int
	Slots           int
	Accounts        map[string]string
}

// enabled reports whether the rotation surface renders: nil is the disabled
// posture — the byte-identical baseline of design §4.1.
func (r *RotationRender) enabled() bool { return r != nil && r.Enabled }

// validate enforces the enabled-rotation preconditions (review I1). The pinned
// core authenticates a stored empty password against an empty client password,
// and an empty accounts array installs NO auth on the inbound, so an
// incomplete slot set would silently expose pool egress on the loopback port.
// Fail loud instead: no fallback password, no skipped slot.
func (r *RotationRender) validate() error {
	if !r.enabled() {
		return nil
	}
	if r.Slots < 1 {
		return fmt.Errorf("render: rotation enabled with Slots = %d — at least one slot is required", r.Slots)
	}
	if r.InternalPort < 1 || r.InternalPort > 65535 {
		return fmt.Errorf("render: rotation InternalPort = %d is not a usable TCP port (1-65535)", r.InternalPort)
	}
	if r.InternalUDPPort < 1 || r.InternalUDPPort > 65535 {
		return fmt.Errorf("render: rotation InternalUDPPort = %d is not a usable UDP port (1-65535)", r.InternalUDPPort)
	}
	for i := range r.Slots {
		user := rotateUser(i)
		pass, ok := r.Accounts[user]
		if !ok {
			return fmt.Errorf("render: rotation account %q missing from Accounts (slot %d of %d)", user, i, r.Slots)
		}
		if pass == "" {
			return fmt.Errorf("render: rotation account %q has an empty password in Accounts (slot %d)", user, i)
		}
	}
	return nil
}

// Rotation render tag grammar (design §4.3): the loopback slot inbound, the
// per-slot balancer namespace and the per-slot ruleTag namespace.
const (
	RotateInboundTag     = "in-rot"
	RotateUDPInboundTag  = "in-rot-udp"
	RotateBalancerPrefix = "rot_"
	RotateRulePrefix     = "rot-slot-"
)

// rotateNoMatchSelector is the literal slot-balancer selector: xray resolves
// selector entries as tag prefixes (upstream uses strings.HasPrefix), and no
// rendered outbound tag (direct, block, pool-<cc>-NN) starts with this token,
// so every slot balancer starts with an empty candidate list and a nil error —
// only a balancer override can point it at a node, and an unset override falls
// back to block.
const rotateNoMatchSelector = "rot-no-live-tag"

const (
	poolOutboundPrefix = "pool-"
	poolBalancerPrefix = "pool_"
	keySelector        = "selector"
	keyFallbackTag     = "fallbackTag"
	keyStrategy        = "strategy"
)

// Phase-3 service-quality pool surface (owner-approved balancer tree,
// 2026-11-04). The tags are render-owned names: the pool_ namespace wall (D6)
// keeps them separate from the Germans' proxy- balancers, and nothing outside
// the renderer needs to construct them (pool_routes targets are validated
// against the rendered set, not against a name list).
const (
	// poolCleanBalancerTag is the GLOBAL clean service pool: the selection's
	// clean nodes (sn.IsClean) whose CHECKED RiskScore sits in the approved
	// 0–25 band; unchecked (-1, probes off) falls back to flags-only.
	poolCleanBalancerTag = "pool_clean"
	// poolChatGPTBalancerTag is the global ChatGPT service pool: exits whose
	// MediaUnlocks.ChatGPT is exactly "yes" (webonly/apponly excluded per
	// owner ruling 2026-11-04).
	poolChatGPTBalancerTag = "pool_chatgpt"
	// poolNetflixBalTag is the global Netflix service pool: MediaUnlocks.
	// Netflix exactly "full" (originals excluded per owner ruling).
	poolNetflixBalTag = "pool_netflix"
	// poolYouTubeBalancerTag is the global YouTube service pool: a CHECKED
	// non-blocked region (ISO-2). Global-only by owner ruling — no country
	// or city variants.
	poolYouTubeBalancerTag = "pool_youtube"
)

// serviceKind names one unlock-service pool family. clean is a flag+risk
// family (its own predicate); the others read MediaUnlocks vocabulary.
type serviceKind string

const (
	serviceChatGPT serviceKind = "chatgpt"
	serviceNetflix serviceKind = "netflix"
	serviceYouTube serviceKind = "youtube"
	serviceClean   serviceKind = "clean"
)

// blockOutboundTag is the blackhole outbound (present in every own config).
//
// SECURITY INVARIANT (owner ruling, W9; amended by the owner contract
// 2026-11-18 «балансиры никогда не пустуют»): no pool_* balancer ever falls
// back to direct, and this is deliberately NOT a configuration knob. The
// balancer fallback is a CHAIN to the parent live set — a clean/city/service
// variant falls back to its parent country balancer, a country balancer to
// pool_all, and pool_all (the ROOT) to block — so an emptied variant serves
// from the wider live set above it instead of instant-rejecting (the
// production 2026-11-18 v0.app outage: empty pool_us_clean → block →
// instant rejects). Chained fallback resolves through real balancers:
// verified live on the production core version 26.11.9 (config accepted AND
// a runtime probe through an empty balancer exited via its parent's
// member). Semantics, verified against the tagged xray-core source:
// app/router/balancing.go — Balancer.PickOutbound returns the fallbackTag
// WITHOUT error when the strategy yields an empty pick; strategy_leastload.go
// qualifies only nodes that are Alive, within maxRTT, and covered by the
// observatory — zero qualified nodes (all pool nodes down or uncovered)
// means an empty pick and the parent chain takes over; the whole chain dead
// ends at block. The picked "block" outbound (proxy/blackhole) interrupts
// the link, so a fully dead pool still blackholes in place and nothing
// exits the machine naked — a fallback to direct would reopen the
// naked-exit hole (traffic silently leaving from the machine's real IP),
// so the chain is hard-coded here, never plumbed from config. D7 is
// preserved at the root: pool_all → block, and the bootstrap/empty-pool
// posture (no balancers at all, catch-all → block) is untouched.
const blockOutboundTag = "block"

// normalizeKnobs applies the W6 default fallbacks: a zero knob value means
// "owner-mandated default" (the same values config.Load fills in — the
// defaults live once in config, referenced here, so they cannot drift).
func normalizeKnobs(c Config) Config {
	// ObservatoryInterval: intentionally NOT defaulted here (W19) — an empty
	// value means ADAPTIVE pacing, resolved at the emission site from the
	// active count; a set value passes through verbatim.
	if c.TCPMaxSeg == 0 {
		c.TCPMaxSeg = config.DefaultTCPMaxSeg
	}
	if c.TLSFingerprint == "" {
		c.TLSFingerprint = config.DefaultTLSFingerprint
	}
	if c.BalancerTolerance == 0 {
		c.BalancerTolerance = config.DefaultBalancerTolerance
	}
	return c
}

// W19 load engineering: the pool observatory re-probes EVERY rendered pool
// outbound once per interval, so the sustained daemon-side probe load is
// ≈ N/interval probes per second — the one cost that would otherwise grow
// linearly with the pool forever. The adaptive interval keeps that load at
// or below a constant budget without a new knob (owner ruling: code-owned
// constant + README math; the wave wall time stays honestly O(N) — every
// alive node IS probed — and that trade-off is owner-accepted).
const (
	// ObservatoryProbeTargetPerSec is the sustained pool-probe budget the
	// adaptive interval guarantees regardless of pool size.
	ObservatoryProbeTargetPerSec = 5.0
	// MinObservatoryInterval is the adaptive floor: pools at or below 300
	// active nodes keep the historical fixed 60s cadence (the pre-W19
	// default; 259 alive → 60s exactly as before).
	MinObservatoryInterval = 60 * time.Second
)

// AdaptiveObservatoryInterval computes the pool observatory probeInterval
// from the active pool size: max(60s, ceil(N × 200ms)), where 200ms per node
// = 1/ObservatoryProbeTargetPerSec — probes/sec never exceeds the budget.
// The result is rounded up to whole seconds (xray parses Go durations).
func AdaptiveObservatoryInterval(active int) time.Duration {
	perNode := time.Duration(float64(time.Second) / ObservatoryProbeTargetPerSec)
	d := max(time.Duration(max(active, 0))*perNode, MinObservatoryInterval)
	if r := d % time.Second; r > 0 {
		d += time.Second - r // ceil to whole seconds
	}
	return d
}

// observatoryInterval resolves the emitted probeInterval: an explicit
// observatory_interval wins verbatim (no floor — owner ruling); an empty
// knob means adaptive pacing from the active count (W19).
func observatoryInterval(verbatim string, active int) string {
	if verbatim != "" {
		return verbatim
	}
	return AdaptiveObservatoryInterval(active).String()
}

// ensureAPIStats renders the api/stats service block bound to 127.0.0.1 only
// (the own render is the only caller; the port is [core].api_port).
//
// The services list is the hot-apply gate (2026-11-13 plan T1): RoutingService
// serves the adrules/lsrules/bi API surface `assay apply` execs through the
// core binary; HandlerService serves the streaming-activation coordinator's
// ado/rmo outbound add/remove against the running live config (design §4,
// 2026-11-30) — no longer "future outbound work", it is exercised by the
// maintain watch's probe stage. The exact strings are
// load-bearing: infra/conf/api.go matches names case-INSENSITIVELY and
// SILENTLY IGNORES unrecognized strings — a typo would quietly leave the
// service unregistered (plan R2), which is why the list is pinned by test.
func ensureAPIStats(m map[string]any, statsPort int) {
	if _, ok := m["api"]; !ok {
		m["api"] = map[string]any{
			"tag": "api",
			"services": []any{
				"StatsService",
				"RoutingService",
				"HandlerService",
			},
		}
	}
	// dokodemo-door inbound for the API, loopback only.
	apiIn := map[string]any{
		"tag":       APIInboundTag,
		"listen":    "127.0.0.1",
		keyPort:     statsPort,
		"protocol":  "dokodemo-door",
		keySettings: map[string]any{keyAddress: "127.0.0.1"},
	}
	replaced := false
	inbounds := toAnySlice(m["inbounds"])
	for i, inb := range inbounds {
		im, ok := inb.(map[string]any)
		if ok && im["tag"] == APIInboundTag {
			inbounds[i] = apiIn
			replaced = true
		}
	}
	if !replaced {
		inbounds = append(inbounds, apiIn)
	}
	m["inbounds"] = inbounds

	// The api routing rule goes FIRST: it only matches the api inbound, so it
	// cannot shadow any user traffic rule.
	routing, _ := m["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		m["routing"] = routing
	}
	rules := toAnySlice(routing["rules"])
	for _, r := range rules {
		if rm, ok := r.(map[string]any); ok && rm["outboundTag"] == "api" {
			return // already present (re-render)
		}
	}
	apiRule := map[string]any{
		"type":        "field",
		"inboundTag":  []any{APIInboundTag},
		"outboundTag": "api",
	}
	routing["rules"] = append([]any{apiRule}, rules...)
}

// ensureStatsAndPolicy makes the traffic counters the W4 stats stage polls
// actually exist. Two hard prerequisites, verified against Xray-core source:
//   - without a "stats" object the core registers stats.NoopManager and
//     GetOrRegisterCounter returns nil — no counters ever;
//   - without policy.system.statsOutboundUplink/Downlink the outbound
//     handler's getStatCounter never registers the per-tag counters.
//
// The emission is unconditional (the api/stats block it feeds is
// unconditional since W3).
func ensureStatsAndPolicy(m map[string]any) {
	if _, ok := m["stats"]; !ok {
		m["stats"] = map[string]any{}
	}
	policy, ok := m["policy"].(map[string]any)
	if !ok {
		policy = map[string]any{}
		m["policy"] = policy
	}
	system, ok := policy["system"].(map[string]any)
	if !ok {
		system = map[string]any{}
		policy["system"] = system
	}
	system["statsOutboundUplink"] = true
	system["statsOutboundDownlink"] = true
}

// leastLoad renders the shared balancer strategy object every pool balancer
// layer emits (expected 1 pick; tolerance = the balancer_tolerance knob).
func leastLoad(tolerance float64) map[string]any {
	return map[string]any{
		"type": "leastLoad",
		keySettings: map[string]any{
			"expected":  1,
			"tolerance": tolerance,
		},
	}
}

// balancerPlan carries the render-scoped context the balancer tree needs
// beyond the selection: the route-targeted pool_ balancer tags (the widening
// trigger for city/service variants) and the warnings accumulator (the loud
// never-empty widening disclosures; owner contract 2026-11-18).
type balancerPlan struct {
	targeted map[string]bool
	warnings *[]string
}

// widenWarning emits the loud never-empty widening line (owner contract
// 2026-11-18): the balancer whose strict subset came out empty is named
// together with the parent live set it inherited, so the journal shows
// exactly which route surfaces degraded-from-strict coverage every wave.
func widenWarning(w *[]string, tag, parent string, n int) {
	*w = append(*w, fmt.Sprintf(
		"balancer %s empty in selection — widened to %s live set (%d nodes)", tag, parent, n))
}

// parentCountryTag resolves the balancer-fallback parent of a country-scoped
// variant: the country balancer, or pool_unknown for the xx pseudo-location.
// Never direct (W9) — the chain always stays inside the balancer tree and
// dead-ends at pool_all → block (see blockOutboundTag).
func parentCountryTag(cc string) string {
	if cc == "" {
		return model.UnknownBalancerTag
	}
	return model.CountryBalancerTag(cc)
}

// cityBucketKey is the renderer's city grouping key: it folds through
// model.SafeCitySlug (CitySlug plus the reserved-tier escape), so two
// spellings that share a tag ("St Louis" / "St. Louis") share one bucket on
// every city tier instead of colliding behind one tag — the duplicate xray's
// app/router refuses. The empty-city rule stays on the RAW value: an empty city
// keeps the empty key ("no city tier", the country scope), because
// CitySlug("") is "unknown".
func cityBucketKey(city string) string {
	if model.CityKey(city) == "" {
		return ""
	}
	return model.SafeCitySlug(city)
}

// canonicalCountry normalizes a selection country code for grouping and
// balancer-tag composition. Real codes are lowercased so case variants
// ("US" / "us") collapse into one bucket and one tag; the empty value is the
// unknown-geo pseudo-country and stays empty (callers map it to the xx tag
// grammar at the edge). The literal "xx" (any case) is the D5 pseudo-code,
// not a real country bucket — it folds into the same empty unknown-geo
// pseudo-country.
func canonicalCountry(cc string) string {
	cc = strings.ToLower(strings.TrimSpace(cc))
	if cc == model.UnknownCountryCode {
		return ""
	}
	return cc
}

// reservedCountryCode reports country codes whose derived tags would collide
// with the global balancer namespace (pool_all, pool_all_clean, pool_clean,
// pool_chatgpt, pool_netflix, pool_youtube, pool_unknown, pool_unknown_clean).
// A bogus code must not claim a global tag.
func reservedCountryCode(cc string) bool {
	switch canonicalCountry(cc) {
	case "all", "all_clean", "clean", "chatgpt", "netflix", "youtube", "unknown", "unknown_clean":
		return true
	default:
		return false
	}
}

// addBalancers renders pool_<cc> for every country in the selection and
// pool_<cc>_<city-slug> for cities with >= 2 live nodes (D5; the city
// grouping folds through cityBucketKey, the tag slug, M-b). The clean set
// mirrors the same structure over clean-family nodes only
// (cleanServicePoolQualifies — the shared flags+risk predicate; owner
// ruling 2026-11-04: one rule for the whole clean family): every
// country with >= 1 clean node gets pool_<cc>_clean, cities with >= 2 clean
// nodes get pool_<cc>_<city-slug>_clean, and pool_all_clean renders when the
// selection has any clean-family node (owner ruling 2026-11-04: the ENTIRE
// clean family — the pool-wide tier qualifies through the same
// cleanServicePoolQualifies predicate; the pool-wide mirror of pool_all,
// not a service tier). W16 adds two
// balancers (owner item 14):
//   - pool_unknown — the unknown-geo pseudo-location: rendered when ≥1 node
//     with empty geo is in the selection; its selector is the xx pseudo-code
//     prefix (pool-xx- — the D5 tag grammar is untouched; the BALANCER
//     grouping is a render-time concern over resolved geo presence);
//   - pool_all — the pool-wide balancer («общий балансир»): selector over
//     the whole pool- namespace, rendered whenever ≥1 pool node exists.
//
// Owner contract 2026-11-18 («балансиры никогда не пустуют») adds the
// never-empty layer: a clean/service variant whose strict subset is empty
// while its parent live set exists renders WIDENED to the parent live set —
// country-clean tiers and the global clean tiers widen unconditionally
// (outside only-clean mode, where the base pools already ARE the clean
// sets), city-clean and service tiers widen when a pool_route targets them —
// each with the loud widenWarning line, so a routed variant never degrades
// to block while its parent country has live nodes.
//
// Phase 3 appends the service-quality tree via addServiceBalancers: the
// global pools pool_clean/pool_chatgpt/pool_netflix/pool_youtube plus the
// country and city chatgpt/netflix variants — each rendered when ≥1
// selected node qualifies under the Phase-1 evidence joined through
// geoByKey, widened per the never-empty contract when the strict subset is
// empty and the tier is route-targeted.
//
// Balancer fallback is a CHAIN to the parent live set (clean/city/service
// variant → parent country balancer; country → pool_all; pool_all → block
// at the root — see blockOutboundTag for the security invariant and the
// verified chaining semantics). L2 coverage holds for all of them: the Plan A
// observatory's subjectSelector is the pool- prefix, which covers every
// pool outbound exactly like the country outbounds, and leastLoad only picks
// observatory-covered nodes. tolerance is the [render].balancer_tolerance
// knob, applied to every balancer layer.
//
//nolint:gocognit,gocyclo,cyclop,funlen,maintidx // inherently branchy clean/all separation.
func addBalancers(
	m map[string]any, sel *model.Selection, nodesByKey map[string]*model.Node,
	geoByKey map[string]*model.GeoRecord, tolerance float64, plan balancerPlan,
) []string {
	routing, _ := m["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		m["routing"] = routing
	}
	existing := toAnySlice(routing["balancers"])
	seen := make(map[string]bool, len(existing))
	for _, b := range existing {
		if bm, ok := b.(map[string]any); ok {
			if tag, _ := bm[keyTag].(string); tag != "" {
				seen[tag] = true
			}
		}
	}
	appendBalancer := func(bal map[string]any) bool {
		tag, _ := bal[keyTag].(string)
		if tag == "" || seen[tag] {
			if plan.warnings != nil && tag != "" {
				*plan.warnings = append(*plan.warnings, fmt.Sprintf(
					"render: balancer tag %q skipped — duplicate tag would be rejected by xray", tag))
			}
			return false
		}
		seen[tag] = true
		existing = append(existing, bal)
		return true
	}

	// onlyCleanMode: when every selected node is clean, the clean-* balancers
	// are redundant (identical selectors to the all balancers) — skip them and
	// render only the common (all) balancers, per the owner's only_clean
	// request ("балансиры только общие, так как все чистые будут").
	onlyCleanMode := true
	for _, sn := range sel.Nodes {
		if !sn.IsClean {
			onlyCleanMode = false
			break
		}
	}
	if len(sel.Nodes) == 0 {
		onlyCleanMode = false
	}

	// Split nodes by country into clean and all sets
	byCountryClean := map[string][]model.SelectedNode{} // country -> clean nodes
	byCountryAll := map[string][]model.SelectedNode{}   // country -> all nodes
	byCityClean := map[string][]model.SelectedNode{}    // "cc|city" -> clean nodes
	byCityAll := map[string][]model.SelectedNode{}      // "cc|city" -> all nodes

	for _, sn := range sel.Nodes {
		cc := canonicalCountry(sn.Country)
		byCountryAll[cc] = append(byCountryAll[cc], sn)
		cityKey := cc + "|" + cityBucketKey(sn.City)
		byCityAll[cityKey] = append(byCityAll[cityKey], sn)
		// Owner ruling 2026-11-04 (option 2): the whole clean-pool family
		// shares ONE predicate — the country/city clean tiers qualify through
		// cleanServicePoolQualifies exactly like the global pool_clean, so a
		// CHECKED RiskScore above the approved band drops the node from every
		// clean balancer (unchecked evidence keeps flags-only membership).
		if cleanServicePoolQualifies(sn, serviceGeoRecord(nodesByKey, geoByKey, sn)) {
			byCountryClean[cc] = append(byCountryClean[cc], sn)
			byCityClean[cityKey] = append(byCityClean[cityKey], sn)
		}
	}

	// Collect all countries that have either clean or all nodes
	countrySet := map[string]bool{}
	for cc := range byCountryAll {
		countrySet[cc] = true
	}
	for cc := range byCountryClean {
		countrySet[cc] = true
	}
	countries := make([]string, 0, len(countrySet))
	for cc := range countrySet {
		countries = append(countries, cc)
	}
	sort.Strings(countries)

	var rendered []string
	for _, cc := range countries {
		if reservedCountryCode(cc) {
			if plan.warnings != nil {
				*plan.warnings = append(*plan.warnings, fmt.Sprintf(
					"render: country code %q skipped — collides with reserved global balancer tag space", cc))
			}
			continue
		}
		// Clean country balancer: the strict set (clean-family nodes, >= 1),
		// or — never-empty contract — WIDENED to the country's live set when
		// the strict subset is empty and the parent country has live nodes.
		// Outside only-clean mode the widening is unconditional (the owner's
		// «балансиры никогда не пустуют»); inside it the base pools already
		// are the clean sets, so only a route-targeted variant widens.
		cleanNodes := byCountryClean[cc]
		allNodes := byCountryAll[cc]
		tag := model.CleanCountryBalancerTag(cc)
		if cc == "" {
			tag = "pool_unknown_clean"
		}
		switch {
		case !onlyCleanMode && len(cleanNodes) >= 1:
			// Strict: build selector from clean node tags.
			selectors := make([]any, len(cleanNodes))
			for i, sn := range cleanNodes {
				selectors[i] = sn.Tag
			}
			if appendBalancer(map[string]any{
				keyTag:         tag,
				keySelector:    selectors,
				keyFallbackTag: parentCountryTag(cc),
				keyStrategy:    leastLoad(tolerance),
			}) {
				rendered = append(rendered, tag)
			}
		case len(cleanNodes) == 0 && len(allNodes) > 0 && (!onlyCleanMode || plan.targeted[tag]):
			selectors := make([]any, len(allNodes))
			for i, sn := range allNodes {
				selectors[i] = sn.Tag
			}
			if appendBalancer(map[string]any{
				keyTag:         tag,
				keySelector:    selectors,
				keyFallbackTag: parentCountryTag(cc),
				keyStrategy:    leastLoad(tolerance),
			}) {
				widenWarning(plan.warnings, tag, parentCountryTag(cc), len(allNodes))
				rendered = append(rendered, tag)
			}
		}

		// All country balancer (all nodes, >= 1): the owner requirement is
		// «1 балансир для clean … и 1 для всех (как сейчас)» — every country
		// with at least one node keeps its country balancer, including the
		// unknown-geo pseudo-location (W16). Its fallback is the pool-wide
		// live set (pool_all) — one step up the never-empty chain.
		if len(allNodes) >= 1 {
			tag := model.CountryBalancerTag(cc)
			selector := poolOutboundPrefix + cc + "-"
			if cc == "" {
				tag = model.UnknownBalancerTag
				selector = poolOutboundPrefix + model.UnknownCountryCode + "-"
			}
			if appendBalancer(map[string]any{
				keyTag:         tag,
				keySelector:    []any{selector},
				keyFallbackTag: model.PoolAllBalancerTag,
				keyStrategy:    leastLoad(tolerance),
			}) {
				rendered = append(rendered, tag)
			}
		}

		// City balancers for this country
		// Collect cities from both clean and all sets
		citySet := map[string]bool{}
		for cityKey := range byCityAll {
			if strings.HasPrefix(cityKey, cc+"|") {
				citySet[cityKey] = true
			}
		}
		for cityKey := range byCityClean {
			if strings.HasPrefix(cityKey, cc+"|") {
				citySet[cityKey] = true
			}
		}

		cities := make([]string, 0, len(citySet))
		for cityKey := range citySet {
			cities = append(cities, cityKey)
		}
		sort.Strings(cities)

		for _, cityKey := range cities {
			// Extract city name from key
			parts := strings.SplitN(cityKey, "|", 2)
			if len(parts) != 2 {
				continue
			}
			city := parts[1]
			if city == "" {
				continue
			}

			// Clean city balancer: the strict set (clean nodes, >= 2), or —
			// never-empty contract — WIDENED to the parent country's live set
			// when the strict subset is empty and a pool_route targets this
			// city tier (an unreferenced widened tier would be config bloat).
			cleanCityNodes := byCityClean[cityKey]
			allCityNodes := byCityAll[cityKey]
			// Deterministic display spelling across the bucket (the strict
			// branch folds over clean nodes; the widened one over all of them
			// — CityDisplay is order-insensitive and idempotent).
			displayCity := allCityNodes[0].City
			for _, sn := range allCityNodes[1:] {
				displayCity = model.CityDisplay(displayCity, sn.City)
			}
			ctag := model.CleanCityBalancerTag(cc, displayCity)
			strictRendered := false
			if !onlyCleanMode && len(cleanCityNodes) >= 2 {
				// The strict tier's tag folds the display spelling over the
				// CLEAN nodes only — the exact pre-widening semantics, so the
				// strict tag never drifts (the widened tag below folds over
				// the whole bucket; the two never coexist for one city).
				strictDisplay := cleanCityNodes[0].City
				for _, sn := range cleanCityNodes[1:] {
					strictDisplay = model.CityDisplay(strictDisplay, sn.City)
				}
				selectors := make([]any, len(cleanCityNodes))
				for i, sn := range cleanCityNodes {
					selectors[i] = sn.Tag
				}
				stag := model.CleanCityBalancerTag(cc, strictDisplay)
				if appendBalancer(map[string]any{
					keyTag:         stag,
					keySelector:    selectors,
					keyFallbackTag: parentCountryTag(cc),
					keyStrategy:    leastLoad(tolerance),
				}) {
					rendered = append(rendered, stag)
				}
				strictRendered = true
			}
			if !strictRendered && len(allNodes) > 0 && plan.targeted[ctag] {
				// The strict branch did not render (empty subset, a single
				// clean node below the >= 2 tier minimum, or only-clean mode):
				// a route-targeted tag must never degrade to block while the
				// parent country has live nodes — widen to the country's live
				// set. Untargeted unrendered tiers stay absent (no bloat).
				selectors := make([]any, len(allNodes))
				for i, sn := range allNodes {
					selectors[i] = sn.Tag
				}
				if appendBalancer(map[string]any{
					keyTag:         ctag,
					keySelector:    selectors,
					keyFallbackTag: parentCountryTag(cc),
					keyStrategy:    leastLoad(tolerance),
				}) {
					widenWarning(plan.warnings, ctag, parentCountryTag(cc), len(allNodes))
					rendered = append(rendered, ctag)
				}
			}

			// All city balancer (all nodes, >= 2)
			if len(allCityNodes) >= 2 {
				selectors := make([]any, len(allCityNodes))
				for i, sn := range allCityNodes {
					selectors[i] = sn.Tag
				}
				atag := model.CityBalancerTag(cc, displayCity)
				if appendBalancer(map[string]any{
					keyTag:         atag,
					keySelector:    selectors,
					keyFallbackTag: parentCountryTag(cc),
					keyStrategy:    leastLoad(tolerance),
				}) {
					rendered = append(rendered, atag)
				}
			}
		}
	}

	// pool_all — the pool-wide balancer over ALL pool outbounds: always rendered when ≥1 pool node exists.
	// The chain ROOT: its fallback stays block (D7 at the root; see
	// blockOutboundTag — the whole pool dead ends in the blackhole).
	if len(sel.Nodes) > 0 {
		if appendBalancer(map[string]any{
			keyTag:         model.PoolAllBalancerTag,
			keySelector:    []any{poolOutboundPrefix},
			keyFallbackTag: blockOutboundTag,
			keyStrategy:    leastLoad(tolerance),
		}) {
			rendered = append(rendered, model.PoolAllBalancerTag)
		}
	}

	// pool_all_clean — the pool-wide balancer over CLEAN pool outbounds:
	// rendered when clean-family nodes exist. Owner ruling 2026-11-04
	// («ENTIRE clean family»): the fourth tier qualifies through the SAME
	// cleanServicePoolQualifies predicate as the global/country/city tiers
	// (the shared pool.QualifiesClean rule: flags plus the approved risk band
	// when checked); unchecked evidence keeps flags-only membership.
	// Never-empty contract: an empty strict set widens to the pool-wide live
	// set (same unconditional/targeted split as the country tiers).
	cleanCount := 0
	for _, sn := range sel.Nodes {
		if cleanServicePoolQualifies(sn, serviceGeoRecord(nodesByKey, geoByKey, sn)) {
			cleanCount++
		}
	}
	switch {
	case !onlyCleanMode && cleanCount > 0:
		// Build selector from clean-family node tags
		cleanSelectors := make([]any, 0, cleanCount)
		for _, sn := range sel.Nodes {
			if cleanServicePoolQualifies(sn, serviceGeoRecord(nodesByKey, geoByKey, sn)) {
				cleanSelectors = append(cleanSelectors, sn.Tag)
			}
		}
		if appendBalancer(map[string]any{
			keyTag:         model.CleanPoolAllBalancerTag,
			keySelector:    cleanSelectors,
			keyFallbackTag: model.PoolAllBalancerTag,
			keyStrategy:    leastLoad(tolerance),
		}) {
			rendered = append(rendered, model.CleanPoolAllBalancerTag)
		}
	case cleanCount == 0 && len(sel.Nodes) > 0 && (!onlyCleanMode || plan.targeted[model.CleanPoolAllBalancerTag]):
		allSelectors := make([]any, 0, len(sel.Nodes))
		for _, sn := range sel.Nodes {
			allSelectors = append(allSelectors, sn.Tag)
		}
		if appendBalancer(map[string]any{
			keyTag:         model.CleanPoolAllBalancerTag,
			keySelector:    allSelectors,
			keyFallbackTag: model.PoolAllBalancerTag,
			keyStrategy:    leastLoad(tolerance),
		}) {
			widenWarning(plan.warnings, model.CleanPoolAllBalancerTag, model.PoolAllBalancerTag, len(sel.Nodes))
			rendered = append(rendered, model.CleanPoolAllBalancerTag)
		}
	}

	// Phase 3: the service-quality tree rides the same rendered-balancers
	// list, so pool_routes may target service pools exactly like country
	// pools (validation and graceful degradation are shared machinery).
	existing, serviceTags := addServiceBalancers(
		existing, sel, nodesByKey, geoByKey, tolerance, onlyCleanMode, plan)
	rendered = append(rendered, serviceTags...)

	routing["balancers"] = existing
	return rendered
}

// serviceScope is one service-pool grouping bucket: a country (cityKey "")
// or a folded city inside a country (cityKey = cityBucketKey). The kind is
// part of the key, so one map holds every country/city service pool.
type serviceScope struct {
	cc      string
	cityKey string
	kind    serviceKind
}

// servicePool is one service balancer ready for emission: its tag, the
// explicit outbound-tag selector list (selection order — the same convention
// the clean/city balancers use; leastLoad needs no further ordering), and
// the parent fallback tag it chains to when its pick empties (the
// never-empty fallback chain; global tiers chain to pool_all).
type servicePool struct {
	tag       string
	selectors []string
	fallback  string
}

// cityGroupKey identifies a folded city bucket for display-spelling folding.
type cityGroupKey struct {
	cc      string
	cityKey string
}

// addServiceBalancers renders the Phase-3 service-quality pool tree and
// returns the extended balancer list plus the tags it rendered (pool_routes
// validation consumes the latter like any other balancer target). Tier and
// membership rules (owner-approved 2026-11-04, amended owner contract
// 2026-11-18):
//
//   - pool_clean (GLOBAL only): sn.IsClean && (RiskScore unchecked ||
//     inside the approved band) — the same cleanServicePoolQualifies
//     predicate (shared pool.QualifiesClean) the country/city clean tiers
//     run (owner ruling 2026-11-04:
//     one rule for the whole clean family). Skipped in only-clean mode —
//     when every
//     selected node is clean its selector is identical to pool_all's, and
//     the owner's only-clean ruling («балансиры только общие») already
//     suppresses the redundant clean-* layer there. Never-empty contract:
//     an empty strict set widens to the pool-wide live set (unconditional
//     outside only-clean mode, route-targeted inside it) with the loud
//     widenWarning line.
//   - pool_chatgpt / pool_netflix: GLOBAL + country (pool_<cc>_<svc>) +
//     city (pool_<cc>_<city>_<svc>) tiers, >= 1 qualifying node each (the
//     >= 2 minimum stays ONLY on the pre-existing base city pools).
//     Membership is NOT-CONFIRMED-DIRTY (owner contract 2026-11-18
//     «unknown на медиа чеке раскидать какие куда разрезолвило»): a CHECKED
//     verdict qualifies unless it is exactly "blocked" — unknown and the
//     partial passes (webonly/apponly, originals) ride the spread;
//     unchecked stays out (fail-closed evidence classes unchanged).
//   - pool_youtube: GLOBAL only; membership is a CHECKED, non-blocked
//     region (the engine stores ISO-2, "blocked" or "unknown").
//
// Never-empty widening for the service tiers: a route-targeted tier whose
// strict subset is empty widens to its parent live set (country tiers and
// city tiers → the parent country's live set; global tiers → the pool-wide
// live set) with the loud widenWarning line. Untargeted empty tiers stay
// absent, and the xx pseudo-location never forms widened service tiers
// (pool_unknown_<svc> is not a formed tier grammar).
//
// Unknown-geo nodes (empty country) qualify for the GLOBAL tiers only —
// there is no pool__<svc> country tag for the xx pseudo-location.
// Everything else stays fail-closed: a node whose geo record is missing, or
// whose verdict is unchecked, never enters an unlock pool. Emission is
// deterministic: qualifying pools are sorted by tag (the tag embeds
// cc → city-slug → kind, so the order mirrors the existing country/city
// sort scheme), and each balancer chains its fallbackTag to the parent live
// set (country/city variants → parent country balancer; global tiers →
// pool_all) with the shared leastLoad strategy.
func addServiceBalancers(
	existing []any, sel *model.Selection, nodesByKey map[string]*model.Node,
	geoByKey map[string]*model.GeoRecord, tolerance float64, onlyClean bool,
	plan balancerPlan,
) ([]any, []string) {
	pools := collectServicePools(sel, nodesByKey, geoByKey, onlyClean, plan)

	rendered := make([]string, 0, len(pools))
	seen := make(map[string]bool, len(existing))
	for _, b := range existing {
		if bm, ok := b.(map[string]any); ok {
			if tag, _ := bm[keyTag].(string); tag != "" {
				seen[tag] = true
			}
		}
	}
	for _, p := range pools {
		if p.tag == "" || seen[p.tag] {
			if plan.warnings != nil && p.tag != "" {
				*plan.warnings = append(*plan.warnings, fmt.Sprintf(
					"render: balancer tag %q skipped — duplicate tag would be rejected by xray", p.tag))
			}
			continue
		}
		seen[p.tag] = true
		selectors := make([]any, len(p.selectors))
		for i, t := range p.selectors {
			selectors[i] = t
		}
		existing = append(existing, map[string]any{
			keyTag:         p.tag,
			keySelector:    selectors,
			keyFallbackTag: p.fallback,
			keyStrategy:    leastLoad(tolerance),
		})
		rendered = append(rendered, p.tag)
	}
	return existing, rendered
}

// serviceBuckets is the evidence-shaped grouping the service tiers emit
// from: qualifying tags per tier, the parent live sets for widening, and
// the display spellings (strict tiers fold over QUALIFYING nodes; widened
// tiers over the whole bucket).
type serviceBuckets struct {
	global        map[serviceKind][]string
	scoped        map[serviceScope][]string
	display       map[cityGroupKey]string
	bucketDisplay map[cityGroupKey]string
	byCountryAll  map[string][]string
	allTags       []string
}

// bucketServiceEvidence groups the selection into serviceBuckets: every
// live tag lands in its country's parent set and the pool-wide set;
// qualifying UNLOCK verdicts land in their tiers. Everything is
// selection-derived (the stale-corpses guard: no other source feeds
// membership).
func bucketServiceEvidence(
	sel *model.Selection, nodesByKey map[string]*model.Node,
	geoByKey map[string]*model.GeoRecord, onlyClean bool,
) serviceBuckets {
	b := serviceBuckets{
		global:        map[serviceKind][]string{},
		scoped:        map[serviceScope][]string{},
		display:       map[cityGroupKey]string{},
		bucketDisplay: map[cityGroupKey]string{},
		byCountryAll:  map[string][]string{},
		allTags:       make([]string, 0, len(sel.Nodes)),
	}
	for _, sn := range sel.Nodes {
		b.allTags = append(b.allTags, sn.Tag)
		cc := canonicalCountry(sn.Country)
		if cc != "" {
			b.byCountryAll[cc] = append(b.byCountryAll[cc], sn.Tag)
		}
		gk := cityGroupKey{cc: cc, cityKey: cityBucketKey(sn.City)}
		b.bucketDisplay[gk] = model.CityDisplay(b.bucketDisplay[gk], sn.City)
		gr := serviceGeoRecord(nodesByKey, geoByKey, sn)
		if !onlyClean && cleanServicePoolQualifies(sn, gr) {
			b.global[serviceClean] = append(b.global[serviceClean], sn.Tag)
		}
		if gr == nil {
			continue // no unlock evidence: every unlock pool stays closed
		}
		// Country/city tiers exist only for the chatgpt/netflix pair;
		// youtube is global-only by owner ruling.
		for _, kind := range []serviceKind{serviceChatGPT, serviceNetflix} {
			if !serviceKindQualifies(kind, sn, gr) {
				continue
			}
			b.global[kind] = append(b.global[kind], sn.Tag)
			if cc == "" {
				continue // the xx pseudo-location has no country/city tier
			}
			// The country scope (cityKey "") and the folded city scope are
			// separate buckets of the same map; the empty cityKey marks the
			// country tier at emission time.
			countryScope := serviceScope{cc: cc, kind: kind}
			b.scoped[countryScope] = append(b.scoped[countryScope], sn.Tag)
			cityKey := cityBucketKey(sn.City)
			if cityKey == "" {
				continue
			}
			scope := serviceScope{cc: cc, cityKey: cityKey, kind: kind}
			b.scoped[scope] = append(b.scoped[scope], sn.Tag)
			dispGK := cityGroupKey{cc: cc, cityKey: cityKey}
			b.display[dispGK] = model.CityDisplay(b.display[dispGK], sn.City)
		}
		if serviceKindQualifies(serviceYouTube, sn, gr) {
			b.global[serviceYouTube] = append(b.global[serviceYouTube], sn.Tag)
		}
	}
	return b
}

// collectServicePools buckets the qualifying nodes per tier and returns the
// qualifying service pools sorted by tag (the emission order; tags are
// unique across tiers by grammar, so the sort is the determinism). Each
// pool carries its parent fallback (the never-empty chain): country/city
// variants → the parent country balancer, global tiers → pool_all.
func collectServicePools(
	sel *model.Selection, nodesByKey map[string]*model.Node,
	geoByKey map[string]*model.GeoRecord, onlyClean bool, plan balancerPlan,
) []servicePool {
	b := bucketServiceEvidence(sel, nodesByKey, geoByKey, onlyClean)
	pools := appendGlobalServicePools(b, onlyClean, plan)
	pools = append(pools, appendScopedServicePools(sel, b, plan)...)
	// Map iteration order is nondeterministic; the tag sort restores the
	// byte-deterministic output (tags are unique across tiers by grammar).
	sort.Slice(pools, func(i, j int) bool { return pools[i].tag < pools[j].tag })
	return pools
}

// appendGlobalServicePools emits the global service tiers: strict subset
// first; a route-targeted empty subset widens to the pool-wide live set
// (pool_clean also widens unconditionally outside only-clean mode,
// mirroring the country clean tiers).
func appendGlobalServicePools(b serviceBuckets, onlyClean bool, plan balancerPlan) []servicePool {
	pools := make([]servicePool, 0, len(b.global))
	for _, kind := range []serviceKind{serviceClean, serviceChatGPT, serviceNetflix, serviceYouTube} {
		tags := b.global[kind]
		tag := globalServiceTag(kind)
		switch {
		case len(tags) > 0 && (kind != serviceClean || !onlyClean):
			pools = append(pools, servicePool{tag: tag, selectors: tags, fallback: model.PoolAllBalancerTag})
		case len(tags) == 0 && len(b.allTags) > 0 &&
			(kind != serviceClean && plan.targeted[tag] ||
				kind == serviceClean && (!onlyClean || plan.targeted[tag])):
			pools = append(pools, servicePool{tag: tag, selectors: b.allTags, fallback: model.PoolAllBalancerTag})
			widenWarning(plan.warnings, tag, model.PoolAllBalancerTag, len(b.allTags))
		}
	}
	return pools
}

// dedupeRoutingBalancers is the RenderOwnConfig last-line uniqueness guard:
// xray rejects a config with duplicate balancer tags, so any repeated tag is
// dropped (first occurrence kept) and reported as a warning.
func dedupeRoutingBalancers(routing map[string]any) []string {
	routingBalancers, _ := routing["balancers"].([]any)
	deduped, dups := dedupeBalancersByTag(routingBalancers)
	if len(dups) == 0 {
		return nil
	}
	routing["balancers"] = deduped
	warns := make([]string, 0, len(dups))
	for _, tag := range dups {
		warns = append(warns, fmt.Sprintf(
			"render: balancer tag %q dropped as duplicate — kept first occurrence", tag))
	}
	return warns
}

// dedupeBalancersByTag drops balancers whose tag was already emitted, keeping
// the first occurrence. Xray refuses duplicate balancer tags; this is the
// render's last-line guard.
func dedupeBalancersByTag(in []any) ([]any, []string) {
	if len(in) == 0 {
		return in, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]any, 0, len(in))
	var dups []string
	for _, item := range in {
		bm, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		tag, _ := bm[keyTag].(string)
		if tag == "" {
			out = append(out, item)
			continue
		}
		if seen[tag] {
			dups = append(dups, tag)
			continue
		}
		seen[tag] = true
		out = append(out, item)
	}
	return out, dups
}

// appendScopedServicePools emits the country/city chatgpt/netflix tiers.
// It iterates the EXPECTED scopes (every country/city bucket of the
// selection × the two kinds), not the qualifying map — an all-dirty bucket
// never creates a qualifying entry, but its targeted tier must still widen.
// The strict tier's tag folds the display spelling over the QUALIFYING
// nodes (the exact pre-widening semantics); the widened tier's tag folds
// over the whole bucket.
func appendScopedServicePools(sel *model.Selection, b serviceBuckets, plan balancerPlan) []servicePool {
	expected := map[serviceScope]bool{}
	for _, sn := range sel.Nodes {
		cc := canonicalCountry(sn.Country)
		if cc == "" || reservedCountryCode(cc) {
			continue // the xx pseudo-location has no country/city tier
		}
		ck := cityBucketKey(sn.City)
		for _, kind := range []serviceKind{serviceChatGPT, serviceNetflix} {
			expected[serviceScope{cc: cc, kind: kind}] = true
			if ck != "" {
				expected[serviceScope{cc: cc, cityKey: ck, kind: kind}] = true
			}
		}
	}
	pools := make([]servicePool, 0, len(expected))
	for scope := range expected {
		tags := b.scoped[scope]
		parent := parentCountryTag(scope.cc)
		var tag string
		if scope.cityKey == "" {
			tag = model.CountryBalancerTag(scope.cc) + "_" + string(scope.kind)
		} else {
			city := b.display[cityGroupKey{cc: scope.cc, cityKey: scope.cityKey}]
			if city == "" {
				city = b.bucketDisplay[cityGroupKey{cc: scope.cc, cityKey: scope.cityKey}]
			}
			tag = model.CityBalancerTag(scope.cc, city) + "_" + string(scope.kind)
		}
		switch {
		case len(tags) > 0:
			pools = append(pools, servicePool{tag: tag, selectors: tags, fallback: parent})
		case len(b.byCountryAll[scope.cc]) > 0 && plan.targeted[tag]:
			// Route-targeted tier with an empty strict subset: widen to the
			// parent country's live set (never-empty contract).
			pools = append(pools, servicePool{
				tag:       tag,
				selectors: b.byCountryAll[scope.cc],
				fallback:  parent,
			})
			widenWarning(plan.warnings, tag, parent, len(b.byCountryAll[scope.cc]))
		}
	}
	return pools
}

// serviceGeoRecord joins a selected node onto its geo record through the
// W19 identity (scheme|lower(host)|port — the same key the pipeline's geo
// map and every store join use, so a multi-parse-record identity shares the
// one exit-IP truth). nil = no record or no evidence map (probes off).
func serviceGeoRecord(
	nodesByKey map[string]*model.Node, geoByKey map[string]*model.GeoRecord, sn model.SelectedNode,
) *model.GeoRecord {
	n := nodesByKey[sn.Key]
	if n == nil || len(geoByKey) == 0 {
		return nil
	}
	return geoByKey[model.GeoIdentityOf(n.Scheme, n.Host, n.Port)]
}

// cleanServicePoolQualifies is clean-FAMILY membership (owner ruling
// 2026-11-04, option 2): the global pool_clean, the W16 country/city
// clean tiers (pool_<cc>_clean, pool_<cc>_<city>_clean, including the
// pool_unknown_clean xx pseudo-location), and the pool-wide pool_all_clean
// all qualify through this one predicate — the flags verdict
// (sn.IsClean: not hosting, not proxy) plus
// the approved risk band when the score is CHECKED. RiskScore < 0
// (unchecked, probes off) or a missing geo record keeps flags-only
// membership per the owner-approved scheme; unchecked evidence never
// fabricates a score. The shared implementation lives in internal/pool so
// the rotation selector cannot drift from the render tiers.
func cleanServicePoolQualifies(sn model.SelectedNode, gr *model.GeoRecord) bool {
	return pool.QualifiesClean(sn, gr)
}

// serviceKindQualifies maps one unlock pool family onto its
// not-confirmed-dirty membership rule (owner contract 2026-11-18
// «мертвые удалить, а живчиков unknown на медиа чеке раскидать»: live nodes
// are spread by their RESOLVED attributes; a media verdict excludes a node
// ONLY where the check CONFIRMED it dirty). A CHECKED verdict enters the
// service's variants unless it is exactly "blocked" — unknown and the
// partial passes (webonly/apponly, originals) are живчики that ride the
// spread. UNCHECKED ("" — the battery never ran for this dimension, e.g.
// unlock_probes off) stays out: fail-closed evidence classes are unchanged,
// and the never-empty guarantee for empty strict subsets is the widening +
// fallback chain, not fabricated membership. The TLS-intercept gate
// (MediaUnlocks.Hijack) stays selection-level: a hijacked exit never reaches
// any pool at all. Membership bodies live in internal/pool (shared with the
// rotation selector).
func serviceKindQualifies(kind serviceKind, sn model.SelectedNode, gr *model.GeoRecord) bool {
	switch kind {
	case serviceClean:
		// The flags+risk family never reads MediaUnlocks — its predicate is
		// cleanServicePoolQualifies; listed here so the kind enum stays
		// exhaustively mapped and can never silently fall to the default.
		return false
	case serviceChatGPT:
		return pool.QualifiesChatGPT(sn, gr)
	case serviceNetflix:
		return pool.QualifiesNetflix(sn, gr)
	case serviceYouTube:
		return pool.QualifiesYouTube(sn, gr)
	default:
		return false
	}
}

// globalServiceTag maps a service kind onto its global balancer tag.
func globalServiceTag(kind serviceKind) string {
	switch kind {
	case serviceClean:
		return poolCleanBalancerTag
	case serviceChatGPT:
		return poolChatGPTBalancerTag
	case serviceNetflix:
		return poolNetflixBalTag
	case serviceYouTube:
		return poolYouTubeBalancerTag
	default:
		return ""
	}
}

// addPoolRules inserts owner-configured pool routes after the last
// user-traffic rule and before the catch-all (DESIGN.md §4.7). A route target
// is either a rendered pool_* balancer (emitted as balancerTag) or a rendered
// pool-<cc>-NN outbound tag (emitted as outboundTag — D5 single-node city);
// anything else fails loud (D6 namespace wall, unknown target). Every rule
// carries inboundTag: inboundTags — the caller's GENERATED inbound tags (the
// own config's in/in-http pair and its per-country in-<cc> set; the tags are
// render-owned truth).
func addPoolRules(
	m map[string]any, routes []PoolRoute, renderedBalancers []string, renderedOutbounds map[string]bool,
	inboundTags []string,
) ([]string, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	validBalancer := map[string]bool{}
	for _, b := range renderedBalancers {
		validBalancer[b] = true
	}
	routing, _ := m["routing"].(map[string]any)
	rules := toAnySlice(routing["rules"])

	var poolRules []any
	var blocked []string
	for i, route := range routes {
		domains := make([]any, len(route.Domains))
		for j, d := range route.Domains {
			domains[j] = d
		}
		tagged := make([]any, len(inboundTags))
		for j, t := range inboundTags {
			tagged[j] = t
		}
		rule := map[string]any{
			"type":       "field",
			"inboundTag": tagged,
			"domain":     domains,
			// The hot-apply ruleTag (plan T1/R6): a pure function of the route
			// set in render order — identical routes re-render to identical
			// tags, tags are unique per rule, and a balancer-target degradation
			// to block keeps the tag (only the outboundTag changes). This is
			// what `assay apply` verifies the running core against and what a
			// future targeted `rmrules` would address; the api rule and the
			// catch-all stay untagged (render-owned / the terminator).
			"ruleTag": fmt.Sprintf("pool-route-%d", i),
		}
		switch {
		case strings.HasPrefix(route.Balancer, poolBalancerPrefix):
			if !validBalancer[route.Balancer] {
				// Graceful degradation: the target balancer was not rendered
				// (no live nodes there). Drop traffic to block instead of
				// crashing the whole render.
				rule["outboundTag"] = blockOutboundTag
				blocked = append(blocked, fmt.Sprintf("pool route balancer %q not rendered -> block", route.Balancer))
			} else {
				rule["balancerTag"] = route.Balancer
			}
		case strings.HasPrefix(route.Balancer, poolOutboundPrefix):
			if !renderedOutbounds[route.Balancer] {
				rule["outboundTag"] = blockOutboundTag
				blocked = append(blocked, fmt.Sprintf("pool route outbound %q not rendered -> block", route.Balancer))
			} else {
				rule["outboundTag"] = route.Balancer
			}
		default:
			return nil, fmt.Errorf(
				"render: pool route target %q must be a pool_ balancer or a pool-<cc>-NN outbound tag (namespace wall D6)",
				route.Balancer)
		}
		poolRules = append(poolRules, rule)
	}

	// Insert before the catch-all class: every rule of the trailing balancerTag
	// run (the trailing catch-all block may be several rules deep) sits AFTER
	// the pool rules, so pool domain rules are never shadowed by them.
	insertAt := len(rules)
	for insertAt > 0 {
		last, ok := rules[insertAt-1].(map[string]any)
		if !ok {
			break
		}
		if _, isBalancer := last["balancerTag"]; !isBalancer {
			break
		}
		insertAt--
	}
	updated := make([]any, 0, len(rules)+len(poolRules))
	updated = append(updated, rules[:insertAt]...)
	updated = append(updated, poolRules...)
	updated = append(updated, rules[insertAt:]...)
	routing["rules"] = updated
	return blocked, nil
}

// Repeated dial-block vocabulary as constants (goconst): the xray outbound
// settings keys every protocol dial shares, plus the balancer-object key the
// balancer builder emits.
const (
	keyAddress = "address"
	keyPort    = "port"
	keyTag     = "tag"
)

// buildOutbound converts one node into a complete xray outbound. Auth and
// transport params are copied 1:1 from the link (L9); only sockopt.tcpMaxSeg
// and the client TLS fingerprint are owner-mandated overrides (values from
// the W6 render knobs, defaults preserved). It returns the names of link
// params that could NOT be placed in the outbound, so the caller can surface
// them instead of dropping silently.
// paramSet tracks consumed link-parameter names without a heap allocation for
// the common case (every rendered protocol consumes at most ~10 parameters).
type paramSet struct {
	small    [16]string
	n        int
	overflow map[string]bool
}

func (s *paramSet) mark(k string) {
	for i := range s.n {
		if s.small[i] == k {
			return
		}
	}
	if s.n < len(s.small) {
		s.small[s.n] = k
		s.n++
		return
	}
	if s.overflow == nil {
		s.overflow = make(map[string]bool)
	}
	s.overflow[k] = true
}

func (s *paramSet) has(k string) bool {
	for i := range s.n {
		if s.small[i] == k {
			return true
		}
	}
	return s.overflow[k]
}

func buildOutbound(n *model.Node, tag string, cfg Config) (map[string]any, []string, error) {
	return buildOutboundMode(n, tag, cfg, true)
}

// buildOutboundMode is THE single outbound builder shared by live rendering,
// probe batches, and ValidateOutbound. When emit is false (validation mode),
// every check, refusal class/message, and consumed-param mark executes along
// the exact same path, skipping only the throwaway map/slice allocations.
func buildOutboundMode(n *model.Node, tag string, cfg Config, emit bool) (map[string]any, []string, error) {
	var consumed paramSet
	stream, network, security, err := buildStreamSettings(n, &consumed, cfg, emit)
	if err != nil {
		return nil, nil, err
	}
	settings, err := buildDialSettings(n, &consumed, emit)
	if err != nil {
		return nil, nil, err
	}
	var dropped []string
	for k := range n.Params {
		if !consumed.has(k) {
			if materialParams[k] {
				return nil, nil, refuse(RefusalMaterialParam,
					"render: outbound %s (%s): link param %q=%q is not renderable for security=%q network=%q "+
						"and changes transport behavior — refusing the silent drop (L9)",
					tag, n.Host, k, n.Params[k], security, network)
			}
			if emit {
				dropped = append(dropped, k)
			}
		}
	}
	if !emit {
		return nil, nil, nil
	}
	if len(dropped) > 1 {
		sort.Strings(dropped)
	}
	return map[string]any{
		"tag":            tag,
		"protocol":       protocolName(n.Scheme),
		keySettings:      settings,
		"streamSettings": stream,
	}, dropped, nil
}

// BuildOutbound is the exported seam for out-of-band consumers that need one
// node's rendered xray outbound — the site checker (W8) embeds it into a
// temporary single-node xray config. It is the SAME builder the live renderer
// uses (one literal, no drift): identical params handling, L9 drop report and
// tcpMaxSeg/fingerprint hardening. The tag is caller-owned (the temp config's
// outbound tag; no pool/proxy namespace applies to throwaway instances).
func BuildOutbound(n *model.Node, tag string, cfg Config) (map[string]any, []string, error) {
	return buildOutbound(n, tag, cfg)
}

// RefusalClass names why the renderer refused a link. A refusal means the
// link cannot be expressed by this core without silently changing the wire:
// the builder fails loud instead of dropping the param. The class is the
// per-reason breakdown the filter stage reports (owner ruling 2026-11-30,
// item 2) — read from the type, never matched on the message.
type RefusalClass string

// The refusal classes, one per builder check that can refuse a link.
const (
	RefusalRealityNetwork   RefusalClass = "reality-network"  // security=reality on a network the core refuses
	RefusalRealityKey       RefusalClass = "reality-no-pbk"   // reality without a public key
	RefusalRealityPublicKey RefusalClass = "reality-pbk"      // a non-empty reality public key the core cannot decode
	RefusalRealityShortID   RefusalClass = "reality-shortid"  // a reality shortId the core refuses
	RefusalMaterialParam    RefusalClass = "material-param"   // a transport-changing param the builder cannot place
	RefusalTransportType    RefusalClass = "transport-type"   // type= names a transport this core does not render
	RefusalTransportOption  RefusalClass = "transport-option" // a transport option the core cannot express
	RefusalMKCP             RefusalClass = "mkcp"             // mKCP header/seed: removed from the core
	RefusalAuthMaterial     RefusalClass = "auth-material"    // credential material missing or unparsable
	RefusalSpiderX          RefusalClass = "reality-spiderx"  // a REALITY spiderX the core refuses or panics on
	RefusalCipher           RefusalClass = "cipher-method"    // a shadowsocks method the core does not know
	RefusalSS2022Key        RefusalClass = "ss2022-key"       // a shadowsocks-2022 key the core refuses
	RefusalEndpoint         RefusalClass = "endpoint"         // the dial endpoint is unusable (empty host)
	RefusalScheme           RefusalClass = "scheme"           // a scheme the builder does not render
)

// RefusalError is the builder's link-content refusal: the class plus the error
// the builder has always produced. Error() returns that message unchanged,
// so every existing error-text pin holds; Unwrap exposes the inner error.
type RefusalError struct {
	Class RefusalClass
	Err   error
}

func (r *RefusalError) Error() string { return r.Err.Error() }
func (r *RefusalError) Unwrap() error { return r.Err }

// RefusalClass reports the class behind the consumer-defined seam the
// filter stage reads (it never imports this package).
func (r *RefusalError) RefusalClass() string { return string(r.Class) }

// refuse builds a typed refusal with the builder's message.
func refuse(class RefusalClass, format string, args ...any) *RefusalError {
	return &RefusalError{Class: class, Err: fmt.Errorf(format, args...)}
}

// ValidateOutbound is the pre-batch validation seam (owner ruling
// 2026-11-30, item 2): it reports whether the production outbound renderer
// accepts the node. nil = renderable — non-material warnings are NOT a
// refusal, a link whose only issue is a drop-report entry passes; a
// *RefusalError otherwise. It IS the renderer: the same buildOutbound the live
// config, the temp instances and the probe batches call, never a second
// implementation. The hardening knobs cannot refuse a link (they only fill
// sockopt and fingerprint values), so the verdict is knob-independent; cfg
// is taken so a call site passes the very knobs its batches will use.
func ValidateOutbound(n *model.Node, cfg Config) error {
	_, _, err := buildOutboundMode(n, "link", cfg, false)
	return err
}

// protocolName maps the link scheme onto the xray outbound protocol name
// (the ss share scheme renders as protocol "shadowsocks"; the hysteria2
// share scheme renders as protocol "hysteria" — the core's hysteria2 client,
// version == 2, verified against 26.3.27).
func protocolName(scheme string) string {
	if scheme == "ss" {
		return "shadowsocks"
	}
	if scheme == "hysteria2" {
		return "hysteria"
	}
	return scheme
}

// buildStreamSettings renders network/security/sockopt; security-specific
// settings (tls/reality) and network-specific settings (ws/xhttp/grpc/http-
// upgrade/kcp/tcp-header) carry the link's own params verbatim. Every param
// consulted is recorded in consumed so unrendered params surface in the drop
// report.
func buildStreamSettings(
	n *model.Node, consumed *paramSet, cfg Config, emit bool,
) (map[string]any, string, string, error) {
	// hysteria2 is scheme-driven, not param-driven: the transport is ALWAYS
	// hysteria (QUIC) and security is ALWAYS tls — the QUIC dialer errors
	// "tls config is nil" at runtime otherwise (dialer.go Dial), while -test
	// would happily pass a no-TLS variant. Rendered below, bypassing the
	// param-driven network/security resolution.
	if n.Scheme == "hysteria2" {
		return buildHysteria2StreamSettings(n, consumed, cfg, emit), "hysteria", "tls", nil
	}
	network, err := networkOf(n, consumed)
	if err != nil {
		return nil, "", "", err
	}
	security := securityOf(n, consumed)
	if security == "reality" && !realityNetworks[network] {
		return nil, "", "", refuse(RefusalRealityNetwork,
			"render: outbound with security=reality requires network tcp/xhttp/grpc (core restriction), got %q — "+
				"the param cannot render, refusing the silent drop (L9)", network)
	}
	var stream map[string]any
	if emit {
		stream = map[string]any{
			"network":  network,
			"security": security,
			"sockopt":  map[string]any{"tcpMaxSeg": cfg.TCPMaxSeg},
		}
	}
	switch security {
	case "tls":
		tls := buildTLSSettings(n.Params, consumed, cfg.TLSFingerprint, emit)
		if emit {
			stream["tlsSettings"] = tls
		}
	case "reality":
		rs, err := buildRealitySettings(n.Params, consumed, cfg.TLSFingerprint, emit)
		if err != nil {
			return nil, "", "", err
		}
		if emit {
			stream["realitySettings"] = rs
		}
	}
	if err := applyNetworkSettings(stream, network, n.Params, consumed); err != nil {
		return nil, "", "", err
	}
	return stream, network, security, nil
}

// buildHysteria2StreamSettings renders the verified hysteria2 construct
// (W7 item 10; probes 8/10b/11 passed `xray run -test` on 26.3.27):
//
//	{"network": "hysteria", "security": "tls",
//	 "hysteriaSettings": {"version": 2, "auth": <credential>},
//	 "tlsSettings": {...}}
//
// NO sockopt: tcpMaxSeg is TCP-gated in the core (isTCPSocket,
// transport/internet/sockopt_linux.go) and this transport dials UDP — the
// emission would be inert noise, and hysteria2 is not stream-based.
// The auth credential is the link's userinfo (may be empty — the official
// URI spec marks it optional; never fabricated).
func buildHysteria2StreamSettings(n *model.Node, consumed *paramSet, cfg Config, emit bool) map[string]any {
	tls := buildTLSSettings(n.Params, consumed, cfg.TLSFingerprint, emit)
	if !emit {
		return nil
	}
	return map[string]any{
		"network":          "hysteria",
		"security":         "tls",
		"hysteriaSettings": map[string]any{"version": 2, "auth": n.UUID},
		"tlsSettings":      tls,
	}
}

func buildTLSSettings(p map[string]string, consumed *paramSet, fingerprint string, emit bool) map[string]any {
	var tls map[string]any
	if emit {
		tls = map[string]any{"fingerprint": fingerprint}
	}
	// The link's own fp is the same datum (TLS fingerprint) with a mandated
	// value: the owner override to firefox is deliberate policy, not a drop.
	consumed.mark("fp")
	if v := p["sni"]; v != "" {
		consumed.mark("sni")
		if emit {
			tls["serverName"] = v
		}
	}
	if v := p["alpn"]; v != "" {
		consumed.mark("alpn")
		if emit {
			tls["alpn"] = strings.Split(v, ",")
		}
	}
	// pinSHA256 (hysteria2) → pinnedPeerCertSha256: the SAME datum (hex or
	// OpenSSL colon-hex, core strips colons, must decode to 32 bytes). An
	// invalid value fails the xray -test gate loud.
	if v := p["pinsha256"]; v != "" {
		consumed.mark("pinsha256")
		if emit {
			tls["pinnedPeerCertSha256"] = v
		}
	}
	// ech → echConfigList: the same base64 ECH-config-list datum.
	if v := p["ech"]; v != "" {
		consumed.mark("ech")
		if emit {
			tls["echConfigList"] = v
		}
	}
	// allowInsecure/insecure are deliberately NOT consumed: this core removed
	// the feature (config build errors; migrated to pinnedPeerCertSha256), so
	// the params cannot render. Leaving them unconsumed surfaces them in the
	// DroppedParams report — reachable only when [filter].allow_insecure
	// admitted the link (denial in filter, capability-limitation surfaced in
	// renderer).
	return tls
}

func buildRealitySettings(
	p map[string]string, consumed *paramSet, fingerprint string, emit bool,
) (map[string]any, error) {
	var rs map[string]any
	if emit {
		rs = map[string]any{"fingerprint": fingerprint}
	}
	consumed.mark("fp") // owner-mandated firefox override, same datum (see buildTLSSettings)
	if v := p["sni"]; v != "" {
		consumed.mark("sni")
		if emit {
			rs["serverName"] = v
		}
	}
	if p["pbk"] == "" {
		return nil, refuse(RefusalRealityKey, "render: reality node has no pbk (auth material missing)")
	}
	if !realityPublicKeyAccepted(p["pbk"]) {
		return nil, refuse(RefusalRealityPublicKey,
			"render: reality public key %s is not one the core accepts — it must be an unpadded base64url "+
				"encoding of exactly 32 bytes; the core fails the whole config with 'invalid \"password\"' "+
				"and the probe batch dies with it — refusing the link (L9)", quoteValue(p["pbk"]))
	}
	consumed.mark("pbk")
	if emit {
		rs["publicKey"] = p["pbk"]
	}
	if v := p["sid"]; v != "" {
		if !realityShortIDAccepted(v) {
			return nil, refuse(RefusalRealityShortID,
				"render: reality shortId %s is not one the core accepts — it must be at most 16 hex characters "+
					"(8 bytes); the core fails with 'too long \"shortId\"' or 'invalid \"shortId\"' and "+
					"the whole probe batch dies with it — refusing the link (L9)", quoteValue(v))
		}
		consumed.mark("sid")
		if emit {
			rs["shortId"] = v
		}
	}
	if v := p["spx"]; v != "" {
		consumed.mark("spx")
		spx, ok := normalizeSpiderX(v)
		if !ok {
			return nil, refuse(RefusalSpiderX,
				"render: reality spiderX %s is not one the core accepts — xray requires a leading '/' and a "+
					"URL-parseable value (an invalid %% escape PANICS the instance); refusing the link instead of "+
					"letting it kill its whole probe batch (L9)", quoteValue(v))
		}
		if emit {
			rs["spiderX"] = spx
		}
	}
	if v := p["pqv"]; v != "" {
		consumed.mark("pqv")
		if emit {
			rs["mldsa65Verify"] = v
		}
	}
	return rs, nil
}

// applyNetworkSettings renders the transport-specific settings block for the
// outbound's network. Behavior per network (all verified against Xray-core
// v26.3.27 source + `xray run -test` on the real binary):
//   - tcp: headerType=http renders the http-obfs request block; seed-style
//     header types other than http/none are refused loud;
//   - ws / httpupgrade: path, host (the independent field — headers.Host is
//     deprecated upstream), ed appended into the path query (the core parses
//     it out of the path), ehs only as the fixed Sec-WebSocket-Protocol;
//   - grpc: serviceName, mode=multi → multiMode;
//   - kcp: header/seed were REMOVED from the core (migrated to finalmask /
//     mkcp-original / mkcp-aes128gcm) — links carrying them fail loud;
//   - xhttp: mode/path/host plus an extra JSON-object passthrough;
//   - http/h2/h3/quic/unknown: refused loud with the param named.
func applyNetworkSettings(stream map[string]any, network string, p map[string]string, consumed *paramSet) error {
	switch network {
	case networkTCP:
		return applyTCPSettings(stream, p, consumed)
	case networkWS:
		return applyWSSettings(stream, p, consumed)
	case networkHTTPUpgrade:
		return applyHTTPUpgradeSettings(stream, p, consumed)
	case networkGRPC:
		return applyGRPCSettings(stream, p, consumed)
	case networkKCP:
		return applyKCPSettings(p, consumed)
	case networkXHTTP:
		applyXHTTPSettings(stream, p, consumed)
	}
	return nil
}

func applyTCPSettings(stream map[string]any, p map[string]string, consumed *paramSet) error {
	headerType := strings.ToLower(p["headerType"])
	consumed.mark("headerType")
	switch headerType {
	case "", "none":
		return nil
	case "http":
		if stream != nil {
			stream["tcpSettings"] = map[string]any{"header": tcpHTTPObfuscation(p["host"], p["path"])}
		}
		consumed.mark("host")
		consumed.mark("path")
		return nil
	default:
		return refuse(RefusalTransportOption,
			"render: tcp header type %q is not renderable (xray supports none|http) — "+
				"refusing the silent drop of param headerType=%q (L9)", headerType, p["headerType"])
	}
}

func applyWSSettings(stream map[string]any, p map[string]string, consumed *paramSet) error {
	var ws map[string]any
	if stream != nil {
		ws = map[string]any{}
	}
	if v := p["path"]; v != "" {
		consumed.mark("path")
		if ws != nil {
			ws["path"] = v
		}
	}
	if v := p["ed"]; v != "" {
		consumed.mark("ed")
		if ws != nil {
			base := ws["path"]
			if s, ok := base.(string); !ok || s == "" {
				base = "/"
			}
			ws["path"] = appendEarlyData(base.(string), v)
		}
	}
	if v := p["ehs"]; v != "" {
		consumed.mark("ehs")
		if v != wsEarlyDataHeader {
			return refuse(RefusalTransportOption,
				"render: ws earlyDataHeaderName %q is not renderable — the xray websocket transport always uses "+
					"the fixed %q header (no config field); a different value would change semantics, refusing (L9)",
				v, wsEarlyDataHeader)
		}
	}
	if v := p["host"]; v != "" {
		consumed.mark("host")
		if ws != nil {
			ws["host"] = v
		}
	}
	if len(ws) > 0 {
		stream["wsSettings"] = ws
	}
	return nil
}

func applyHTTPUpgradeSettings(stream map[string]any, p map[string]string, consumed *paramSet) error {
	var hu map[string]any
	if stream != nil {
		hu = map[string]any{}
	}
	if v := p["path"]; v != "" {
		consumed.mark("path")
		if hu != nil {
			hu["path"] = v
		}
	}
	if v := p["ed"]; v != "" {
		consumed.mark("ed")
		if hu != nil {
			base := hu["path"]
			if s, ok := base.(string); !ok || s == "" {
				base = "/"
			}
			hu["path"] = appendEarlyData(base.(string), v)
		}
	}
	if v := p["ehs"]; v != "" {
		consumed.mark("ehs")
		if v != wsEarlyDataHeader {
			return refuse(RefusalTransportOption,
				"render: httpupgrade earlyDataHeaderName %q is not renderable — the core always uses %q; refusing (L9)",
				v, wsEarlyDataHeader)
		}
	}
	if v := p["host"]; v != "" {
		consumed.mark("host")
		if hu != nil {
			hu["host"] = v
		}
	}
	if len(hu) > 0 {
		stream["httpupgradeSettings"] = hu
	}
	return nil
}

func applyGRPCSettings(stream map[string]any, p map[string]string, consumed *paramSet) error {
	var gs map[string]any
	if stream != nil {
		gs = map[string]any{}
	}
	if v := p["serviceName"]; v != "" {
		consumed.mark("serviceName")
		if gs != nil {
			gs["serviceName"] = v
		}
	}
	if v := p["mode"]; v != "" {
		consumed.mark("mode")
		switch strings.ToLower(v) {
		case "multi":
			if gs != nil {
				gs["multiMode"] = true
			}
		case "gun":
			// gun is the default (multiMode=false) — the datum renders as the
			// absence of multiMode.
		default:
			return refuse(RefusalTransportOption,
				"render: grpc mode %q is not renderable (xray grpc modes: gun|multi) — refusing the silent drop (L9)", v)
		}
	}
	if len(gs) > 0 {
		stream["grpcSettings"] = gs
	}
	return nil
}

// applyKCPSettings consumes nothing: mKCP header obfuscation and seed were
// REMOVED from the 26.3.27 core (config build errors: "The feature mkcp
// header & seed has been removed and migrated to finalmask/udp header-* &
// mkcp-original & mkcp-aes128gcm") — a link carrying them cannot be expressed
// by this core and must fail loud instead of rendering a silently different
// transport.
func applyKCPSettings(p map[string]string, _ *paramSet) error {
	for _, k := range []string{"seed", "headerType"} {
		if v := p[k]; v != "" {
			return refuse(RefusalMKCP,
				"render: mKCP param %s=%q is not renderable — the feature was removed from xray 26.3.27 "+
					"(migrated to finalmask/udp header-* & mkcp-original & mkcp-aes128gcm), refusing the silent drop (L9)",
				k, v)
		}
	}
	return nil
}

func applyXHTTPSettings(stream map[string]any, p map[string]string, consumed *paramSet) {
	var xs map[string]any
	if stream != nil {
		xs = map[string]any{}
	}
	for _, k := range []string{"host", "path", "mode"} {
		if v := p[k]; v != "" {
			consumed.mark(k)
			if xs != nil {
				xs[k] = v
			}
		}
	}
	if v := p["extra"]; v != "" {
		var extra map[string]any
		// A nil map after a successful unmarshal means the JSON value was
		// `null` — still not an object, still behavior-changing material:
		// leave it unconsumed so materialParams fails the render loud (M-2).
		if err := json.Unmarshal([]byte(v), &extra); err == nil && extra != nil {
			consumed.mark("extra")
			// Parsed into a map so the deterministic sorted-key marshal
			// applies; a JSON object passthrough is what xhttpSettings.extra
			// expects (json.RawMessage field in the core's SplitHTTPConfig).
			if xs != nil {
				xs["extra"] = extra
			}
		}
		// An extra value that is not a JSON object stays unconsumed → it
		// fails the render loud via materialParams (M-2), it is never
		// silently dropped.
	}
	if len(xs) > 0 {
		stream["xhttpSettings"] = xs
	}
}

// buildDialSettings renders the protocol-specific dial block.
func buildDialSettings(n *model.Node, consumed *paramSet, emit bool) (map[string]any, error) {
	switch n.Scheme {
	case "vless":
		return buildVLESSDial(n, consumed, emit), nil
	case "trojan":
		return buildTrojanDial(n, emit), nil
	case "vmess":
		return buildVMESSDial(n, consumed, emit)
	case "ss":
		return buildSSDial(n, consumed, emit)
	case "hysteria2":
		return buildHysteria2Dial(n, emit)
	default:
		return nil, refuse(RefusalScheme, "render: unsupported scheme %q", n.Scheme)
	}
}

// buildHysteria2Dial renders the verified outbound settings shape:
// {"version": 2, "address": H, "port": P} (infra/conf/hysteria.go:
// HysteriaClientConfig — version MUST be 2, address+port are flat). The
// empty-host guard is defensive: a record with a lost host would hit the
// core's own nil-pointer PANIC (HysteriaClientConfig.Build → Address.Build,
// probed 2026-10-28: SIGSEGV) — the renderer refuses loud instead.
func buildHysteria2Dial(n *model.Node, emit bool) (map[string]any, error) {
	if n.Host == "" {
		return nil, refuse(RefusalEndpoint,
			"render: hysteria2 outbound has an empty host — refusing: the core's own builder panics on a nil address (L9)")
	}
	if !emit {
		return nil, nil
	}
	return map[string]any{"version": 2, keyAddress: n.Host, keyPort: n.Port}, nil
}

// buildSSDial renders the shadowsocks outbound (verified against Xray-core
// v26.3.27 infra/conf/shadowsocks.go: servers[0] carries method/password;
// there are NO plugin/pluginOpts fields — a SIP003 plugin param on the link
// cannot be expressed by this core and fails loud instead of rendering a
// silently different transport). Method and password are auth material: an
// empty one fails the render (M-f precedent).
func buildSSDial(n *model.Node, consumed *paramSet, emit bool) (map[string]any, error) {
	if v := n.Params["plugin"]; v != "" {
		return nil, refuse(RefusalTransportOption,
			"render: shadowsocks outbound %s: link param %q=%q is not renderable — the xray 26.3.27 "+
				"shadowsocks outbound has no SIP003 plugin support (no plugin/pluginOpts config fields), "+
				"and dropping the plugin would silently change the transport; refusing (L9)", n.Host, "plugin", v)
	}
	method := n.Params["method"]
	consumed.mark("method")
	password := n.Params["password"]
	consumed.mark("password")
	if method == "" || password == "" {
		return nil, refuse(RefusalAuthMaterial,
			"render: shadowsocks outbound %s: method/password missing from the link record — "+
				"auth material, refusing to render an empty credential (L9)", n.Host)
	}
	if !ssCipherSupported(method) {
		return nil, refuse(RefusalCipher,
			"render: shadowsocks outbound %s: cipher method %s is not one the core accepts (the core fails "+
				"with \"unknown cipher method\" and the whole probe batch dies with it) — refusing the link (L9)",
			n.Host, quoteValue(method))
	}
	if !ss2022KeyAccepted(method, password) {
		return nil, refuse(RefusalSS2022Key,
			"render: shadowsocks outbound %s: 2022-blake3 password %s for method %s is not one the core accepts — "+
				"each ':'-separated key must be standard padded base64 of the cipher's key size "+
				"(16 bytes for aes-128-gcm, 32 for aes-256-gcm; chacha20-poly1305 takes one 32-byte key only); "+
				"the core fails the whole config with \"invalid key\" (chacha multi-key: "+
				"\"multi-key is not supported for chacha20-poly1305\") and the probe batch dies with it — refusing the link (L9)",
			n.Host, quoteValue(password), quoteValue(method))
	}
	if !emit {
		return nil, nil
	}
	return map[string]any{"servers": []any{map[string]any{
		keyAddress: n.Host,
		keyPort:    n.Port,
		"method":   method,
		"password": password,
	}}}, nil
}

func buildVLESSDial(n *model.Node, consumed *paramSet, emit bool) map[string]any {
	flow := n.Params["flow"]
	if flow != "" {
		consumed.mark("flow")
	}
	if !emit {
		return nil
	}
	user := map[string]any{"id": n.UUID, "encryption": "none"}
	if flow != "" {
		user["flow"] = flow
	}
	return map[string]any{"vnext": []any{map[string]any{
		keyAddress: n.Host,
		keyPort:    n.Port,
		"users":    []any{user},
	}}}
}

func buildTrojanDial(n *model.Node, emit bool) map[string]any {
	if !emit {
		return nil
	}
	return map[string]any{"servers": []any{map[string]any{
		keyAddress: n.Host,
		keyPort:    n.Port,
		"password": n.UUID,
	}}}
}

func buildVMESSDial(n *model.Node, consumed *paramSet, emit bool) (map[string]any, error) {
	aid := 0
	if v := n.Params["aid"]; v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil {
			// aid is auth-adjacent material: a value we cannot parse must fail
			// the render loud (L9) — silently rendering alterId 0 would break
			// the handshake in the field. Consumed only on success, so an
			// unplaced aid can never vanish from the reporting path.
			return nil, refuse(RefusalAuthMaterial,
				"render: vmess outbound %s: link param %q=%q is not a number — refusing silent alterId 0 (L9)",
				n.Host, "aid", v)
		}
		consumed.mark("aid")
		aid = parsed
	}
	security := n.Params["scy"]
	if security == "" {
		security = "auto"
	} else {
		consumed.mark("scy")
	}
	if !emit {
		return nil, nil
	}
	return map[string]any{"vnext": []any{map[string]any{
		keyAddress: n.Host,
		keyPort:    n.Port,
		"users":    []any{map[string]any{"id": n.UUID, "alterId": aid, "security": security}},
	}}}, nil
}

// networkOf resolves the link's transport into a canonical renderable
// network name. Spellings outside the renderable set fail loud with the
// param named — removed transports (http/h2/h3/quic on 26.3.27) carry their
// upstream migration note, unknown values a plain unsupported error (L9: the
// network choice IS transport behavior; a silent fallback would change it).
func networkOf(n *model.Node, consumed *paramSet) (string, error) {
	raw := n.Params["type"]
	if raw == "" {
		raw = n.Params["net"]
	}
	consumed.mark("type")
	consumed.mark("net")
	if raw == "" {
		return networkTCP, nil
	}
	canonical, ok := networkAliases[strings.ToLower(raw)]
	if !ok {
		if reason, removed := removedNetworks[strings.ToLower(raw)]; removed {
			return "", refuse(RefusalTransportType,
				"render: outbound (host %s): link param type=%q is not renderable — %s, "+
					"refusing the silent drop (L9)", n.Host, raw, reason)
		}
		return "", refuse(RefusalTransportType,
			"render: outbound %s: link param type=%q names a transport the renderer does not support "+
				"(supported: tcp/raw, ws/websocket, httpupgrade, grpc, kcp/mkcp, xhttp/splithttp) — refusing (L9)",
			n.Host, raw)
	}
	return canonical, nil
}

func securityOf(n *model.Node, consumed *paramSet) string {
	if n.Security == "tls" || n.Security == "reality" {
		// Both spellings feed NewNode's security resolution (params.security,
		// params.tls, trojan-is-tls) — the same datum either way.
		consumed.mark("security")
		consumed.mark("tls")
		return n.Security
	}
	if n.Scheme == "trojan" {
		consumed.mark("security")
		consumed.mark("tls")
		return "tls" // trojan is TLS by definition
	}
	consumed.mark("security")
	consumed.mark("tls")
	return "none"
}

// toAnySlice coerces a stored interface value into an []any (empty when nil).
func toAnySlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{}
}

// ---- Own-target generation (self-held core pivot) ----

// RouteRule is the S6 pool-route rule type of the own-target generation —
// the re-homed [render].pool_routes entries (the design's name; the same
// shape and semantics as the pre-pivot PoolRoute).
type RouteRule = PoolRoute

// Own inbound tag grammar (D2): the base socks/http pair plus per-country
// socks ports tagged in-<cc> (cc = the ISO code, or the xx pseudo-location),
// and the reserved stats/API dokodemo-door inbound. Exported: the status
// core block (internal/cli) classifies the live config's inbounds against
// this exact grammar — one definition of the tag contract.
const (
	SocksInboundTag     = "in"
	HTTPInboundTag      = "in-http"
	PerCountryTagPrefix = "in-"
	APIInboundTag       = "api-in"
)

// IsPerCountryInboundTag reports the D2 per-country socks inbound shape:
// in-<cc> with a two-letter lowercase suffix — the exact tags
// addPerCountryInbounds generates.
func IsPerCountryInboundTag(tag string) bool {
	if !strings.HasPrefix(tag, PerCountryTagPrefix) || len(tag) != len(PerCountryTagPrefix)+2 {
		return false
	}
	for i := len(PerCountryTagPrefix); i < len(tag); i++ {
		if c := tag[i]; c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// Repeated object-key vocabulary of the own-target generation (goconst).
const (
	keyProtocol = "protocol"
	keyRuleType = "type"
	keySettings = "settings"
)

// normalizeCore applies the [core] defaults to a directly-constructed
// CoreConfig — the same constants applyCoreDefaults materializes (one
// default, one literal, no layer drift). Pipeline callers arrive
// pre-normalized from config.Load; direct callers get the same shape.
func normalizeCore(c config.CoreConfig) config.CoreConfig {
	if c.SocksPort == 0 {
		c.SocksPort = config.DefaultCoreSocksPort
	}
	if c.HTTPPort == 0 {
		c.HTTPPort = config.DefaultCoreHTTPPort
	}
	if c.APIPort == 0 {
		c.APIPort = config.DefaultCoreAPIPort
	}
	if c.Loglevel == "" {
		c.Loglevel = config.DefaultCoreLoglevel
	}
	return c
}

// ownSocksInbound renders one socks5 inbound on the loopback bind (D2/N1)
// with the canonical inbound shape (auth noauth, udp on, sniffing
// route-only — domain rules need sniffing, routeOnly keeps it out of the
// destination resolution).
func ownSocksInbound(tag string, port int) map[string]any {
	return map[string]any{
		keyTag:      tag,
		"listen":    config.CoreBindAddress,
		keyPort:     port,
		keyProtocol: "socks",
		keySettings: map[string]any{"auth": "noauth", "udp": true},
		"sniffing":  map[string]any{"enabled": true, "routeOnly": true},
	}
}

// ownHTTPInbound is the http twin of ownSocksInbound.
func ownHTTPInbound(tag string, port int) map[string]any {
	return map[string]any{
		keyTag:      tag,
		"listen":    config.CoreBindAddress,
		keyPort:     port,
		keyProtocol: "http",
		keySettings: map[string]any{},
		"sniffing":  map[string]any{"enabled": true, "routeOnly": true},
	}
}

// addPerCountryInbounds renders the D2 option layer: one socks inbound per
// alive-country balancer (the xx pseudo-location included — its balancer is
// pool_unknown) plus the routing rule that sends that inbound's traffic
// wholesale to its balancer. Ports walk up from the socks port and skip the
// reserved ports (the generated http inbound and the api dokodemo-door) so
// generated inbounds can never collide. Returns the extended
// rule and inbound lists (deterministic: countries sorted).
func addPerCountryInbounds(
	m map[string]any, sel *model.Selection, core config.CoreConfig, rules []any,
) ([]any, []any) {
	ccSet := map[string]bool{}
	for _, sn := range sel.Nodes {
		cc := canonicalCountry(sn.Country)
		if cc == "" {
			cc = model.UnknownCountryCode
		}
		if reservedCountryCode(cc) {
			continue
		}
		ccSet[cc] = true
	}
	ccs := make([]string, 0, len(ccSet))
	for cc := range ccSet {
		ccs = append(ccs, cc)
	}
	sort.Strings(ccs)

	inbounds := toAnySlice(m["inbounds"])
	port := core.SocksPort
	for _, cc := range ccs {
		port++
		// Skip every reserved port: the generated http inbound AND the api
		// dokodemo-door (a bind collision passes -test and only surfaces as
		// a core crash-loop — review M2).
		for port == core.HTTPPort || port == core.APIPort {
			port++
		}
		tag := PerCountryTagPrefix + cc
		inbounds = append(inbounds, ownSocksInbound(tag, port))
		balancer := model.CountryBalancerTag(cc)
		if cc == model.UnknownCountryCode {
			balancer = model.UnknownBalancerTag
		}
		rules = append(rules, map[string]any{
			keyRuleType:   "field",
			"inboundTag":  []any{tag},
			"balancerTag": balancer,
		})
	}
	return rules, inbounds
}

// addRotateInbound appends the loopback HTTP inbound of the rotation surface
// (design §4.3: Xray's HTTP inbound sets the rule-matching user email from
// Basic auth). accounts is a JSON ARRAY of {user, pass} objects — the
// v26.11.9 HTTPServerConfig.Accounts type is []*HTTPAccount and an object
// there fails decoding; the caller supplies the derived passwords verbatim.
func addRotateInbound(m map[string]any, rotation *RotationRender) {
	accounts := make([]any, 0, max(rotation.Slots, 0))
	for i := range rotation.Slots {
		user := rotateUser(i)
		accounts = append(accounts, map[string]any{
			"user": user,
			"pass": rotation.Accounts[user],
		})
	}
	inbounds := toAnySlice(m["inbounds"])
	inbounds = append(inbounds, map[string]any{
		keyTag:      RotateInboundTag,
		"listen":    config.CoreBindAddress,
		keyPort:     rotation.InternalPort,
		keyProtocol: "http",
		keySettings: map[string]any{"accounts": accounts},
	})
	// in-rot-udp is the SOCKS5 UDP relay seam: loopback SOCKS5 with the same slot
	// accounts, UDP-enabled, and never a client surface.
	inbounds = append(inbounds, map[string]any{
		keyTag:      RotateUDPInboundTag,
		"listen":    config.CoreBindAddress,
		keyPort:     rotation.InternalUDPPort,
		keyProtocol: "socks",
		keySettings: map[string]any{
			"auth":     "password",
			"udp":      true,
			"accounts": accounts,
		},
	})
	m["inbounds"] = inbounds
}

// addRotateBalancers appends one balancer per slot (design §4.3): leastLoad
// with a selector matching no rendered outbound and fallbackTag block. The
// proxy applies the override, which PickOutbound reads before the strategy;
// an unset override must therefore fail closed instead of leaking to a
// shared pool.
func addRotateBalancers(m map[string]any, rotation *RotationRender, tolerance float64) {
	routing, _ := m["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		m["routing"] = routing
	}
	existing := toAnySlice(routing["balancers"])
	for i := range rotation.Slots {
		existing = append(existing, map[string]any{
			keyTag:         rotateBalancerTag(i),
			keySelector:    []any{rotateNoMatchSelector},
			keyFallbackTag: blockOutboundTag,
			keyStrategy:    leastLoad(tolerance),
		})
	}
	routing["balancers"] = existing
}

// addRotateRules inserts one user-scoped rule per slot directly after the api
// rule and therefore before the pool routes (design §4.3): the request's
// Basic-auth user selects its slot balancer, and the slot balancer's override
// selects the exit. ruleTag is the stable per-slot identity, mirroring the
// pool-route ruleTag contract.
func addRotateRules(m map[string]any, rotation *RotationRender) {
	routing, _ := m["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		m["routing"] = routing
	}
	rules := toAnySlice(routing["rules"])
	// The api rule is the anchor; ensureAPIStats prepends it before this call
	// from RenderOwnConfig. If it is absent, the rotation rules prepend
	// instead — any position before the pool routes preserves the
	// user-scoped precedence, so the fallback stays fail-closed.
	insertAt := 0
	for i, r := range rules {
		if rm, ok := r.(map[string]any); ok && rm["outboundTag"] == "api" {
			insertAt = i + 1
			break
		}
	}
	rotateRules := make([]any, 0, max(rotation.Slots, 0))
	// One rule per slot covers both rotation inbounds, so the same user-scoped
	// rule selects the slot balancer for TCP and UDP alike.
	inboundTag := []any{RotateInboundTag, RotateUDPInboundTag}
	for i := range rotation.Slots {
		rotateRules = append(rotateRules, map[string]any{
			keyRuleType:   "field",
			"inboundTag":  inboundTag,
			"user":        []any{rotateUser(i)},
			"balancerTag": rotateBalancerTag(i),
			"ruleTag":     RotateRulePrefix + strconv.Itoa(i),
		})
	}
	updated := make([]any, 0, len(rules)+len(rotateRules))
	updated = append(updated, rules[:insertAt]...)
	updated = append(updated, rotateRules...)
	updated = append(updated, rules[insertAt:]...)
	routing["rules"] = updated
}

// rotateUser renders the slot's inbound user identity.
func rotateUser(i int) string { return "rot-" + strconv.Itoa(i) }

// rotateBalancerTag renders the slot's balancer tag.
func rotateBalancerTag(i int) string { return RotateBalancerPrefix + strconv.Itoa(i) }

// applyRotation renders the whole rotation surface when enabled: the slot
// inbound, the slot balancers and the slot user rules (design §4.3).
// Called after the pool routes so the slot rules anchor directly
// below the api rule and outrank them. A nil or disabled Rotation renders
// nothing and keeps the config byte-identical to the baseline (design §4.1).
func applyRotation(m map[string]any, rotation *RotationRender, tolerance float64) {
	if !rotation.enabled() {
		return
	}
	addRotateInbound(m, rotation)
	addRotateBalancers(m, rotation, tolerance)
	addRotateRules(m, rotation)
}

// emitObservatory renders the Plan A observatory block when the pool has live
// nodes OR rotation is enabled. The rotation case is load-bearing: every slot
// balancer uses leastLoad, whose strategy requires the observatory feature at
// core build; the block fallback itself does not), so an
// enabled rotation emits the block even when the selection is empty — a
// normal post-wave state, not a boot-only edge. Without either it stays
// absent (the 26.3.27 empty-coverage busy-loop landmine, L1).
func emitObservatory(m map[string]any, cfg Config, poolCount int) {
	if poolCount == 0 && !cfg.Rotation.enabled() {
		return
	}
	m["observatory"] = map[string]any{
		"subjectSelector":   []any{poolOutboundPrefix},
		"probeInterval":     observatoryInterval(cfg.ObservatoryInterval, poolCount),
		"enableConcurrency": true,
	}
}

// normalizeSelection applies the nil-tolerance promise (review I-1): a nil
// selection IS the bootstrap posture, normalized once at the entry so every
// downstream consumer (the pool loop, addBalancers, addPerCountryInbounds)
// sees a real selection and the function never panics on its exported seam.
func normalizeSelection(sel *model.Selection) *model.Selection {
	if sel == nil {
		return &model.Selection{}
	}
	return sel
}

// RenderOwnConfig generates assay's OWN live config (the self-held core
// pivot: 2026-11-10 design D2/D7/S6/S7) — the artifact the core manager
// spawns (`<data>/rendered/live.json`). Structure: the S7 log block
// (loglevel from [core].loglevel, access: none), own proxy inbounds (socks
// + http on the loopback bind; per-country socks ports when the D2 option is
// on and a pool exists), outbounds (direct/block + pool), the shared
// balancer tree (as today), the Plan A observatory (with a pool, or whenever
// rotation is enabled — the slot leastLoad strategy needs it at core build;
// the 26.3.27 empty-coverage busy-loop landmine, L1, is respected
// structurally),
// the stats/policy blocks (build facts: the counters need both), the api
// service on [core].api_port, and routing: the S6 owner domain rules between
// the api rule and the catch-all; catch-all → pool_all leastLoad when a
// selection exists, → block in the bootstrap/empty posture per D7 (an empty
// pool NEVER routes to direct, A4).
//
// An EMPTY (or nil — normalized to empty at the entry) SELECTION is the
// bootstrap posture — the render-level layer of the two-layer D7 empty-pool
// contract. Whether the artifact gets written (bootstrap on first run,
// keep-last-good otherwise) is the PIPELINE layer.
//
// The nodes/geo maps are the same unchanged inputs the template merge
// consumes (SelectedNode carries no link params — the outbounds and the
// evidence join runs through them); knobs carries the surviving [render]
// knobs (tcp_max_seg, tls_fingerprint, balancer_tolerance,
// observatory_interval). A selected node with NO node record is skipped
// with a loud warning line (the selection-store sync fix: a healable
// desync must not fail the whole render) and the effective selection the
// downstream layers see carries only rendered members; a pool route whose
// target balancer/outbound was not rendered (no live nodes there) degrades
// to the block outbound — the same graceful fail-closed semantics of the
// pool-route layer — and is REPORTED through the returned warnings slice
// (the T4 report-channel widening of the T3 review's M1: fail-closed
// stays, the loudness is back); a target outside the pool_/pool-
// namespace still fails loud (D6).
//
//nolint:revive // the plan's binding name (RenderOwnConfig sel,core,poolRoutes) — the stutter is the contract.
func RenderOwnConfig(
	sel *model.Selection, core config.CoreConfig, poolRoutes []RouteRule,
	nodes map[string]*model.Node, geoByKey map[string]*model.GeoRecord, knobs Config,
) ([]byte, []string, error) {
	core = normalizeCore(core)
	cfg := normalizeKnobs(knobs)
	if err := cfg.Rotation.validate(); err != nil {
		return nil, nil, err
	}
	sel = normalizeSelection(sel)
	outbounds := []any{
		map[string]any{keyTag: "direct", "protocol": "freedom"},
		map[string]any{keyTag: blockOutboundTag, "protocol": "blackhole"},
	}
	renderedOutbounds := map[string]bool{}
	// droppedWarnings accumulates the non-material param drop report (T7
	// disposition C1 — SURFACE chosen): the renderer's contract comment
	// (buildTLSSettings) and config.example's [filter] block both promise
	// a loud drop-report entry, and the warnings channel is the same loud
	// grammar the pool-route degradations use. Material params keep
	// failing the render loud (L9) — this carries only the remainder.
	droppedWarnings := make([]string, 0)
	// Consumer-side defensive layer of the selection-store sync fix
	// (production 2026-11-18): selection.json can reference keys the store
	// no longer has — a wave rewrites the filtered set and, when it aborts
	// before the select stage re-ranks (probe/prune failure, shutdown
	// checkpoint), the stale selection meets the fresh store at this join.
	// A missing NODE record is a healable desync — the pool has hundreds of
	// other members — so the node is SKIPPED with a loud warning line naming
	// tag + key + the remedy, instead of failing the whole render. This is
	// NOT a weakening of D6: unknown balancer/rule targets are a different
	// class (a misconfigured route can never render) and still fail loud.
	// renderable carries ONLY the nodes that rendered: every downstream
	// layer (the city/clean/service balancer selector lists name explicit
	// outbound tags) must see the same filtered set, or a skipped outbound
	// leaves a dangling selector behind and breaks the -test gate.
	renderable := make([]model.SelectedNode, 0, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		n, ok := nodes[sn.Key]
		if !ok {
			droppedWarnings = append(droppedWarnings, fmt.Sprintf(
				"render: selected node %s (tag %s) dropped from candidate: store record missing — run assay select",
				sn.Key, sn.Tag))
			continue
		}
		renderable = append(renderable, sn)
		ob, dropped, err := buildOutbound(n, sn.Tag, cfg)
		if err != nil {
			return nil, nil, err
		}
		if len(dropped) > 0 {
			droppedWarnings = append(droppedWarnings, fmt.Sprintf(
				"render: outbound %s (%s): non-material link params not renderable and dropped: %s "+
					"(capability limitation; material params fail the render loud)",
				sn.Tag, n.Host, strings.Join(dropped, ", ")))
		}
		if renderedOutbounds[sn.Tag] {
			return nil, nil, fmt.Errorf("render: outbound tag %q rendered twice (selection collision)", sn.Tag)
		}
		outbounds = append(outbounds, ob)
		renderedOutbounds[sn.Tag] = true
	}
	// effSel is the EFFECTIVE selection: the selection metadata is preserved
	// and Nodes becomes the rendered subset. Everything downstream (balancer
	// tree, per-country inbounds, observatory sizing, the D7 empty-pool
	// posture) consumes the effective set — poolCount is computed from it,
	// not from the raw manifest.
	effSel := *sel
	effSel.Nodes = renderable
	sel = &effSel
	poolCount := len(sel.Nodes)

	m := map[string]any{
		"log": map[string]any{
			"loglevel": core.Loglevel,
			"access":   "none", // S7: the 272k-lines/8h journald-flood lesson
		},
		"inbounds": []any{
			ownSocksInbound(SocksInboundTag, core.SocksPort),
			ownHTTPInbound(HTTPInboundTag, core.HTTPPort),
		},
		"outbounds": outbounds,
		"routing":   map[string]any{"rules": []any{}},
	}

	var renderedBalancers []string
	if poolCount > 0 {
		// The balancer tree renders from the effective selection (balancers
		// as today), with the never-empty layer: route-targeted tags drive
		// the city/service widening, and the widening disclosures ride the
		// same warnings channel as the route degradations.
		targeted := make(map[string]bool, len(poolRoutes))
		for _, r := range poolRoutes {
			if strings.HasPrefix(r.Balancer, poolBalancerPrefix) {
				targeted[r.Balancer] = true
			}
		}
		plan := balancerPlan{targeted: targeted, warnings: &droppedWarnings}
		renderedBalancers = addBalancers(m, sel, nodes, geoByKey, cfg.BalancerTolerance, plan)
	}
	emitObservatory(m, cfg, poolCount)

	// The stats/API service block: dokodemo-door inbound on api_port, the api
	// routing rule FIRST (it only matches its own inbound), and the
	// stats/policy blocks the per-tag counters require (build facts).
	ensureAPIStats(m, core.APIPort)
	ensureStatsAndPolicy(m)

	// S6: owner domain rules matched against the GENERATED inbound tags,
	// inserted after the api rule. Unrendered targets degrade to block (the
	// graceful fail-closed semantics of the pool-route layer) and surface
	// through the returned warnings (the T4 report-channel widening — the
	// same strings the pool-route layer reports).
	blocked, err := addPoolRules(m, poolRoutes, renderedBalancers, renderedOutbounds,
		[]string{SocksInboundTag, HTTPInboundTag})
	if err != nil {
		return nil, nil, err
	}
	// The rotation surface is additive (design §4.3): the slot inbound,
	// balancers and user rules render only when enabled, and the slot rules
	// are inserted after the api rule — above the pool routes added above.
	applyRotation(m, cfg.Rotation, cfg.BalancerTolerance)

	routing, _ := m["routing"].(map[string]any)
	rules := toAnySlice(routing["rules"])
	if core.PerCountryInbounds && poolCount > 0 {
		var inbounds []any
		rules, inbounds = addPerCountryInbounds(m, sel, core, rules)
		m["inbounds"] = inbounds
	}

	// The catch-all closes the rule list: pool_all leastLoad with a pool,
	// the block blackhole in the bootstrap/empty posture (D7/A4).
	catchAll := map[string]any{keyRuleType: "field", "network": "tcp,udp"}
	if poolCount > 0 {
		catchAll["balancerTag"] = model.PoolAllBalancerTag
	} else {
		catchAll["outboundTag"] = blockOutboundTag
	}
	rules = append(rules, catchAll)
	routing["rules"] = rules

	// Final uniqueness guard: xray rejects a config with duplicate balancer
	// tags (both at boot and on the streaming ReplaceRouting path). The render
	// normalizes country/city keys upstream, but keep this as a fail-safe net so
	// a future grouping path cannot emit a colliding tag.
	dupWarns := dedupeRoutingBalancers(routing)

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	warnings := make([]string, 0, len(droppedWarnings)+len(blocked)+len(dupWarns))
	warnings = append(warnings, droppedWarnings...)
	warnings = append(warnings, blocked...)
	warnings = append(warnings, dupWarns...)
	return b, warnings, nil
}
