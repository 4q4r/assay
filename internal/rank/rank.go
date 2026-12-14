// Package rank implements the select stage (W2, D5/D7; W19 unbounded flip):
// rank alive nodes by checks then speed (rtt as tiebreaker). Every [select]
// cap defaults to UNBOUNDED (owner order «259 живых, значит 259 раскидываются
// по балансирам стран и городов»): absent/0 = ALL alive nodes go active —
// per-country K unlimited, no soft cap, no ceiling, unknown-geo group
// included — so the render carries every alive node into the country/city
// balancers. An explicit positive knob keeps its D7 cap semantics. Tags are
// flat pool-<cc>-NN (cc=xx for unknown geo).
package rank

import (
	"sort"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/store"
)

// Select builds the active selection. probeByKey (optional) supplies the
// check counts from the latest probe wave; nil means every alive node counts
// as fully checked. maxAliveAge is the geo.ttl wiring: alive data whose
// last_probe is older (or absent) is stale liveness evidence and the node is
// not selectable until re-probed; 0 disables expiry (review finding 7).
//
// W19 cap doctrine (owner no-floor/no-ceiling ruling class — knobs stay, the
// DEFAULT is unbounded): a zero-value SelectConfig selects every alive
// candidate, so the wave emits ALL alive nodes across the country/city
// balancers and the city-expansion threshold is moot (nothing left to
// expand). The unbounded path is O(N log N): one sort + one pass — no
// greedy rescanning.
func Select(
	nodes []*model.Node,
	geo []*model.GeoRecord,
	probeByKey map[string]store.ProbeResult,
	cfg config.SelectConfig,
	maxAliveAge time.Duration,
	knownAlive ...map[string]store.KnownAliveRecord,
) *model.Selection {
	ka := map[string]store.KnownAliveRecord{}
	if len(knownAlive) > 0 && knownAlive[0] != nil {
		ka = knownAlive[0]
	}
	cands, hijackExcluded := collectCandidates(nodes, geo, probeByKey, cfg, maxAliveAge, ka)
	sortByPrimaryMetrics(cands)
	capApplied := effectiveCap(cands, cfg)
	selected := greedySelect(cands, cfg, capApplied)
	return assignTags(selected, capApplied, cands, hijackExcluded)
}

// candidate couples a node with its geo+probe facts.
type candidate struct {
	node   *model.Node
	rec    *model.GeoRecord
	checks int
	total  int
}

// collectCandidates gathers alive, geo-tagged nodes whose evidence is fresh
// under maxAliveAge (0 = no expiry). RC6: a key with its own latest probe
// result is judged by that result alone (verdict + CheckedAt freshness); the
// identity geo record is the fallback for keys without one. W16: nodes with NO geo evidence
// (empty country) are ADMITTED — the unknown-geo pseudo-location is a cap
// group like a country (owner item 14a: "unknown" never drops a usable
// node); their tags carry the xx pseudo-code and the pool_unknown balancer
// groups them at render time.
//
// The second return value counts TLS-intercept exclusions: candidates whose
// OWN geo record carries MediaUnlocks.Hijack=true (owner-ordered safety
// cut). The count is reported loud at the select stage — the exclusion must
// be visible, not silent.
func collectCandidates(
	nodes []*model.Node,
	geo []*model.GeoRecord,
	probeByKey map[string]store.ProbeResult,
	cfg config.SelectConfig,
	maxAliveAge time.Duration,
	knownAlive ...map[string]store.KnownAliveRecord,
) ([]candidate, int) {
	ka := map[string]store.KnownAliveRecord{}
	if len(knownAlive) > 0 && knownAlive[0] != nil {
		ka = knownAlive[0]
	}
	geoByKey := map[string]*model.GeoRecord{}
	for _, g := range geo {
		geoByKey[model.GeoIdentity(g)] = g
	}
	// Pre-size the admitted-candidate sink: append's growth copies were pure
	// garbage in the common shape where the filtered set is admitted almost
	// whole (allocation audit F8b). The zero reservation is exact for the
	// wave-collapse shape only: with own verdicts present, ALL of them dead,
	// and no known-alive record at all, probeAllows rejects every key, so
	// len(nodes)×32B would be pure waste (F8b fix round, finding 3). It is a
	// shape heuristic, not a fill guarantee: an empty probe map falls back to
	// identity records and one alive verdict can admit, while a full-size
	// reservation can still over-reserve when rescue-capable known-alive
	// records rescue nothing (their keys absent from the node set, or
	// LastSeen outside the freshness window). That waste is bounded at one
	// 32-byte candidate per node and errs in the safe direction — memory
	// only; reserving zero on a filling wave would instead cost reallocation
	// copies.
	preSize := len(nodes)
	if len(probeByKey) > 0 && len(ka) == 0 {
		preSize = 0
		for _, pr := range probeByKey {
			if pr.Alive {
				preSize = len(nodes)
				break
			}
		}
	}
	cands := make([]candidate, 0, preSize)
	hijackExcluded := 0
	now := time.Now()
	for _, n := range nodes {
		c, ok, hijacked := admitCandidate(n, geoByKey, probeByKey, cfg, maxAliveAge, ka, now)
		switch {
		case ok:
			cands = append(cands, c)
		case hijacked:
			hijackExcluded++
		}
	}
	return cands, hijackExcluded
}

// admitCandidate evaluates one node for inclusion. Returns (candidate,
// admitted, hijackExcluded): admitted=false with hijackExcluded=true marks a
// TLS-intercept exclusion (counted loud at the select stage); admitted=false
// with hijackExcluded=false is any other drop (no geo record, stale, dead,
// dirty, probe-dead) — those keep their existing silent semantics.
//
// Allocation audit M1/F4: the evaluation runs READ-ONLY against the shared
// record and the GeoRecord clone happens ONLY on the admission path. The
// clone is deliberate (documented below) — but its protection is only needed
// by candidates carrying their own writable copy; the rejected majority
// (most of the filtered set) never pays it.
func admitCandidate(
	n *model.Node,
	geoByKey map[string]*model.GeoRecord,
	probeByKey map[string]store.ProbeResult,
	cfg config.SelectConfig,
	maxAliveAge time.Duration,
	ka map[string]store.KnownAliveRecord,
	now time.Time,
) (candidate, bool, bool) {
	orig, ok := geoByKey[model.GeoIdentityOf(n.Scheme, n.Host, n.Port)]
	if !ok {
		return candidate{}, false, false
	}
	// RC6 (owner ruling 2026-12-11): a key with its own latest probe result is
	// judged ONLY by that result — its Alive verdict and its own CheckedAt
	// freshness. The identity record (scheme|host|port, last-key-wins) is a
	// fallback for keys with NO own result only, so an empty probe map still
	// cannot admit a dead identity. The F7 known-alive rescue is unchanged on
	// both paths. Ranking/display metrics (RTT, speed, geo country/city/flags)
	// stay identity-level: the ruling is scoped to admission and freshness.
	var aliveOK, freshOK bool
	var aliveEV, freshEV geoEvidence
	if pr, hasOwn := probeByKey[n.Key]; hasOwn {
		aliveOK, aliveEV = probeAliveEvidence(pr, n.Key, ka)
		if aliveOK {
			freshOK, freshEV = probeFreshEvidence(pr, n.Key, ka, maxAliveAge, now)
		}
	} else {
		aliveOK, aliveEV = aliveEvidence(orig, n, ka)
		if aliveOK {
			freshOK, freshEV = freshEvidence(orig, n, ka, maxAliveAge, now)
		}
	}
	if !aliveOK || !freshOK {
		return candidate{}, false, false
	}
	if cfg.OnlyClean != nil && *cfg.OnlyClean && !cleanIP(orig) {
		return candidate{}, false, false
	}
	if !probeAllows(n, probeByKey, ka) {
		return candidate{}, false, false
	}
	// TLS-intercept gate (owner-ordered safety cut, 2026-11-07): a candidate
	// whose OWN exit evidence carries MediaUnlocks.Hijack=true is excluded
	// from selection entirely — its tunnel intercepts TLS (blanket-MITM
	// across independent endpoints, or exit-DNS TLS intercept), so routing
	// user traffic through it is never acceptable. The gate joins
	// probeAllows as the second per-candidate evidence gate (W19
	// discipline: candidates gated by their OWN evidence, never a
	// sibling's). Fail-closed in the positive-evidence direction only: no
	// hijack flag = absence of evidence is not hijack. The geo record
	// itself stays in the cold base (classification history); render-side
	// service pools keep their own structural hijack exclusion (blocked ≠
	// yes, PR #17) — this gate removes the node before any pool sees it.
	if orig.MediaUnlocks.Hijack {
		return candidate{}, false, true
	}
	// Clone GeoRecord ONLY when the collected evidence actually changes it:
	// a candidate whose admission stamps nothing gets its own writable copy
	// solely so evidence mutations never reach the shared record — when there
	// is nothing to stamp, the candidate shares the store record read-only
	// (allocation audit F8b: this clone dominated the select stage's bytes).
	// The clone stays mandatory on every stamped path (known-alive rescue
	// liveness, rescued probe time) and on candidates carrying their own
	// writable copy. Before the audit-M1 reorder this clone stood BEFORE the
	// cheap gates, charging the rejected majority for protection only
	// admitted candidates need. candidate.rec is read-only after admission
	// (assignTags/sorts only read it), so sharing is behavior-preserving.
	g := orig
	if geoEvidenceMutates(orig, aliveEV, freshEV) {
		gCopy := *orig
		g = &gCopy
		applyGeoEvidence(g, aliveEV, freshEV)
	}
	c := candidate{node: n, rec: g}
	applyProbeOutcome(&c, n, probeByKey, ka)
	return c, true, false
}

// geoEvidence carries the mutations the pre-check evaluation WOULD stamp onto
// a candidate's own record: the per-key verdict's liveness flip, the
// known-alive rescue's liveness flip, and probe stamps. Evidence is computed
// read-only against the shared record during admission and applied only to
// the admitted candidate's clone.
type geoEvidence struct {
	forceAlive     bool   // the ka rescue flips Alive on the candidate record
	aliveLastProbe string // first-probe fill from the ka record (only when the record had none)
	freshLastProbe string // freshness-rescue probe stamp (overwrites unconditionally, pre-fix order)
}

// aliveEvidence is the read-only form of the pre-fix ensureAlive: verdict
// plus the evidence the ka rescue would stamp. The shared record is never
// written.
func aliveEvidence(g *model.GeoRecord, n *model.Node, ka map[string]store.KnownAliveRecord) (bool, geoEvidence) {
	if g.Alive {
		return true, geoEvidence{}
	}
	rec, ok2 := ka[n.Key]
	if !ok2 {
		return false, geoEvidence{}
	}
	ev := geoEvidence{forceAlive: true}
	if g.LastProbe == "" {
		ev.aliveLastProbe = rec.LastSeen.UTC().Format(time.RFC3339)
	}
	return true, ev
}

// freshEvidence is the read-only form of the pre-fix ensureFresh.
func freshEvidence(
	g *model.GeoRecord, n *model.Node, ka map[string]store.KnownAliveRecord,
	maxAliveAge time.Duration, now time.Time,
) (bool, geoEvidence) {
	if maxAliveAge <= 0 || AliveDataFresh(g.LastProbe, maxAliveAge, now) {
		return true, geoEvidence{}
	}
	rec, ok2 := ka[n.Key]
	if !ok2 {
		return false, geoEvidence{}
	}
	return kaFreshEvidence(rec, maxAliveAge, now)
}

// kaFreshEvidence is the shared known-alive freshness rescue used by both
// evidence paths: a present, non-zero LastSeen within maxAliveAge admits and
// stamps the rescued probe time. Zero LastSeen and records older than the
// window carry no freshness evidence.
func kaFreshEvidence(
	rec store.KnownAliveRecord, maxAliveAge time.Duration, now time.Time,
) (bool, geoEvidence) {
	if rec.LastSeen.IsZero() || now.Sub(rec.LastSeen) > maxAliveAge {
		return false, geoEvidence{}
	}
	return true, geoEvidence{freshLastProbe: rec.LastSeen.UTC().Format(time.RFC3339)}
}

// probeAliveEvidence is the RC6 per-key form of aliveEvidence: a key that has
// its own latest probe result is judged by that verdict alone — the identity
// record's Alive flag is never consulted, because the identity is
// last-key-wins and a sibling's verdict must not decide this key. The
// known-alive rescue is the unchanged F7 escape (existence-based anti-flake).
func probeAliveEvidence(
	pr store.ProbeResult, key string, ka map[string]store.KnownAliveRecord,
) (bool, geoEvidence) {
	if pr.Alive {
		return true, geoEvidence{forceAlive: true}
	}
	if _, ok := ka[key]; ok {
		return true, geoEvidence{forceAlive: true}
	}
	return false, geoEvidence{}
}

// probeFreshEvidence is the RC6 per-key form of freshEvidence: the key's own
// latest CheckedAt is its freshness stamp — the identity record's LastProbe
// is never consulted. maxAliveAge <= 0 means no expiry, exactly as on the
// identity path. The known-alive freshness rescue (bounded by maxAliveAge)
// is unchanged.
func probeFreshEvidence(
	pr store.ProbeResult, key string, ka map[string]store.KnownAliveRecord,
	maxAliveAge time.Duration, now time.Time,
) (bool, geoEvidence) {
	if maxAliveAge <= 0 {
		return true, geoEvidence{}
	}
	if !pr.CheckedAt.IsZero() && now.Sub(pr.CheckedAt) <= maxAliveAge {
		return true, geoEvidence{freshLastProbe: pr.CheckedAt.UTC().Format(time.RFC3339)}
	}
	rec, ok := ka[key]
	if !ok {
		return false, geoEvidence{}
	}
	return kaFreshEvidence(rec, maxAliveAge, now)
}

// applyGeoEvidence stamps the collected evidence onto the candidate's own
// record in the pre-fix mutation order: Alive flip, conditional first-probe
// fill, unconditional freshness overwrite.
func applyGeoEvidence(g *model.GeoRecord, evs ...geoEvidence) {
	for _, ev := range evs {
		if ev.forceAlive {
			g.Alive = true
		}
		if ev.aliveLastProbe != "" && g.LastProbe == "" {
			g.LastProbe = ev.aliveLastProbe
		}
		if ev.freshLastProbe != "" {
			g.LastProbe = ev.freshLastProbe
		}
	}
}

// geoEvidenceMutates reports whether applying the collected evidence would
// change the record at all. It mirrors applyGeoEvidence's exact field order;
// only a proven no-op lets the candidate share the store record instead of
// cloning it (allocation audit F8b).
func geoEvidenceMutates(g *model.GeoRecord, evs ...geoEvidence) bool {
	alive := g.Alive
	lastProbe := g.LastProbe
	for _, ev := range evs {
		if ev.forceAlive {
			alive = true
		}
		if ev.aliveLastProbe != "" && lastProbe == "" {
			lastProbe = ev.aliveLastProbe
		}
		if ev.freshLastProbe != "" {
			lastProbe = ev.freshLastProbe
		}
	}
	return alive != g.Alive || lastProbe != g.LastProbe
}

// probeAllows gates candidates by their OWN latest probe result. The
// knownAlive escape is DELIBERATE (owner ruling 2026-11-04, F7): a node
// whose own latest probe is dead still admits when a ≤2h known-alive record
// exists — anti-flake protection for temp-xray boots, where a single probe
// wave racing a boot must not evict a node the in-client observatory
// (burstObservatory) will drop independently if it is truly dead. The
// in-client observatory is the second dead-node layer.
func probeAllows(n *model.Node, probeByKey map[string]store.ProbeResult, ka map[string]store.KnownAliveRecord) bool {
	if len(probeByKey) == 0 {
		return true
	}
	pr, ok := probeByKey[n.Key]
	if !ok {
		_, ok2 := ka[n.Key]
		return ok2
	}
	if pr.Alive {
		return true
	}
	_, ok2 := ka[n.Key]
	return ok2
}

func cleanIP(g *model.GeoRecord) bool {
	return g.FlagsVerified && !g.HostingFlag && !g.ProxyFlag
}

func applyProbeOutcome(
	c *candidate, n *model.Node, probeByKey map[string]store.ProbeResult,
	_ map[string]store.KnownAliveRecord,
) {
	pr, ok := probeByKey[n.Key]
	if !ok {
		c.checks, c.total = 1, 1
		return
	}
	if !pr.Alive {
		c.checks, c.total = 1, 1
		return
	}
	c.checks, c.total = pr.Checks, pr.TotalChecks
}

// AliveDataFresh reports whether the record's last_probe timestamp is present
// and within maxAge of now. Unparseable or missing timestamps carry no fresh
// liveness evidence. Exported for the W4 prune stage, which must reuse rank's
// exact freshness semantics (never a divergent copy).
func AliveDataFresh(lastProbe string, maxAge time.Duration, now time.Time) bool {
	if lastProbe == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, lastProbe)
	if err != nil {
		return false
	}
	return now.Sub(t) <= maxAge
}

// sortByPrimaryMetrics orders candidates: checks desc, speed desc, rtt asc,
// key asc (deterministic total order).
func sortByPrimaryMetrics(cands []candidate) {
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.checks != b.checks {
			return a.checks > b.checks
		}
		if a.rec.SpeedBPS != b.rec.SpeedBPS {
			return a.rec.SpeedBPS > b.rec.SpeedBPS
		}
		if a.rec.RTTMs != b.rec.RTTMs {
			return a.rec.RTTMs < b.rec.RTTMs
		}
		return a.node.Key < b.node.Key
	})
}

// distinctCities counts the distinct cities among alive candidates. The
// distinctness unit is the folded key (model.CityKey, M-b): case variants
// of one city count once toward the D7 caps and city diversity.
func distinctCities(cands []candidate) int {
	seen := map[string]bool{}
	for _, c := range cands {
		if c.rec.City != "" {
			seen[model.CityKey(c.rec.City)] = true
		}
	}
	return len(seen)
}

// effectiveCap applies the W19 cap doctrine: absent/0 imposes NO constraint.
// soft_cap absent → ALL alive nodes (the D7 city expansion is moot — there
// is nothing left to expand). An explicit soft_cap keeps D7: it expands to
// cover city diversity only when an explicit city_expand_threshold fires,
// bounded by the ceiling only when the ceiling is itself present.
func effectiveCap(cands []candidate, cfg config.SelectConfig) int {
	n := len(cands)
	if cfg.SoftCap <= 0 {
		return n // unbounded: every alive node goes active
	}
	capApplied := cfg.SoftCap
	if cfg.CityExpandThreshold > 0 {
		cities := distinctCities(cands)
		if cities >= cfg.CityExpandThreshold {
			limit := n
			if cfg.Ceiling > 0 {
				limit = min(cfg.Ceiling, n)
			}
			capApplied = min(max(cities, cfg.SoftCap), limit)
		}
	}
	// Defensive no-op: validation guarantees ceiling ≥ soft_cap when both
	// are positive, and the expansion branch already clamped to
	// min(Ceiling, n).
	if cfg.Ceiling > 0 {
		capApplied = min(capApplied, cfg.Ceiling)
	}
	return capApplied
}

// greedySelect runs the cap-aware greedy pass with the city-diversity
// tie-break inside metric tie-bands. The band width comes from the
// [select].tie_band_rtt_tolerance knob (0 → the DefaultTieBandRTTTolerance).
//
// W19: the unbounded default (no cap left to reach, no K to enforce) takes a
// fast path — every candidate, in the primary sort order, one pass. The
// greedy loop below is O(capApplied × N); it only runs under EXPLICIT caps,
// where capApplied is bounded by the operator's own configuration.
func greedySelect(cands []candidate, cfg config.SelectConfig, capApplied int) []candidate {
	if cfg.PerCountryCap <= 0 && capApplied >= len(cands) {
		return append([]candidate(nil), cands...) // O(N) fast path (sort lives in Select)
	}
	tolerance := cfg.TieBandRTTTolerance
	if tolerance <= 0 {
		tolerance = config.DefaultTieBandRTTTolerance
	}
	selected := make([]candidate, 0, capApplied)
	picked := make([]bool, len(cands))
	countryCount := map[string]int{}
	cityCount := map[string]int{}
	for len(selected) < capApplied {
		base := nextSelectable(cands, picked, countryCount, cfg)
		if base < 0 {
			break
		}
		pick := pickWithCityTieBreak(cands, picked, countryCount, cityCount, cfg, base, tolerance)
		chosen := cands[pick]
		picked[pick] = true
		countryCount[chosen.rec.Country]++
		cityCount[model.CityKey(chosen.rec.City)]++ // folded: variants are one city (M-b)
		selected = append(selected, chosen)
	}
	return selected
}

// nextSelectable returns the first unpicked candidate whose country still has
// headroom under K (0/absent K = unlimited), or -1.
func nextSelectable(cands []candidate, picked []bool, countryCount map[string]int, cfg config.SelectConfig) int {
	for i, c := range cands {
		if picked[i] || (cfg.PerCountryCap > 0 && countryCount[c.rec.Country] >= cfg.PerCountryCap) {
			continue
		}
		return i
	}
	return -1
}

// pickWithCityTieBreak scans the head's tie-band for an unrepresented city.
// Representation is counted through the folded city key (model.CityKey,
// M-b): a case-variant pair is one represented city, so a variant spelling
// never counts as city diversity.
func pickWithCityTieBreak(
	cands []candidate, picked []bool, countryCount, cityCount map[string]int, cfg config.SelectConfig, base int,
	tolerance float64,
) int {
	head := cands[base]
	pick := base
	for i := base + 1; i < len(cands); i++ {
		c := cands[i]
		if picked[i] || (cfg.PerCountryCap > 0 && countryCount[c.rec.Country] >= cfg.PerCountryCap) {
			continue
		}
		if !sameBand(head, c, tolerance) {
			break
		}
		if cityCount[model.CityKey(c.rec.City)] == 0 && cityCount[model.CityKey(head.rec.City)] > 0 {
			pick = i
		}
	}
	return pick
}

// assignTags renders the selection with per-country stable NN sequences in
// pick order. W16: unknown-geo nodes (raw empty country) tag with the xx
// pseudo-code — pool-xx-NN — keeping the D5 grammar intact; SelectedNode
// carries the RAW country (""), so the renderer's grouping mirrors resolved
// geo presence (pool_unknown), not a synthesized code. hijackExcluded is
// the TLS-intercept exclusion count from candidate collection: it rides the
// Selection manifest so the drop stays visible after the wave (selection
// file + select stage log), while the excluded nodes themselves stay absent
// from Nodes.
func assignTags(selected []candidate, capApplied int, all []candidate, hijackExcluded int) *model.Selection {
	seqByCountry := map[string]int{}
	sel := &model.Selection{
		GeneratedAt:    time.Now().UTC(),
		CapApplied:     capApplied,
		HijackExcluded: hijackExcluded,
		CitiesAlive:    distinctCities(all),
	}
	for _, c := range selected {
		seqByCountry[c.rec.Country]++
		tagCC := c.rec.Country
		if tagCC == "" {
			tagCC = model.UnknownCountryCode
		}
		isClean := c.rec.FlagsVerified && !c.rec.HostingFlag && !c.rec.ProxyFlag
		sel.Nodes = append(sel.Nodes, model.SelectedNode{
			Tag:     model.PoolTag(tagCC, seqByCountry[c.rec.Country]),
			Key:     c.node.Key,
			Country: c.rec.Country,
			City:    c.rec.City,
			RTTMs:   c.rec.RTTMs,
			Speed:   c.rec.SpeedBPS,
			Checks:  c.checks,
			Total:   c.total,
			IsClean: isClean,
		})
	}
	return sel
}

// sameBand reports whether two candidates tie on the primary metrics closely
// enough that city diversity may decide (same checks, same speed, rtt within
// tolerance·head RTT). tolerance is the [select].tie_band_rtt_tolerance knob
// (normalized: > 0).
func sameBand(head, c candidate, tolerance float64) bool {
	return head.checks == c.checks &&
		head.rec.SpeedBPS == c.rec.SpeedBPS &&
		(head.rec.RTTMs <= 0 || c.rec.RTTMs <= head.rec.RTTMs*tolerance)
}
