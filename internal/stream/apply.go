package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"assay/internal/hotapply"
	"assay/internal/model"
	"assay/internal/platform"
	"assay/internal/rank"
	"assay/internal/render"
	"assay/internal/store"
)

// cycleError names the apply step that failed. The loud line uses the step so
// an operator can tell a lock deferral from a core rejection without reading
// debug logs.
type cycleError struct {
	step string
	err  error
}

func (e *cycleError) Error() string { return e.step + ": " + e.err.Error() }

func (e *cycleError) Unwrap() error { return e.err }

func cycleErr(step string, err error) error {
	return &cycleError{step: step, err: err}
}

// failureTail is the design's one-line degradation contract (§4.5).
const failureTail = " — streaming disabled for the rest of this wave; the wave tail keeps ownership"

// runCycle takes the per-cycle apply lock, runs one diff/apply/verify/write
// transaction, and turns every failure into the design's single loud line.
// The lock is per cycle (not per wave) so an operator apply still interleaves
// at cycle boundaries; a held lock defers with one WARNING per wave and keeps
// the session dirty so the final Close cycle retries.
func (s *Session) runCycle() {
	s.dirty = false
	lock, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		s.fail(cycleErr("lock", err))
		return
	}
	defer func() { _ = lock.Close() }()
	if err := platform.LockFile(lock); err != nil {
		if errors.Is(err, platform.ErrLockHeld) {
			s.dirty = true
			if !s.lockWarned {
				s.lockWarned = true
				s.printf("WARNING: streaming: apply lock is held — apply cycle deferred; the wave tail reconciles")
			}
			return
		}
		s.fail(cycleErr("lock", err))
		return
	}
	defer func() { _ = platform.UnlockFile(lock) }()
	if err := s.applyCycle(); err != nil {
		s.fail(err)
	}
}

// applyCycle is the serialized transaction: read the running truth, compute
// the desired stable-tagged selection with the real rank.Select, render it,
// diff against lso/live.json, apply the delta in the design's order, verify it
// against a second lso, and only then write live.json, provenance and selection.
func (s *Session) applyCycle() error {
	ctx := context.Background()
	running, err := s.runningTags(ctx)
	if err != nil {
		return cycleErr("lso", err)
	}
	sel := s.desiredSelection(running)
	rendered, err := s.renderSelection(sel)
	if err != nil {
		return cycleErr("render", err)
	}
	live, err := readLiveFile(s.cfg.LivePath)
	if err != nil {
		return cycleErr("live", err)
	}
	desiredPool, err := poolOutboundMap(rendered["outbounds"], "rendered config")
	if err != nil {
		return cycleErr("render", err)
	}
	livePool, err := poolOutboundMap(live["outbounds"], "live config")
	if err != nil {
		return cycleErr("live", err)
	}
	plan := diffOutbounds(desiredPool, livePool, running)
	// routingChanged is computed here (not inside applyCore) so the
	// unpersisted marker is in place before the first mutating verb.
	routingChanged := !sameCanonical(rendered["routing"], live["routing"])
	coreWillChange := len(plan.remove) > 0 || len(plan.add) > 0 || routingChanged
	if coreWillChange {
		if err := markCoreUnpersisted(s.cfg.LivePath); err != nil {
			return cycleErr("marker", err)
		}
	}
	if err := s.applyCore(ctx, rendered, plan, routingChanged); err != nil {
		return err
	}
	s.runAfterCoreApply(ctx)
	digest, err := s.writeTransaction(live, rendered, sel)
	if err != nil {
		return err
	}
	if coreWillChange {
		if err := ClearUnpersistedMarker(s.cfg.LivePath); err != nil {
			s.printf("WARNING: streaming: clearing the core-unpersisted marker failed: %v (the next activation reconciles)", err)
		}
	}
	// The rotation hook runs only after the transaction is durable: live.json,
	// provenance, selection.json and the core agree on this tag set (F5 S4).
	s.notifyApply(sel, desiredPool, digest)
	s.added += len(plan.add)
	s.removed += len(plan.remove)
	s.cycles++
	return nil
}

// runAfterCoreApply invokes the optional post-apply rotation hook. Errors are
// logged and do not fail the cycle: the readiness gate keeps refusing and
// retrying the re-apply until the pins are back (design §4.4). The wave tail
// and the daemon's readiness state own recovery — this hook never disables
// streaming and never hands ownership anywhere.
func (s *Session) runAfterCoreApply(ctx context.Context) {
	if s.cfg.AfterCoreApply == nil {
		return
	}
	if err := s.cfg.AfterCoreApply(ctx); err != nil {
		s.printf("WARNING: streaming: post-apply rotation reapply failed: %v"+
			" — the cycle continues; the readiness gate retries the re-apply", err)
	}
}

// notifyApply is the optional successful-apply hook (F5 S4): it hands the
// rotation sink the verified selection, geo join, live tag set and digest.
func (s *Session) notifyApply(sel *model.Selection, desired map[string]map[string]any, liveSHA256 string) {
	hook := s.cfg.OnApply
	if hook == nil {
		return
	}
	applied := make(map[string]bool, len(desired))
	for tag := range desired {
		applied[tag] = true
	}
	geoByKey := make(map[string]*model.GeoRecord, len(sel.Nodes))
	for _, n := range sel.Nodes {
		node := s.nodesByKey[n.Key]
		if node == nil {
			continue
		}
		rec, ok := s.geoAll[model.GeoIdentityOf(node.Scheme, node.Host, node.Port)]
		if ok {
			geoByKey[n.Key] = rec
		}
	}
	hook(sel, geoByKey, applied, liveSHA256)
}

// runningTags reads lso and keeps the pool outbound tags (the only tags this
// coordinator owns; direct/block and balancers are never in the delta).
func (s *Session) runningTags(ctx context.Context) (map[string]struct{}, error) {
	entries, err := s.cfg.Client.ListOutbounds(ctx)
	if err != nil {
		return nil, err
	}
	tags := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Tag, poolOutboundPrefix) {
			tags[entry.Tag] = struct{}{}
		}
	}
	return tags, nil
}

// desiredSelection builds the eligible universe snapshot, folds the streamed
// overlays, and calls the real rank.Select — no admission rule is duplicated.
// The stable-tag post-pass runs before any diff so a new node cannot shift an
// already-running tag.
func (s *Session) desiredSelection(running map[string]struct{}) *model.Selection {
	nodes := make([]*model.Node, 0, len(s.universe))
	for _, n := range s.universe {
		if s.hijackVeto[n.Key] {
			continue
		}
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Key < nodes[j].Key })
	sel := rank.Select(
		nodes,
		s.geoRecords(),
		s.probeSnapshot(),
		s.cfg.Cfg.Select,
		s.cfg.Cfg.Geo.TTL.Duration,
		s.knownAlive,
	)
	// rank never sees the vetoed keys (they are filtered out above), so its
	// own identity-record count cannot include them. Add the per-key veto
	// exclusions here; the two inputs are disjoint, so a key is counted once.
	sel.HijackExcluded += s.vetoedExclusions()
	return s.stabilize(sel, running)
}

// vetoedExclusions counts the per-key hijack vetoes that rank could not see:
// desiredSelection removes vetoed keys from rank's input, so the manifest
// count must include them or a fresh positive report leaves HijackExcluded
// at 0 (the selection file is the audit surface, model.Selection). A key
// counts once (map iteration) and only when the veto actually removed a live
// candidate this wave: filtered-set member, universe member (the slice rank
// iterates), and an alive verdict.
func (s *Session) vetoedExclusions() int {
	n := 0
	for key := range s.hijackVeto {
		if _, inFiltered := s.filtered[key]; !inFiltered {
			continue
		}
		if _, inUniverse := s.universe[key]; !inUniverse {
			continue
		}
		if alive, ok := s.verdicts[key]; !ok || !alive {
			continue
		}
		n++
	}
	return n
}

// geoRecords returns the base records with the streamed records replacing the
// same identity, sorted by identity for deterministic rank input.
func (s *Session) geoRecords() []*model.GeoRecord {
	idents := make([]string, 0, len(s.geoAll))
	for ident := range s.geoAll {
		idents = append(idents, ident)
	}
	sort.Strings(idents)
	recs := make([]*model.GeoRecord, 0, len(idents))
	for _, ident := range idents {
		recs = append(recs, s.geoAll[ident])
	}
	return recs
}

// probeSnapshot merges the journal snapshot with the streamed verdicts using
// the store rule: the newer CheckedAt wins, an equal timestamp overwrites.
func (s *Session) probeSnapshot() map[string]store.ProbeResult {
	out := make(map[string]store.ProbeResult, len(s.latest)+len(s.probeOverlay))
	maps.Copy(out, s.latest)
	for key, pr := range s.probeOverlay {
		old, ok := out[key]
		if !ok || !pr.CheckedAt.Before(old.CheckedAt) {
			out[key] = pr
		}
	}
	return out
}

// stabilize applies §3.4: a key keeps its previously assigned tag when the
// tag's country token matches its current country; otherwise it gets the
// smallest positive sequence not used by the current streamed selection or
// any tag still present in the verified running set. Held prior entries are
// appended with their prior tags and reserve those tags first.
func (s *Session) stabilize(sel *model.Selection, running map[string]struct{}) *model.Selection {
	if sel == nil {
		sel = &model.Selection{}
	}
	selected := make(map[string]struct{}, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		selected[sn.Key] = struct{}{}
	}
	held := s.heldPrior(selected)
	sort.Slice(held, func(i, j int) bool { return held[i].Key < held[j].Key })
	s.normalizeHeldTags(held)

	used := s.usedTags(running, held)

	out := make([]model.SelectedNode, 0, len(sel.Nodes)+len(held))
	// Reserve every kept prior tag BEFORE assigning a new one: rank order is
	// metric order, so a key that keeps pool-us-01 may be processed after a
	// new key that would otherwise take pool-us-01 first and collide.
	assigned := make([]string, len(sel.Nodes))
	for i, sn := range sel.Nodes {
		cc := tagCountry(sn.Country)
		prev, ok := s.tagByKey[sn.Key]
		if !ok || tagCountryOf(prev) != cc {
			continue
		}
		// A tag cached for this key but currently owned by another key is a
		// stale entry from a reassignment: keeping it would hand the same tag
		// to two selected nodes.
		if owner, owned := s.tagOwner[prev]; owned && owner != sn.Key {
			continue
		}
		assigned[i] = prev
		used[prev] = struct{}{}
	}
	for i, sn := range sel.Nodes {
		if assigned[i] == "" {
			assigned[i] = nextTag(tagCountry(sn.Country), used)
			used[assigned[i]] = struct{}{}
		}
		sn.Tag = assigned[i]
		s.claimTag(sn.Key, sn.Tag)
		out = append(out, sn)
	}
	for i := range held {
		s.claimHeldTag(&held[i], used)
		s.prior[held[i].Key] = held[i]
		out = append(out, held[i])
	}
	sel.Nodes = out
	return sel
}

// normalizeHeldTags reconciles held entries with this wave's latest streamed
// assignment. A tag the key still owns is adopted, and its country token wins
// over the previous wave's country field; a lost tag is cleared so the
// assignment pass issues a fresh one. s.prior is a snapshot from the previous
// wave and must not be trusted for a tag an earlier cycle already reassigned:
// re-emitting it would duplicate the current owner's tag and RenderOwnConfig
// rejects the selection.
func (s *Session) normalizeHeldTags(held []model.SelectedNode) {
	for i := range held {
		tag, ok := s.ownedTag(held[i].Key)
		if !ok {
			held[i].Tag = ""
			continue
		}
		held[i].Tag = tag
		held[i].Country = countryOfTag(tag)
	}
}

// usedTags seeds the assignment set: every running tag plus every held tag
// that survived normalization.
func (s *Session) usedTags(running map[string]struct{}, held []model.SelectedNode) map[string]struct{} {
	used := make(map[string]struct{}, len(running)+len(held))
	for tag := range running {
		used[tag] = struct{}{}
	}
	for _, sn := range held {
		if sn.Tag != "" {
			used[sn.Tag] = struct{}{}
		}
	}
	return used
}

// claimHeldTag assigns a held entry's tag: the normalized one when it
// survived, otherwise the smallest free tag for its country. The tag is
// recorded as owned so later cycles keep the assignment.
func (s *Session) claimHeldTag(sn *model.SelectedNode, used map[string]struct{}) {
	if sn.Tag == "" {
		sn.Tag = nextTag(tagCountry(sn.Country), used)
		used[sn.Tag] = struct{}{}
	}
	s.claimTag(sn.Key, sn.Tag)
}

// ownedTag returns the tag cached for key only when the ownership index still
// maps it back to key. claimTag deletes a losing key's cache entry, but
// s.prior is a snapshot from the previous wave: restoring its static tag
// would duplicate the current owner (R3).
func (s *Session) ownedTag(key string) (string, bool) {
	tag, ok := s.tagByKey[key]
	if !ok || !strings.HasPrefix(tag, poolOutboundPrefix) {
		return "", false
	}
	owner, owned := s.tagOwner[tag]
	if !owned || owner != key {
		return "", false
	}
	return tag, true
}

// countryOfTag maps a pool tag's country token back to the raw country field:
// xx is the unknown-geo pseudo-code, stored as "" in a SelectedNode.
func countryOfTag(tag string) string {
	cc := tagCountryOf(tag)
	if cc == model.UnknownCountryCode {
		return ""
	}
	return cc
}

// heldPrior returns the prior selection entries still pending this wave: in
// the filtered set, undecided, and not already admitted by rank. Held keys are
// added to selected so the tag pass reserves them once.
func (s *Session) heldPrior(selected map[string]struct{}) []model.SelectedNode {
	held := make([]model.SelectedNode, 0, len(s.prior))
	for key, sn := range s.prior {
		if _, inFiltered := s.filtered[key]; !inFiltered {
			continue
		}
		if s.decided(key) {
			continue
		}
		if _, already := selected[key]; already {
			continue
		}
		held = append(held, sn)
		selected[key] = struct{}{}
	}
	return held
}

// claimTag records key as tag's owner and invalidates a stale cache entry in
// either direction. A tag reassigned to a later key must never stay cached
// under its previous owner: otherwise a cap-evicted node that re-enters later
// can be handed a tag another selected key already owns (duplicate pool tags).
func (s *Session) claimTag(key, tag string) {
	if prev, ok := s.tagByKey[key]; ok && prev != tag {
		if owner, owned := s.tagOwner[prev]; owned && owner == key {
			delete(s.tagOwner, prev)
		}
	}
	if owner, owned := s.tagOwner[tag]; owned && owner != key {
		delete(s.tagByKey, owner)
	}
	s.tagByKey[key] = tag
	s.tagOwner[tag] = key
}

// tagCountry is the country token a node's tag must carry (xx for an unknown
// country), matching model.PoolTag's lowering.
func tagCountry(country string) string {
	if country == "" {
		return model.UnknownCountryCode
	}
	return strings.ToLower(country)
}

// tagCountryOf extracts the country token from pool-<cc>-NN. The sequence is
// the last dash-separated token; the country is everything before it (the
// grammar is model.PoolTag's, D5).
func tagCountryOf(tag string) string {
	rest, ok := strings.CutPrefix(tag, poolOutboundPrefix)
	if !ok {
		return ""
	}
	if i := strings.LastIndexByte(rest, '-'); i > 0 {
		return rest[:i]
	}
	return rest
}

// nextTag returns the smallest positive sequence whose pool tag is unused.
func nextTag(cc string, used map[string]struct{}) string {
	for seq := 1; ; seq++ {
		tag := model.PoolTag(cc, seq)
		if _, taken := used[tag]; !taken {
			return tag
		}
	}
}

// renderSelection renders the exact tail product for the streamed selection.
// Node and geo maps are the render's by-key/by-identity lookups. Warnings are
// non-material and printed once per session, never per cycle.
func (s *Session) renderSelection(sel *model.Selection) (map[string]any, error) {
	nodes := make(map[string]*model.Node, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		if n, ok := s.nodesByKey[sn.Key]; ok && n != nil {
			nodes[sn.Key] = n
		}
	}
	raw, warnings, err := render.RenderOwnConfig(
		sel, s.cfg.Cfg.Core, s.cfg.Routes, nodes, s.geoAll, s.cfg.Render,
	)
	if err != nil {
		return nil, err
	}
	if len(warnings) > 0 {
		s.warningsOnce.Do(func() {
			for _, warning := range warnings {
				s.printf("streaming: render warning: %s", warning)
			}
		})
	}
	var rendered map[string]any
	if err := json.Unmarshal(raw, &rendered); err != nil {
		return nil, fmt.Errorf("decode rendered config: %w", err)
	}
	return rendered, nil
}

// outboundPlan is the core delta one cycle applies. readded distinguishes a
// replaced tag (rmo then ado, present after verification) from a true removal
// (rmo only, absent after verification).
type outboundPlan struct {
	desired map[string]map[string]any
	remove  []string
	add     []string
	readded map[string]struct{}
}

// diffOutbounds computes the delta from the three truths: desired render,
// live.json content, and lso membership. A desired tag already running but
// absent from live.json is an orphan to adopt: no core call, the live merge
// records it. A tag present in all three with different canonical JSON is a
// replacement.
func diffOutbounds(
	desired, live map[string]map[string]any, running map[string]struct{},
) outboundPlan {
	plan := outboundPlan{
		desired: desired,
		remove:  make([]string, 0, len(running)),
		add:     make([]string, 0, len(desired)),
		readded: make(map[string]struct{}, len(desired)),
	}
	for tag := range running {
		want, ok := desired[tag]
		if !ok {
			plan.remove = append(plan.remove, tag)
			continue
		}
		if have, inLive := live[tag]; inLive && !sameCanonical(have, want) {
			plan.remove = append(plan.remove, tag)
			plan.add = append(plan.add, tag)
			plan.readded[tag] = struct{}{}
		}
	}
	for tag := range desired {
		if _, ok := running[tag]; !ok {
			plan.add = append(plan.add, tag)
		}
	}
	sort.Strings(plan.remove)
	sort.Strings(plan.add)
	return plan
}

// applyCore applies the delta in the design order: rmo (free tags), ado (one
// payload for every add/replacement), adrules only when the routing bytes
// differ, then lso verification. A failure returns a step-tagged error and
// leaves the transaction unwritten; there is no rollback.
func (s *Session) applyCore(
	ctx context.Context, rendered map[string]any, plan outboundPlan, routingChanged bool,
) error {
	if len(plan.remove) > 0 {
		if err := s.cfg.Client.RemoveOutbounds(ctx, plan.remove); err != nil {
			return cycleErr("rmo", err)
		}
	}
	if len(plan.add) > 0 {
		payload := make([]map[string]any, 0, len(plan.add))
		for _, tag := range plan.add {
			payload = append(payload, plan.desired[tag])
		}
		path, cleanup, err := hotapply.WriteOutboundPayloadAt(s.cfg.WorkDir, payload)
		if err != nil {
			return cycleErr("ado", err)
		}
		err = s.cfg.Client.AddOutbounds(ctx, path)
		cleanup()
		if err != nil {
			return cycleErr("ado", err)
		}
	}
	if routingChanged {
		path, cleanup, err := hotapply.WritePayloadFileAt(s.cfg.WorkDir, rendered)
		if err != nil {
			return cycleErr("adrules", err)
		}
		err = s.cfg.Client.ReplaceRouting(ctx, path)
		cleanup()
		if err != nil {
			return cycleErr("adrules", err)
		}
	}
	if len(plan.remove) > 0 || len(plan.add) > 0 || routingChanged {
		if err := s.verify(ctx, plan); err != nil {
			return err
		}
	}
	return nil
}

// verify re-reads lso: every desired pool tag is present and every true
// removal is absent. A replacement is present by definition and is skipped on
// the absence check.
func (s *Session) verify(ctx context.Context, plan outboundPlan) error {
	running, err := s.runningTags(ctx)
	if err != nil {
		return cycleErr("verify", err)
	}
	for tag := range plan.desired {
		if _, ok := running[tag]; !ok {
			return cycleErr("verify", fmt.Errorf("desired outbound %s is missing from the running core", tag))
		}
	}
	for _, tag := range plan.remove {
		if _, ok := plan.readded[tag]; ok {
			continue
		}
		if _, ok := running[tag]; ok {
			return cycleErr("verify", fmt.Errorf("removed outbound %s is still present in the running core", tag))
		}
	}
	return nil
}

// writeTransaction is the artifact half: merge the rendered hot sections into
// the config the core actually loaded (everything else stays as-is), write
// live.json, then the live-selection provenance, then selection.json. The
// order is deliberate: a crash between live/provenance and selection leaves the
// core and live pair ahead of the manifest (list lags) rather than advertising
// a node the core does not have; the provenance binds the live bytes to sel.
func (s *Session) writeTransaction(
	live, rendered map[string]any, sel *model.Selection,
) (string, error) {
	merged := make(map[string]any, len(live)+2)
	maps.Copy(merged, live)
	merged["outbounds"] = rendered["outbounds"]
	merged["routing"] = rendered["routing"]
	raw, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return "", cycleErr("live", err)
	}
	if err := store.WriteFileAtomic(s.cfg.LivePath, func(f *os.File) error {
		_, werr := f.Write(raw)
		return werr
	}); err != nil {
		return "", cycleErr("live", err)
	}
	digest := store.LiveProvenanceDigest(raw)
	prov := &model.LiveProvenance{
		Schema:     model.LiveProvenanceSchema,
		LiveSHA256: digest,
		Source:     model.LiveProvenanceSourceStreaming,
		WrittenAt:  s.now.UTC(),
		Selection:  *sel,
	}
	if err := store.WriteLiveProvenance(filepath.Join(filepath.Dir(s.cfg.LivePath), ownProvenanceBase), prov); err != nil {
		return "", cycleErr("provenance", err)
	}
	if err := store.WriteSelection(s.cfg.SelectionPath, sel); err != nil {
		return "", cycleErr("selection", err)
	}
	return digest, nil
}

const ownProvenanceBase = "live-selection.json"

// poolOutboundMap indexes one config's outbound array by pool tag. Absent
// section = empty map (the cold bootstrap posture); a malformed section is a
// loud error, never a silent empty diff.
func poolOutboundMap(section any, source string) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	if section == nil {
		return out, nil
	}
	list, ok := section.([]any)
	if !ok {
		return nil, fmt.Errorf("%s outbounds is %T, want an array", source, section)
	}
	for i, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s outbound %d is %T, want an object", source, i, item)
		}
		tag, _ := entry["tag"].(string)
		if !strings.HasPrefix(tag, poolOutboundPrefix) {
			continue
		}
		if _, dup := out[tag]; dup {
			return nil, fmt.Errorf("%s has duplicate outbound tag %q", source, tag)
		}
		out[tag] = entry
	}
	return out, nil
}

// sameCanonical compares two JSON values by canonical marshaled bytes.
func sameCanonical(a, b any) bool {
	ab, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

// fail prints the design's exact loud error once and disables streaming for
// the rest of the wave. The probe stage continues; the tail owns convergence.
func (s *Session) fail(err error) {
	s.degraded = true
	if ce, ok := errors.AsType[*cycleError](err); ok {
		s.printf("ERROR: streaming: %s: %v"+failureTail, ce.step, ce.err)
		return
	}
	s.printf("ERROR: streaming: %v"+failureTail, err)
}
