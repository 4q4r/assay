package rotate

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"assay/internal/model"
	"assay/internal/pool"
)

// poolState holds the per-owner pool machinery: the private copies of the
// inputs the last wave retained, the per-selector candidate cache and the
// previous per-pool tag lists behind Reconcile's short-circuit. Every field
// is guarded by e.mu.
type poolState struct {
	// sel and geo are private copies of the last Update's selection rows and
	// geo map; live is a private copy of the last wave's live tags. They are
	// exactly what pool.Match reads: the pipeline hands the same values to
	// other consumers, so the engine keeps its own copies (rotate_hooks.go
	// joins a fresh geo map per wave and passes the shared selection through).
	sel  *model.Selection
	geo  map[string]*model.GeoRecord
	live []string

	// cache maps selectorKey(sel) to the selector's candidate list for the
	// retained inputs. Dropped on every Update and Reconcile.
	cache map[string][]pool.Candidate

	// tags keeps, for every pool seen so far, the selector and the candidate
	// list of the last real publication; Reconcile skips publication only
	// when every pool's tag list is unchanged against it. Kept separately
	// from cache: the cache is dropped on every wave, these lists survive.
	tags map[string]poolTagEntry
}

// poolTagEntry is one pool's previous candidate list.
type poolTagEntry struct {
	sel        pool.Selector
	candidates []pool.Candidate
}

// selectorKey identifies a pool selector: the service and the countries in
// their configured order, joined so that two different selectors never share
// a key. The engine's selectors come from the validated configuration
// vocabulary (five fixed service names, ISO-2 countries or "unknown"); the
// length prefixes keep the encoding injective for everything else a caller
// can construct.
func selectorKey(s pool.Selector) string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(len(s.Service)))
	b.WriteByte(':')
	b.WriteString(string(s.Service))
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(len(s.Countries)))
	for _, country := range s.Countries {
		b.WriteByte(0)
		b.WriteString(country)
	}
	return b.String()
}

// retainLocked takes private copies of the wave's inputs and drops the
// candidate cache. Reconcile carries no selection or geo map: a nil argument
// keeps the rows the last Update retained. The caller holds e.mu.
func (p *poolState) retainLocked(sel *model.Selection, geo map[string]*model.GeoRecord, live []string) {
	if sel != nil {
		p.sel = &model.Selection{Nodes: slices.Clone(sel.Nodes)}
	}
	if geo != nil {
		p.geo = make(map[string]*model.GeoRecord, len(geo))
		maps.Copy(p.geo, geo)
	}
	p.live = slices.Clone(live)
	p.cache = nil
}

// candidatesLocked returns the candidate list of one pool selector: the
// stored snapshot's list for the engine's own selector, otherwise pool.Match
// over the inputs the last wave retained, cut to the live tags with the
// existing intersectByTag. Results are cached per selector; the cache is
// dropped on every Update and Reconcile. The caller holds e.mu.
func (e *Engine) candidatesLocked(sel pool.Selector) []pool.Candidate {
	key := selectorKey(sel)
	if cands, ok := e.pools.cache[key]; ok {
		return cands
	}
	var cands []pool.Candidate
	if key == selectorKey(e.cfg.Selector) {
		if snapshot := e.snapshot.Load(); snapshot != nil {
			cands = snapshot.Candidates
		}
	} else {
		cands = intersectByTag(pool.Match(e.pools.sel, e.pools.geo, sel), e.pools.live)
	}
	if e.pools.cache == nil {
		e.pools.cache = make(map[string][]pool.Candidate)
	}
	e.pools.cache[key] = cands
	return cands
}

// slotOwnerRecordLocked returns the owner record that holds the slot, or nil
// when the slot is free. In per-hit mode there are no owners at all.
func (e *Engine) slotOwnerRecordLocked(index int) *owner {
	if e.shared != nil && e.shared.slot == index {
		return e.shared
	}
	for _, o := range e.clients {
		if o.slot == index {
			return o
		}
	}
	return nil
}

// slotPoolLocked returns the pool of the slot's owner, or the engine's own
// selector when the slot is free; per-hit has no owners, so every slot uses
// the engine's selector there. The caller holds e.mu.
func (e *Engine) slotPoolLocked(index int) pool.Selector {
	if o := e.slotOwnerRecordLocked(index); o != nil {
		return o.sel
	}
	return e.cfg.Selector
}

// poolTagsUnchangedLocked reports whether every pool seen so far still holds
// the tag list it had at the last real publication: the second half of
// Reconcile's short-circuit (the engine's own list is compared by the
// caller). A pool with no previous list cannot prove itself unchanged, and
// the shared record of common mode always carries the engine's selector
// (call 14), so it has no distinct pool to check. The caller holds e.mu.
func (e *Engine) poolTagsUnchangedLocked() bool {
	engineKey := selectorKey(e.cfg.Selector)
	for _, o := range e.clients {
		key := selectorKey(o.sel)
		if key == engineKey {
			continue
		}
		entry, ok := e.pools.tags[key]
		if !ok || !sameCandidateTags(entry.candidates, e.candidatesLocked(o.sel)) {
			return false
		}
	}
	for key, entry := range e.pools.tags {
		if key == engineKey {
			continue
		}
		if !sameCandidateTags(entry.candidates, e.candidatesLocked(entry.sel)) {
			return false
		}
	}
	return true
}

// refreshPoolTagsLocked stores, for every pool seen so far and every pool of
// a current owner, the selector's current candidate list as the previous list
// behind Reconcile's short-circuit. The engine's own selector needs no entry:
// its list is the snapshot the short-circuit compares directly. The caller
// holds e.mu.
func (e *Engine) refreshPoolTagsLocked() {
	engineKey := selectorKey(e.cfg.Selector)
	if e.pools.tags == nil {
		e.pools.tags = make(map[string]poolTagEntry)
	}
	seen := make(map[string]struct{})
	add := func(sel pool.Selector) {
		key := selectorKey(sel)
		if key == engineKey {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		e.pools.tags[key] = poolTagEntry{sel: sel, candidates: e.candidatesLocked(sel)}
	}
	if e.shared != nil {
		add(e.shared.sel)
	}
	for _, o := range e.clients {
		add(o.sel)
	}
	for key, entry := range e.pools.tags {
		if _, ok := seen[key]; !ok {
			// A pool whose owners are gone: its previous list is refreshed
			// too, so a later Reconcile compares current data instead of a
			// stale list.
			e.pools.tags[key] = poolTagEntry{sel: entry.sel, candidates: e.candidatesLocked(entry.sel)}
		}
	}
}
