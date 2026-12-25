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
// inputs the last wave retained and the per-selector candidate cache. Every
// field is guarded by e.mu.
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
	// retained inputs. Dropped on every Update.
	cache map[string][]pool.Candidate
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
// candidate cache. A nil selection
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
// dropped on every Update. The caller holds e.mu.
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
