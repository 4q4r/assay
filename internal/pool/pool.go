// Package pool defines the service-quality predicates shared by the renderer
// and the rotation engine. It is a pure leaf: it reads model records, performs
// no I/O, owns no global state, and imports neither config nor render.
package pool

import (
	"sort"
	"strings"

	"assay/internal/model"
)

// Service names one rotation-pool membership family.
type Service string

// The service vocabulary. "all" is the no-constraint family; the other four
// map one-to-one onto the renderer's service balancers (pool_clean,
// pool_chatgpt, pool_netflix, pool_youtube).
const (
	// ServiceAll admits every admitted node (no service constraint).
	ServiceAll Service = "all"
	// ServiceClean admits the clean family: not hosting, not proxy, and the
	// risk score inside the approved band when checked.
	ServiceClean Service = "clean"
	// ServiceChatGPT admits exits whose checked ChatGPT verdict is not
	// exactly "blocked".
	ServiceChatGPT Service = "chatgpt"
	// ServiceNetflix admits exits whose checked Netflix verdict is not
	// exactly "blocked".
	ServiceNetflix Service = "netflix"
	// ServiceYouTube admits exits whose checked YouTube region is not
	// exactly "blocked".
	ServiceYouTube Service = "youtube"
)

// cleanRiskBand is the approved clean-family risk ceiling (owner ruling
// 2026-11-04): a checked score at or below it stays clean.
const cleanRiskBand = 25

// serviceModeAny switches the effective service list from AND to OR. Every
// other value (including the empty zero value) is AND, matching the
// documented "all" default; config validation restricts the stored value to
// the enum.
const serviceModeAny = "any"

// Selector is the rotation-pool selector (§6.2). Every field is optional; a
// zero Selector admits every node in the selection.
type Selector struct {
	// Service is the primary service family; "" or ServiceAll means no
	// constraint.
	Service Service
	// Services lists additional (or alternative) service families combined
	// with Service through ServiceMode.
	Services []Service
	// ServiceMode is "all" (AND, the default) or "any" (OR).
	ServiceMode string
	// Countries is the ISO-2 include list; empty means every country. The
	// empty selection country matches the "unknown" pseudo-location.
	Countries []string
	// ExcludeCountries always wins over Countries.
	ExcludeCountries []string
	// Cities is the case-insensitive include list; empty means every city.
	Cities []string
	// ExcludeCities always wins over Cities.
	ExcludeCities []string
	// Order is "rtt" (ascending, the default), "speed" (descending), or
	// "stable" (previous cycle order first, then rtt).
	Order string
	// Limit truncates the ordered candidates; 0 means no limit.
	Limit int
	// MinSpeedBPS drops nodes below the inclusive speed floor; 0 disables
	// the filter.
	MinSpeedBPS int
	// MaxRTTMS drops nodes above the inclusive RTT ceiling; 0 disables the
	// filter.
	MaxRTTMS int
}

// Candidate is one rotation-pool member: its selection identity, its display
// tag, the selection row itself, and the joined geo evidence (nil when the
// node has no record).
type Candidate struct {
	Key      string
	Tag      string
	Selected model.SelectedNode
	Geo      *model.GeoRecord
}

// QualifiesClean is clean-family membership (owner ruling 2026-11-04): the
// flags verdict (not hosting, not proxy) plus the approved risk band when the
// score is checked. A nil geo record or an unchecked score (RiskScore < 0)
// keeps flags-only membership; unchecked evidence never fabricates a score.
func QualifiesClean(sn model.SelectedNode, gr *model.GeoRecord) bool {
	if !sn.IsClean {
		return false
	}
	if gr == nil || gr.RiskScore < 0 {
		return true
	}
	return gr.RiskScore <= cleanRiskBand
}

// QualifiesChatGPT reports whether the checked ChatGPT verdict is not
// "blocked" (owner contract 2026-11-18): unknown and the partial passes
// (webonly/apponly) ride the spread; unchecked ("") stays out, and a missing
// geo record never qualifies.
func QualifiesChatGPT(_ model.SelectedNode, gr *model.GeoRecord) bool {
	if gr == nil {
		return false
	}
	return gr.MediaUnlocks.ChatGPT != "" && gr.MediaUnlocks.ChatGPT != model.UnlockBlocked
}

// QualifiesNetflix reports whether the checked Netflix verdict is not
// "blocked": full, originals and unknown qualify; unchecked stays out.
func QualifiesNetflix(_ model.SelectedNode, gr *model.GeoRecord) bool {
	if gr == nil {
		return false
	}
	return gr.MediaUnlocks.Netflix != "" && gr.MediaUnlocks.Netflix != model.UnlockBlocked
}

// QualifiesYouTube reports whether the checked YouTube region is not
// "blocked": any region value (including "unknown") qualifies; unchecked and
// a missing geo record stay out.
func QualifiesYouTube(_ model.SelectedNode, gr *model.GeoRecord) bool {
	if gr == nil {
		return false
	}
	return gr.MediaUnlocks.YouTubeRegion != "" && gr.MediaUnlocks.YouTubeRegion != model.UnlockBlocked
}

// Match applies the §6.2 selector precedence to the admitted selection:
// admission (sel.Nodes only), service predicate, country/city filters
// (exclude wins), quality filters, ordering, then limit truncation. geoByKey
// is keyed by SelectedNode.Key; a missing record yields a nil Candidate.Geo.
// Match never mutates sel, geoByKey or prevOrder.
func Match(sel *model.Selection, geoByKey map[string]*model.GeoRecord, s Selector, prevOrder []string) []Candidate {
	if sel == nil {
		return nil
	}
	candidates := make([]Candidate, 0, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		gr := geoByKey[sn.Key]
		if !matchesService(s, sn, gr) {
			continue
		}
		if !matchesLocation(s, sn) {
			continue
		}
		if s.MinSpeedBPS > 0 && sn.Speed < int64(s.MinSpeedBPS) {
			continue
		}
		if s.MaxRTTMS > 0 && sn.RTTMs > float64(s.MaxRTTMS) {
			continue
		}
		candidates = append(candidates, Candidate{Key: sn.Key, Tag: sn.Tag, Selected: sn, Geo: gr})
	}
	orderCandidates(candidates, s.Order, prevOrder)
	if s.Limit > 0 && len(candidates) > s.Limit {
		candidates = candidates[:s.Limit]
	}
	return candidates
}

// effectiveServices merges the primary Service with the Services list.
func effectiveServices(s Selector) []Service {
	services := make([]Service, 0, len(s.Services)+1)
	if s.Service != "" {
		services = append(services, s.Service)
	}
	services = append(services, s.Services...)
	return services
}

// matchesService applies the service predicate: no listed family means no
// constraint; otherwise every family must qualify (AND) or one must (OR).
func matchesService(s Selector, sn model.SelectedNode, gr *model.GeoRecord) bool {
	services := effectiveServices(s)
	if len(services) == 0 {
		return true
	}
	if s.ServiceMode == serviceModeAny {
		for _, service := range services {
			if qualifiesService(service, sn, gr) {
				return true
			}
		}
		return false
	}
	for _, service := range services {
		if !qualifiesService(service, sn, gr) {
			return false
		}
	}
	return true
}

// qualifiesService dispatches one service family. Unknown families fail
// closed: config validation rejects them before Match is reached, and a
// silent match-all fallback would be a fallback chain.
func qualifiesService(service Service, sn model.SelectedNode, gr *model.GeoRecord) bool {
	switch service {
	case ServiceAll, "":
		return true
	case ServiceClean:
		return QualifiesClean(sn, gr)
	case ServiceChatGPT:
		return QualifiesChatGPT(sn, gr)
	case ServiceNetflix:
		return QualifiesNetflix(sn, gr)
	case ServiceYouTube:
		return QualifiesYouTube(sn, gr)
	default:
		return false
	}
}

// matchesLocation applies the country/city include lists and then the
// exclude lists (exclude wins). Comparison is case-insensitive; an empty
// country or city matches the "unknown" pseudo-location.
func matchesLocation(s Selector, sn model.SelectedNode) bool {
	country := selectorLocation(sn.Country)
	if len(s.Countries) > 0 && !containsFold(s.Countries, country) {
		return false
	}
	if containsFold(s.ExcludeCountries, country) {
		return false
	}
	city := selectorLocation(sn.City)
	if len(s.Cities) > 0 && !containsCity(s.Cities, city) {
		return false
	}
	return !containsCity(s.ExcludeCities, city)
}

// selectorLocation maps the empty geo value onto the documented "unknown"
// pseudo-location.
func selectorLocation(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}

// containsFold reports whether the list contains the value under Unicode
// case folding.
func containsFold(list []string, value string) bool {
	for _, entry := range list {
		if strings.EqualFold(entry, value) {
			return true
		}
	}
	return false
}

// containsCity reports whether the list contains the city under the shared
// case-folded grouping key.
func containsCity(list []string, city string) bool {
	key := model.CityKey(city)
	for _, entry := range list {
		if model.CityKey(entry) == key {
			return true
		}
	}
	return false
}

// orderCandidates sorts the candidate slice in place. "rtt" (and the empty
// default) sorts by ascending RTT, "speed" by descending speed, "stable"
// puts the previous cycle order first and the rest by ascending RTT.
func orderCandidates(candidates []Candidate, order string, prevOrder []string) {
	switch order {
	case "speed":
		sort.SliceStable(candidates, func(i, j int) bool {
			return candidates[i].Selected.Speed > candidates[j].Selected.Speed
		})
	case "stable":
		orderStable(candidates, prevOrder)
	default:
		orderByRTT(candidates)
	}
}

// orderStable implements the stable ordering: tags present in prevOrder come
// first in their previous sequence, everything else follows by RTT. An empty
// prevOrder falls back to plain RTT order.
func orderStable(candidates []Candidate, prevOrder []string) {
	if len(prevOrder) == 0 {
		orderByRTT(candidates)
		return
	}
	rank := make(map[string]int, len(prevOrder))
	for i, tag := range prevOrder {
		if _, seen := rank[tag]; !seen {
			rank[tag] = i
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		ri, iPrev := rank[candidates[i].Tag]
		rj, jPrev := rank[candidates[j].Tag]
		switch {
		case iPrev && jPrev:
			return ri < rj
		case iPrev:
			return true
		case jPrev:
			return false
		default:
			return candidates[i].Selected.RTTMs < candidates[j].Selected.RTTMs
		}
	})
}

// orderByRTT sorts candidates by ascending RTT, preserving admission order
// on ties.
func orderByRTT(candidates []Candidate) {
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Selected.RTTMs < candidates[j].Selected.RTTMs
	})
}
