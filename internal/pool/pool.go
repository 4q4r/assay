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

// Selector is the rotation-pool selector.
type Selector struct {
	// Service is the primary service family; "" or ServiceAll means no
	// constraint.
	Service Service
	// Countries is the ISO-2 include list; empty means every country. The
	// empty selection country matches the "unknown" pseudo-location.
	Countries []string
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

// Match applies the selector to the admitted selection: admission (sel.Nodes
// only), service predicate, country filter, then RTT ascending order.
// geoByKey is keyed by SelectedNode.Key; a missing record yields a nil
// Candidate.Geo. Match never mutates sel or geoByKey.
func Match(sel *model.Selection, geoByKey map[string]*model.GeoRecord, s Selector) []Candidate {
	if sel == nil {
		return nil
	}
	candidates := make([]Candidate, 0, len(sel.Nodes))
	for _, sn := range sel.Nodes {
		gr := geoByKey[sn.Key]
		if !qualifiesService(s.Service, sn, gr) {
			continue
		}
		if !matchesCountry(s.Countries, sn.Country) {
			continue
		}
		candidates = append(candidates, Candidate{Key: sn.Key, Tag: sn.Tag, Selected: sn, Geo: gr})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Selected.RTTMs < candidates[j].Selected.RTTMs
	})
	return candidates
}

// qualifiesService dispatches one service family. Unknown families fail
// closed.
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

// matchesCountry applies the country include list. Comparison is case-insensitive;
// an empty country matches the "unknown" pseudo-location.
func matchesCountry(countries []string, country string) bool {
	if len(countries) == 0 {
		return true
	}
	value := country
	if value == "" {
		value = "unknown"
	}
	for _, entry := range countries {
		if strings.EqualFold(entry, value) {
			return true
		}
	}
	return false
}
