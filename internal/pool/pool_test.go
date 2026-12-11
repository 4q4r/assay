package pool

import (
	"maps"
	"testing"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verdictCase is one unlock-vocabulary row: the stored verdict and whether it
// enters the service's rotation pool.
type verdictCase struct {
	verdict string
	want    bool
}

// verdictName renders a stable subtest name for a verdict ("" is the
// unchecked state, not an empty test name).
func verdictName(verdict string) string {
	if verdict == "" {
		return "unchecked"
	}
	return verdict
}

// TestQualifiesCleanMatrix pins the clean-family predicate: flags verdict
// plus the approved risk band, with unchecked evidence keeping flags-only
// membership (owner ruling 2026-11-04).
func TestQualifiesCleanMatrix(t *testing.T) {
	cases := []struct {
		name  string
		clean bool
		gr    *model.GeoRecord
		want  bool
	}{
		{"clean flags, no geo record", true, nil, true},
		{"clean flags, risk unchecked", true, &model.GeoRecord{RiskScore: -1}, true},
		{"clean flags, risk zero", true, &model.GeoRecord{RiskScore: 0}, true},
		{"clean flags, risk at band edge", true, &model.GeoRecord{RiskScore: 25}, true},
		{"clean flags, risk above band", true, &model.GeoRecord{RiskScore: 26}, false},
		{"clean flags, risk far above band", true, &model.GeoRecord{RiskScore: 100}, false},
		{"dirty flags, no geo record", false, nil, false},
		{"dirty flags, low risk", false, &model.GeoRecord{RiskScore: 1}, false},
		{"dirty flags, risk unchecked", false, &model.GeoRecord{RiskScore: -1}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sn := model.SelectedNode{IsClean: tc.clean}
			assert.Equal(t, tc.want, QualifiesClean(sn, tc.gr))
		})
	}
}

// runVerdictMatrix drives one service predicate over its stored-verdict rows
// and asserts the nil-geo fail-closed case.
func runVerdictMatrix(
	t *testing.T, name string, cases []verdictCase, mu func(string) model.MediaUnlockStatus,
	pred func(model.SelectedNode, *model.GeoRecord) bool,
) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		for _, tc := range cases {
			t.Run(verdictName(tc.verdict), func(t *testing.T) {
				gr := &model.GeoRecord{MediaUnlocks: mu(tc.verdict)}
				assert.Equal(t, tc.want, pred(model.SelectedNode{}, gr))
			})
		}
		assert.False(t, pred(model.SelectedNode{}, nil), "nil geo never qualifies")
	})
}

// TestQualifiesServiceVerdictMatrix pins the LIVE render matrix (owner
// contract 2026-11-18, internal/render/render_service_pools_test.go:
// TestServicePoolVerdictMatrix): a checked verdict qualifies unless it is
// exactly "blocked"; unchecked ("" — the battery never ran) stays out.
// Design §6.2's "exactly yes/full" shorthand is stale; this matrix and the
// render parity test are authoritative.
func TestQualifiesServiceVerdictMatrix(t *testing.T) {
	runVerdictMatrix(t, "chatgpt", []verdictCase{
		{model.UnlockYes, true},
		{model.UnlockWebOnly, true},
		{model.UnlockAppOnly, true},
		{model.UnlockUnknown, true},
		{model.UnlockBlocked, false},
		{"", false},
	}, func(verdict string) model.MediaUnlockStatus {
		return model.MediaUnlockStatus{ChatGPT: verdict, CheckedAt: "2026-11-18T00:00:00Z"}
	}, QualifiesChatGPT)

	runVerdictMatrix(t, "netflix", []verdictCase{
		{model.UnlockNetflixFull, true},
		{model.UnlockNetflixOriginals, true},
		{model.UnlockUnknown, true},
		{model.UnlockBlocked, false},
		{"", false},
	}, func(verdict string) model.MediaUnlockStatus {
		return model.MediaUnlockStatus{Netflix: verdict, CheckedAt: "2026-11-18T00:00:00Z"}
	}, QualifiesNetflix)

	runVerdictMatrix(t, "youtube", []verdictCase{
		{"DE", true},
		{model.UnlockUnknown, true},
		{model.UnlockBlocked, false},
		{"", false},
	}, func(verdict string) model.MediaUnlockStatus {
		return model.MediaUnlockStatus{YouTubeRegion: verdict, CheckedAt: "2026-11-18T00:00:00Z"}
	}, QualifiesYouTube)

	t.Run("dimension isolation", func(t *testing.T) {
		gr := &model.GeoRecord{MediaUnlocks: model.MediaUnlockStatus{
			ChatGPT:       model.UnlockYes,
			Netflix:       model.UnlockBlocked,
			YouTubeRegion: model.UnlockBlocked,
		}}
		assert.True(t, QualifiesChatGPT(model.SelectedNode{}, gr))
		assert.False(t, QualifiesNetflix(model.SelectedNode{}, gr))
		assert.False(t, QualifiesYouTube(model.SelectedNode{}, gr))
	})
}

// matchFixture is the shared selection+geo fixture for the Match tests: six
// admitted nodes covering both clean verdicts, every service family, the
// unknown-country pseudo-location, mixed cities and distinct quality values.
func matchFixture() (*model.Selection, map[string]*model.GeoRecord) {
	sel := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-de-01", Key: "k-de1", Country: "de", City: "Berlin", RTTMs: 100, Speed: 5_000_000, IsClean: true},
		{Tag: "pool-de-02", Key: "k-de2", Country: "de", City: "berlin", RTTMs: 50, Speed: 1_000_000},
		{Tag: "pool-nl-01", Key: "k-nl1", Country: "nl", City: "Amsterdam", RTTMs: 200, Speed: 2_000_000, IsClean: true},
		{Tag: "pool-us-01", Key: "k-us1", Country: "us", City: "Seattle", RTTMs: 30, Speed: 10_000_000},
		{Tag: "pool-xx-01", Key: "k-xx1", Country: "", City: "", RTTMs: 10, Speed: 500_000, IsClean: true},
		{Tag: "pool-xx-02", Key: "k-xx2", Country: "", City: "", RTTMs: 300, Speed: 3_000_000},
	}}
	geo := map[string]*model.GeoRecord{
		"k-de1": {RiskScore: 10, MediaUnlocks: model.MediaUnlockStatus{
			ChatGPT: model.UnlockYes, Netflix: model.UnlockNetflixFull, YouTubeRegion: "DE",
		}},
		"k-de2": {RiskScore: 30, MediaUnlocks: model.MediaUnlockStatus{
			ChatGPT: model.UnlockBlocked, Netflix: model.UnlockUnknown, YouTubeRegion: model.UnlockBlocked,
		}},
		"k-nl1": {RiskScore: -1, MediaUnlocks: model.MediaUnlockStatus{
			ChatGPT: model.UnlockUnknown, Netflix: model.UnlockNetflixOriginals, YouTubeRegion: "US",
		}},
		"k-us1": {RiskScore: 40, MediaUnlocks: model.MediaUnlockStatus{
			ChatGPT: model.UnlockAppOnly, Netflix: model.UnlockBlocked, YouTubeRegion: "US",
		}},
		"k-xx1": {RiskScore: 5},
		"k-xx2": {RiskScore: -1, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockYes}},
	}
	return sel, geo
}

// tagsOf flattens the candidate stream into its tags.
func tagsOf(candidates []Candidate) []string {
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.Tag
	}
	return out
}

// TestMatchSelectorPrecedence pins the §6.2 order of operations: admission,
// service predicate, geo filters (exclude wins, unknown is a valid
// location), quality filters, ordering, then limit truncation.
func TestMatchSelectorPrecedence(t *testing.T) {
	sel, geo := matchFixture()

	cases := []struct {
		name string
		s    Selector
		prev []string
		want []string
	}{
		{
			name: "default order is rtt ascending",
			s:    Selector{Service: ServiceAll},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "service clean",
			s:    Selector{Service: ServiceClean, Order: "rtt"},
			want: []string{"pool-xx-01", "pool-de-01", "pool-nl-01"},
		},
		{
			name: "service chatgpt",
			s:    Selector{Service: ServiceChatGPT, Order: "rtt"},
			want: []string{"pool-us-01", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "service netflix",
			s:    Selector{Service: ServiceNetflix, Order: "rtt"},
			want: []string{"pool-de-02", "pool-de-01", "pool-nl-01"},
		},
		{
			name: "service youtube",
			s:    Selector{Service: ServiceYouTube, Order: "rtt"},
			want: []string{"pool-us-01", "pool-de-01", "pool-nl-01"},
		},
		{
			name: "service list AND by default",
			s:    Selector{Services: []Service{ServiceClean, ServiceChatGPT}, Order: "rtt"},
			want: []string{"pool-de-01", "pool-nl-01"},
		},
		{
			name: "singular service combines with the list in AND mode",
			s:    Selector{Service: ServiceClean, Services: []Service{ServiceChatGPT}, ServiceMode: "all", Order: "rtt"},
			want: []string{"pool-de-01", "pool-nl-01"},
		},
		{
			name: "service list OR in any mode",
			s:    Selector{Services: []Service{ServiceClean, ServiceChatGPT}, ServiceMode: "any", Order: "rtt"},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "country include",
			s:    Selector{Countries: []string{"de"}, Order: "rtt"},
			want: []string{"pool-de-02", "pool-de-01"},
		},
		{
			name: "unknown is a valid country",
			s:    Selector{Countries: []string{"unknown"}, Order: "rtt"},
			want: []string{"pool-xx-01", "pool-xx-02"},
		},
		{
			name: "country exclude wins over include",
			s:    Selector{Countries: []string{"de"}, ExcludeCountries: []string{"de"}, Order: "rtt"},
			want: []string{},
		},
		{
			name: "country exclude without include",
			s:    Selector{ExcludeCountries: []string{"nl"}, Order: "rtt"},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01", "pool-xx-02"},
		},
		{
			name: "city include is case-insensitive",
			s:    Selector{Cities: []string{"BERLIN"}, Order: "rtt"},
			want: []string{"pool-de-02", "pool-de-01"},
		},
		{
			name: "city exclude wins over include",
			s:    Selector{Cities: []string{"berlin"}, ExcludeCities: []string{"Berlin"}, Order: "rtt"},
			want: []string{},
		},
		{
			name: "min speed filter is inclusive",
			s:    Selector{MinSpeedBPS: 2_000_000, Order: "rtt"},
			want: []string{"pool-us-01", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "max rtt filter is inclusive",
			s:    Selector{MaxRTTMS: 100, Order: "rtt"},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01"},
		},
		{
			name: "speed descending",
			s:    Selector{Order: "speed"},
			want: []string{"pool-us-01", "pool-de-01", "pool-xx-02", "pool-nl-01", "pool-de-02", "pool-xx-01"},
		},
		{
			name: "stable puts the previous order first",
			s:    Selector{Order: "stable"},
			prev: []string{"pool-xx-02", "pool-missing", "pool-us-01"},
			want: []string{"pool-xx-02", "pool-us-01", "pool-xx-01", "pool-de-02", "pool-de-01", "pool-nl-01"},
		},
		{
			name: "stable without previous order falls back to rtt",
			s:    Selector{Order: "stable"},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "limit truncates after rtt ordering",
			s:    Selector{Order: "rtt", Limit: 2},
			want: []string{"pool-xx-01", "pool-us-01"},
		},
		{
			name: "limit zero means no limit",
			s:    Selector{Order: "rtt", Limit: 0},
			want: []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01", "pool-nl-01", "pool-xx-02"},
		},
		{
			name: "limit truncates after speed ordering",
			s:    Selector{Order: "speed", Limit: 2},
			want: []string{"pool-us-01", "pool-de-01"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tagsOf(Match(sel, geo, tc.s, tc.prev)))
		})
	}
}

// TestMatchAdmissionBoundary pins precedence step 1: selection.json is the
// only admission source — a qualifying geo record for a node that was not
// admitted can never enter the rotation pool.
func TestMatchAdmissionBoundary(t *testing.T) {
	sel := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-de-01", Key: "k-admitted", Country: "de", City: "Berlin", RTTMs: 40, Speed: 1_000_000, IsClean: true},
	}}
	geo := map[string]*model.GeoRecord{
		"k-admitted": {RiskScore: 1},
		"k-rejected": {RiskScore: 0},
	}

	got := Match(sel, geo, Selector{Service: ServiceClean, Order: "rtt"}, nil)
	require.Len(t, got, 1)
	assert.Equal(t, "pool-de-01", got[0].Tag)
	assert.Equal(t, "k-admitted", got[0].Key)

	assert.Empty(t, Match(&model.Selection{}, geo, Selector{}, nil), "no admitted nodes means no candidates")
	assert.Empty(t, Match(nil, geo, Selector{}, nil), "nil selection is an empty pool, not a panic")
}

// TestMatchDoesNotMutateSelection pins the pure-function contract: Match
// may sort, filter and truncate only its own candidate slice.
func TestMatchDoesNotMutateSelection(t *testing.T) {
	sel, geo := matchFixture()
	nodesBefore := make([]model.SelectedNode, len(sel.Nodes))
	copy(nodesBefore, sel.Nodes)
	geoBefore := make(map[string]*model.GeoRecord, len(geo))
	maps.Copy(geoBefore, geo)
	prev := []string{"pool-us-01", "pool-xx-02"}
	prevBefore := append([]string(nil), prev...)

	got := Match(sel, geo, Selector{Order: "stable", Limit: 2}, prev)
	require.Len(t, got, 2)

	assert.Equal(t, nodesBefore, sel.Nodes, "selection nodes must not be reordered or truncated")
	assert.Equal(t, prevBefore, prev, "previous order must not be reordered")
	assert.Equal(t, geoBefore, geo, "geo map must not be rewritten")

	got[0].Selected.Tag = "mutated"
	assert.Equal(t, "pool-us-01", sel.Nodes[3].Tag, "candidate selection must be a copy")
	assert.Same(t, geo["k-us1"], got[0].Geo, "geo pointer is shared read-only evidence")
}
