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

// matchFixture builds one admitted selection and its geo map.
func matchFixture() (*model.Selection, map[string]*model.GeoRecord) {
	sel := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-de-01", Key: "k-de1", Country: "de", City: "Berlin", RTTMs: 40, Speed: 5_000_000, IsClean: true},
		{Tag: "pool-de-02", Key: "k-de2", Country: "de", City: "Frankfurt", RTTMs: 20, Speed: 1_000_000, IsClean: false},
		{Tag: "pool-nl-01", Key: "k-nl1", Country: "nl", City: "Amsterdam", RTTMs: 120, Speed: 3_000_000, IsClean: true},
		{Tag: "pool-us-01", Key: "k-us1", Country: "us", City: "Seattle", RTTMs: 10, Speed: 9_000_000, IsClean: false},
		{Tag: "pool-xx-01", Key: "k-xx1", Country: "", City: "", RTTMs: 5, Speed: 500_000, IsClean: true},
		{Tag: "pool-xx-02", Key: "k-xx2", Country: "", City: "", RTTMs: 200, Speed: 4_000_000, IsClean: false},
	}}
	geo := map[string]*model.GeoRecord{
		"k-de1": {RiskScore: 10, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockYes, Netflix: model.UnlockNetflixFull, YouTubeRegion: "DE"}},
		"k-de2": {RiskScore: 40, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockBlocked, Netflix: model.UnlockUnknown, YouTubeRegion: model.UnlockBlocked}},
		"k-nl1": {RiskScore: -1, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockUnknown, Netflix: model.UnlockNetflixOriginals, YouTubeRegion: "US"}},
		"k-us1": {RiskScore: 30, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockAppOnly, Netflix: model.UnlockBlocked, YouTubeRegion: "US"}},
		"k-xx1": {RiskScore: 5, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: "", Netflix: "", YouTubeRegion: ""}},
		"k-xx2": {RiskScore: 99, MediaUnlocks: model.MediaUnlockStatus{ChatGPT: model.UnlockWebOnly, Netflix: model.UnlockBlocked, YouTubeRegion: model.UnlockUnknown}},
	}
	return sel, geo
}

func tagsOf(candidates []Candidate) []string {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		out = append(out, c.Tag)
	}
	return out
}

func TestMatchServiceAndCountryAND(t *testing.T) {
	sel, geo := matchFixture()
	got := Match(sel, geo, Selector{Service: ServiceClean, Countries: []string{"de"}})
	assert.Equal(t, []string{"pool-de-01"}, tagsOf(got))
}

func TestMatchLowestRTTFirst(t *testing.T) {
	sel, geo := matchFixture()
	got := Match(sel, geo, Selector{Service: ServiceAll})
	assert.Equal(t, []string{"pool-xx-01", "pool-us-01", "pool-de-02", "pool-de-01", "pool-nl-01", "pool-xx-02"}, tagsOf(got))
}

func TestMatchAdmissionBoundary(t *testing.T) {
	sel := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-de-01", Key: "k-admitted", Country: "de", City: "Berlin", RTTMs: 40, Speed: 1_000_000, IsClean: true},
	}}
	geo := map[string]*model.GeoRecord{
		"k-admitted": {RiskScore: 1},
		"k-rejected": {RiskScore: 0},
	}

	got := Match(sel, geo, Selector{Service: ServiceClean})
	require.Len(t, got, 1)
	assert.Equal(t, "pool-de-01", got[0].Tag)
	assert.Equal(t, "k-admitted", got[0].Key)

	assert.Empty(t, Match(&model.Selection{}, geo, Selector{}), "no admitted nodes means no candidates")
	assert.Empty(t, Match(nil, geo, Selector{}), "nil selection is an empty pool, not a panic")
}

func TestMatchDoesNotMutateSelection(t *testing.T) {
	sel, geo := matchFixture()
	nodesBefore := make([]model.SelectedNode, len(sel.Nodes))
	copy(nodesBefore, sel.Nodes)
	geoBefore := make(map[string]*model.GeoRecord, len(geo))
	maps.Copy(geoBefore, geo)

	got := Match(sel, geo, Selector{Service: ServiceAll})
	require.NotEmpty(t, got)

	assert.Equal(t, nodesBefore, sel.Nodes, "selection nodes must not be reordered or truncated")
	assert.Equal(t, geoBefore, geo, "geo map must not be rewritten")

	got[0].Selected.Tag = "mutated"
	assert.Equal(t, "pool-xx-01", sel.Nodes[4].Tag, "candidate selection must be a copy")
	assert.Same(t, geo["k-xx1"], got[0].Geo, "geo pointer is shared read-only evidence")
}
