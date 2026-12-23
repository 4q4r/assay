package render_test

import (
	"fmt"
	"testing"

	"assay/internal/model"
	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// duplicateBalancerTags returns every routing.balancers tag the render emits
// more than once, with its multiplicity — the exact condition xray's
// app/router refuses ("duplicate balancer tag", Router.ReloadRules) both at
// instance creation (`xray run -test`, the activation gate) and on a
// non-append `api adrules` replace (the streaming ReplaceRouting payload).
func duplicateBalancerTags(t *testing.T, m map[string]any) map[string]int {
	t.Helper()
	seen := map[string]int{}
	for _, b := range balancersOf(t, m) {
		tag, _ := b["tag"].(string)
		seen[tag]++
	}
	dups := map[string]int{}
	for tag, n := range seen {
		if n > 1 {
			dups[tag] = n
		}
	}
	return dups
}

// slugCollisionSelection builds the production shape of 2026-12-22/23: two
// distinct model.CityKey groups of one country that share one model.CitySlug
// ("St Louis" / "St. Louis"), each at the >= 2-node city tier minimum, all
// four clean with checked ChatGPT/Netflix verdicts (so the clean and service
// city tiers render too), plus one flags-dirty node in another city so the
// render is not in only-clean mode (which suppresses the clean tiers).
func slugCollisionSelection(t *testing.T) ([]*model.Node, *model.Selection, map[string]*model.GeoRecord) {
	t.Helper()
	var nodes []*model.Node
	var sel []model.SelectedNode
	byHost := map[string]model.GeoRecord{}
	add := func(tag, city, host string) {
		n, sn, gr := mkUnlocked(t, tag, "us", city, host, true, 5,
			model.UnlockYes, model.UnlockYes, "")
		nodes = append(nodes, n)
		sel = append(sel, sn)
		byHost[host] = gr
	}
	add("pool-us-01", "St Louis", "us1.example.com")
	add("pool-us-02", "St Louis", "us2.example.com")
	add("pool-us-03", "St. Louis", "us3.example.com")
	add("pool-us-04", "St. Louis", "us4.example.com")
	// The dirty sibling keeps only-clean mode off (clean tiers must render).
	dirty, snDirty := mkSelected(t, "pool-us-05", "us", "New York", "us5.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nodes = append(nodes, dirty)
	sel = append(sel, snDirty)

	return nodes, &model.Selection{Nodes: sel}, geoEvidence(nodes, byHost)
}

// TestCityBalancerMergesSlugEquivalentSpellings pins the tag-uniqueness
// invariant of the routing surface. model.CityKey folds case only, while
// model.CitySlug also drops punctuation, so "St Louis" and "St. Louis" are
// two grouping keys with ONE tag. Two buckets behind one tag made the
// renderer emit the same balancer tag twice (all-city, clean-city and both
// service-city tiers), which xray rejects — the 2026-12-19..23 journal
// failures (`-test gate failed … exit status 23` and streaming's
// `AddRule … duplicate balancer tag`).
func TestCityBalancerMergesSlugEquivalentSpellings(t *testing.T) {
	nodes, sel, geo := slugCollisionSelection(t)
	m := doRenderGeo(t, nodes, sel, geo)

	// Precondition: the two spellings ARE distinct grouping keys and DO
	// share one slug (otherwise this test pins nothing).
	require.NotEqual(t, model.CityKey("St Louis"), model.CityKey("St. Louis"))
	require.Equal(t, model.CitySlug("St Louis"), model.CitySlug("St. Louis"))

	all := []any{"pool-us-01", "pool-us-02", "pool-us-03", "pool-us-04"}
	for _, tier := range []string{
		"pool_us_st_louis", "pool_us_st_louis_clean",
		"pool_us_st_louis_chatgpt", "pool_us_st_louis_netflix",
	} {
		bal := balancerByTag(t, m, tier)
		require.NotNil(t, bal, "tier %s renders for the merged city", tier)
		assert.Equal(t, all, bal["selector"],
			"tier %s spans BOTH spellings — one city, one bucket", tier)
		assert.Equal(t, "pool_us", bal["fallbackTag"], "tier %s chains to its parent country", tier)
	}

	// The invariant the core enforces: one tag, one balancer — on every tier.
	assert.Empty(t, duplicateBalancerTags(t, m),
		"rendered balancer tags must be unique (xray app/router: duplicate balancer tag)")
}

// TestRouteTargetedCityServiceTierWidensUnderMergedCityTag pins the second
// site of the slug collision: the bucket-wide display spelling that names a
// WIDENED city service tier. A city service tier is widened when none of the
// city's nodes qualifies for the service (here: every node is CHECKED
// blocked for Netflix), so its tag cannot come from a qualifying subset and
// must be built from the merged bucket itself. "St Louis" and "St. Louis"
// share the tag pool_us_st_louis_netflix: an owner pool_route into it must
// resolve to a balancer that carries the merged city (widened to the parent
// country's live set) instead of silently degrading the route to block.
func TestRouteTargetedCityServiceTierWidensUnderMergedCityTag(t *testing.T) {
	var nodes []*model.Node
	var sel []model.SelectedNode
	byHost := map[string]model.GeoRecord{}
	add := func(tag, city, host string) {
		n, sn, gr := mkNE(t, tag, "us", city, host, true, -1,
			model.MediaUnlockStatus{Netflix: model.UnlockBlocked})
		nodes = append(nodes, n)
		sel = append(sel, sn)
		byHost[host] = gr
	}
	add("pool-us-01", "St Louis", "us1.example.com")
	add("pool-us-02", "St Louis", "us2.example.com")
	add("pool-us-03", "St. Louis", "us3.example.com")
	add("pool-us-04", "St. Louis", "us4.example.com")

	routes := []render.PoolRoute{
		{Balancer: "pool_us_st_louis_netflix", Domains: []string{"domain:example.com"}},
	}
	warnings, _, m := renderGeo(t, nodes, &model.Selection{Nodes: sel},
		neverEmptyGeo(nodes, byHost), routes)

	// Fixture: the two spellings are ONE city in this render.
	all := []any{"pool-us-01", "pool-us-02", "pool-us-03", "pool-us-04"}
	city := balancerByTag(t, m, "pool_us_st_louis")
	require.NotNil(t, city, "the slug-merged city forms its base city balancer")
	assert.Equal(t, all, city["selector"], "the base city balancer spans both spellings")

	// The owner's route target must resolve: the tier is emitted under the
	// merged city's tag, widened to the parent country's live set (which is
	// exactly the merged city here), and chains to its parent country.
	tier := balancerByTag(t, m, "pool_us_st_louis_netflix")
	require.NotNil(t, tier,
		"route-targeted city service tier with an empty strict subset must widen under its own tag")
	assert.Equal(t, all, tier["selector"], "the widened tier carries the merged city")
	assert.Equal(t, "pool_us", tier["fallbackTag"], "the widened tier chains to its parent country")
	assert.Contains(t, warnings,
		"balancer pool_us_st_louis_netflix empty in selection — widened to pool_us live set (4 nodes)")
	assert.NotContains(t, warnings,
		`pool route balancer "pool_us_st_louis_netflix" not rendered -> block`,
		"the route target resolves — it must not silently degrade to block")
}

// TestCitylessNodesDoNotFormUnknownCityTier pins the empty-city rule of
// cityBucketKey: a node with no city keeps the empty bucket key (the country
// scope), so no city tier is ever formed for it. CitySlug("") is "unknown", so
// grouping by the slug alone would emit phantom pool_<cc>_unknown city, clean,
// and service tiers for every country with >= 2 city-less nodes.
func TestCitylessNodesDoNotFormUnknownCityTier(t *testing.T) {
	for _, city := range []string{"", "   "} {
		t.Run(fmt.Sprintf("city=%q", city), func(t *testing.T) {
			n1, sn1, g1 := mkUnlocked(t, "pool-us-01", "us", city, "us1.example.com", true, 5,
				model.UnlockYes, model.UnlockYes, "")
			n2, sn2, g2 := mkUnlocked(t, "pool-us-02", "us", city, "us2.example.com", true, 5,
				model.UnlockYes, model.UnlockYes, "")
			nodes := []*model.Node{n1, n2}
			sel := &model.Selection{Nodes: []model.SelectedNode{sn1, sn2}}
			m := doRenderGeo(t, nodes, sel, geoEvidence(nodes, map[string]model.GeoRecord{
				"us1.example.com": g1, "us2.example.com": g2,
			}))

			require.NotNil(t, balancerByTag(t, m, "pool_us"), "country tier carries the city-less nodes")
			country := balancerByTag(t, m, "pool_us_chatgpt")
			require.NotNil(t, country, "country service tier carries the city-less nodes")
			require.Equal(t, []any{"pool-us-01", "pool-us-02"}, country["selector"])

			for _, tier := range []string{
				"pool_us_unknown",
				"pool_us_unknown_clean",
				"pool_us_unknown_chatgpt",
				"pool_us_unknown_netflix",
			} {
				assert.Nil(t, balancerByTag(t, m, tier), "city-less nodes must not form the city tier %s", tier)
			}
		})
	}
}
