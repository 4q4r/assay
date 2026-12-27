package render_test

import (
	"encoding/json"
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

// TestCountryCaseVariantsMergeIntoOneBalancer pins the country-key
// normalization: raw SelectedNode.Country keys ("US" / "us") used to bucket
// separately while the tag functions lowercased both, emitting the same
// balancer tag twice (the xray "duplicate balancer tag" refusal) and a
// country selector in the wrong case ("pool-US-"). Every country tier must be
// ONE balancer over both spellings.
func TestCountryCaseVariantsMergeIntoOneBalancer(t *testing.T) {
	n1, s1 := mkSelected(t, "pool-us-01", "US", "New York", "us1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	n2, s2 := mkSelected(t, "pool-us-02", "us", "New York", "us2.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	m := doRender(t, []*model.Node{n1, n2}, &model.Selection{Nodes: []model.SelectedNode{s1, s2}})

	assert.Empty(t, duplicateBalancerTags(t, m),
		"country case variants share one lowercased tag namespace — no duplicates")
	country := balancerByTag(t, m, "pool_us")
	require.NotNil(t, country, "country balancer renders once for both spellings")
	assert.Equal(t, []any{"pool-us-"}, country["selector"],
		"country selector matches the lowercased outbound tags, not the raw spelling")
	assert.Equal(t, "pool_all", country["fallbackTag"])
	clean := balancerByTag(t, m, "pool_us_clean")
	require.NotNil(t, clean, "clean country tier renders once")
	assert.Equal(t, []any{"pool-us-01", "pool-us-02"}, clean["selector"],
		"clean country tier widened once over the merged country bucket")
	assert.Equal(t, "pool_us", clean["fallbackTag"])
	city := balancerByTag(t, m, "pool_us_new_york")
	require.NotNil(t, city, "city tier forms from the merged country+city bucket")
	assert.Equal(t, []any{"pool-us-01", "pool-us-02"}, city["selector"])
	assert.Equal(t, "pool_us", city["fallbackTag"])
}

// TestCityNamedCleanDoesNotCollideWithCountryCleanTier pins the reserved
// city-slug escape end-to-end: model.CitySlug("Clean") is "clean", which used
// to emit pool_us_clean for the city — the exact tag of the country clean
// tier (and pool_us_clean_clean, the city's clean tier). Both must render as
// distinct tags with unique names.
func TestCityNamedCleanDoesNotCollideWithCountryCleanTier(t *testing.T) {
	var nodes []*model.Node
	var sel []model.SelectedNode
	byHost := map[string]model.GeoRecord{}
	addClean := func(tag, host string) {
		n, sn, gr := mkUnlocked(t, tag, "us", "Clean", host, true, 5,
			model.UnlockYes, model.UnlockYes, "")
		nodes = append(nodes, n)
		sel = append(sel, sn)
		byHost[host] = gr
	}
	addClean("pool-us-01", "us1.example.com")
	addClean("pool-us-02", "us2.example.com")
	dirty, snDirty := mkSelected(t, "pool-us-03", "us", "New York", "us3.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nodes = append(nodes, dirty)
	sel = append(sel, snDirty)
	m := doRenderGeo(t, nodes, &model.Selection{Nodes: sel}, geoEvidence(nodes, byHost))

	cityTag := model.CityBalancerTag("us", "Clean")
	require.NotEqual(t, model.CleanCountryBalancerTag("us"), cityTag,
		"the city named Clean must not claim the country clean tag")
	require.NotEqual(t, model.CityBalancerTag("us", "Clean"), model.CleanCityBalancerTag("us", "Clean"))

	country := balancerByTag(t, m, "pool_us_clean")
	require.NotNil(t, country, "country clean tier renders")
	assert.Equal(t, []any{"pool-us-01", "pool-us-02"}, country["selector"],
		"country clean tier keeps its own selector")
	assert.Equal(t, "pool_us", country["fallbackTag"])

	city := balancerByTag(t, m, cityTag)
	require.NotNil(t, city, "the city named Clean renders under its escaped tag %s", cityTag)
	assert.Equal(t, []any{"pool-us-01", "pool-us-02"}, city["selector"])
	assert.Equal(t, "pool_us", city["fallbackTag"])

	cleanCity := balancerByTag(t, m, model.CleanCityBalancerTag("us", "Clean"))
	require.NotNil(t, cleanCity, "the clean city tier renders under its escaped tag")
	assert.Equal(t, []any{"pool-us-01", "pool-us-02"}, cleanCity["selector"])
	require.NotNil(t, balancerByTag(t, m, cityTag+"_chatgpt"), "city chatgpt tier renders")
	require.NotNil(t, balancerByTag(t, m, cityTag+"_netflix"), "city netflix tier renders")

	assert.Empty(t, duplicateBalancerTags(t, m),
		"every tier of the city named Clean must be distinct from the country tiers")
}

// TestReservedCountryCodeDoesNotClaimGlobalBalancer pins the reserved-code
// skip: a malformed country code that would render a global balancer tag
// ("all" -> pool_all, "unknown" -> pool_unknown) must not replace the global
// names with its own selector; the render warns and keeps the global tier.
func TestReservedCountryCodeDoesNotClaimGlobalBalancer(t *testing.T) {
	nAll, sAll := mkSelected(t, "pool-all-01", "all", "Nowhere", "all1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nUs, sUs := mkSelected(t, "pool-us-01", "us", "Now York", "us1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	m, warnings := doOwnRender(t, []*model.Node{nAll, nUs},
		&model.Selection{Nodes: []model.SelectedNode{sAll, sUs}}, nil)

	all := balancerByTag(t, m, model.PoolAllBalancerTag)
	require.NotNil(t, all, "the global pool_all balancer renders")
	assert.Equal(t, []any{"pool-"}, all["selector"], "global selector stays pool- (not pool-all-)")
	assert.Equal(t, "block", all["fallbackTag"])
	assert.Contains(t, warnings,
		`render: country code "all" skipped — collides with reserved global balancer tag space`)
	assert.Empty(t, duplicateBalancerTags(t, m))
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

// TestCountryCaseVariantsServiceTiersMerge pins country-key normalization on
// the service-quality tiers: raw "US" / "us" country spellings share one
// lowercased country+city bucket, so the country and city chatgpt/netflix
// balancers render once over both nodes — never as duplicate tags.
func TestCountryCaseVariantsServiceTiersMerge(t *testing.T) {
	var nodes []*model.Node
	var sel []model.SelectedNode
	byHost := map[string]model.GeoRecord{}
	add := func(tag, cc, host string) {
		n, sn, gr := mkUnlocked(t, tag, cc, "New York", host, true, 5,
			model.UnlockYes, model.UnlockYes, "")
		nodes = append(nodes, n)
		sel = append(sel, sn)
		byHost[host] = gr
	}
	add("pool-us-01", "US", "us1.example.com")
	add("pool-us-02", "Us", "us2.example.com")

	m := doRenderGeo(t, nodes, &model.Selection{Nodes: sel}, geoEvidence(nodes, byHost))

	assert.Empty(t, duplicateBalancerTags(t, m))
	both := []any{"pool-us-01", "pool-us-02"}
	for _, tier := range []string{
		"pool_us_chatgpt",
		"pool_us_netflix",
		"pool_us_new_york_chatgpt",
		"pool_us_new_york_netflix",
	} {
		bal := balancerByTag(t, m, tier)
		require.NotNil(t, bal, "tier %s renders once for both case spellings", tier)
		assert.Equal(t, both, bal["selector"], "tier %s spans both case spellings", tier)
		assert.Equal(t, "pool_us", bal["fallbackTag"], "tier %s chains to its parent country", tier)
	}
}

// TestUnknownPseudoCodeXXMapsToUnknownBalancer pins the xx pseudo-code
// contract: a literal "XX" country is the unknown-geo pseudo-location, never
// a real country bucket — it folds into pool_unknown (no pool_xx balancer)
// and its per-country inbound in-xx routes to pool_unknown.
func TestUnknownPseudoCodeXXMapsToUnknownBalancer(t *testing.T) {
	nXX, sXX := mkSelected(t, "pool-xx-01", "XX", "", "xx1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nUs, sUs := mkSelected(t, "pool-us-01", "us", "", "us1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nodes := []*model.Node{nXX, nUs}
	core := ownCore()
	core.PerCountryInbounds = true
	m := ownRender(t, &model.Selection{Nodes: []model.SelectedNode{sXX, sUs}}, core, nil, ownByKey(nodes))

	assert.Nil(t, balancerByTag(t, m, "pool_xx"), "the xx pseudo-code must not form a real country balancer")
	require.NotNil(t, balancerByTag(t, m, model.UnknownBalancerTag), "the xx nodes render pool_unknown")
	ownInbound(t, m, "in-xx")

	found := false
	for _, r := range ownRules(t, m) {
		tagged, _ := r["inboundTag"].([]any)
		if len(tagged) == 1 && tagged[0] == "in-xx" {
			found = true
			assert.Equal(t, model.UnknownBalancerTag, r["balancerTag"],
				"in-xx traffic rides the unknown pseudo-location balancer")
		}
	}
	require.True(t, found, "in-xx routing rule present")
	assert.Empty(t, duplicateBalancerTags(t, m))
}

// TestReservedCountryCodeSkippedInPerCountryInbounds pins the reserved-code
// skip on the D2 per-country surface: a country code "all" is skipped with
// the reserved-space warning and never creates an in-all inbound, while a
// real country keeps its inbound routed to its own balancer.
func TestReservedCountryCodeSkippedInPerCountryInbounds(t *testing.T) {
	nAll, sAll := mkSelected(t, "pool-all-01", "all", "Nowhere", "all1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nUs, sUs := mkSelected(t, "pool-us-01", "us", "New York", "us1.example.com", 2053,
		nodeOpts{network: "tcp", extra: map[string]string{"flow": "xtls-rprx-vision"}})
	nodes := []*model.Node{nAll, nUs}
	core := ownCore()
	core.PerCountryInbounds = true
	b, warnings, err := render.RenderOwnConfig(
		&model.Selection{Nodes: []model.SelectedNode{sAll, sUs}},
		core, nil, ownByKey(nodes), nil, render.Config{})
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))

	assert.Contains(t, warnings,
		`render: country code "all" skipped — collides with reserved global balancer tag space`)
	ownInbound(t, m, "in-us")

	for _, raw := range m["inbounds"].([]any) {
		im, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		assert.NotEqual(t, "in-all", im["tag"], "a reserved country code must not create a per-country inbound")
	}

	found := false
	for _, r := range ownRules(t, m) {
		tagged, _ := r["inboundTag"].([]any)
		if len(tagged) == 1 && tagged[0] == "in-us" {
			found = true
			assert.Equal(t, "pool_us", r["balancerTag"], "in-us traffic rides its country balancer")
		}
	}
	require.True(t, found, "in-us routing rule present")
}

// TestReservedUnknownCleanCodeDoesNotClaimUnknownCleanTier pins the
// unknown_clean reserved code: a country code "unknown_clean" can no longer
// claim the pool_unknown_clean balancer, which belongs to the unknown-geo
// pseudo-location alone.
func TestReservedUnknownCleanCodeDoesNotClaimUnknownCleanTier(t *testing.T) {
	nXx, sXx, gXx := mkUnlocked(t, "pool-xx-01", "", "", "xx1.example.com", true, 5,
		"", "", "")
	nReserved, sReserved, gReserved := mkUnlocked(t, "pool-unknown_clean-01", "unknown_clean", "", "uc1.example.com",
		false, 5, model.UnlockYes, model.UnlockYes, "")
	nodes := []*model.Node{nXx, nReserved}
	sel := &model.Selection{Nodes: []model.SelectedNode{sXx, sReserved}}
	geo := geoEvidence(nodes, map[string]model.GeoRecord{
		"xx1.example.com": gXx,
		"uc1.example.com": gReserved,
	})
	b, warnings, err := render.RenderOwnConfig(sel, ownCore(), nil, ownByKey(nodes), geo, render.Config{})
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))

	assert.Contains(t, warnings,
		`render: country code "unknown_clean" skipped — collides with reserved global balancer tag space`)
	assert.Empty(t, duplicateBalancerTags(t, m))
	assert.Nil(t, balancerByTag(t, m, "pool_unknown_clean_chatgpt"),
		"a reserved country code must not produce scoped chatgpt service tiers")
	assert.Nil(t, balancerByTag(t, m, "pool_unknown_clean_netflix"),
		"a reserved country code must not produce scoped netflix service tiers")
	clean := balancerByTag(t, m, "pool_unknown_clean")
	require.NotNil(t, clean, "the unknown-geo clean tier keeps the pool_unknown_clean tag")
	assert.Equal(t, []any{"pool-xx-01"}, clean["selector"],
		"pool_unknown_clean keeps the unknown-geo selector, not the reserved-code outbound")
}
