package render_test

import (
	"sort"
	"testing"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// balancerSelector returns the explicit selector tag list of a rendered
// balancer, or nil when the balancer was not rendered.
func balancerSelector(t *testing.T, m map[string]any, tag string) []string {
	t.Helper()
	routing, ok := m["routing"].(map[string]any)
	require.True(t, ok, "routing block present")
	balancers, ok := routing["balancers"].([]any)
	require.True(t, ok, "balancers array present")
	for _, raw := range balancers {
		balancer, ok := raw.(map[string]any)
		require.True(t, ok, "balancer object")
		if balancer["tag"] != tag {
			continue
		}
		rawSelector, ok := balancer["selector"].([]any)
		require.True(t, ok, "selector array present")
		selectors := make([]string, len(rawSelector))
		for i, entry := range rawSelector {
			value, ok := entry.(string)
			require.True(t, ok, "selector entries are tags")
			selectors[i] = value
		}
		return selectors
	}
	return nil
}

// TestRenderPoolParity pins the extraction contract: for one fixture
// selection+geo, the tag set render places in each global service balancer
// equals the tag set pool.Match returns for the same service selector. It is
// the only proof that the rotation pool cannot drift from the render tiers.
func TestRenderPoolParity(t *testing.T) {
	de1, sde1, gde1 := mkUnlocked(t, "pool-de-01", "de", "Berlin", "de1.example.com",
		true, 10, model.UnlockYes, model.UnlockNetflixFull, "DE")
	de2, sde2, gde2 := mkUnlocked(t, "pool-de-02", "de", "Frankfurt", "de2.example.com",
		false, 40, model.UnlockBlocked, model.UnlockUnknown, model.UnlockBlocked)
	nl1, snl1, gnl1 := mkUnlocked(t, "pool-nl-01", "nl", "Amsterdam", "nl1.example.com",
		true, -1, model.UnlockUnknown, model.UnlockNetflixOriginals, "US")
	us1, sus1, gus1 := mkUnlocked(t, "pool-us-01", "us", "Seattle", "us1.example.com",
		false, 30, model.UnlockAppOnly, model.UnlockBlocked, "US")
	xx1, sxx1, gxx1 := mkUnlocked(t, "pool-xx-01", "", "", "xx1.example.com",
		true, 5, "", "", "")
	us2, sus2, gus2 := mkUnlocked(t, "pool-us-02", "us", "New York", "us2.example.com",
		true, 26, model.UnlockWebOnly, model.UnlockNetflixFull, model.UnlockUnknown)

	nodes := []*model.Node{de1, de2, nl1, us1, xx1, us2}
	sel := &model.Selection{Nodes: []model.SelectedNode{sde1, sde2, snl1, sus1, sxx1, sus2}}

	// Render joins geo evidence through the node identity (scheme|host|port);
	// pool.Match receives the same records keyed by the selection key, as its
	// contract specifies.
	renderGeo := geoEvidence(nodes, map[string]model.GeoRecord{
		"de1.example.com": gde1,
		"de2.example.com": gde2,
		"nl1.example.com": gnl1,
		"us1.example.com": gus1,
		"xx1.example.com": gxx1,
		"us2.example.com": gus2,
	})
	selGeo := map[string]*model.GeoRecord{
		sde1.Key: &gde1,
		sde2.Key: &gde2,
		snl1.Key: &gnl1,
		sus1.Key: &gus1,
		sxx1.Key: &gxx1,
		sus2.Key: &gus2,
	}

	m := doRenderGeo(t, nodes, sel, renderGeo)

	services := []struct {
		name    string
		service pool.Service
		tag     string
	}{
		{"clean", pool.ServiceClean, "pool_clean"},
		{"chatgpt", pool.ServiceChatGPT, "pool_chatgpt"},
		{"netflix", pool.ServiceNetflix, "pool_netflix"},
		{"youtube", pool.ServiceYouTube, "pool_youtube"},
	}
	for _, tc := range services {
		t.Run(tc.name, func(t *testing.T) {
			rendered := balancerSelector(t, m, tc.tag)
			require.NotNil(t, rendered, "render must emit %s for this fixture", tc.tag)
			sort.Strings(rendered)

			matched := make([]string, 0, len(sel.Nodes))
			for _, candidate := range pool.Match(sel, selGeo, pool.Selector{Service: tc.service}, nil) {
				matched = append(matched, candidate.Tag)
			}
			sort.Strings(matched)

			assert.Equal(t, rendered, matched, "%s membership must match pool.Match", tc.tag)
		})
	}
}
