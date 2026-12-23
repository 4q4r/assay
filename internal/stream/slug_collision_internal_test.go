package stream

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// duplicateTags counts repeated balancer tags in a routing section.
func duplicateTags(routing map[string]any) []string {
	raw, ok := routing["balancers"].([]any)
	if !ok {
		return nil
	}
	seen := map[string]int{}
	for _, item := range raw {
		b, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := b["tag"].(string)
		seen[tag]++
	}
	var dups []string
	for tag, n := range seen {
		if n > 1 {
			dups = append(dups, fmt.Sprintf("%s x%d", tag, n))
		}
	}
	return dups
}

// TestReplaceRoutingPayloadHasUniqueBalancerTags pins the streaming side of
// the city slug collision (2026-12-19..23 journal: "AddRule: rpc error …
// app/router: duplicate balancer tag"). ReplaceRouting submits the rendered
// routing section through ONE non-append `xray api adrules`; the core's
// Router.ReloadRules then rebuilds its balancer map from the payload alone
// and rejects a repeated tag BEFORE storing anything. So the payload must
// never carry one balancer tag twice — whatever the city spellings are.
// "St Louis" and "St. Louis" are two model.CityKey groups sharing one
// model.CitySlug; each reaches the >= 2-node city tier here.
func TestReplaceRoutingPayloadHasUniqueBalancerTags(t *testing.T) {
	f := newFixture(t)
	client := newFakeClient()
	f.addNode(t, "us1.example.com", "us", "St Louis", nodeOpts{alive: true})
	f.addNode(t, "us2.example.com", "us", "St Louis", nodeOpts{alive: true})
	f.addNode(t, "us3.example.com", "us", "St. Louis", nodeOpts{alive: true})
	f.addNode(t, "us4.example.com", "us", "St. Louis", nodeOpts{alive: true})
	sess := f.open(t, client)
	for _, n := range f.nodes {
		settleAlive(t, sess, n, 100)
	}

	// poolTags and the lastRules read each take the client lock themselves —
	// never hold client.mu across them (the mutex is not reentrant).
	require.Len(t, client.poolTags(), 4, "all four nodes are streamed into the running set")
	require.Positive(t, client.counts().routing, "the cycle replaced the routing section")
	client.mu.Lock()
	lastRules := client.lastRules
	client.mu.Unlock()
	require.NotNil(t, lastRules, "the payload's routing section was captured")

	// Positive control: the merged city balancer is present once with both
	// spellings in its selector (all four nodes). This keeps the duplicate-tag
	// assertion below from passing vacuously if balancers disappear from the
	// routing payload.
	rawBalancers, ok := lastRules["balancers"].([]any)
	require.True(t, ok, "routing payload carries a balancers list")
	var stLouis map[string]any
	stLouisCount := 0
	for _, item := range rawBalancers {
		b, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if b["tag"] == "pool_us_st_louis" {
			stLouis = b
			stLouisCount++
		}
	}
	require.Equal(t, 1, stLouisCount, "merged city balancer pool_us_st_louis is present exactly once")
	require.NotNil(t, stLouis, "merged city balancer pool_us_st_louis exists")
	assert.ElementsMatch(t, []any{"pool-us-01", "pool-us-02", "pool-us-03", "pool-us-04"}, stLouis["selector"],
		"merged city balancer spans both spellings (all four nodes)")

	assert.Empty(t, duplicateTags(lastRules),
		"the ReplaceRouting payload repeats a balancer tag — xray app/router rejects the whole replace")
}
