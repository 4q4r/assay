package render

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDedupeBalancersByTag pins the RenderOwnConfig last-line uniqueness
// guard: xray rejects a config with duplicate balancer tags, so a repeated tag
// must be dropped (first occurrence kept) and reported.
func TestDedupeBalancersByTag(t *testing.T) {
	in := []any{
		map[string]any{"tag": "pool_us", "selector": []any{"pool-us-"}},
		map[string]any{"tag": "pool_all", "selector": []any{"pool-"}},
		map[string]any{"tag": "pool_us", "selector": []any{"pool-us-01"}},
		"not-a-map",
		map[string]any{"tag": ""},
		map[string]any{"tag": "pool_us"},
	}
	out, dups := dedupeBalancersByTag(in)
	require.Len(t, out, 4, "first pool_us, pool_all, non-map and tagless entries survive")
	assert.Equal(t, []string{"pool_us", "pool_us"}, dups)
	assert.Equal(t, []any{"pool-us-"}, out[0].(map[string]any)["selector"],
		"the first occurrence wins")

	empty, noDups := dedupeBalancersByTag(nil)
	assert.Nil(t, empty)
	assert.Empty(t, noDups)

	unique, noDups := dedupeBalancersByTag([]any{
		map[string]any{"tag": "a"},
		map[string]any{"tag": "b"},
	})
	assert.Len(t, unique, 2)
	assert.Empty(t, noDups)
}

func TestDedupeRoutingBalancers(t *testing.T) {
	routing := map[string]any{"balancers": []any{
		map[string]any{"tag": "pool_us"},
		map[string]any{"tag": "pool_us"},
	}}
	warns := dedupeRoutingBalancers(routing)
	require.Len(t, warns, 1)
	assert.Contains(t, warns[0], `balancer tag "pool_us" dropped as duplicate`)
	balancers := routing["balancers"].([]any)
	require.Len(t, balancers, 1)

	assert.Nil(t, dedupeRoutingBalancers(map[string]any{}),
		"absent balancers list is a no-op")
}
