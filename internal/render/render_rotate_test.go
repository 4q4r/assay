package render_test

// Rotation render pins (design §5.2–§5.4, §11.3, §18.3): the disabled render
// is byte-identical to the baseline, and the enabled render adds exactly the
// slot surface — the loopback in-rot HTTP inbound with an ARRAY of slot
// accounts (v26.11.9 HTTPServerConfig.Accounts is []*HTTPAccount), one
// leastLoad balancer per slot whose selector matches no outbound and whose
// fallback is block (override-only picking, fail closed), one user-scoped
// rule per slot inserted after the api rule and before the pool routes, and
// an observatory block even when the selection is empty (leastLoad and the
// fallback strategy require the observatory feature at core build).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"assay/internal/model"
	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateAccounts builds the caller-supplied slot credential map: slot i is
// user rot-<i> with the verbatim password pass-<i>.
func rotateAccounts(slots int) map[string]string {
	accounts := make(map[string]string, slots)
	for i := range slots {
		accounts[fmt.Sprintf("rot-%d", i)] = fmt.Sprintf("pass-%d", i)
	}
	return accounts
}

// rotateRenderBytes renders the own config with the given rotation input and
// returns the raw bytes — byte identity is asserted on these.
func rotateRenderBytes(t *testing.T, nodes []*model.Node, sel *model.Selection,
	rotation *render.RotationRender, routes []render.PoolRoute,
) []byte {
	t.Helper()
	byKey := map[string]*model.Node{}
	for _, n := range nodes {
		byKey[n.Key] = n
	}
	b, _, err := render.RenderOwnConfig(sel, ownCore(), routes, byKey, nil,
		render.Config{Rotation: rotation})
	require.NoError(t, err)
	return b
}

// rotateRender renders the own config with the given rotation input and
// returns the decoded tree.
func rotateRender(t *testing.T, nodes []*model.Node, sel *model.Selection,
	rotation *render.RotationRender, routes []render.PoolRoute,
) map[string]any {
	t.Helper()
	b := rotateRenderBytes(t, nodes, sel, rotation, routes)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	return m
}

// rotateDisabledInput is the disabled fixture: every field populated, only
// Enabled false, so the test proves the gate reads Enabled — not nil-ness.
func rotateDisabledInput() *render.RotationRender {
	return &render.RotationRender{
		Enabled:      false,
		InternalPort: 10812,
		Slots:        8,
		Accounts:     rotateAccounts(8),
	}
}

// rotateEnabledInput is the 8-slot enabled fixture.
func rotateEnabledInput() *render.RotationRender {
	return &render.RotationRender{
		Enabled:      true,
		InternalPort: 10812,
		Slots:        8,
		Accounts:     rotateAccounts(8),
	}
}

// rotateBalancerObject returns the rot_<i> balancer object.
func rotateBalancerObject(t *testing.T, m map[string]any, i int) map[string]any {
	t.Helper()
	routing, ok := m["routing"].(map[string]any)
	require.True(t, ok, "routing object present")
	raw, ok := routing["balancers"].([]any)
	require.True(t, ok, "balancers array present")
	want := fmt.Sprintf("rot_%d", i)
	for _, b := range raw {
		bm := b.(map[string]any)
		if bm["tag"] == want {
			return bm
		}
	}
	t.Fatalf("balancer %q not found", want)
	return nil
}

// TestRenderRotateDisabledByteIdentical pins design §11.3: with rotation
// disabled the rendered live.json is byte-identical to a config that never
// had the field (both nil and Enabled:false), and no rotation artifact leaks.
func TestRenderRotateDisabledByteIdentical(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	routes := []render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}}

	nilBytes := rotateRenderBytes(t, nodes, sel, nil, routes)
	disabledBytes := rotateRenderBytes(t, nodes, sel, rotateDisabledInput(), routes)
	assert.True(t, bytes.Equal(nilBytes, disabledBytes),
		"disabled rotation must render byte-identically to the nil baseline")

	var m map[string]any
	require.NoError(t, json.Unmarshal(disabledBytes, &m))
	for _, inb := range m["inbounds"].([]any) {
		im := inb.(map[string]any)
		assert.NotEqual(t, "in-rot", im["tag"], "no rotation inbound when disabled")
	}
	routing := m["routing"].(map[string]any)
	for _, raw := range routing["balancers"].([]any) {
		tag, _ := raw.(map[string]any)["tag"].(string)
		assert.False(t, strings.HasPrefix(tag, "rot_"), "no rotation balancer when disabled")
	}
	for _, r := range ownRules(t, m) {
		ruleTag, _ := r["ruleTag"].(string)
		assert.False(t, strings.HasPrefix(ruleTag, "rot-slot-"), "no rotation rule when disabled")
	}
}

// TestRenderRotateStructure pins the enabled tree: exactly `slots` accounts
// in the loopback in-rot inbound, exactly `slots` rot_<i> leastLoad balancers
// with a selector that matches no rendered outbound and block fallback,
// exactly `slots` rot-slot-<i> user rules between the api rule and the pool
// routes.
func TestRenderRotateStructure(t *testing.T) {
	const slots = 8
	nodes, sel := twoCountrySelection(t)
	m := rotateRender(t, nodes, sel, rotateEnabledInput(),
		[]render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}})

	// The loopback HTTP inbound: general/loopback-only, no invented fields.
	inb := ownInbound(t, m, "in-rot")
	assert.Equal(t, "127.0.0.1", inb["listen"], "in-rot binds loopback only")
	assert.InDelta(t, 10812, inb["port"], 0.001, "in-rot binds the caller's internal port")
	assert.Equal(t, "http", inb["protocol"])
	settings, ok := inb["settings"].(map[string]any)
	require.True(t, ok, "in-rot carries settings")
	assert.Len(t, settings, 1, "settings carry ONLY the account array (no invented auth keys)")
	accounts, ok := settings["accounts"].([]any)
	require.True(t, ok, "accounts decode as a JSON array, not a map")
	require.Len(t, accounts, slots, "exactly one account per slot")
	for i, raw := range accounts {
		am, isMap := raw.(map[string]any)
		require.True(t, isMap)
		assert.Len(t, am, 2, "each account is exactly {user, pass}")
		assert.Equal(t, fmt.Sprintf("rot-%d", i), am["user"])
		assert.Equal(t, fmt.Sprintf("pass-%d", i), am["pass"], "password verbatim from Accounts")
	}

	// Exactly slots rot_<i> balancers, override-only and fail-closed.
	outbounds := outboundsOf(t, m)
	rotBalancerCount := 0
	for _, raw := range m["routing"].(map[string]any)["balancers"].([]any) {
		tag, _ := raw.(map[string]any)["tag"].(string)
		if strings.HasPrefix(tag, "rot_") {
			rotBalancerCount++
		}
	}
	assert.Equal(t, slots, rotBalancerCount, "exactly one rot_ balancer per slot")
	for i := range slots {
		b := rotateBalancerObject(t, m, i)
		strategy, ok := b["strategy"].(map[string]any)
		require.True(t, ok, "rot_%d carries the leastLoad strategy", i)
		assert.Equal(t, "leastLoad", strategy["type"])
		st := strategy["settings"].(map[string]any)
		assert.InDelta(t, 1, st["expected"], 0.001)
		assert.InDelta(t, 0.2, st["tolerance"], 0.001)
		assert.Equal(t, "block", b["fallbackTag"], "unset override fails closed to block")
		selector, ok := b["selector"].([]any)
		require.True(t, ok, "rot_%d selector is a list", i)
		require.NotEmpty(t, selector, "rot_%d selector is a literal candidate, not empty", i)
		for _, s := range selector {
			lit, isStr := s.(string)
			require.True(t, isStr)
			for _, ob := range outbounds {
				obTag, _ := ob["tag"].(string)
				assert.NotContains(t, obTag, lit,
					"rot_%d selector %q must match no rendered outbound (matched %q)", i, lit, obTag)
			}
		}
	}

	// Exactly slots rot-slot-<i> rules, user-scoped, api first, pool routes last.
	rules := ownRules(t, m)
	require.NotEmpty(t, rules)
	apiIndex := -1
	poolIndex := -1
	rotIndices := make([]int, 0, slots)
	for idx, r := range rules {
		if r["outboundTag"] == "api" {
			apiIndex = idx
		}
		if rot, _ := r["ruleTag"].(string); strings.HasPrefix(rot, "rot-slot-") {
			rotIndices = append(rotIndices, idx)
		}
		if r["ruleTag"] == "pool-route-0" {
			poolIndex = idx
		}
	}
	require.Equal(t, 0, apiIndex, "the api rule keeps precedence")
	require.Len(t, rotIndices, slots, "exactly one rotation rule per slot")
	require.NotEqual(t, -1, poolIndex, "the fixture's pool route rendered")
	for i := range slots {
		assert.Equal(t, apiIndex+1+i, rotIndices[i], "rot-slot-%d sits right after the api rule", i)
		rule := rules[rotIndices[i]]
		assert.Equal(t, fmt.Sprintf("rot-slot-%d", i), rule["ruleTag"])
		assert.Equal(t, []any{"in-rot"}, rule["inboundTag"], "the rule matches ONLY the rotation inbound")
		assert.Equal(t, []any{fmt.Sprintf("rot-%d", i)}, rule["user"])
		assert.Equal(t, fmt.Sprintf("rot_%d", i), rule["balancerTag"])
		assert.Greater(t, poolIndex, rotIndices[i], "pool routes stay below the rotation rules")
	}
}

// TestRenderEnabledEmptyPoolKeepsObservatory pins design §18.3: an enabled
// rotation with an empty selection still emits the observatory block —
// leastLoad (slot balancers) and the block fallback require the observatory
// feature at core build, and an empty pool is a normal post-wave state.
func TestRenderEnabledEmptyPoolKeepsObservatory(t *testing.T) {
	m := rotateRender(t, nil, &model.Selection{}, rotateEnabledInput(), nil)

	obs, ok := m["observatory"].(map[string]any)
	require.True(t, ok, "rotation-enabled empty pool must still emit the observatory")
	assert.Equal(t, []any{"pool-"}, obs["subjectSelector"])
	assert.Equal(t, "1m0s", obs["probeInterval"], "adaptive floor at zero active nodes")
	assert.Equal(t, true, obs["enableConcurrency"])

	// The rotation surface still renders; the shared pool layer does not.
	require.Len(t, ownRules(t, m), 1+8+1, "api rule + 8 slot rules + catch-all")
	for _, raw := range m["routing"].(map[string]any)["balancers"].([]any) {
		tag, _ := raw.(map[string]any)["tag"].(string)
		assert.False(t, strings.HasPrefix(tag, "pool_"), "no shared pool balancer on an empty pool")
	}
	catch := ownCatchAll(t, m)
	assert.Equal(t, "block", catch["outboundTag"], "empty pool stays fail-closed")
}

// TestRenderRotateSharedBalancersUnchanged pins that the rotation surface is
// additive: every shared pool_* balancer and its selector is identical with
// rotation enabled and without it.
func TestRenderRotateSharedBalancersUnchanged(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	routes := []render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}}

	base := rotateRender(t, nodes, sel, nil, routes)
	rotated := rotateRender(t, nodes, sel, rotateEnabledInput(), routes)

	shared := func(m map[string]any) map[string]map[string]any {
		balancers := map[string]map[string]any{}
		for _, raw := range m["routing"].(map[string]any)["balancers"].([]any) {
			bm := raw.(map[string]any)
			tag, _ := bm["tag"].(string)
			if strings.HasPrefix(tag, "pool_") {
				balancers[tag] = bm
			}
		}
		return balancers
	}
	baseShared := shared(base)
	rotatedShared := shared(rotated)
	require.NotEmpty(t, baseShared, "fixture renders shared pool balancers")
	require.Equal(t, baseShared, rotatedShared,
		"shared pool_* balancers (tags, selectors, strategies, fallbacks) are untouched")
	for tag, obj := range baseShared {
		assert.Equal(t, obj["selector"], rotatedShared[tag]["selector"],
			"selector of %s unchanged", tag)
	}
}

// TestRenderRotateAccountsArrayShape pins the v26.11.9 config shape: the
// accounts field decodes as an ARRAY of {user, pass}; an object there fails
// (design §18.3 — HTTPServerConfig.Accounts is []*HTTPAccount).
func TestRenderRotateAccountsArrayShape(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	m := rotateRender(t, nodes, sel, rotateEnabledInput(), nil)

	inb := ownInbound(t, m, "in-rot")
	settingsJSON, err := json.Marshal(inb["settings"])
	require.NoError(t, err)

	type httpAccount struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	var asArray struct {
		Accounts []httpAccount `json:"accounts"`
	}
	require.NoError(t, json.Unmarshal(settingsJSON, &asArray),
		"accounts must decode as a JSON array")
	require.Len(t, asArray.Accounts, 8)
	assert.Equal(t, "rot-3", asArray.Accounts[3].User)
	assert.Equal(t, "pass-3", asArray.Accounts[3].Pass)

	var asMap struct {
		Accounts map[string]string `json:"accounts"`
	}
	require.Error(t, json.Unmarshal(settingsJSON, &asMap),
		"a JSON object for accounts must not decode")
}
