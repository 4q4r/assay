package render_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rotateUDPInput() *render.RotationRender {
	return &render.RotationRender{
		Enabled:         true,
		InternalPort:    10812,
		InternalUDPPort: 10813,
		Slots:           8,
		Accounts:        rotateAccounts(8),
	}
}

func TestRenderUDPInboundAlwaysWhenEnabled(t *testing.T) {
	_, sel := twoCountrySelection(t)
	routes := []render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}}

	m := rotateRender(t, nil, sel, rotateUDPInput(), routes)
	inb := ownInbound(t, m, render.RotateUDPInboundTag)
	assert.Equal(t, "127.0.0.1", inb["listen"])
	assert.InDelta(t, 10813, inb["port"], 0.001)
	assert.Equal(t, "socks", inb["protocol"])
	settings, ok := inb["settings"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "password", settings["auth"])
	assert.Equal(t, true, settings["udp"])
	accounts, ok := settings["accounts"].([]any)
	require.True(t, ok)
	require.Len(t, accounts, 8)
	for i, raw := range accounts {
		am, isMap := raw.(map[string]any)
		require.True(t, isMap)
		assert.Equal(t, fmt.Sprintf("rot-%d", i), am["user"])
		assert.Equal(t, fmt.Sprintf("pass-%d", i), am["pass"])
	}

	// both inbounds present and slot rules cover both
	tcp := ownInbound(t, m, render.RotateInboundTag)
	assert.Equal(t, "http", tcp["protocol"])
	for i := range 8 {
		rule := rotateRule(t, m, i)
		assert.Equal(t, []any{render.RotateInboundTag, render.RotateUDPInboundTag}, rule["inboundTag"])
	}
}

func TestRenderUDPInvalidPortRejected(t *testing.T) {
	_, sel := twoCountrySelection(t)
	input := rotateUDPInput()
	input.InternalUDPPort = 0
	_, _, err := render.RenderOwnConfig(sel, ownCore(), nil, nil, nil, render.Config{Rotation: input})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "InternalUDPPort")
}

func rotateRule(t *testing.T, m map[string]any, i int) map[string]any {
	t.Helper()
	want := fmt.Sprintf("%s%d", render.RotateRulePrefix, i)
	for _, rule := range ownRules(t, m) {
		if rule["ruleTag"] == want {
			return rule
		}
	}
	t.Fatalf("rule %q not found", want)
	return nil
}

// keep helper names referenced.
var _ = json.Marshal
