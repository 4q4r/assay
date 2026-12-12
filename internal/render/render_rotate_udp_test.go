package render_test

// Rotation UDP render pins (design §18.3, Task 11): `in-rot-udp` appears only
// when the QUIC listener is enabled, it is the only rotation inbound with a
// UDP relay, every slot rule covers both the TCP and the UDP inbound, and no
// dokodemo/TUN/dynamic per-flow inbound exists.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateUDPInput is the enabled fixture with the UDP seam rendered.
func rotateUDPInput() *render.RotationRender {
	input := rotateEnabledInput()
	input.UDPEnabled = true
	input.InternalUDPPort = 10813
	return input
}

// rotateInboundsOf returns every inbound whose tag starts with a rotation
// prefix.
func rotateInboundsOf(t *testing.T, m map[string]any) []map[string]any {
	t.Helper()
	raw, ok := m["inbounds"].([]any)
	require.True(t, ok, "inbounds array present")
	var rotation []map[string]any
	for _, inb := range raw {
		im, isMap := inb.(map[string]any)
		require.True(t, isMap, "inbound entry is an object")
		tag, _ := im["tag"].(string)
		if strings.HasPrefix(tag, "in-rot") {
			rotation = append(rotation, im)
		}
	}
	return rotation
}

// TestRenderUDPInboundOnlyWhenEnabled pins the enabled gate: a disabled UDP
// seam renders no in-rot-udp at all, and an enabled one renders exactly the
// loopback SOCKS relay with the same slot accounts as in-rot.
func TestRenderUDPInboundOnlyWhenEnabled(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	routes := []render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}}

	t.Run("disabled", func(t *testing.T) {
		m := rotateRender(t, nodes, sel, rotateEnabledInput(), routes)
		for _, inb := range rotateInboundsOf(t, m) {
			assert.NotEqual(t, render.RotateUDPInboundTag, inb["tag"],
				"in-rot-udp exists only when the QUIC listener is enabled")
		}
	})

	t.Run("enabled", func(t *testing.T) {
		m := rotateRender(t, nodes, sel, rotateUDPInput(), routes)
		inb := ownInbound(t, m, render.RotateUDPInboundTag)
		assert.Equal(t, "127.0.0.1", inb["listen"], "in-rot-udp binds loopback only")
		assert.InDelta(t, 10813, inb["port"], 0.001, "in-rot-udp binds internal_udp_port")
		assert.Equal(t, "socks", inb["protocol"])
		settings, ok := inb["settings"].(map[string]any)
		require.True(t, ok, "in-rot-udp carries settings")
		assert.Equal(t, "password", settings["auth"])
		assert.Equal(t, true, settings["udp"], "the relay inbound is UDP-capable")
		accounts, ok := settings["accounts"].([]any)
		require.True(t, ok, "accounts decode as a JSON array")
		require.Len(t, accounts, 8, "one account per slot")
		for i, raw := range accounts {
			am, isMap := raw.(map[string]any)
			require.True(t, isMap)
			assert.Len(t, am, 2, "each account is exactly {user, pass}")
			assert.Equal(t, fmt.Sprintf("rot-%d", i), am["user"])
			assert.Equal(t, fmt.Sprintf("pass-%d", i), am["pass"])
		}

		// The inbound is exactly the relay contract: no invented keys, no
		// second network, no sniffing side channel.
		assert.Len(t, settings, 3, "settings carry auth, udp and the account array only")
		assert.Len(t, inb, 5, "inbound carries tag, listen, port, protocol and settings only")

		// The TCP inbound is still rendered and keeps its own shape.
		tcp := ownInbound(t, m, render.RotateInboundTag)
		assert.Equal(t, "http", tcp["protocol"])
		tcpSettings, ok := tcp["settings"].(map[string]any)
		require.True(t, ok)
		_, hasUDP := tcpSettings["udp"]
		assert.False(t, hasUDP, "in-rot stays a plain HTTP inbound")
	})

	t.Run("invalid port rejected", func(t *testing.T) {
		input := rotateUDPInput()
		input.InternalUDPPort = 0
		_, _, err := render.RenderOwnConfig(sel, ownCore(), routes, nil, nil,
			render.Config{Rotation: input})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "InternalUDPPort")
	})
}

// TestRenderRuleCoversBothInbounds pins the one-rule-per-slot contract: with
// the UDP seam enabled each rot-slot-<i> rule lists both inbounds, so the same
// user-scoped rule selects the slot balancer for TCP and UDP alike; with the
// seam disabled the rule keeps the single TCP inbound.
func TestRenderRuleCoversBothInbounds(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	routes := []render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}}

	tcpOnly := rotateRender(t, nodes, sel, rotateEnabledInput(), routes)
	for i := range 8 {
		rule := rotateRule(t, tcpOnly, i)
		assert.Equal(t, []any{render.RotateInboundTag}, rule["inboundTag"])
	}

	both := rotateRender(t, nodes, sel, rotateUDPInput(), routes)
	for i := range 8 {
		rule := rotateRule(t, both, i)
		assert.Equal(t, []any{render.RotateInboundTag, render.RotateUDPInboundTag},
			rule["inboundTag"], "rot-slot-%d covers both rotation inbounds", i)
		assert.Equal(t, []any{fmt.Sprintf("rot-%d", i)}, rule["user"])
		assert.Equal(t, fmt.Sprintf("rot_%d", i), rule["balancerTag"])
	}

	// Exactly the slot rules name the UDP inbound; nothing else in the router
	// is widened.
	mentions := 0
	for _, rule := range ownRules(t, both) {
		tags, _ := rule["inboundTag"].([]any)
		for _, tag := range tags {
			if tag == render.RotateUDPInboundTag {
				mentions++
				assert.True(t, strings.HasPrefix(rule["ruleTag"].(string), render.RotateRulePrefix))
			}
		}
	}
	assert.Equal(t, 8, mentions, "only the eight slot rules reference in-rot-udp")
}

// rotateRule returns the rot-slot-<i> rule.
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

// TestRenderSeamIsolation pins the seam boundary: in-rot-udp is the only
// UDP-capable rotation inbound, it is loopback-only, and the rotation surface
// introduces no dokodemo, TUN, or dynamic per-flow inbound. The client-facing
// socks inbound is never wired into a slot rule, so a client cannot reach a
// slot by sending UDP to it.
func TestRenderSeamIsolation(t *testing.T) {
	nodes, sel := twoCountrySelection(t)
	m := rotateRender(t, nodes, sel, rotateUDPInput(),
		[]render.PoolRoute{{Balancer: "pool_nl", Domains: []string{"domain:example.com"}}})

	rotation := rotateInboundsOf(t, m)
	require.Len(t, rotation, 2, "the rotation surface renders exactly in-rot and in-rot-udp")
	udpCapable := 0
	for _, inb := range rotation {
		assert.Equal(t, "127.0.0.1", inb["listen"], "rotation inbounds stay on loopback")
		assert.NotEqual(t, "dokodemo-door", inb["protocol"], "no per-flow dokodemo inbound")
		settings, _ := inb["settings"].(map[string]any)
		if settings["udp"] == true {
			udpCapable++
			assert.Equal(t, render.RotateUDPInboundTag, inb["tag"],
				"only in-rot-udp is UDP-capable inside the rotation surface")
		}
	}
	assert.Equal(t, 1, udpCapable)

	rawInbounds, ok := m["inbounds"].([]any)
	require.True(t, ok, "inbounds array present")
	for _, inb := range rawInbounds {
		im, isMap := inb.(map[string]any)
		require.True(t, isMap)
		protocol, _ := im["protocol"].(string)
		tag, _ := im["tag"].(string)
		assert.NotEqual(t, "tun", protocol, "no TUN inbound is ever rendered")
		if strings.HasPrefix(tag, "in-rot") {
			assert.NotEqual(t, "dokodemo-door", protocol)
		}
	}
	_, hasTun := m["tun"]
	assert.False(t, hasTun, "no top-level TUN block")

	// The client-facing socks inbound is not a slot entry point: every slot
	// rule is restricted to the two rotation tags.
	for i := range 8 {
		rule := rotateRule(t, m, i)
		assert.Equal(t, []any{render.RotateInboundTag, render.RotateUDPInboundTag}, rule["inboundTag"])
	}

	// Nothing about the pre-existing client surface changed: the shared socks
	// and http inbounds are still there, untouched.
	socks := ownInbound(t, m, render.SocksInboundTag)
	assert.Equal(t, "socks", socks["protocol"])
	httpIn := ownInbound(t, m, render.HTTPInboundTag)
	assert.Equal(t, "http", httpIn["protocol"])

	// The rendered config remains valid JSON with unique inbound tags.
	seen := map[string]bool{}
	for _, inb := range rawInbounds {
		im := inb.(map[string]any)
		tag, _ := im["tag"].(string)
		assert.False(t, seen[tag], "duplicate inbound tag %q", tag)
		seen[tag] = true
	}
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"tag":"in-rot-udp"`)
}
