package filter_test

// Render check at the filter stage (owner ruling 2026-11-30, item 2): a
// link the production outbound renderer refuses is dropped before batching
// — with its own drop class and the renderer's refusal class as detail —
// and only nodes that would otherwise be KEPT pay for the check (policy
// rejects, duplicates and cap overflow never reach it).

import (
	"errors"
	"testing"

	"assay/internal/filter"
	"assay/internal/model"
	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRenderCheckDropsOnlyOtherwiseKeptNodes(t *testing.T) {
	goodLink := "vless://uuid-1@a.example.com:443?security=reality&sni=a.example&pbk=PBK&sid=aa#good"
	good := mk(t, "src", goodLink)
	poison := mk(t, "src", "vless://uuid-2@b.example.com:443?security=reality&sni=b.example&pbk=PBK&sid=bb&type=ws#poison")
	insecure := mk(t, "src", "vless://uuid-3@c.example.com:443?security=tls&insecure=1#insecure") // policy reject
	duplicate := mk(t, "src", "vless://uuid-1@a.example.com:443?security=reality&sni=a.example&pbk=PBK&sid=aa#same-link-other-name")
	secondGood := mk(t, "src", "vless://uuid-4@d.example.com:443?security=tls#second-kept")
	overCap := mk(t, "src", "vless://uuid-5@e.example.com:443?security=tls#over-cap") // third KEPT node of the source: cap 2

	var checked []string
	check := func(n *model.Node) error {
		checked = append(checked, n.Host)
		if n.Host == poison.Host {
			return &render.RefusalError{
				Class: render.RefusalRealityNetwork,
				Err:   errors.New("render: outbound with security=reality requires network tcp/xhttp/grpc (core restriction), got \"ws\""),
			}
		}
		return nil
	}

	kept, dropped := filter.Run(
		[]*model.Node{good, poison, insecure, duplicate, secondGood, overCap},
		filter.WithSourceCap(2), filter.WithRenderCheck(check),
	)

	require.Len(t, kept, 2, "good and secondGood: the two nodes of the source inside the cap")
	assert.Equal(t, good.Key, kept[0].Key)
	assert.Equal(t, secondGood.Key, kept[1].Key)
	require.Len(t, dropped, 4)
	assert.Equal(t, filter.Dropped{
		Key: poison.Key, Host: poison.Host, Class: filter.ClassUnrenderable,
		Detail: string(render.RefusalRealityNetwork),
		Reason: "render: outbound with security=reality requires network tcp/xhttp/grpc (core restriction), got \"ws\"",
	}, dropped[0], "the render refusal is its own drop class with the refusal class as detail")
	assert.Empty(t, dropped[1].Class, "policy rejects keep their reason-only shape")
	assert.Contains(t, dropped[1].Reason, "insecure")
	assert.Contains(t, dropped[2].Reason, "duplicate")
	assert.Contains(t, dropped[3].Reason, "cap")
	// The check ran for exactly the nodes that passed the policy, the dedup
	// AND the cap: good, poison (refused) and secondGood. The insecure link,
	// the duplicate and the cap overflow never reach it.
	assert.Equal(t, []string{good.Host, poison.Host, secondGood.Host}, checked,
		"policy rejects, duplicates and cap overflow never reach the render check")
}

// TestRenderCheckPassesWarningOnlyLinks: a nil error from the check — the
// renderer's "warnings only" verdict — keeps the node.
func TestRenderCheckPassesWarningOnlyLinks(t *testing.T) {
	warn := mk(t, "src", "vless://uuid-1@a.example.com:443?security=tls&type=tcp&unknownParam=x#warn")
	calls := 0
	kept, dropped := filter.Run([]*model.Node{warn}, filter.WithRenderCheck(func(*model.Node) error {
		calls++
		return nil
	}))
	assert.Equal(t, 1, calls)
	require.Len(t, kept, 1)
	assert.Empty(t, dropped)
}

func TestWithoutRenderCheckNothingChanges(t *testing.T) {
	n := mk(t, "src", "vless://uuid-1@a.example.com:443?security=reality&sni=a.example&pbk=PBK&sid=aa&type=ws#x")
	kept, dropped := filter.Run([]*model.Node{n})
	require.Len(t, kept, 1, "without the check the filter keeps the link (pre-item-2 behaviour)")
	assert.Empty(t, dropped)
}
