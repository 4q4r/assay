package rotate

import (
	"context"
	"errors"
	"sync"
	"testing"

	"assay/internal/hotapply"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// engineFakeOutboundClient is the R18 seam: the adapter consumes the existing
// hotapply client surface (OutboundEntry list) and maps it to the engine's tag
// list, so the engine never grows a second ListOutbounds method.
type engineFakeOutboundClient struct {
	mu          sync.Mutex
	entries     []hotapply.OutboundEntry
	listErr     error
	overrideErr error
	overrides   []string
}

func (f *engineFakeOutboundClient) ListOutbounds(_ context.Context) ([]hotapply.OutboundEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hotapply.OutboundEntry(nil), f.entries...), f.listErr
}

func (f *engineFakeOutboundClient) OverrideBalancerTarget(_ context.Context, balancer, target string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.overrides = append(f.overrides, balancer+"|"+target)
	return f.overrideErr
}

// TestEngineHotapplyCoreAdapter pins R18: the adapter converts the hotapply
// outbound entries to tags and forwards the override, preserving errors from
// both calls.
func TestEngineHotapplyCoreAdapter(t *testing.T) {
	client := &engineFakeOutboundClient{entries: []hotapply.OutboundEntry{
		{Tag: "api"},
		{Tag: "block"},
		{Tag: "pool-test-01"},
	}}
	adapter := HotapplyCore{Client: client}

	tags, err := adapter.ListOutbounds(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"api", "block", "pool-test-01"}, tags)

	require.NoError(t, adapter.OverrideBalancerTarget(context.Background(), "rot_0", "pool-test-01"))
	assert.Equal(t, []string{"rot_0|pool-test-01"}, client.overrides)

	listErr := errors.New("exec api lso: core down")
	client.listErr = listErr
	_, err = adapter.ListOutbounds(context.Background())
	require.ErrorIs(t, err, listErr, "the adapter propagates the lso error")

	overrideErr := errors.New("exec api bo: balancer missing")
	client.overrideErr = overrideErr
	err = adapter.OverrideBalancerTarget(context.Background(), "rot_0", "pool-test-02")
	assert.ErrorIs(t, err, overrideErr, "the adapter propagates the override error")
}
