package hotapply

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOverrideBalancerTargetArgv pins the exact exec argv of the balancer
// override: [bin, "api", "bo", "--server", server, "-b", balancer, target].
// The core CLI is the version-dialect seam, so the argv itself is the
// contract. -r/--remove must never appear: the rotation engine always sets a
// target and relies on the rendered block fallback while unset.
func TestOverrideBalancerTargetArgv(t *testing.T) {
	rec := &recordedRunner{}
	client := newTestClient(rec)

	err := client.OverrideBalancerTarget(context.Background(), "rot_3", "pool-us-07")
	require.NoError(t, err)

	require.Len(t, rec.calls, 1, "exactly one exec")
	want := []string{
		"/resolved/core/xray", "api", "bo", "--server", "127.0.0.1:15491",
		"-b", "rot_3", "pool-us-07",
	}
	assert.Equal(t, want, rec.calls[0], "the balancer override argv is pinned")
	assert.NotContains(t, rec.calls[0], "-r", "the override is always set, never removed")
	assert.NotContains(t, rec.calls[0], "--remove", "the override is always set, never removed")

	require.Error(t, client.OverrideBalancerTarget(context.Background(), "", "pool-us-07"),
		"an empty balancer is rejected before exec")
	require.Error(t, client.OverrideBalancerTarget(context.Background(), "rot_3", ""),
		"an empty target is rejected before exec")
	assert.Len(t, rec.calls, 1, "rejected arguments never reach the runner")
}

// TestOverrideBalancerTargetPreservesCancellationIdentity pins F1: the
// production exec path kills the child and surfaces *exec.ExitError
// ("signal: killed"), which is not errors.Is(context.Canceled) on its own.
// The returned error must carry both identities so Task 6 can branch on the
// wrapped error instead of re-reading ctx.
func TestOverrideBalancerTargetPreservesCancellationIdentity(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		return nil, errors.New("signal: killed")
	}}
	client := newTestClient(rec)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := client.OverrideBalancerTarget(ctx, "rot_3", "pool-us-07")
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled, "the caller's cancellation identity survives")
	assert.Contains(t, err.Error(), "signal: killed", "the exec failure stays traversable")
	assert.Contains(t, err.Error(), "rot_3 -> pool-us-07", "the failed mapping is still named")
}

// TestOverrideBalancerTargetSurfacesExecError proves the core's stderr tail
// reaches the operator: a swallowed override failure would leave the balancer
// on its block fallback while the proxy believes the slot is pinned.
func TestOverrideBalancerTargetSurfacesExecError(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		return nil, errors.New("bo exited 1\nrpc error: balancer rot_3 not found")
	}}
	client := newTestClient(rec)

	err := client.OverrideBalancerTarget(context.Background(), "rot_3", "pool-us-07")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "balancer rot_3 not found", "the core's stderr tail is preserved")
	assert.Contains(t, err.Error(), "rot_3 -> pool-us-07", "the failed mapping is named")
}
