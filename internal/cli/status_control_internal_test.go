//go:build linux

package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"assay/internal/probe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubStatusControlDial replaces the real control dialer seam for one test.
func stubStatusControlDial(
	t *testing.T,
	fn func(ctx context.Context, endpoints []string, timeout, ceiling time.Duration) []probe.ControlSample,
) {
	t.Helper()
	prev := statusControlDial
	statusControlDial = fn
	t.Cleanup(func() { statusControlDial = prev })
}

func writeControlStatusConfig(t *testing.T, probeBody string) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	body := fmt.Sprintf("data_dir = %q\n\n[probe]\n%s\n", dataDir, probeBody)
	cfgPath := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))
	return cfgPath, dataDir
}

func runStatusControl(t *testing.T, cfgPath string, jsonOut bool) (string, error) {
	t.Helper()
	cmd := newStatusCommand(&cfgPath)
	require.NoError(t, cmd.Flags().Set("control", "true"))
	if jsonOut {
		require.NoError(t, cmd.Flags().Set("json", "true"))
	}
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	err := runStatus(cmd, explicitResolved(t, cfgPath))
	return out.String(), err
}

// TestStatusCommandCarriesControlFlag pins the public flag surface.
func TestStatusCommandCarriesControlFlag(t *testing.T) {
	cfgPath := ""
	cmd := newStatusCommand(&cfgPath)
	require.NotNil(t, cmd.Flags().Lookup("control"), "status exposes --control")
}

// TestStatusControlDialsOnceAndReportsLatency pin: --control dials the
// configured endpoints ONCE through the seam with the configured timeout and
// LAN ceiling, prints each result with its latency and the LAN-band verdict,
// and creates nothing (read-only: data dir never appears).
func TestStatusControlDialsOnceAndReportsLatency(t *testing.T) {
	cfgPath, dataDir := writeControlStatusConfig(t,
		"tcp_control = [\"ctl-a.example:443\", \"ctl-b.example:443\"]\ntcp_control_timeout = \"250ms\"\ntcp_control_lan_ceiling = \"10ms\"")
	var gotEndpoints []string
	var gotTimeout, gotCeiling time.Duration
	calls := 0
	stubStatusControlDial(t, func(
		_ context.Context, endpoints []string, timeout, ceiling time.Duration,
	) []probe.ControlSample {
		calls++
		gotEndpoints = append([]string(nil), endpoints...)
		gotTimeout, gotCeiling = timeout, ceiling
		return []probe.ControlSample{
			{Endpoint: "ctl-a.example:443", Outcome: probe.ControlOutcomeOK, Latency: 135 * time.Microsecond},
			{Endpoint: "ctl-b.example:443", Outcome: probe.ControlOutcomeOK, Latency: 22*time.Millisecond + 600*time.Microsecond},
		}
	})

	text, err := runStatusControl(t, cfgPath, false)
	require.NoError(t, err)
	assert.Equal(t, 1, calls, "exactly one dial per endpoint (one call to the once-dialer)")
	assert.Equal(t, []string{"ctl-a.example:443", "ctl-b.example:443"}, gotEndpoints)
	assert.Equal(t, 250*time.Millisecond, gotTimeout)
	assert.Equal(t, 10*time.Millisecond, gotCeiling)
	assert.Contains(t, text, "control ctl-a.example:443 → ok in 0.135ms")
	assert.Contains(t, text, "control ctl-b.example:443 → ok in 22.600ms")
	assert.Contains(t, text, "control verdict: no LAN-band refusal")
	_, statErr := os.Stat(dataDir)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "--control must not write any data")
}

// TestStatusControlReportsLANBandRefusal pins the LAN-band verdict branch: a
// refused sample at or below the ceiling marks the verdict, one above the
// ceiling does not.
func TestStatusControlReportsLANBandRefusal(t *testing.T) {
	cfgPath, _ := writeControlStatusConfig(t,
		"tcp_control = [\"ctl-a.example:443\", \"ctl-b.example:443\"]")
	stubStatusControlDial(t, func(
		context.Context, []string, time.Duration, time.Duration,
	) []probe.ControlSample {
		return []probe.ControlSample{
			{Endpoint: "ctl-a.example:443", Outcome: probe.ControlOutcomeRefused, Latency: 2 * time.Millisecond, LANBand: true},
			{Endpoint: "ctl-b.example:443", Outcome: probe.ControlOutcomeRefused, Latency: 40 * time.Millisecond, LANBand: false},
		}
	})
	text, err := runStatusControl(t, cfgPath, false)
	require.NoError(t, err)
	assert.Contains(t, text, "control ctl-a.example:443 → refused (LAN-band) in 2.000ms")
	assert.Contains(t, text, "control ctl-b.example:443 → refused (above LAN ceiling) in 40.000ms")
	assert.Contains(t, text, "control verdict: LAN-BAND REFUSAL")
}

// TestStatusControlAbortedContextPrintsNoZeroRow pins that a control dial
// aborted by a canceled parent context yields no sample: no per-endpoint
// "control … → …" row is printed, the explicit zero-sample verdict is
// reported, and the no-LAN-band verdict is absent.
func TestStatusControlAbortedContextPrintsNoZeroRow(t *testing.T) {
	cfgPath, _ := writeControlStatusConfig(t,
		"tcp_control = [\"192.0.2.1:443\", \"192.0.2.2:443\"]")
	stubStatusControlDial(t, func(
		ctx context.Context, endpoints []string, timeout, ceiling time.Duration,
	) []probe.ControlSample {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return probe.ControlOnce(canceled, endpoints, timeout, ceiling)
	})
	text, err := runStatusControl(t, cfgPath, false)
	require.NoError(t, err)
	assert.Contains(t, text, "dialing 2 endpoint(s) once")
	assert.NotRegexp(t, `(?m)^\s+control\b.*→`, text, "no per-endpoint sample row is printed")
	assert.NotContains(t, text, "control  →", "no zero-value sample row is printed")
	assert.NotContains(t, text, "0.000ms")
	assert.Contains(t, text, "control verdict: no samples (dials aborted)")
	assert.NotContains(t, text, "no LAN-band refusal")
}

// TestStatusControlDisabledGuardNeverDials pins the disable path: an explicit
// empty tcp_control list reports disabled and makes no dial at all.
func TestStatusControlDisabledGuardNeverDials(t *testing.T) {
	cfgPath, _ := writeControlStatusConfig(t, "tcp_control = []")
	stubStatusControlDial(t, func(
		context.Context, []string, time.Duration, time.Duration,
	) []probe.ControlSample {
		t.Fatal("the disabled guard must not dial anything")
		return nil
	})
	text, err := runStatusControl(t, cfgPath, false)
	require.NoError(t, err)
	assert.Contains(t, text, "control:  disabled (tcp_control = [])")
	assert.NotContains(t, text, "control verdict:")
}

// TestStatusControlRejectsJSON pins that --control never mutates the pinned
// --json schema: the combination is refused loudly.
func TestStatusControlRejectsJSON(t *testing.T) {
	cfgPath, _ := writeControlStatusConfig(t, "tcp_control = [\"ctl-a.example:443\"]")
	stubStatusControlDial(t, func(
		context.Context, []string, time.Duration, time.Duration,
	) []probe.ControlSample {
		t.Fatal("the rejected --json combination must not dial")
		return nil
	})
	_, err := runStatusControl(t, cfgPath, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--control cannot be combined with --json")
}
