package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeControlCfg(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// TestControlDialKnobDefaults pins the [probe].tcp_control* defaults: absent
// tcp_control materializes the two default endpoints, absent durations
// materialize 2s / 1s / 10ms, and the accessors resolve a hand-built zero
// ProbeConfig the same way (so one-shot callers and loaded configs agree).
func TestControlDialKnobDefaults(t *testing.T) {
	cfg, err := config.Load(writeControlCfg(t, "data_dir = \"/tmp/assay-control-defaults\"\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"1.1.1.1:443", "8.8.8.8:443"}, cfg.Probe.TCPControl)
	assert.Equal(t, []string{"1.1.1.1:443", "8.8.8.8:443"}, cfg.Probe.ControlEndpoints())
	assert.Equal(t, 2*time.Second, cfg.Probe.TCPControlInterval.Duration)
	assert.Equal(t, time.Second, cfg.Probe.TCPControlTimeout.Duration)
	assert.Equal(t, 10*time.Millisecond, cfg.Probe.TCPControlLANCeiling.Duration)
	assert.Equal(t, 2*time.Second, cfg.Probe.ControlInterval())
	assert.Equal(t, time.Second, cfg.Probe.ControlTimeout())
	assert.Equal(t, 10*time.Millisecond, cfg.Probe.ControlLANCeiling())
	assert.Equal(t, config.DefaultProbeControlInterval, cfg.Probe.ControlInterval())
	assert.Equal(t, config.DefaultProbeControlTimeout, cfg.Probe.ControlTimeout())
	assert.Equal(t, config.DefaultProbeControlLANCeiling, cfg.Probe.ControlLANCeiling())

	// A hand-built zero ProbeConfig resolves identically.
	var zero config.ProbeConfig
	assert.Equal(t, []string{"1.1.1.1:443", "8.8.8.8:443"}, zero.ControlEndpoints())
	assert.Equal(t, 2*time.Second, zero.ControlInterval())
	assert.Equal(t, time.Second, zero.ControlTimeout())
	assert.Equal(t, 10*time.Millisecond, zero.ControlLANCeiling())

	// The default slice is fresh per call: callers cannot mutate the default.
	eps := cfg.Probe.ControlEndpoints()
	eps[0] = "mutated:1"
	assert.Equal(t, []string{"1.1.1.1:443", "8.8.8.8:443"}, cfg.Probe.ControlEndpoints())
}

// TestControlDialKnobExplicitValues pins explicit endpoint and duration
// values, including duplicates on different ports and a single endpoint.
func TestControlDialKnobExplicitValues(t *testing.T) {
	cfg, err := config.Load(writeControlCfg(t, `
data_dir = "/tmp/assay-control-explicit"

[probe]
tcp_control = ["127.0.0.1:9", "example.test:8443"]
tcp_control_interval = "500ms"
tcp_control_timeout = "3s"
tcp_control_lan_ceiling = "25ms"
`))
	require.NoError(t, err)
	assert.Equal(t, []string{"127.0.0.1:9", "example.test:8443"}, cfg.Probe.TCPControl)
	assert.Equal(t, 500*time.Millisecond, cfg.Probe.ControlInterval())
	assert.Equal(t, 3*time.Second, cfg.Probe.ControlTimeout())
	assert.Equal(t, 25*time.Millisecond, cfg.Probe.ControlLANCeiling())
}

// TestControlDialKnobExplicitEmptyDisables pins the disable path: an explicit
// `tcp_control = []` decodes as a non-nil empty slice and survives default
// materialization, so the guard is disabled with no extra flag (absent nil
// still means the default list).
func TestControlDialKnobExplicitEmptyDisables(t *testing.T) {
	cfg, err := config.Load(writeControlCfg(t, `
data_dir = "/tmp/assay-control-disabled"

[probe]
tcp_control = []
`))
	require.NoError(t, err)
	assert.NotNil(t, cfg.Probe.TCPControl, "explicit [] survives as a non-nil empty slice")
	assert.Empty(t, cfg.Probe.TCPControl)
	assert.Empty(t, cfg.Probe.ControlEndpoints(), "the empty list disables the guard")
	// The duration defaults still materialize when the guard is disabled.
	assert.Equal(t, 2*time.Second, cfg.Probe.ControlInterval())
	assert.Equal(t, time.Second, cfg.Probe.ControlTimeout())
	assert.Equal(t, 10*time.Millisecond, cfg.Probe.ControlLANCeiling())
}

// TestControlDialKnobNegativeValuesFailLoud pins the structural sign checks
// on the three tcp_control duration knobs.
func TestControlDialKnobNegativeValuesFailLoud(t *testing.T) {
	cases := []struct {
		name string
		key  string
		line string
	}{
		{"interval", "probe.tcp_control_interval", `tcp_control_interval = "-1s"`},
		{"timeout", "probe.tcp_control_timeout", `tcp_control_timeout = "-1ms"`},
		{"lan ceiling", "probe.tcp_control_lan_ceiling", `tcp_control_lan_ceiling = "-2s"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeControlCfg(t,
				"data_dir = \"/tmp/assay-control-neg\"\n[probe]\n"+tc.line+"\n"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.key)
			assert.Contains(t, err.Error(), "negative is structurally invalid")
		})
	}
}

// TestControlDialKnobInvalidEndpointsFailLoud pins the structural host:port
// grammar on every explicit tcp_control entry.
func TestControlDialKnobInvalidEndpointsFailLoud(t *testing.T) {
	cases := []struct {
		name string
		ep   string
	}{
		{"missing port", "1.1.1.1"},
		{"empty host", ":443"},
		{"non-numeric port", "1.1.1.1:https"},
		{"port zero", "1.1.1.1:0"},
		{"port too large", "1.1.1.1:70000"},
		{"empty string", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeControlCfg(t,
				"data_dir = \"/tmp/assay-control-bad\"\n[probe]\ntcp_control = [\""+tc.ep+"\"]\n"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "probe.tcp_control[0]")
		})
	}
}
