package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateOn is the Task 3 enabled mixed-listener fixture.
const rotateOn = "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n"

func TestRotateDefaults(t *testing.T) {
	cfg := load(t, w6Base)
	r := cfg.Rotate

	assert.False(t, cfg.RotateEnabled(), "rotation is opt-in")
	assert.Empty(t, r.Listen)
	assert.Equal(t, 8, r.Slots)
	assert.Equal(t, "all", r.Pool.Service)
	assert.Equal(t, "cycle", r.Pool.Return)
	assert.Equal(t, "rtt", r.Pool.Order)
}

func TestRotateListenEnabled(t *testing.T) {
	cfg := load(t, rotateOn)
	assert.True(t, cfg.RotateEnabled())
	assert.Equal(t, "127.0.0.1:18080", cfg.RotateListenAddress())
}

func TestRotateSilentSwapExplicitFalse(t *testing.T) {
	cfg := load(t, rotateOn+"silent_swap = false\n")
	assert.False(t, cfg.Rotate.SilentSwap)
}

func TestRotateExplicitZerosSurvive(t *testing.T) {
	cfg := load(t, rotateOn+`
max_retries = 0
max_replay_body = "0"
inspect_body = "0"
opaque_retry_buffer = "0"
probe_max_parallel = 0
`)
	assert.Zero(t, cfg.Rotate.MaxRetries)
	assert.Zero(t, cfg.Rotate.MaxReplayBody.Bytes)
	assert.Zero(t, cfg.Rotate.InspectBody.Bytes)
	assert.Zero(t, cfg.Rotate.OpaqueRetryBuffer.Bytes)
	assert.Zero(t, cfg.Rotate.ProbeMaxParallel)
}

func TestRotateConfiglessSilentSwapDefault(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "")
	res, err := config.Resolve("", t.TempDir(), t.TempDir())
	require.NoError(t, err)
	require.Equal(t, config.SourceConfigless, res.Source)
	assert.True(t, res.Config.Rotate.SilentSwap)
	assert.Equal(t, 8, res.Config.Rotate.Slots)
}

func TestRotateCaseFoldedKeys(t *testing.T) {
	cfg := load(t, "data_dir = \"d\"\n\n[Rotate]\nListen = \"127.0.0.1:19090\"\nSlots = 4\n[Rotate.Pool]\nService = \"clean\"\nCountries = [\"de\"]\n")
	assert.Equal(t, "127.0.0.1:19090", cfg.Rotate.Listen)
	assert.Equal(t, 4, cfg.Rotate.Slots)
	assert.Equal(t, "clean", cfg.Rotate.Pool.Service)
	assert.Equal(t, []string{"de"}, cfg.Rotate.Pool.Countries)
}

func TestRotateStrictDecodeUnknownKey(t *testing.T) {
	_, err := config.Load(writeCfg(t, rotateOn+"bogus_key = 1\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.bogus_key")
}

func TestRotateStrictDecodeHidesSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(rotateOn+"bogus_key = \"hunter2-secret\"\n"), 0o600))
	_, err := config.Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.bogus_key")
	assert.NotContains(t, err.Error(), "hunter2-secret")
}

func TestRotateDisabledRenderInvariant(t *testing.T) {
	base := load(t, w6Base)
	off := load(t, w6Base+"\n[rotate]\nlisten = \"\"\n")
	require.False(t, off.RotateEnabled())
	base.Rotate = config.RotateConfig{}
	off.Rotate = config.RotateConfig{}
	assert.Equal(t, base, off)
}

func TestRotateExplicitSlotsZeroRejected(t *testing.T) {
	_, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nslots = 0\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.slots")
}

func TestValidateRotateListenLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:18080", "[::1]:18080", "localhost:18080"} {
		t.Run(addr, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \""+addr+"\"\n"))
			require.NoError(t, err)
		})
	}
}

func TestValidateRotateListenRejectsNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:18080", "192.168.1.5:18080", "example.com:18080"} {
		t.Run(addr, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \""+addr+"\"\n"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "rotate.listen")
		})
	}
}

func TestValidateRotateListenLocalhostNeverResolved(t *testing.T) {
	cfg, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \"localhost:18080\"\n"))
	require.NoError(t, err)
	assert.Equal(t, "localhost:18080", cfg.RotateListenAddress())
	// validation accepts literal localhost only as a loopback name; runtime bind
	// must still use a loopback IP literal (covered by supervisor/startup code).
}
