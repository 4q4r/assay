package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateOn is the Task 4b enabled mixed-listener fixture.
const rotateOn = "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\n"

func TestRotateDefaults(t *testing.T) {
	cfg := load(t, w6Base)
	r := cfg.Rotate

	assert.False(t, cfg.RotateEnabled(), "rotation is opt-in")
	assert.Empty(t, r.Listen)
	assert.Equal(t, 8, r.Slots)
	assert.Equal(t, "all", r.Pool.Service)
	assert.Empty(t, r.Pool.Countries)
}

func TestRotateConfiglessDefaults(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "")
	res, err := config.Resolve("", t.TempDir(), t.TempDir())
	require.NoError(t, err)
	require.Equal(t, config.SourceConfigless, res.Source)
	assert.Equal(t, 8, res.Config.Rotate.Slots)
	assert.Equal(t, "all", res.Config.Rotate.Pool.Service)
	assert.Empty(t, res.Config.Rotate.Pool.Countries)
	assert.False(t, res.Config.RotateEnabled())
}

func TestRotateListenEnabled(t *testing.T) {
	cfg := load(t, rotateOn)
	assert.True(t, cfg.RotateEnabled())
	assert.Equal(t, "127.0.0.1:18080", cfg.RotateListenAddress())
}

func TestRotateCaseFoldedKeys(t *testing.T) {
	cfg := load(t, "data_dir = \"d\"\n\n[Rotate]\nListen = \"127.0.0.1:19090\"\nMode = \"per-hit\"\nSlots = 4\n[Rotate.Pool]\nService = \"clean\"\nCountries = [\"de\"]\n")
	assert.Equal(t, "127.0.0.1:19090", cfg.Rotate.Listen)
	assert.Equal(t, 4, cfg.Rotate.Slots)
	assert.Equal(t, "clean", cfg.Rotate.Pool.Service)
	assert.Equal(t, []string{"de"}, cfg.Rotate.Pool.Countries)
}

func TestRotateStrictDecodeUnknownKey(t *testing.T) {
	_, err := config.Load(writeCfg(t, rotateOn+"bogus_key = 1\n"))
	require.Error(t, err)
	assertRotateValidationError(t, err, "rotate.bogus_key", "bogus_key = 1")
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

func TestRotateValidationMatrix(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    string
		notWant string
	}{
		{name: "slots zero rejected", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 0\n", want: "rotate.slots", notWant: "slots = 0"},
		{name: "slots sixty five rejected", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 65\n", want: "rotate.slots", notWant: "slots = 65"},
		{name: "pool service invalid", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\n[rotate.pool]\nservice = \"bogus\"\n", want: "rotate.pool.service", notWant: "service = \"bogus\""},
		{name: "pool country invalid", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\n[rotate.pool]\ncountries = [\"usa\"]\n", want: "rotate.pool.countries", notWant: "usa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, tc.body))
			require.Error(t, err)
			assertRotateValidationError(t, err, tc.want, tc.notWant)
		})
	}
}

func TestValidateRotateListenLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:18080", "[::1]:18080", "localhost:18080"} {
		t.Run(addr, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \""+addr+"\"\nmode = \"per-hit\"\n"))
			require.NoError(t, err)
		})
	}
}

func TestValidateRotateListenRejectsNonLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:18080", "192.168.1.5:18080", "example.com:18080"} {
		t.Run(addr, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \""+addr+"\"\nmode = \"per-hit\"\n"))
			require.Error(t, err)
			assertRotateValidationError(t, err, "rotate.listen", "listen = \""+addr+"\"")
		})
	}
}

func TestValidateRotateListenLocalhostNeverResolved(t *testing.T) {
	cfg, err := config.Load(writeCfg(t, "data_dir = \"d\"\n\n[rotate]\nlisten = \"localhost:18080\"\nmode = \"per-hit\"\n"))
	require.NoError(t, err)
	assert.Equal(t, "localhost:18080", cfg.RotateListenAddress())
}

func assertRotateValidationError(t *testing.T, err error, want, notWant string) {
	t.Helper()
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, want)
	if notWant != "" && strings.Contains(notWant, want) {
		stripped := strings.ReplaceAll(msg, notWant, "")
		assert.Contains(t, stripped, want, "error text must not be satisfied only by the config value/path")
	}
}

func TestConfigErrorAssertionsAreNotFedByTheTempPath(t *testing.T) {
	// Guard against vacuous assertions: a temp config path can contain a
	// checked token, so "error contains want" can pass on the path alone.
	// Load real invalid configs from temp paths whose names include the key
	// token, then assert the key is still present after stripping the literal
	// config value from the message.
	cases := []struct {
		name    string
		body    string
		want    string
		notWant string
	}{
		{name: "slots zero", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 0\n", want: "rotate.slots", notWant: "slots = 0"},
		{name: "pool service invalid", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\n[rotate.pool]\nservice = \"bogus\"\n", want: "rotate.pool.service", notWant: "service = \"bogus\""},
		{name: "pool country invalid", body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\n[rotate.pool]\ncountries = [\"usa\"]\n", want: "rotate.pool.countries", notWant: "usa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, strings.ReplaceAll(tc.want, ".", "_")+".toml")
			require.NoError(t, os.WriteFile(path, []byte(tc.body), 0o600))
			_, err := config.Load(path)
			require.Error(t, err)
			msg := err.Error()
			stripped := strings.ReplaceAll(msg, tc.notWant, "")
			assert.Contains(t, stripped, tc.want,
				"error must name the key even after stripping the config literal/path-shaped value")
		})
	}
}

func TestRemovedRotateKeysMigrationError(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		paths []string
	}{
		{
			name:  "scalar",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmax_retries = 9\n",
			paths: []string{"rotate.max_retries"},
		},
		{
			name:  "mimicry table",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[rotate.mimicry]\nenabled = true\n",
			paths: []string{"rotate.mimicry.enabled"},
		},
		{
			name:  "quic table",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[rotate.quic]\nenabled = true\n",
			paths: []string{"rotate.quic.enabled"},
		},
		{
			name:  "control table",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[rotate.control]\nenabled = true\n",
			paths: []string{"rotate.control.enabled"},
		},
		{
			name:  "pool extra",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n[rotate.pool]\nservice = \"all\"\norder = [\"de\"]\n",
			paths: []string{"rotate.pool.order"},
		},
		{
			name:  "trigger array",
			body:  "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nstatus_in = [429]\n",
			paths: []string{"rotate.trigger[0].name", "rotate.trigger[0].when.status_in"},
		},
		{
			name: "return policy array",
			body: "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[[rotate.return_policy]]\nname = \"p\"\n[rotate.return_policy.match]\ndomain = \"x.example\"\n[rotate.return_policy.request]\nmethod = \"GET\"\nurl = \"https://x.example/\"\n[rotate.return_policy.extract]\nmode = \"none\"\n",
			paths: []string{
				"rotate.return_policy[0].name",
				"rotate.return_policy[0].match.domain",
				"rotate.return_policy[0].request.method",
				"rotate.return_policy[0].request.url",
				"rotate.return_policy[0].extract.mode",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeCfg(t, tc.body)
			_, err := config.Load(path)
			require.Error(t, err)
			msg := err.Error()
			for _, p := range tc.paths {
				assert.Contains(t, msg, p)
			}
			assert.Contains(t, msg, "listen")
			assert.Contains(t, msg, "slots")
			assert.Contains(t, msg, "pool.service")
			assert.Contains(t, msg, "pool.countries")
			assert.Contains(t, msg, "see README \"Rotation proxy\"")
			assertNoRotateDocumentText(t, msg, path)
		})
	}
}

// assertNoRotateDocumentText asserts the migration error never echoes
// document text. The loader prefixes the error with the config file path,
// and a temp path can contain digits that would turn the raw-message value
// checks into random failures (macOS runners: random numeric TempDir
// suffixes; CI run 50672077534), so the exact path handed to config.Load is
// removed before every negative check.
func assertNoRotateDocumentText(t *testing.T, msg, cfgPath string) {
	t.Helper()
	body := strings.ReplaceAll(msg, cfgPath, "")
	for _, needle := range []string{
		"status_in = [429]",
		"[429]",
		"429", // bare form is safe only on the path-stripped body above
		"https://x.example/",
		"domain = \"x.example\"",
		"hunter2-secret",
	} {
		assert.NotContains(t, body, needle)
	}
}

// TestRemovedRotateKeysMigrationErrorPathWithNeedle pins the path
// independence of the migration-error value checks. The loader embeds the
// config file path in its error message; when a temp directory name happens
// to contain a document value such as "429" (the shape of the macOS CI
// flake, where a random numeric TempDir suffix contained the digits), the
// checks must still pass. Loading the offending document from a directory
// named after the needle reproduces that condition deterministically on
// every OS.
func TestRemovedRotateKeysMigrationErrorPathWithNeedle(t *testing.T) {
	body := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\n\n[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nstatus_in = [429]\n"
	dir := filepath.Join(t.TempDir(), "429")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := filepath.Join(dir, "config.toml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	_, err := config.Load(path)
	require.Error(t, err)
	msg := err.Error()
	// Precondition: the needle-bearing path really is embedded in the
	// message, so this run reproduces the CI condition. If the loader ever
	// stops embedding paths, this line flags that the test no longer
	// exercises the flake shape.
	require.Contains(t, msg, "429", "the config path carrying the needle must be embedded in the error message")
	assert.Contains(t, msg, "rotate.trigger[0].when.status_in")
	assert.Contains(t, msg, "see README \"Rotation proxy\"")
	assertNoRotateDocumentText(t, msg, path)
}

func TestMigrationErrorHidesSource(t *testing.T) {
	// Task 3 moved username/password out of the removed-key set, so the
	// migration error can no longer name rotate.password; the document
	// carries max_retries (still removed) to trigger it and keeps the
	// password value to pin that the error never echoes document values.
	body := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmax_retries = 9\npassword = \"hunter2-secret\"\n"
	_, err := config.Load(writeCfg(t, body))
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "rotate.max_retries")
	assert.NotContains(t, msg, "hunter2-secret")
	assert.NotContains(t, msg, "password = \"hunter2-secret\"")
	assert.Contains(t, msg, "see README \"Rotation proxy\"")
}

func TestMigrationErrorCaseFolded(t *testing.T) {
	body := "data_dir = \"d\"\n\n[ROTATE]\nLISTEN = \"127.0.0.1:18080\"\nMAX_RETRIES = 9\n\n[ROTATE.MIMICRY]\nENABLED = true\n"
	_, err := config.Load(writeCfg(t, body))
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "rotate.max_retries")
	assert.Contains(t, msg, "rotate.mimicry.enabled")
	assert.Contains(t, msg, "see README \"Rotation proxy\"")
	assert.NotContains(t, msg, "MAX_RETRIES = 9")
}

func TestUnknownRotateKeyStillStrict(t *testing.T) {
	_, err := config.Load(writeCfg(t, rotateOn+"bogus_key = 1\n"))
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "bogus_key")
	assert.NotContains(t, msg, "see README \"Rotation proxy\"")
}

// --- Task 3 part A: mode, client idle, proxy pair and key configuration ---

func TestRotateModeRequiredWithListen(t *testing.T) {
	t.Run("missing mode with listen", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nslots = 8\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err,
			"rotate.mode is required when rotate.listen is set: common, per-ip or per-hit", "")
	})
	t.Run("each valid mode loads", func(t *testing.T) {
		for _, mode := range []string{"common", "per-ip", "per-hit"} {
			doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"" + mode + "\"\nslots = 8\n"
			cfg := load(t, doc)
			assert.Equal(t, mode, cfg.Rotate.Mode)
		}
	})
}

func TestRotateModeVocabulary(t *testing.T) {
	for _, mode := range []string{"weekly", "PER-HIT", "Common"} {
		t.Run("invalid "+mode, func(t *testing.T) {
			doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"" + mode + "\"\nslots = 8\n"
			_, err := config.Load(writeCfg(t, doc))
			require.Error(t, err)
			assertRotateValidationError(t, err, "rotate.mode must be one of common, per-ip, per-hit", mode)
		})
	}
}

func TestRotatePreviousShapeFailsNamingMode(t *testing.T) {
	// The pre-mode document shape (listen, slots and pool, no mode) must fail
	// to load with the error naming the now-required rotate.mode.
	doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nslots = 8\n" +
		"[rotate.pool]\nservice = \"all\"\ncountries = []\n"
	_, err := config.Load(writeCfg(t, doc))
	require.Error(t, err)
	assertRotateValidationError(t, err,
		"rotate.mode is required when rotate.listen is set: common, per-ip or per-hit", "")
}

func TestRotateClientIdleOnlyWithPerIP(t *testing.T) {
	for _, mode := range []string{"common", "per-hit"} {
		t.Run("idle with "+mode, func(t *testing.T) {
			doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"" + mode +
				"\"\nclient_idle = \"5m\"\nslots = 8\n"
			_, err := config.Load(writeCfg(t, doc))
			require.Error(t, err)
			assertRotateValidationError(t, err, "rotate.client_idle is valid in per-ip mode only", "5m")
		})
	}
	t.Run("idle without a listener", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nmode = \"common\"\nclient_idle = \"5m\"\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err, "rotate.client_idle is valid in per-ip mode only", "5m")
	})
	t.Run("idle in per-ip loads", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\n" +
			"client_idle = \"5m\"\nslots = 8\n"
		cfg := load(t, doc)
		assert.Equal(t, 5*time.Minute, cfg.Rotate.ClientIdle.Duration)
	})
}

func TestRotateClientIdleMustBePositive(t *testing.T) {
	t.Run("negative idle in per-ip", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\n" +
			"client_idle = \"-5m\"\nslots = 8\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err, "rotate.client_idle must be greater than zero", "-5m")
	})
	t.Run("zero idle means absent", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\n" +
			"client_idle = \"0s\"\nslots = 8\n"
		cfg := load(t, doc)
		assert.Equal(t, time.Duration(0), cfg.Rotate.ClientIdle.Duration)
	})
}

func TestRotatePerIPRequiresTwoSlots(t *testing.T) {
	t.Run("one slot", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\nslots = 1\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err, "rotate.slots must be at least 2 in per-ip mode (one slot stays free)", "")
	})
	t.Run("two slots load", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\nslots = 2\n"
		cfg := load(t, doc)
		assert.Equal(t, 2, cfg.Rotate.Slots)
	})
}

func TestRotateAuthPairBothOrNeither(t *testing.T) {
	cases := []struct {
		name   string
		pair   string
		want   string
		loadOk bool
	}{
		{name: "both absent", pair: "", loadOk: true},
		{name: "both present", pair: "username = \"u\"\npassword = \"p\"\n", loadOk: true},
		{
			name: "username alone", pair: "username = \"u\"\n",
			want: "rotate.username and rotate.password must be set together",
		},
		{
			name: "password alone", pair: "password = \"p\"\n",
			want: "rotate.username and rotate.password must be set together",
		},
		{
			name: "empty username with password", pair: "username = \"\"\npassword = \"p\"\n",
			want: "rotate.username and rotate.password must not be empty",
		},
		{
			name: "empty password with username", pair: "username = \"u\"\npassword = \"\"\n",
			want: "rotate.username and rotate.password must not be empty",
		},
		{
			name: "both empty", pair: "username = \"\"\npassword = \"\"\n",
			want: "rotate.username and rotate.password must not be empty",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 8\n" + tc.pair
			if tc.loadOk {
				cfg := load(t, doc)
				assert.Equal(t, strings.Contains(tc.pair, "username = \"u\""), cfg.Rotate.Username == "u")
				assert.Equal(t, strings.Contains(tc.pair, "password = \"p\""), cfg.Rotate.Password == "p")
				return
			}
			_, err := config.Load(writeCfg(t, doc))
			require.Error(t, err)
			assertRotateValidationError(t, err, tc.want, "")
		})
	}
}

func TestRotateKeysValidAndUnique(t *testing.T) {
	cases := []struct {
		name string
		keys string
		want string
	}{
		{
			name: "empty key", keys: "[[rotate.keys]]\nkey = \"\"\n",
			want: "rotate.keys[0].key must not be empty",
		},
		{
			name: "duplicate key", keys: "[[rotate.keys]]\nkey = \"k1\"\n\n[[rotate.keys]]\nkey = \"k1\"\n",
			want: "rotate.keys[1].key duplicates rotate.keys[0].key",
		},
		{
			name: "service outside the vocabulary", keys: "[[rotate.keys]]\nkey = \"k1\"\nservice = \"bogus\"\n",
			want: "rotate.keys[0].service must be one of all, clean, chatgpt, netflix, youtube",
		},
		{
			name: "bad country", keys: "[[rotate.keys]]\nkey = \"k1\"\ncountries = [\"usa\"]\n",
			want: "rotate.keys[0].countries",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 8\n" + tc.keys
			_, err := config.Load(writeCfg(t, doc))
			require.Error(t, err)
			assertRotateValidationError(t, err, tc.want, "")
		})
	}
	t.Run("valid list loads", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\nslots = 8\n" +
			"[[rotate.keys]]\nkey = \"k1\"\n\n[[rotate.keys]]\nkey = \"k2\"\nservice = \"clean\"\ncountries = [\"DE\"]\n"
		cfg := load(t, doc)
		require.Len(t, cfg.Rotate.Keys, 2)
		assert.Equal(t, "k1", cfg.Rotate.Keys[0].Key)
		assert.Equal(t, "k2", cfg.Rotate.Keys[1].Key)
		assert.Equal(t, []string{"DE"}, cfg.Rotate.Keys[1].Countries)
	})
}

func TestRotateKeyServiceDefaultsToAll(t *testing.T) {
	doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 8\n" +
		"[[rotate.keys]]\nkey = \"k1\"\n\n[[rotate.keys]]\nkey = \"k2\"\nservice = \"clean\"\n"
	cfg := load(t, doc)
	require.Len(t, cfg.Rotate.Keys, 2)
	assert.Equal(t, "all", cfg.Rotate.Keys[0].Service, "a key without service defaults to all")
	assert.Equal(t, "clean", cfg.Rotate.Keys[1].Service, "an explicit service is kept")
}

func TestRotateUsernamePasswordAreValidKeys(t *testing.T) {
	// username/password/keys left the removed-key set: the document loads
	// without a migration error and the values decode.
	doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 8\n" +
		"username = \"u\"\npassword = \"p\"\n[[rotate.keys]]\nkey = \"k1\"\n"
	cfg := load(t, doc)
	assert.Equal(t, "u", cfg.Rotate.Username)
	assert.Equal(t, "p", cfg.Rotate.Password)
	require.Len(t, cfg.Rotate.Keys, 1)
	assert.Equal(t, "k1", cfg.Rotate.Keys[0].Key)
}

func TestRotateMigrationHelpNamesMode(t *testing.T) {
	doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmax_retries = 9\n"
	_, err := config.Load(writeCfg(t, doc))
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, "rotate.mode")
	assert.Contains(t, msg,
		"listen, mode, slots, client_idle, username, password, pool.service, pool.countries, keys")
	assert.Contains(t, msg, "see README \"Rotation proxy\"")
}

func TestRotateNonLoopbackRequiresPairAndKey(t *testing.T) {
	// O11: a non-loopback listen is a configuration error unless the proxy
	// pair is configured AND at least one rotation key exists. On a loopback
	// bind both stay optional.
	t.Run("no pair", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"192.168.1.5:18080\"\nmode = \"per-ip\"\nslots = 8\n" +
			"[[rotate.keys]]\nkey = \"k1\"\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err,
			"rotate.listen on a non-loopback address requires rotate.username and rotate.password",
			"listen = \"192.168.1.5:18080\"")
	})
	t.Run("no key", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"192.168.1.5:18080\"\nmode = \"per-ip\"\nslots = 8\n" +
			"username = \"u\"\npassword = \"p\"\n"
		_, err := config.Load(writeCfg(t, doc))
		require.Error(t, err)
		assertRotateValidationError(t, err,
			"rotate.listen on a non-loopback address requires at least one [[rotate.keys]] entry",
			"listen = \"192.168.1.5:18080\"")
	})
	t.Run("both present", func(t *testing.T) {
		doc := "data_dir = \"d\"\n\n[rotate]\nlisten = \"192.168.1.5:18080\"\nmode = \"per-ip\"\nslots = 8\n" +
			"username = \"u\"\npassword = \"p\"\n[[rotate.keys]]\nkey = \"k1\"\n"
		cfg := load(t, doc)
		assert.Equal(t, "u", cfg.Rotate.Username)
		assert.Equal(t, "p", cfg.Rotate.Password)
		require.Len(t, cfg.Rotate.Keys, 1)
	})
}
