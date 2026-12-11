package config_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry/capability"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateOn is the enabled listener every rotate test builds on. Port 18080 is
// free in the documented topology (10808/10809/15490 stay reserved for the
// owner's live client, the core keeps 10810/10811/15491, the rotate internals
// 10812/10813).
const rotateOn = "data_dir = \"d\"\n\n[rotate]\nenabled = true\nhttp_port = 18080\n"

// rotateIntercept is rotateOn plus the MITM opt-in required by every
// HTTP-layer predicate (§8.3).
const rotateIntercept = rotateOn + "intercept = true\n"

// rotateProfile satisfies the "profile is required when any probe/extract
// policy exists" rule without enabling the mimicry subsystem.
const rotateProfile = "\n[rotate.mimicry]\nprofile = \"chrome\"\n"

// TestRotateDefaults pins every default the spec states explicitly. Keys
// without a stated default keep their type's zero value — in particular
// mimicry.enabled, h2, origin_affinity and blunt_mimicry are NOT defaulted
// (§15.11: the capture binds, no default browser).
func TestRotateDefaults(t *testing.T) {
	cfg := load(t, w6Base)
	r := cfg.Rotate

	assert.False(t, r.Enabled, "rotation is opt-in")
	assert.Equal(t, "127.0.0.1", r.Bind)
	assert.Zero(t, r.HTTPPort, "0 = the client-facing listener is disabled")
	assert.Equal(t, 8, r.Slots)
	assert.Equal(t, 256, r.MaxConns)
	assert.Equal(t, 10812, r.InternalPort)
	assert.Equal(t, 10813, r.InternalUDPPort)
	assert.Equal(t, 5*time.Second, r.AcquireTimeout.Duration)
	assert.Equal(t, 10*time.Second, r.DialTimeout.Duration)
	assert.Equal(t, 10*time.Second, r.HandshakeTimeout.Duration)
	assert.Equal(t, 2*time.Minute, r.IdleTimeout.Duration)
	assert.Zero(t, r.MaxSessionAge.Duration, "0 = no hard session lifetime")
	assert.Zero(t, r.MaxSessionRequests, "0 = unlimited requests per session")
	assert.Zero(t, r.ExhaustionWait.Duration, "0 = fail fast on exhaustion")
	assert.True(t, r.SilentSwap, "D9: silent swap is on by default")
	assert.Equal(t, 3, r.MaxRetries)
	assert.Equal(t, 45*time.Second, r.RetryDeadline.Duration)
	assert.Equal(t, uint64(1<<20), r.MaxReplayBody.Bytes)
	assert.Equal(t, uint64(64<<10), r.InspectBody.Bytes)
	assert.Equal(t, uint64(16<<10), r.OpaqueRetryBuffer.Bytes)
	assert.False(t, r.Intercept, "MITM is an explicit opt-in")
	assert.Equal(t, []int{443}, r.InterceptPorts)
	assert.Empty(t, r.InterceptBypass)
	assert.False(t, r.AllowNonLoopback)
	assert.Empty(t, r.Username)
	assert.Empty(t, r.Password)
	assert.Equal(t, 2, r.ProbeMaxParallel)
	assert.Equal(t, filepath.Join("d", "rotate", "return-state.json"), r.StateFile)

	assert.False(t, r.Mimicry.Enabled)
	assert.Empty(t, r.Mimicry.Profile, "there is no default profile")
	assert.False(t, r.Mimicry.H2)
	assert.Equal(t, "passthrough", r.Mimicry.OnReplayFailure)
	assert.False(t, r.Mimicry.OriginAffinity)
	assert.Zero(t, r.Mimicry.AffinityWindow.Duration)
	assert.False(t, r.Mimicry.BluntMimicry)

	assert.Equal(t, filepath.Join("d", "rotate", "control.sock"), r.Control.Socket)
	assert.Equal(t, filepath.Join("d", "rotate", "control.token"), r.Control.TokenFile)

	assert.False(t, r.QUIC.Enabled)
	assert.Zero(t, r.QUIC.Port, "the QUIC port is required only when QUIC is enabled")
	assert.Empty(t, r.QUIC.Bind, "empty = fall back to [rotate].bind")
	assert.Empty(t, r.QUIC.Host)
	assert.Equal(t, 8, r.QUIC.MaxFlows)
	assert.Equal(t, 1400, r.QUIC.MaxUDPPayload)

	assert.Equal(t, "all", r.Pool.Service)
	assert.Empty(t, r.Pool.Services)
	assert.Equal(t, "all", r.Pool.ServiceMode)
	assert.Equal(t, "cycle", r.Pool.Return)
	assert.Equal(t, "rtt", r.Pool.Order)
	assert.Zero(t, r.Pool.Limit)
	assert.Zero(t, r.Pool.MinSpeedBPS)
	assert.Zero(t, r.Pool.MaxRTTMS)

	assert.Empty(t, r.ReturnPolicies)
	assert.Empty(t, r.Triggers)
}

// TestRotateSilentSwapExplicitFalse pins the D9 pre-seed semantics at the
// global level: the default is true, and an explicit false survives decode
// exactly like core.auto_update.
func TestRotateSilentSwapExplicitFalse(t *testing.T) {
	cfg := load(t, rotateOn+"silent_swap = false\n")
	assert.False(t, cfg.Rotate.SilentSwap)
}

// TestRotateExplicitZerosSurvive pins the presence-aware defaulting rule: a
// [rotate] key the document sets is never overwritten by its default, so the
// zeros the spec gives meaning to reach the runtime unchanged, and a zero the
// spec rejects fails validation naming its path.
func TestRotateExplicitZerosSurvive(t *testing.T) {
	t.Run("max_replay_body 0 with inspect_body 0 disables replay bodies", func(t *testing.T) {
		cfg := load(t, rotateOn+"max_replay_body = \"0\"\ninspect_body = \"0\"\n")
		assert.Zero(t, cfg.Rotate.MaxReplayBody.Bytes, "0 = replay bodyless requests only (§9.2)")
		assert.Zero(t, cfg.Rotate.InspectBody.Bytes)
	})
	t.Run("max_replay_body 0 alone fails the inspect_body coupling", func(t *testing.T) {
		_, err := config.Load(writeCfg(t, rotateOn+"max_replay_body = \"0\"\n"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotate.inspect_body")
	})
	t.Run("max_retries 0 disables retries", func(t *testing.T) {
		cfg := load(t, rotateOn+"max_retries = 0\n")
		assert.Zero(t, cfg.Rotate.MaxRetries)
	})
	t.Run("probe_max_parallel 0 survives without a probe policy", func(t *testing.T) {
		cfg := load(t, rotateOn+"probe_max_parallel = 0\n")
		assert.Zero(t, cfg.Rotate.ProbeMaxParallel)
	})
	t.Run("clock_skew 0 survives", func(t *testing.T) {
		cfg := load(t, rotateOn+rotateProfile+`
[[rotate.return_policy]]
name = "ex"
kind = "extract"
from = "request"
on_missing = "evict"

[rotate.return_policy.extract]
source = "header"
name = "Retry-After"
format = "retry_after"
scope = "node"
clock_skew = "0s"

[rotate.return_policy.request]
url = "https://example.com/quota"
`)
		require.Len(t, cfg.Rotate.ReturnPolicies, 1)
		require.NotNil(t, cfg.Rotate.ReturnPolicies[0].Extract)
		assert.Zero(t, cfg.Rotate.ReturnPolicies[0].Extract.ClockSkew.Duration)
		assert.Equal(t, 24*time.Hour, cfg.Rotate.ReturnPolicies[0].Extract.MaxClockSkew.Duration,
			"the unset sibling still takes its default")
	})
}

// TestRotateConfiglessSilentSwapDefault pins the configless pre-seed: with no
// rotate section in any file, silent_swap defaults ON and the rest of the
// [rotate] defaults are seeded blind (nil raw).
func TestRotateConfiglessSilentSwapDefault(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "")
	res, err := config.Resolve("", t.TempDir(), t.TempDir())
	require.NoError(t, err)
	require.Equal(t, config.SourceConfigless, res.Source)
	assert.True(t, res.Config.Rotate.SilentSwap, "D9: silent swap is on by default")
	assert.Equal(t, 8, res.Config.Rotate.Slots, "configless still seeds every rotate default")
	assert.Equal(t, 256, res.Config.Rotate.MaxConns)
	assert.Equal(t, 3, res.Config.Rotate.MaxRetries)
}

// TestRotateTildeDataDirContainment pins the data-dir containment check
// against unexpanded spellings: data_dir written with "~" and an artifact
// path absolute under the expanded dir name the same location and must pass.
func TestRotateTildeDataDirContainment(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	require.NotEmpty(t, home)

	dir := filepath.Join(home, "assay-tilde-containment")
	stateFile := filepath.Join(dir, "return-state.json")
	body := "data_dir = \"~/assay-tilde-containment\"\n\n[rotate]\nenabled = false\n" +
		fmt.Sprintf("state_file = %q\n", stateFile)
	cfg := load(t, body)
	assert.Equal(t, stateFile, cfg.Rotate.StateFile)
}

// TestRotateTildeDataDirEmptyControlDefaults pins the Windows shape of the
// seeded control paths without depending on the runner OS: the defaults are
// built with filepath.Join on the raw "~" spelling, so on Windows they carry
// the native separator after the tilde ("~\assay-tilde-containment\rotate\
// control.sock"), which ExpandHome must expand exactly like "~/". The
// forward-slash data_dir is the spelling the CI failure came from; the
// native-separator one pins the expansion branch itself. §11.1 spells both
// control paths as "".
func TestRotateTildeDataDirEmptyControlDefaults(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	require.NotEmpty(t, home)

	dir := filepath.Join(home, "assay-tilde-containment")
	cases := []struct {
		name    string
		dataDir string
	}{
		{"data_dir with the native separator", "~" + string(filepath.Separator) + "assay-tilde-containment"},
		{"data_dir with the forward slash", "~/assay-tilde-containment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf("data_dir = %q\n\n[rotate]\nenabled = false\n\n"+
				"[rotate.control]\nsocket = \"\"\ntoken_file = \"\"\n", tc.dataDir)
			cfg := load(t, body)
			assert.Equal(t, filepath.Join(dir, "rotate", "control.sock"),
				config.ExpandHome(cfg.Rotate.Control.Socket))
			assert.Equal(t, filepath.Join(dir, "rotate", "control.token"),
				config.ExpandHome(cfg.Rotate.Control.TokenFile))
		})
	}
}

// TestRotateDocumentedEmptyPathDefaults pins the §11.1 annotated example: it
// spells state_file, [rotate.control] socket and token_file as empty strings
// commented "default <data>/rotate/...", so an empty value means "use the
// documented default" — the same empty-means-inherit rule [rotate.quic].bind
// follows. A config written exactly per the spec must load, and a non-empty
// value stays authoritative.
func TestRotateDocumentedEmptyPathDefaults(t *testing.T) {
	t.Run("all three empty as the spec example spells them", func(t *testing.T) {
		cfg := load(t, rotateOn+`
state_file = ""

[rotate.control]
socket = ""
token_file = ""
`)
		assert.Equal(t, filepath.Join("d", "rotate", "return-state.json"), cfg.Rotate.StateFile)
		assert.Equal(t, filepath.Join("d", "rotate", "control.sock"), cfg.Rotate.Control.Socket)
		assert.Equal(t, filepath.Join("d", "rotate", "control.token"), cfg.Rotate.Control.TokenFile)
	})

	t.Run("non-empty values stay authoritative", func(t *testing.T) {
		cfg := load(t, rotateOn+`
state_file = "d/custom/state.json"

[rotate.control]
socket = "d/custom/control.sock"
token_file = "d/custom/control.token"
`)
		assert.Equal(t, "d/custom/state.json", cfg.Rotate.StateFile)
		assert.Equal(t, "d/custom/control.sock", cfg.Rotate.Control.Socket)
		assert.Equal(t, "d/custom/control.token", cfg.Rotate.Control.TokenFile)
	})

	t.Run("empty means default per key, not all or nothing", func(t *testing.T) {
		cfg := load(t, rotateOn+`
state_file = "d/custom/state.json"

[rotate.control]
socket = ""
token_file = "d/custom/control.token"
`)
		assert.Equal(t, "d/custom/state.json", cfg.Rotate.StateFile)
		assert.Equal(t, filepath.Join("d", "rotate", "control.sock"), cfg.Rotate.Control.Socket)
		assert.Equal(t, "d/custom/control.token", cfg.Rotate.Control.TokenFile)
	})
}

// TestRotateCaseFoldedKeys pins that the presence checks mirror the decoder:
// go-toml resolves tags case-insensitively, so [Rotate], STATE_FILE or a
// nested SOCKET decode into the same fields and must count as explicit values
// (never silently replaced by their defaults). Two spellings that fold
// together are refused loudly because the decoder's effective value depends on
// the unordered Go map.
func TestRotateCaseFoldedKeys(t *testing.T) {
	t.Run("uppercase table and keys are respected", func(t *testing.T) {
		cfg := load(t, `data_dir = "d"

[Rotate]
ENABLED = true
HTTP_PORT = 18080
SLOTS = 4
MAX_CONNS = 64
STATE_FILE = "d/custom/state.json"
BIND = "127.0.0.1"

[Rotate.Control]
SOCKET = "d/custom/control.sock"
TOKEN_FILE = "d/custom/control.token"
`)
		assert.True(t, cfg.Rotate.Enabled)
		assert.Equal(t, 18080, cfg.Rotate.HTTPPort)
		assert.Equal(t, 4, cfg.Rotate.Slots, "an explicit SLOTS must not fall back to 8")
		assert.Equal(t, 64, cfg.Rotate.MaxConns, "an explicit MAX_CONNS must not fall back to 256")
		assert.Equal(t, "d/custom/state.json", cfg.Rotate.StateFile)
		assert.Equal(t, "d/custom/control.sock", cfg.Rotate.Control.Socket)
		assert.Equal(t, "d/custom/control.token", cfg.Rotate.Control.TokenFile)
		assert.Equal(t, 5*time.Second, cfg.Rotate.AcquireTimeout.Duration,
			"an absent key still takes its default under a folded table")
		assert.Equal(t, 3, cfg.Rotate.MaxRetries)
	})

	t.Run("nested SOCKET value is respected", func(t *testing.T) {
		cfg := load(t, rotateOn+`
[rotate.control]
SOCKET = "d/custom/control.sock"
`)
		assert.Equal(t, "d/custom/control.sock", cfg.Rotate.Control.Socket)
		assert.Equal(t, filepath.Join("d", "rotate", "control.token"), cfg.Rotate.Control.TokenFile,
			"the absent sibling still takes its default")
	})

	t.Run("folded table-array element values are respected", func(t *testing.T) {
		cfg := load(t, `data_dir = "d"

[Rotate]
ENABLED = true
HTTP_PORT = 18080

[Rotate.Mimicry]
PROFILE = "chrome"

[[Rotate.Return_Policy]]
NAME = "hp"
KIND = "probe"
ATTEMPTS = 5
ON_EXHAUSTED = "evict"

[Rotate.Return_Policy.Request]
URL = "https://example.com/health"

[Rotate.Return_Policy.Match]
REQUESTS_GT = 0
`)
		require.Len(t, cfg.Rotate.ReturnPolicies, 1)
		assert.Equal(t, 5, cfg.Rotate.ReturnPolicies[0].Attempts)
		assert.Equal(t, 2, cfg.Rotate.ReturnPolicies[0].Concurrency,
			"the absent sibling inside the element still takes its default")
	})

	t.Run("a request headers table keeps its exact keys", func(t *testing.T) {
		cfg := load(t, rotateOn+rotateProfile+`
[[rotate.return_policy]]
name = "hp"
kind = "probe"
attempts = 3
on_exhausted = "evict"

[rotate.return_policy.request]
url = "https://example.com/health"

[rotate.return_policy.request.headers]
Accept = "application/json"
accept = "application/json"

[rotate.return_policy.match]
requests_gt = 0
`)
		require.Len(t, cfg.Rotate.ReturnPolicies, 1)
		require.NotNil(t, cfg.Rotate.ReturnPolicies[0].Request)
		assert.Len(t, cfg.Rotate.ReturnPolicies[0].Request.Headers, 2,
			"headers decode into map[string]string, where the decoder keeps keys exact")
	})

	collisions := []struct {
		name string
		body string
		want []string
	}{
		{
			"two spellings of state_file",
			rotateOn + "state_file = \"d/a.json\"\nSTATE_FILE = \"d/b.json\"\n",
			[]string{"rotate", `"STATE_FILE"`, `"state_file"`, "differ only by case"},
		},
		{
			"two spellings of a nested key",
			rotateOn + "\n[rotate.control]\nsocket = \"d/a.sock\"\nSOCKET = \"d/b.sock\"\n",
			[]string{"rotate.control", `"SOCKET"`, `"socket"`, "differ only by case"},
		},
	}
	for _, tc := range collisions {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, tc.body))
			require.Error(t, err, "the decoder cannot tell the two spellings apart")
			for _, want := range tc.want {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// TestRotateProbeAttemptsDefault pins the §6.5.4 / D13 attempts default: a
// probe policy that omits attempts takes 3, an explicit value stays
// authoritative and an explicit 0 fails the documented 1..10 rule.
func TestRotateProbeAttemptsDefault(t *testing.T) {
	probePolicy := func(extra string) string {
		return rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "hp"
kind = "probe"
` + extra + `on_exhausted = "evict"

[rotate.return_policy.request]
url = "https://example.com/health"

[rotate.return_policy.match]
requests_gt = 0
`
	}

	t.Run("omitted attempts takes the documented default 3", func(t *testing.T) {
		cfg := load(t, probePolicy(""))
		require.Len(t, cfg.Rotate.ReturnPolicies, 1)
		assert.Equal(t, 3, cfg.Rotate.ReturnPolicies[0].Attempts)
	})

	t.Run("explicit attempts is authoritative", func(t *testing.T) {
		cfg := load(t, probePolicy("attempts = 5\n"))
		require.Len(t, cfg.Rotate.ReturnPolicies, 1)
		assert.Equal(t, 5, cfg.Rotate.ReturnPolicies[0].Attempts)
	})

	t.Run("explicit attempts 0 fails the 1..10 rule", func(t *testing.T) {
		_, err := config.Load(writeCfg(t, probePolicy("attempts = 0\n")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotate.return_policy[0].attempts")
	})
}

// TestRotateTriggerSilentSwapOptional pins the D9 tri-state at the trigger
// level: absence is "inherit the global value" (nil), an explicit false is a
// real override and must not collapse into the inherited default.
func TestRotateTriggerSilentSwapOptional(t *testing.T) {
	inherited := load(t, rotateOn+`
[[rotate.trigger]]
name = "inherit"
[rotate.trigger.when]
requests_gt = 0
`)
	require.Len(t, inherited.Rotate.Triggers, 1)
	assert.Nil(t, inherited.Rotate.Triggers[0].SilentSwap,
		"an omitted trigger silent_swap must stay nil (inherit the global value)")

	overridden := load(t, rotateOn+`
[[rotate.trigger]]
name = "override"
silent_swap = false
[rotate.trigger.when]
requests_gt = 0
`)
	require.Len(t, overridden.Rotate.Triggers, 1)
	require.NotNil(t, overridden.Rotate.Triggers[0].SilentSwap)
	assert.False(t, *overridden.Rotate.Triggers[0].SilentSwap)
}

// TestRotateValidationMatrix carries at least one failing case per §11.2
// row. Every error must name the offending TOML path.
// rotateInvalidCase is one validation-matrix row: a config body that must
// fail to load and a substring the error must carry.
type rotateInvalidCase struct {
	name string
	body string
	want string
}

// assertRotateInvalid runs every matrix row as its own subtest.
func assertRotateInvalid(t *testing.T, cases []rotateInvalidCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, tc.body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want, "the error must name the TOML path")
		})
	}
}

func TestRotateValidationMatrix(t *testing.T) {
	cases := []rotateInvalidCase{
		// Listener and ports.
		{"enabled without http_port", "data_dir = \"d\"\n[rotate]\nenabled = true\n", "rotate.http_port"},
		{"http_port out of range", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 70000\n", "rotate.http_port"},
		{"http_port collides with a reserved SOCKS port", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 10808\n", "10808"},
		{"http_port collides with a reserved HTTP port", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 10809\n", "10809"},
		{"http_port collides with a reserved API port", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 15490\n", "15490"},
		{"http_port collides with core api", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 15491\n", "15491"},
		{"http_port collides with internal_port", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 10812\n", "rotate.internal_port"},
		{"http_port collides with internal_udp_port", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 10813\n", "rotate.internal_udp_port"},
		{"http_port collides with core socks", "data_dir = \"d\"\n[core]\nsocks_port = 18080\n[rotate]\nenabled = true\nhttp_port = 18080\n", "core.socks_port"},
		{"internal_port collides with a configured core socks_port", "data_dir = \"d\"\n[core]\nsocks_port = 10812\n[rotate]\nenabled = true\nhttp_port = 18080\n", "rotate.internal_port"},

		// Bind and listener auth.
		{"non-loopback bind without opt-in", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nbind = \"0.0.0.0\"\n", "rotate.allow_non_loopback"},
		{"non-loopback bind without auth", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nbind = \"0.0.0.0\"\nallow_non_loopback = true\n", "rotate.username"},
		{"username without password", rotateOn + "username = \"u\"\n", "rotate.password"},

		// Slots and connection limits.
		{"slots above the ceiling", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nslots = 65\n", "rotate.slots"},
		{"explicit slots 0 is invalid, never re-defaulted", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nslots = 0\n", "rotate.slots"},
		{"max_conns below slots", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nmax_conns = 4\n", "rotate.max_conns"},
		{"explicit max_conns 0 is invalid, never re-defaulted", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nmax_conns = 0\n", "rotate.max_conns"},
		{"max_conns above the ceiling", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nmax_conns = 4097\n", "rotate.max_conns"},
		{"negative probe_max_parallel", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nprobe_max_parallel = -1\n", "rotate.probe_max_parallel"},

		// Pool selector.
		{"unknown service", rotateOn + "[rotate.pool]\nservice = \"bogus\"\n", "rotate.pool.service"},
		{"unknown services entry", rotateOn + "[rotate.pool]\nservices = [\"clean\", \"bogus\"]\n", "rotate.pool.services"},
		{"unknown service_mode", rotateOn + "[rotate.pool]\nservice_mode = \"none\"\n", "rotate.pool.service_mode"},
		{"unknown order", rotateOn + "[rotate.pool]\norder = \"random\"\n", "rotate.pool.order"},
		{"negative limit", rotateOn + "[rotate.pool]\nlimit = -1\n", "rotate.pool.limit"},
		{"negative min_speed_bps", rotateOn + "[rotate.pool]\nmin_speed_bps = -1\n", "rotate.pool.min_speed_bps"},
		{"negative max_rtt_ms", rotateOn + "[rotate.pool]\nmax_rtt_ms = -1\n", "rotate.pool.max_rtt_ms"},
		{"bad country code", rotateOn + "[rotate.pool]\ncountries = [\"usa\"]\n", "rotate.pool.countries"},
		{"empty city", rotateOn + "[rotate.pool]\ncities = [\"\"]\n", "rotate.pool.cities"},

		// Timeouts.
		{"explicit acquire_timeout 0 is invalid, never re-defaulted", rotateOn + "acquire_timeout = \"0s\"\n", "rotate.acquire_timeout"},
		{"negative acquire_timeout", rotateOn + "acquire_timeout = \"-1s\"\n", "rotate.acquire_timeout"},
		{"negative dial_timeout", rotateOn + "dial_timeout = \"-1s\"\n", "rotate.dial_timeout"},
		{"negative handshake_timeout", rotateOn + "handshake_timeout = \"-1s\"\n", "rotate.handshake_timeout"},
		{"negative idle_timeout", rotateOn + "idle_timeout = \"-1s\"\n", "rotate.idle_timeout"},
		{"negative max_session_age", rotateOn + "max_session_age = \"-1s\"\n", "rotate.max_session_age"},
		{"negative max_session_requests", rotateOn + "max_session_requests = -1\n", "rotate.max_session_requests"},
		{"exhaustion_wait above acquire_timeout", rotateOn + "exhaustion_wait = \"6s\"\n", "rotate.exhaustion_wait"},
		{"retry_deadline below one second", rotateOn + "retry_deadline = \"500ms\"\n", "rotate.retry_deadline"},

		// Buffers and replay.
		{"max_replay_body above 16MiB", rotateOn + "max_replay_body = \"17MiB\"\n", "rotate.max_replay_body"},
		{"inspect_body above max_replay_body", rotateOn + "inspect_body = \"2MiB\"\n", "rotate.inspect_body"},
		{"opaque_retry_buffer above 64KiB", rotateOn + "opaque_retry_buffer = \"65KiB\"\n", "rotate.opaque_retry_buffer"},
		{"negative max_retries", rotateOn + "max_retries = -1\n", "rotate.max_retries"},
		{"max_retries above 10", rotateOn + "max_retries = 11\n", "rotate.max_retries"},

		// Mimicry.
		{"mimicry without intercept", rotateOn + "[rotate.mimicry]\nenabled = true\n", "rotate.intercept"},
		{"unknown mimicry profile", rotateOn + "[rotate.mimicry]\nprofile = \"opera\"\n", "rotate.mimicry.profile"},
		{"h2 without mimicry enabled", rotateOn + "[rotate.mimicry]\nh2 = true\n", "rotate.mimicry.h2"},
		{"unknown on_replay_failure", rotateOn + "[rotate.mimicry]\non_replay_failure = \"ignore\"\n", "rotate.mimicry.on_replay_failure"},
		{"profile fallback without profile", rotateOn + "[rotate.mimicry]\non_replay_failure = \"profile\"\n", "rotate.mimicry.profile"},
		{"negative affinity_window", rotateOn + "[rotate.mimicry]\naffinity_window = \"-1s\"\n", "rotate.mimicry.affinity_window"},
		{"probe policy without profile", rotateOn + `
[[rotate.return_policy]]
name = "hp"
kind = "probe"
attempts = 3
on_exhausted = "evict"
[rotate.return_policy.request]
url = "https://example.com/health"
[rotate.return_policy.match]
requests_gt = 0
`, "rotate.mimicry.profile"},
	}
	assertRotateInvalid(t, cases)
}

// TestRotateValidationPolicies covers the QUIC, control, interception,
// expression and policy-reference rows; it carries the expression fixtures.
func TestRotateValidationPolicies(t *testing.T) {
	longBody := strings.Repeat("a", 4097)
	longRegex := strings.Repeat("a", 1025)
	deepNot := "requests_gt = 0"
	for range 9 {
		deepNot = "not = { " + deepNot + " }"
	}
	child := "{ all = [ { requests_gt = 0 }, { requests_gt = 0 }, { requests_gt = 0 } ] }"
	children := make([]string, 16)
	for i := range children {
		children[i] = child
	}
	sixtyFiveNodes := "{ all = [ " + strings.Join(children, ", ") + " ] }"
	seventeen := make([]string, 17)
	for i := range seventeen {
		seventeen[i] = "{ requests_gt = 0 }"
	}

	cases := []rotateInvalidCase{
		// QUIC.
		{"quic without rotate enabled", "data_dir = \"d\"\n[rotate]\nenabled = false\n[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\n", "rotate.quic.enabled"},
		{"quic without port", rotateOn + "[rotate.quic]\nenabled = true\nhost = \"localhost\"\n", "rotate.quic.port"},
		{"quic port out of range", rotateOn + "[rotate.quic]\nenabled = true\nport = 70000\nhost = \"localhost\"\n", "rotate.quic.port"},
		{"quic without host", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\n", "rotate.quic.host"},
		{"quic host with scheme", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\nhost = \"https://example.com\"\n", "rotate.quic.host"},
		{"quic host with port", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\nhost = \"example.com:443\"\n", "rotate.quic.host"},
		{"quic max_flows above slots", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nslots = 4\n[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\n", "rotate.quic.max_flows"},
		{"quic max_udp_payload below 1200", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\nmax_udp_payload = 1199\n", "rotate.quic.max_udp_payload"},
		{"quic max_udp_payload above 1452", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\nmax_udp_payload = 1453\n", "rotate.quic.max_udp_payload"},
		{"quic non-loopback bind without opt-in", rotateOn + "[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\nbind = \"0.0.0.0\"\n", "rotate.quic.bind"},

		// Control and state files.
		{"control socket outside the data dir", rotateOn + "[rotate.control]\nsocket = \"/tmp/elsewhere/control.sock\"\n", "rotate.control.socket"},
		{"control socket without .sock", rotateOn + "[rotate.control]\nsocket = \"d/rotate/control.txt\"\n", "rotate.control.socket"},
		{"console token outside the data dir", rotateOn + "[rotate.control]\ntoken_file = \"/tmp/elsewhere/token\"\n", "rotate.control.token_file"},
		{"control socket as a TCP address", rotateOn + "[rotate.control]\nsocket = \"tcp://127.0.0.1:10820\"\n", "rotate.control.socket"},
		{"state_file outside the data dir", rotateOn + "state_file = \"/tmp/rotate-state.json\"\n", "rotate.state_file"},

		// Interception.
		{"intercept without a listener", "data_dir = \"d\"\n[rotate]\nintercept = true\n", "rotate.intercept"},
		{"empty intercept_ports", rotateIntercept + "intercept_ports = []\n", "rotate.intercept_ports"},
		{"intercept port out of range", rotateIntercept + "intercept_ports = [70000]\n", "rotate.intercept_ports"},
		{"invalid intercept bypass glob", rotateIntercept + "intercept_bypass = [\"[\"]\n", "rotate.intercept_bypass"},

		// Predicates and expressions.
		{"HTTP predicate without intercept", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nstatus_in = [429]\n", "rotate.intercept"},
		{"empty all", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nall = []\n", "all"},
		{"all above 16 children", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nall = [ " + strings.Join(seventeen, ", ") + " ]\n", "rotate.trigger[0].when.all"},
		{"not without a child", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nnot = {}\n", "rotate.trigger[0].when.not"},
		{"expression deeper than 8", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\n" + deepNot + "\n", "depth"},
		{"expression above 64 nodes", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\n" + sixtyFiveNodes + "\n", "64"},
		{"invalid RE2", rotateIntercept + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nbody_matches = \"(\"\n", "rotate.trigger[0].when.body_matches"},
		{"body literal above 4KiB", rotateIntercept + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nbody_contains = \"" + longBody + "\"\n", "4096"},
		{"regex above 1024 bytes", rotateIntercept + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nbody_matches = \"" + longRegex + "\"\n", "1024"},
		{"two predicates in one node", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nstatus_in = [429]\nrequests_gt = 0\n", "exactly one"},

		// Policy declarations and references.
		{"empty policy name", rotateOn + "[[rotate.return_policy]]\nkind = \"cycle\"\n", "rotate.return_policy[0].name"},
		{"bad policy name", rotateOn + "[[rotate.return_policy]]\nname = \"Bad Name\"\nkind = \"cycle\"\n", "rotate.return_policy[0].name"},
		{"duplicate policy name", rotateOn + "[[rotate.return_policy]]\nname = \"dup\"\nkind = \"cycle\"\n[[rotate.return_policy]]\nname = \"dup\"\nkind = \"cycle\"\n", "duplicate"},
		{"unknown policy kind", rotateOn + "[[rotate.return_policy]]\nname = \"odd\"\nkind = \"random\"\n", "rotate.return_policy[0].kind"},
		{"chain without steps", rotateOn + "[[rotate.return_policy]]\nname = \"ch\"\nkind = \"chain\"\non_failure = \"evict\"\n", "rotate.return_policy[0].steps"},
		{"chain above 8 steps", rotateOn + "[[rotate.return_policy]]\nname = \"ch\"\nkind = \"chain\"\nsteps = [\"cycle\", \"cycle\", \"cycle\", \"cycle\", \"cycle\", \"cycle\", \"cycle\", \"cycle\", \"cycle\"]\non_failure = \"evict\"\n", "8"},
		{"empty trigger name", rotateOn + "[[rotate.trigger]]\n[rotate.trigger.when]\nrequests_gt = 0\n", "rotate.trigger[0].name"},
		{"duplicate trigger name", rotateOn + "[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nrequests_gt = 0\n[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nrequests_gt = 1\n", "duplicate"},
		{"unknown pool return policy", rotateOn + "[rotate.pool]\nreturn = \"missing\"\n", "rotate.pool.return"},
		{"unknown trigger return policy", rotateOn + "[[rotate.trigger]]\nname = \"t\"\nreturn = \"missing\"\n[rotate.trigger.when]\nrequests_gt = 0\n", "rotate.trigger[0].return"},
		{"unknown chain step", rotateOn + "[[rotate.return_policy]]\nname = \"ch\"\nkind = \"chain\"\nsteps = [\"missing\"]\non_failure = \"evict\"\n", "missing"},
		{"chain inside a chain", rotateOn + "[[rotate.return_policy]]\nname = \"a\"\nkind = \"chain\"\nsteps = [\"b\"]\non_failure = \"evict\"\n[[rotate.return_policy]]\nname = \"b\"\nkind = \"chain\"\nsteps = [\"cycle\"]\non_failure = \"evict\"\n", "chain"},
		{"chain cycle", rotateOn + "[[rotate.return_policy]]\nname = \"a\"\nkind = \"chain\"\nsteps = [\"b\"]\non_failure = \"evict\"\n[[rotate.return_policy]]\nname = \"b\"\nkind = \"chain\"\nsteps = [\"a\"]\non_failure = \"evict\"\n", "chain"},
		{"fixed fallback referencing a chain", rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "ch"
kind = "chain"
steps = ["fx"]
on_failure = "evict"

[[rotate.return_policy]]
name = "fx"
kind = "fixed"
cooldown = "1m"

[[rotate.return_policy]]
name = "ex"
kind = "extract"
from = "request"
fallback = "ch"
on_missing = "fallback"

[rotate.return_policy.extract]
source = "header"
name = "Retry-After"
format = "retry_after"
scope = "node"

[rotate.return_policy.request]
url = "https://example.com/quota"
`, "rotate.return_policy[2].fallback"},

		// Fixed knobs.
		{"negative cooldown", rotateOn + "[[rotate.return_policy]]\nname = \"fx\"\nkind = \"fixed\"\ncooldown = \"-1s\"\n", "rotate.return_policy[0].cooldown"},
		{"max below min", rotateOn + "[[rotate.return_policy]]\nname = \"fx\"\nkind = \"fixed\"\ncooldown = \"1m\"\nmin = \"10s\"\nmax = \"5s\"\n", "rotate.return_policy[0].max"},
		{"jitter above cooldown", rotateOn + "[[rotate.return_policy]]\nname = \"fx\"\nkind = \"fixed\"\ncooldown = \"1s\"\njitter = \"2s\"\n", "rotate.return_policy[0].jitter"},
	}
	assertRotateInvalid(t, cases)
}

// TestRotateValidationProbeExtract covers the probe and extract knob rows;
// those rows are built from the shared policy bases.
func TestRotateValidationProbeExtract(t *testing.T) {
	extractBase := rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "ex"
kind = "extract"
from = "request"
on_missing = "evict"

[rotate.return_policy.extract]
source = "header"
name = "Retry-After"
format = "retry_after"
scope = "node"

[rotate.return_policy.request]
url = "https://example.com/quota"
`
	probeBase := rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "hp"
kind = "probe"
attempts = 3
on_exhausted = "evict"

[rotate.return_policy.request]
url = "https://example.com/health"

[rotate.return_policy.match]
requests_gt = 0
`

	cases := []rotateInvalidCase{
		// Probe knobs.
		{"probe without match", strings.Replace(probeBase, "\n[rotate.return_policy.match]\nrequests_gt = 0\n", "", 1), "rotate.return_policy[0].match"},
		{"probe without request", strings.Replace(probeBase, "\n[rotate.return_policy.request]\nurl = \"https://example.com/health\"\n", "", 1), "rotate.return_policy[0].request"},
		{"probe request with file scheme", strings.Replace(probeBase, "https://example.com/health", "file:///etc/passwd", 1), "rotate.return_policy[0].request.url"},
		{"probe attempts zero", strings.Replace(probeBase, "attempts = 3", "attempts = 0", 1), "rotate.return_policy[0].attempts"},
		{"probe attempts above 10", strings.Replace(probeBase, "attempts = 3", "attempts = 11", 1), "rotate.return_policy[0].attempts"},
		{"probe backoff_max below backoff", strings.Replace(probeBase, "attempts = 3", "attempts = 3\nbackoff = \"30s\"\nbackoff_max = \"5s\"", 1), "rotate.return_policy[0].backoff_max"},
		{"probe concurrency above probe_max_parallel", strings.Replace(probeBase, "attempts = 3", "attempts = 3\nconcurrency = 3", 1), "rotate.return_policy[0].concurrency"},
		{"probe negative rate_per_sec", strings.Replace(probeBase, "attempts = 3", "attempts = 3\nrate_per_sec = -1", 1), "rotate.return_policy[0].rate_per_sec"},
		{"probe unknown on_exhausted", strings.Replace(probeBase, "on_exhausted = \"evict\"", "on_exhausted = \"drop\"", 1), "rotate.return_policy[0].on_exhausted"},
		{"probe negative initial_delay", strings.Replace(probeBase, "attempts = 3", "attempts = 3\ninitial_delay = \"-1s\"", 1), "rotate.return_policy[0].initial_delay"},
		{"probe negative request timeout", strings.Replace(probeBase, "url = \"https://example.com/health\"", "url = \"https://example.com/health\"\ntimeout = \"-1s\"", 1), "rotate.return_policy[0].request.timeout"},
		{"probe with slots equal to probe_max_parallel", strings.Replace(probeBase, "http_port = 18080", "http_port = 18080\nslots = 2", 1), "rotate.probe_max_parallel"},

		// Extract knobs.
		{"extract without scope", strings.Replace(extractBase, "scope = \"node\"\n", "", 1), "rotate.return_policy[0].extract.scope"},
		{"extract without a selector", strings.Replace(extractBase, "name = \"Retry-After\"\n", "", 1), "rotate.return_policy[0].extract"},
		{"extract with two selectors", strings.Replace(extractBase, "name = \"Retry-After\"", "name = \"Retry-After\"\njson_path = \"data.reset\"", 1), "rotate.return_policy[0].extract"},
		{"extract unknown source", strings.Replace(extractBase, "source = \"header\"", "source = \"cookie\"", 1), "rotate.return_policy[0].extract.source"},
		{"extract body source with a header selector", strings.Replace(extractBase, "source = \"header\"", "source = \"body\"", 1), "rotate.return_policy[0].extract"},
		{"extract unknown format", strings.Replace(extractBase, "format = \"retry_after\"", "format = \"epoch\"", 1), "rotate.return_policy[0].extract.format"},
		{"extract unknown from", strings.Replace(extractBase, "from = \"request\"", "from = \"response\"", 1), "rotate.return_policy[0].from"},
		{"extract unknown scope", strings.Replace(extractBase, "scope = \"node\"", "scope = \"cluster\"", 1), "rotate.return_policy[0].extract.scope"},
		{"extract pool scope without gate", strings.Replace(extractBase, "scope = \"node\"", "scope = \"pool\"", 1), "rotate.return_policy[0].extract.gate"},
		{"extract min above max", strings.Replace(extractBase, "scope = \"node\"", "scope = \"node\"\nmin = \"10s\"\nmax = \"5s\"", 1), "rotate.return_policy[0].extract.max"},
		{"extract max_clock_skew below clock_skew", strings.Replace(extractBase, "scope = \"node\"", "scope = \"node\"\nclock_skew = \"30s\"\nmax_clock_skew = \"20s\"", 1), "rotate.return_policy[0].extract.max_clock_skew"},
		{"extract unknown on_missing", strings.Replace(extractBase, "on_missing = \"evict\"", "on_missing = \"ignore\"", 1), "rotate.return_policy[0].on_missing"},
		{"extract fallback without a policy", strings.Replace(extractBase, "on_missing = \"evict\"", "on_missing = \"fallback\"", 1), "rotate.return_policy[0].fallback"},
		{"extract trigger source without a trigger", strings.Replace(extractBase, "from = \"request\"", "from = \"trigger\"", 1), "rotate.return_policy[0].from"},

		// Probe/extract request caps.
		{"request body above 64KiB", strings.Replace(probeBase, "url = \"https://example.com/health\"", "url = \"https://example.com/health\"\nbody = \""+strings.Repeat("x", 64*1024+1)+"\"", 1), "rotate.return_policy[0].request.body"},
		{"request max_response_body above 16MiB", strings.Replace(probeBase, "url = \"https://example.com/health\"", "url = \"https://example.com/health\"\nmax_response_body = \"17MiB\"", 1), "rotate.return_policy[0].request.max_response_body"},
		{"request URL does not parse", strings.Replace(probeBase, "url = \"https://example.com/health\"", "url = \"://\"", 1), "rotate.return_policy[0].request.url"},
	}
	assertRotateInvalid(t, cases)
}

// TestRotateValidConfigurations pins that the schema accepts the intended
// shapes end to end; a matrix that never loads a valid file proves nothing
// about the happy path.
func TestRotateValidConfigurations(t *testing.T) {
	valid := []struct {
		name string
		body string
	}{
		{"minimal enabled listener", rotateOn},
		{"disabled section with inert values", "data_dir = \"d\"\n[rotate]\nenabled = false\nhttp_port = 18080\nslots = 4\n"},
		{"non-loopback bind with opt-in and auth", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nbind = \"0.0.0.0\"\nallow_non_loopback = true\nusername = \"u\"\npassword = \"p\"\n"},
		{"quic enabled", rotateOn + "\n[rotate.quic]\nenabled = true\nport = 18443\nhost = \"localhost\"\n"},
		{"mimicry enabled with intercept", rotateIntercept + "\n[rotate.mimicry]\nenabled = true\n"},
		{"probe policy", rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "hp"
kind = "probe"
attempts = 3
on_exhausted = "evict"

[rotate.return_policy.request]
url = "https://example.com/health"

[rotate.return_policy.match]
all = [ { requests_gt = 0 } ]
`},
		{"extract policy", rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "ex"
kind = "extract"
from = "request"
on_missing = "evict"

[rotate.return_policy.extract]
source = "header"
name = "Retry-After"
format = "retry_after"
scope = "global"
gate = "provider-a"

[rotate.return_policy.request]
url = "https://example.com/quota"
`},
		{"chain policy", rotateOn + `
[[rotate.return_policy]]
name = "fx"
kind = "fixed"
cooldown = "1m"

[[rotate.return_policy]]
name = "ch"
kind = "chain"
steps = ["fx"]
on_failure = "evict"
`},
		{"HTTP predicate with intercept", rotateIntercept + `
[[rotate.trigger]]
name = "t"

[rotate.trigger.when]
status_in = [429]
`},
		{"connection-level predicate without intercept", rotateOn + `
[[rotate.trigger]]
name = "t"

[rotate.trigger.when]
transport_error_in = ["timeout", "reset"]
`},
		{"iso country codes and unknown", rotateOn + "[rotate.pool]\ncountries = [\"us\", \"DE\", \"unknown\"]\nexclude_countries = [\"ru\"]\n"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Load(writeCfg(t, tc.body))
			require.NoError(t, err)
			assert.NotNil(t, cfg)
		})
	}
}

// TestRotateMillisecondsCap pins the shared ttfb_ms_gt/total_ms_gt cap at the
// largest value whose millisecond conversion still fits time.Duration. One
// millisecond above it must fail loudly with the TOML path in the message.
func TestRotateMillisecondsCap(t *testing.T) {
	if strconv.IntSize == 32 {
		t.Skip("the millisecond cap exceeds the 32-bit int range")
	}
	const (
		atCap    = int64(9223372036854)
		aboveCap = atCap + 1
	)
	body := func(predicate string, value int64) string {
		return rotateIntercept + fmt.Sprintf(`
[[rotate.trigger]]
name = "t"

[rotate.trigger.when]
%s = %d
`, predicate, value)
	}
	for _, predicate := range []string{"ttfb_ms_gt", "total_ms_gt"} {
		t.Run(predicate+" cap accepted", func(t *testing.T) {
			cfg, err := config.Load(writeCfg(t, body(predicate, atCap)))
			require.NoError(t, err)
			require.Len(t, cfg.Rotate.Triggers, 1)
		})
		t.Run(predicate+" cap plus one rejected", func(t *testing.T) {
			_, err := config.Load(writeCfg(t, body(predicate, aboveCap)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), predicate)
			assert.Contains(t, err.Error(), "must be <= 9223372036854")
		})
	}
}

// TestRotateStrictDecode pins the strict decoder: unknown keys and every
// retired Revision 4/5 key fail with an error naming the key, and the
// mandatory extract scope cannot be omitted.
func TestRotateStrictDecode(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unknown rotate key", "data_dir = \"d\"\n[rotate]\nenabled = false\nbogus_key = 1\n", "rotate.bogus_key"},
		{"unknown pool key", "data_dir = \"d\"\n[rotate.pool]\nservice = \"all\"\nbogus_key = 1\n", "rotate.pool.bogus_key"},
		{"unknown quic key", "data_dir = \"d\"\n[rotate.quic]\nbogus_key = 1\n", "rotate.quic.bogus_key"},
		{"unknown control key", "data_dir = \"d\"\n[rotate.control]\nbogus_key = 1\n", "rotate.control.bogus_key"},
		{"unknown trigger key", "data_dir = \"d\"\n[[rotate.trigger]]\nname = \"t\"\nwat = 1\n", "wat"},
		{"unknown predicate key", "data_dir = \"d\"\n[rotate]\nenabled = true\nhttp_port = 18080\nintercept = true\n[[rotate.trigger]]\nname = \"t\"\n[rotate.trigger.when]\nall = [ { status_in = [429], zzz = 1 } ]\n", "zzz"},
		{"removed replay_methods", "data_dir = \"d\"\n[rotate]\nenabled = false\nreplay_methods = [\"GET\"]\n", "replay_methods"},
		{"removed replay_non_idempotent", "data_dir = \"d\"\n[rotate]\nenabled = false\nreplay_non_idempotent = false\n", "replay_non_idempotent"},
		{"removed bind_to_ua", "data_dir = \"d\"\n[rotate.mimicry]\nbind_to_ua = true\n", "bind_to_ua"},
		{"removed unknown_ua", "data_dir = \"d\"\n[rotate.mimicry]\nunknown_ua = \"chrome\"\n", "unknown_ua"},
		{"removed internal_fingerprint", "data_dir = \"d\"\n[rotate.mimicry]\ninternal_fingerprint = \"x\"\n", "internal_fingerprint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeCfg(t, tc.body))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("extract scope is mandatory", func(t *testing.T) {
		body := rotateOn + rotateProfile + `
[[rotate.return_policy]]
name = "ex"
kind = "extract"
from = "request"
on_missing = "evict"

[rotate.return_policy.extract]
source = "header"
name = "Retry-After"
format = "retry_after"

[rotate.return_policy.request]
url = "https://example.com/quota"
`
		_, err := config.Load(writeCfg(t, body))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rotate.return_policy[0].extract.scope")
	})
}

// TestRotateStrictDecodeHidesSource pins §17.2: a strict-decode failure names
// the unknown key path and never echoes surrounding document lines, which may
// carry passwords, Authorization headers or request bodies.
func TestRotateStrictDecodeHidesSource(t *testing.T) {
	body := "data_dir = \"d\"\n\n[rotate]\nenabled = false\n" +
		"password = \"hunter2-secret\"\nbogus_key = 1\n"
	_, err := config.Load(writeCfg(t, body))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotate.bogus_key", "the error must name the key path")
	assert.NotContains(t, err.Error(), "hunter2-secret", "the error must never echo document source")
	assert.NotContains(t, err.Error(), "password", "no surrounding line may leak")
}

// TestRotateMimicryBuildGate pins the D20 build gate: the config layer
// accepts mimicry only in a build that contains the wrapper (the default
// build) and fails loud naming rotate.mimicry.enabled under -tags nomimicry.
func TestRotateMimicryBuildGate(t *testing.T) {
	body := rotateIntercept + "\n[rotate.mimicry]\nenabled = true\n"

	if capability.Supported {
		cfg, err := config.Load(writeCfg(t, body))
		require.NoError(t, err, "the default build carries the mimicry wrapper")
		assert.True(t, cfg.Rotate.Mimicry.Enabled)
		return
	}

	_, err := config.Load(writeCfg(t, body))
	require.Error(t, err, "the nomimicry build must reject an enabled mimicry block")
	assert.Contains(t, err.Error(), "rotate.mimicry.enabled")
}

// TestRotateDisabledRenderInvariant pins §11.3: a disabled [rotate] section
// is inert — it must not change any pre-existing config field (the render
// byte-identity follows from the renderer never reading Rotate while
// disabled).
func TestRotateDisabledRenderInvariant(t *testing.T) {
	base := load(t, w6Base)
	off := load(t, w6Base+"\n[rotate]\nenabled = false\nhttp_port = 18080\nintercept = true\n")

	require.False(t, off.Rotate.Enabled)
	base.Rotate = config.RotateConfig{}
	off.Rotate = config.RotateConfig{}
	assert.Equal(t, base, off, "a disabled [rotate] section must leave every existing field untouched")
}
