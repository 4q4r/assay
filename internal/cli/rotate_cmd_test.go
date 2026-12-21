package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/cli"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotateShortDir returns a temp directory with a short absolute path: unix
// socket addresses are limited to roughly 104 bytes, and os.TempDir() is a
// tmpfs with a tight per-user quota on this host. GOTMPDIR (always set for
// the test gates) is short and disk-backed; the probe falls back to the build
// cache parent and then the system temp.
//
//nolint:usetesting // t.TempDir() nests the long test name under TMPDIR and overflows the unix socket path limit.
func rotateShortDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GOTMPDIR")
	if base == "" {
		if cache := os.Getenv("GOCACHE"); cache != "" {
			base = filepath.Dir(cache)
		}
	}
	dir, err := os.MkdirTemp(base, "assay-cli-ctl-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// rotateWriteConfig writes the minimal config with an explicit data_dir and
// returns its path; rotate control paths default under the data dir.
func rotateWriteConfig(t *testing.T, dir, rotateBlock string) string {
	t.Helper()
	path := filepath.Join(dir, "config.toml")
	content := fmt.Sprintf("data_dir = %q\n%s", filepath.ToSlash(dir), rotateBlock)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func rotateEnabledConfig() string {
	return "\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-hit\"\nslots = 8\n[rotate.pool]\nservice = \"all\"\ncountries = []\n"
}

// rotateFakeControl is a one-shot JSON-lines control socket that answers a
// canned reply per verb and records the requests.
type rotateFakeControl struct {
	token string
	mu    sync.Mutex
	verbs []string
}

// newRotateFakeControl binds a unix socket at <dir>/rotate/control.sock with
// token <dir>/rotate/control.token. The replies map verb -> JSON object.
func newRotateFakeControl(t *testing.T, dir string, replies map[string]string) *rotateFakeControl {
	t.Helper()
	rdir := filepath.Join(dir, "rotate")
	require.NoError(t, os.MkdirAll(rdir, 0o700))
	token := "0123456789abcdef0123456789abcdef"
	require.NoError(t, os.WriteFile(filepath.Join(rdir, "control.token"), []byte(token+"\n"), 0o600))
	sock := filepath.Join(rdir, "control.sock")
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	f := &rotateFakeControl{token: token}
	go func() {
		for {
			conn, acceptErr := l.Accept()
			if acceptErr != nil {
				return
			}
			go f.handle(conn, replies)
		}
	}()
	return f
}

func (f *rotateFakeControl) handle(conn net.Conn, replies map[string]string) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(conn, 1<<20)).ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		Token string `json:"token"`
		Verb  string `json:"verb"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		_, _ = io.WriteString(conn, `{"error":"malformed"}`+"\n")
		return
	}
	f.mu.Lock()
	f.verbs = append(f.verbs, req.Verb)
	f.mu.Unlock()
	reply := `{"error":"unknown_verb"}`
	switch {
	case req.Token != f.token:
		reply = `{"error":"unauthorized"}`
	default:
		if v, ok := replies[req.Verb]; ok {
			reply = v
		}
	}
	_, _ = io.WriteString(conn, reply+"\n")
}

// seen reports the verbs the fake control was asked to execute.
func (f *rotateFakeControl) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.verbs...)
}

// runRotate executes one rotate command through the real root command and
// returns its combined output and error.
func runRotate(t *testing.T, cfgPath string, args ...string) (string, error) {
	t.Helper()
	root := cli.New()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(append([]string{"-c", cfgPath, "rotate"}, args...))
	err := root.Execute()
	return buf.String(), err
}

// rotateStatusReply is the fake live status object for status-only control.
func rotateStatusReply() string {
	return `{"readiness":"ready","listener":"127.0.0.1:8080","mode":"per-hit","started_at":"2026-01-02T03:04:05Z",` +
		`"slots":[{"index":0,"tag":"de-01","country":"DE","city":"Berlin","pinned":true,"owner":"","hits":3,"failures":1,"repins":1,"last_failure":"2026-01-02T03:04:05Z"}],` +
		`"clients":[],` +
		`"counters":{"hits":3,"retries":1,"hits_failed":0,"pins_applied":1,"pin_failures":0,"pool_empty":0,"auth_failures":2,"udp_associations":0}}`
}

// rotatePerIPStatusReply is a per-ip control object: three slots covering the
// owner column values (client address, shared, free) and two client records,
// one active and one never active. Slot 3 carries the zero last_failure a
// fresh slot marshals.
func rotatePerIPStatusReply() string {
	return `{"readiness":"ready","listener":"127.0.0.1:8080","mode":"per-ip","started_at":"2026-01-02T03:04:05Z",` +
		`"slots":[` +
		`{"index":0,"tag":"de-01","country":"DE","city":"Berlin","pinned":true,"owner":"192.168.1.5","hits":3,"failures":1,"repins":1,"last_failure":"2026-01-02T03:04:05Z"},` +
		`{"index":1,"tag":"nl-01","country":"NL","city":"Amsterdam","pinned":true,"owner":"shared","hits":1,"failures":0,"repins":0,"last_failure":""},` +
		`{"index":2,"tag":"fr-01","country":"FR","city":"Paris","pinned":false,"hits":0,"failures":0,"repins":0,"last_failure":""},` +
		`{"index":3,"tag":"es-01","country":"ES","city":"Madrid","pinned":false,"hits":0,"failures":0,"repins":0,"last_failure":"0001-01-01T00:00:00Z"}],` +
		`"clients":[` +
		`{"client":"192.168.1.5","node":"de-01","country":"DE","city":"Berlin","pool":"all/DE","hits":7,"failures":2,"rotations":1,"last_active":"2026-01-02T03:04:06Z"},` +
		`{"client":"192.168.1.9","node":"de-01","country":"DE","city":"Berlin","pool":"all","hits":1,"failures":0,"rotations":0,"last_active":"0001-01-01T00:00:00Z"}],` +
		`"counters":{"hits":4,"retries":1,"hits_failed":0,"pins_applied":1,"pin_failures":0,"pool_empty":0,"auth_failures":2,"udp_associations":0}}`
}

// rotateJSONKeyOrder returns the top-level keys of the first JSON object in s
// in document order.
func rotateJSONKeyOrder(t *testing.T, s string) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	tok, err := dec.Token()
	require.NoError(t, err)
	require.Equal(t, json.Delim('{'), tok)
	keys := []string{}
	for dec.More() {
		keyTok, err := dec.Token()
		require.NoError(t, err)
		key, ok := keyTok.(string)
		require.True(t, ok, "object key is not a string: %v", keyTok)
		keys = append(keys, key)
		var value json.RawMessage
		require.NoError(t, dec.Decode(&value))
	}
	return keys
}

// rotatePerIPConfig is a per-ip rotation block with an explicit idle time.
func rotatePerIPConfig() string {
	return "\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\nslots = 8\nclient_idle = \"45m\"\n" +
		"[rotate.pool]\nservice = \"all\"\ncountries = [\"DE\"]\n"
}

func TestStatusOfflineDisabled(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")

	out, err := runRotate(t, cfgPath, "status")
	require.NoError(t, err)
	assert.Contains(t, out, "disabled")
	assert.Contains(t, out, "no [rotate].listen")
}

func TestStatusOfflineEnabled(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())

	out, err := runRotate(t, cfgPath, "status")
	require.NoError(t, err)
	assert.Contains(t, out, "listen 127.0.0.1:18080")
	assert.Contains(t, out, "slots 8")
	assert.Contains(t, out, "pool service=all")
	assert.Contains(t, out, "countries=any")
	assert.Contains(t, out, "mode per-hit")
	// The idle part exists in per-ip mode only.
	assert.NotContains(t, out, "clients idle after")
	assert.Contains(t, out, "rotation: listen 127.0.0.1:18080, mode per-hit, slots 8, pool service=all countries=any\n")
}

func TestStatusOfflineEnabledPerIP(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotatePerIPConfig())

	out, err := runRotate(t, cfgPath, "status")
	require.NoError(t, err)
	assert.Contains(t, out, "mode per-ip")
	assert.Contains(t, out, "clients idle after 45m0s")
	assert.Contains(t, out, "countries=DE")
	assert.Contains(t, out, "rotation: listen 127.0.0.1:18080, mode per-ip, slots 8, clients idle after 45m0s, pool service=all countries=DE\n")
}

func TestStatusLiveShape(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())
	newRotateFakeControl(t, dir, map[string]string{"status": rotateStatusReply()})

	out, err := runRotate(t, cfgPath, "status", "--live")
	require.NoError(t, err)
	assert.Contains(t, out, "slot 0")
	assert.Contains(t, out, "node=de-01")
	assert.Contains(t, out, "country=DE")
	assert.Contains(t, out, "city=Berlin")
	assert.Contains(t, out, "pinned=true")
	assert.Contains(t, out, "hits=3")
	assert.Contains(t, out, "failures=1")
	assert.Contains(t, out, "repins=1")
	assert.Contains(t, out, "last_failure=2026-01-02T03:04:05Z")
	assert.Contains(t, out, "counters:")
	assert.Contains(t, out, "hits=3")
	assert.Contains(t, out, "owner=-")
	assert.Contains(t, out, "auth_failures=2")
}

// TestStatusLiveShapeModes pins the owner column and the per-ip client block:
// owner values address, shared and -, one client line per record with the
// last_active rendering of last_failure (- for the zero time), and the
// counters line ending in auth_failures.
func TestStatusLiveShapeModes(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotatePerIPConfig())
	newRotateFakeControl(t, dir, map[string]string{"status": rotatePerIPStatusReply()})

	out, err := runRotate(t, cfgPath, "status", "--live")
	require.NoError(t, err)
	assert.Contains(t, out, "slot 0  node=de-01  country=DE  city=Berlin  owner=192.168.1.5  pinned=true  hits=3  failures=1  repins=1  last_failure=2026-01-02T03:04:05Z")
	assert.Contains(t, out, "slot 1  node=nl-01  country=NL  city=Amsterdam  owner=shared  pinned=true  hits=1  failures=0  repins=0  last_failure=-")
	assert.Contains(t, out, "slot 2  node=fr-01  country=FR  city=Paris  owner=-  pinned=false  hits=0  failures=0  repins=0  last_failure=-")
	// A slot that never failed carries the zero time in the object and
	// prints like an empty last_failure: a dash.
	assert.Contains(t, out, "slot 3  node=es-01  country=ES  city=Madrid  owner=-  pinned=false  hits=0  failures=0  repins=0  last_failure=-")
	assert.Contains(t, out, "client 192.168.1.5  node=de-01  country=DE  city=Berlin  pool=all/DE  hits=7  failures=2  rotations=1  last_active=2026-01-02T03:04:06Z")
	assert.Contains(t, out, "client 192.168.1.9  node=de-01  country=DE  city=Berlin  pool=all  hits=1  failures=0  rotations=0  last_active=-")
	assert.Contains(t, out, "counters: hits=4 retries=1 hits_failed=0 pins_applied=1 pin_failures=0 pool_empty=0 udp_associations=0 auth_failures=2\n")
}

// TestStatusLivePerHitHasNoClientBlock pins the mode gate: a control object
// that reports per-hit never prints its client table, even when one is present.
func TestStatusLivePerHitHasNoClientBlock(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())
	reply := `{"readiness":"ready","listener":"127.0.0.1:8080","mode":"per-hit","started_at":"2026-01-02T03:04:05Z",` +
		`"slots":[{"index":0,"tag":"de-01","country":"DE","city":"Berlin","pinned":true,"owner":"","hits":0,"failures":0,"repins":0,"last_failure":""}],` +
		`"clients":[{"client":"192.168.1.5","node":"de-01","country":"DE","city":"Berlin","pool":"all","hits":1,"failures":0,"rotations":0,"last_active":"2026-01-02T03:04:06Z"}],` +
		`"counters":{"hits":0,"retries":0,"hits_failed":0,"pins_applied":0,"pin_failures":0,"pool_empty":0,"auth_failures":0,"udp_associations":0}}`
	newRotateFakeControl(t, dir, map[string]string{"status": reply})

	out, err := runRotate(t, cfgPath, "status", "--live")
	require.NoError(t, err)
	assert.Contains(t, out, "owner=-")
	assert.NotContains(t, out, "client 192.168.1.5", "per-hit mode prints no client block")
}

func TestStatusLiveJSON(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())
	reply := rotateStatusReply()
	newRotateFakeControl(t, dir, map[string]string{"status": reply})

	jsonOut, err := runRotate(t, cfgPath, "status", "--live", "--json")
	require.NoError(t, err)
	// --json prints the control object verbatim, including the new fields:
	// the same JSON document, byte for byte.
	assert.JSONEq(t, reply, strings.TrimSpace(jsonOut))
	assert.True(t, bytes.Equal([]byte(reply), []byte(strings.TrimSpace(jsonOut))),
		"--json must print the control object verbatim, got %q", strings.TrimSpace(jsonOut))

	var decoded struct {
		Readiness string `json:"readiness"`
		Mode      string `json:"mode"`
		Slots     []struct {
			Owner string `json:"owner"`
		} `json:"slots"`
		Clients  []map[string]any `json:"clients"`
		Counters struct {
			Hits         uint64 `json:"hits"`
			AuthFailures uint64 `json:"auth_failures"`
		} `json:"counters"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "ready", decoded.Readiness)
	assert.Equal(t, uint64(3), decoded.Counters.Hits)
	assert.Equal(t, "per-hit", decoded.Mode)
	assert.Equal(t, uint64(2), decoded.Counters.AuthFailures)
	require.NotEmpty(t, decoded.Slots)
	assert.Empty(t, decoded.Slots[0].Owner)
	assert.Empty(t, decoded.Clients)
}

func TestStatusOfflineJSON(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())

	jsonOut, err := runRotate(t, cfgPath, "status", "--json")
	require.NoError(t, err)
	trimmed := strings.TrimSpace(jsonOut)
	// Key order: source, mode, enabled, listen, slots, client_idle (per-ip
	// only), service, countries.
	assert.Equal(t,
		[]string{"source", "mode", "enabled", "listen", "slots", "service", "countries"},
		rotateJSONKeyOrder(t, trimmed))

	var decoded struct {
		Source     string   `json:"source"`
		Mode       string   `json:"mode"`
		Enabled    bool     `json:"enabled"`
		Listen     string   `json:"listen"`
		Slots      int      `json:"slots"`
		ClientIdle string   `json:"client_idle"`
		Service    string   `json:"service"`
		Countries  []string `json:"countries"`
	}
	require.NoError(t, json.Unmarshal([]byte(trimmed), &decoded))
	assert.Equal(t, "offline", decoded.Source)
	// mode keeps one meaning in the offline and the live object: the
	// rotation mode (call 28); the former "mode":"offline" became source.
	assert.Equal(t, "per-hit", decoded.Mode)
	assert.True(t, decoded.Enabled)
	assert.Equal(t, "127.0.0.1:18080", decoded.Listen)
	assert.Equal(t, 8, decoded.Slots)
	assert.Empty(t, decoded.ClientIdle)
	assert.Equal(t, "all", decoded.Service)
}

func TestStatusOfflineJSONPerIP(t *testing.T) {
	t.Run("configured idle", func(t *testing.T) {
		dir := rotateShortDir(t)
		cfgPath := rotateWriteConfig(t, dir, rotatePerIPConfig())

		jsonOut, err := runRotate(t, cfgPath, "status", "--json")
		require.NoError(t, err)
		trimmed := strings.TrimSpace(jsonOut)
		assert.Equal(t,
			[]string{"source", "mode", "enabled", "listen", "slots", "client_idle", "service", "countries"},
			rotateJSONKeyOrder(t, trimmed))

		var decoded struct {
			Mode       string `json:"mode"`
			ClientIdle string `json:"client_idle"`
		}
		require.NoError(t, json.Unmarshal([]byte(trimmed), &decoded))
		assert.Equal(t, "per-ip", decoded.Mode)
		assert.Equal(t, "45m0s", decoded.ClientIdle)
	})

	t.Run("default idle", func(t *testing.T) {
		dir := rotateShortDir(t)
		block := "\n[rotate]\nlisten = \"127.0.0.1:18080\"\nmode = \"per-ip\"\nslots = 8\n" +
			"[rotate.pool]\nservice = \"all\"\ncountries = []\n"
		cfgPath := rotateWriteConfig(t, dir, block)

		jsonOut, err := runRotate(t, cfgPath, "status", "--json")
		require.NoError(t, err)
		var decoded struct {
			ClientIdle string `json:"client_idle"`
		}
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
		assert.Equal(t, "30m0s", decoded.ClientIdle)
	})

	t.Run("disabled without a mode", func(t *testing.T) {
		dir := rotateShortDir(t)
		cfgPath := rotateWriteConfig(t, dir, "")

		jsonOut, err := runRotate(t, cfgPath, "status", "--json")
		require.NoError(t, err)
		var decoded struct {
			Source string `json:"source"`
			Mode   string `json:"mode"`
		}
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
		assert.Equal(t, "offline", decoded.Source)
		assert.Empty(t, decoded.Mode)
	})
}

func TestRotateCmdNoSecrets(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())
	fake := newRotateFakeControl(t, dir, map[string]string{
		"status": rotateStatusReply(),
	})

	outputs := map[string]string{}
	for name, args := range map[string][]string{
		"live":      {"status", "--live"},
		"live-json": {"status", "--live", "--json"},
		"offline":   {"status"},
	} {
		out, err := runRotate(t, cfgPath, args...)
		require.NoError(t, err, "%s: %s", name, out)
		outputs[name] = out
	}
	require.NotEmpty(t, fake.seen())

	for name, out := range outputs {
		assert.NotContains(t, out, fake.token, "%s must not print the control token", name)
		assert.NotContains(t, out, "password", "%s must not print slot passwords", name)
	}
}

func TestRotateCACommandRemoved(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")

	out, err := runRotate(t, cfgPath, "ca", "path")
	require.Error(t, err, "the ca commands are gone; output: %s", out)
	assert.NotZero(t, cli.RotateExitCode(err))
	assert.Contains(t, out, "unknown command")
}

func TestRotateExitCodes(t *testing.T) {
	assert.Zero(t, cli.RotateExitCode(nil))

	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	out, err := runRotate(t, cfgPath, "status", "--live")
	require.Error(t, err)
	assert.Equal(t, 1, cli.RotateExitCode(err))
	assert.Contains(t, err.Error(), "daemon not running", "output: %s", out)

	missing := filepath.Join(dir, "absent.toml")
	out, err = runRotate(t, missing, "status", "--live")
	require.Error(t, err)
	assert.Equal(t, 2, cli.RotateExitCode(err), "output: %s", out)
}

func TestRotateUsageFailuresExitTwo(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	for _, row := range []struct {
		name string
		args []string
	}{
		{name: "unknown flag on status", args: []string{"status", "--bogus"}},
		{name: "unexpected arg on status", args: []string{"status", "extra"}},
		{name: "unknown rotate subcommand", args: []string{"bogus"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			out, err := runRotate(t, cfgPath, row.args...)
			require.Error(t, err, "output: %s", out)
			assert.Equal(t, 2, cli.RotateExitCode(err), "output: %s", out)
		})
	}
}

func TestRotateRootAndNonRotateErrorsStayOne(t *testing.T) {
	root := cli.New()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"--bogus"})
	err := root.Execute()
	require.Error(t, err)
	assert.Equal(t, 1, cli.RotateExitCode(err), "output: %s", buf.String())

	dir := rotateShortDir(t)
	root = cli.New()
	buf.Reset()
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"--config", filepath.Join(dir, "absent.toml"), "status"})
	err = root.Execute()
	require.Error(t, err)
	assert.Equal(t, 1, cli.RotateExitCode(err), "output: %s", buf.String())
}
