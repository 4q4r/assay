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
	return `{"readiness":"ready","listener":"127.0.0.1:8080","started_at":"2026-01-02T03:04:05Z",` +
		`"slots":[{"index":0,"tag":"de-01","country":"DE","city":"Berlin","pinned":true,"hits":3,"failures":1,"repins":1,"last_failure":"2026-01-02T03:04:05Z"}],` +
		`"counters":{"hits":3,"retries":1,"hits_failed":0,"pins_applied":1,"pin_failures":0,"pool_empty":0,"udp_associations":0}}`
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
}

func TestStatusLiveJSON(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())
	newRotateFakeControl(t, dir, map[string]string{"status": rotateStatusReply()})

	jsonOut, err := runRotate(t, cfgPath, "status", "--live", "--json")
	require.NoError(t, err)
	var decoded struct {
		Readiness string `json:"readiness"`
		Counters  struct {
			Hits uint64 `json:"hits"`
		} `json:"counters"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "ready", decoded.Readiness)
	assert.Equal(t, uint64(3), decoded.Counters.Hits)
}

func TestStatusOfflineJSON(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, rotateEnabledConfig())

	jsonOut, err := runRotate(t, cfgPath, "status", "--json")
	require.NoError(t, err)
	var decoded struct {
		Mode      string   `json:"mode"`
		Enabled   bool     `json:"enabled"`
		Listen    string   `json:"listen"`
		Slots     int      `json:"slots"`
		Service   string   `json:"service"`
		Countries []string `json:"countries"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "offline", decoded.Mode)
	assert.True(t, decoded.Enabled)
	assert.Equal(t, "127.0.0.1:18080", decoded.Listen)
	assert.Equal(t, 8, decoded.Slots)
	assert.Equal(t, "all", decoded.Service)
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
