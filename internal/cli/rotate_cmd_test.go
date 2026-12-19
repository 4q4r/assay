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
func rotateWriteConfig(t *testing.T, dir, _ string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.toml")
	body := fmt.Sprintf("data_dir = %q\n", dir)
	require.NoError(t, os.WriteFile(cfgPath, []byte(body), 0o600))
	return cfgPath
}

// rotateFakeControl is a minimal control-socket peer for the CLI tests: it
// owns the token file and answers one request per connection, exactly like
// the daemon's protocol.
type rotateFakeControl struct {
	socket  string
	token   string
	replies map[string]string

	mu    sync.Mutex
	verbs []string
	ln    net.Listener
}

// newRotateFakeControl binds the config's default control socket under dir,
// writes the token file, and serves until the test ends.
func newRotateFakeControl(t *testing.T, dir string, replies map[string]string) *rotateFakeControl {
	t.Helper()
	socket := filepath.Join(dir, "rotate", "control.sock")
	tokenPath := filepath.Join(dir, "rotate", "control.token")
	require.NoError(t, os.MkdirAll(filepath.Dir(socket), 0o700))
	token := strings.Repeat("ab", 32)
	require.NoError(t, os.WriteFile(tokenPath, []byte(token+"\n"), 0o600))

	listenConfig := &net.ListenConfig{}
	ln, err := listenConfig.Listen(context.Background(), "unix", socket)
	require.NoError(t, err)
	fake := &rotateFakeControl{socket: socket, token: token, replies: replies, ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go fake.serve()
	return fake
}

// serve answers connections until the listener closes.
func (f *rotateFakeControl) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.handle(conn)
	}
}

// handle reads one bounded request and writes one bodyline reply.
func (f *rotateFakeControl) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, 1<<12))
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	var request struct {
		Token string `json:"token"`
		Verb  string `json:"verb"`
	}
	if err := json.Unmarshal([]byte(line), &request); err != nil {
		_, _ = io.WriteString(conn, `{"error":"malformed"}`+"\n")
		return
	}
	f.mu.Lock()
	f.verbs = append(f.verbs, request.Verb)
	f.mu.Unlock()
	reply, ok := f.replies[request.Verb]
	switch {
	case request.Token != f.token:
		reply = `{"error":"unauthorized"}`
	case !ok:
		reply = `{"error":"unknown_verb"}`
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

// rotateStatusReply is the fake live status object for T4a status-only control.
func rotateStatusReply() string {
	return `{"readiness":"ready","listener":"127.0.0.1:8080","started_at":"2026-01-02T03:04:05Z",` +
		`"slots":[{"index":0,"tag":"de-01","country":"DE","city":"Berlin","pinned":true,"hits":3,"failures":1,"repins":1,"last_failure":"2026-01-02T03:04:05Z"}],` +
		`"counters":{"hits":3,"retries":1,"hits_failed":0,"pins_applied":1,"pin_failures":0,"pool_empty":0,"udp_associations":0}}`
}

func TestStatusLiveCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	newRotateFakeControl(t, dir, map[string]string{"status": rotateStatusReply()})

	out, err := runRotate(t, cfgPath, "status", "--live")
	require.NoError(t, err)
	assert.Contains(t, out, "readiness: ready")
	assert.Contains(t, out, "listener: 127.0.0.1:8080")
	assert.Contains(t, out, "hits: 3")
	assert.Contains(t, out, "slot 0 -> de-01")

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

func TestStatusOfflineCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")

	out, err := runRotate(t, cfgPath, "status")
	require.NoError(t, err, "offline status must work with no daemon")
	assert.Contains(t, out, "offline")
	assert.Contains(t, out, "socket:")

	jsonOut, err := runRotate(t, cfgPath, "status", "--json")
	require.NoError(t, err)
	var decoded struct {
		Mode   string `json:"mode"`
		Daemon bool   `json:"daemon"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "offline", decoded.Mode)
	assert.False(t, decoded.Daemon)
}

func TestRotateCmdNoSecrets(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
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

// TestRotateCACommandRemoved pins the removal of the `rotate ca` subtree.
func TestRotateCACommandRemoved(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")

	out, err := runRotate(t, cfgPath, "ca", "path")
	require.Error(t, err, "the ca commands are gone; output: %s", out)
	assert.NotZero(t, cli.RotateExitCode(err))
	assert.Contains(t, out, "unknown command")
	assert.NotContains(t, out, dir, "no certificate path is printed")
	assert.NoFileExists(t, filepath.Join(dir, "rotate", "ca.pem"))
}

// TestRotateExitCodes pins the documented mapping: 0 success, 1 runtime
// failure (daemon down), 2 usage/config error.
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

// TestRotateUsageFailuresExitTwo pins the cobra-level usage failures.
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

// TestRotateRootAndNonRotateErrorsStayOne pins the blast radius: only the
// rotate subtree is classified. A root flag error and a non-rotate config
// error keep exit 1.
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
