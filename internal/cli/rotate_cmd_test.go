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
func rotateWriteConfig(t *testing.T, dir, extra string) string {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.toml")
	body := fmt.Sprintf("data_dir = %q\n%s", dir, extra)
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

// rotateStatusReply is the fake live status object: the documented snake_case
// shape with one binding and non-zero mimicry counters.
func rotateStatusReply() string {
	return `{"readiness":"ready",` +
		`"listener":{"enabled":true,"bind":"127.0.0.1","port":8080},` +
		`"quic":{"enabled":false,"port":0,"active_flows":0},` +
		`"pool":{"available":2,"in_use":1,"cooling":0,"removed":0},` +
		`"sessions":{"active":1,"opaque":0},` +
		`"slots":[{"index":0,"tag":"de-01","key":"de-01|vless|a.example.com:443"}],` +
		`"rotation_epoch":4,"gates":[],"next_return":null,` +
		`"policies":["cool30"],"counters":{"requests":3},` +
		`"mimicry":{"internal_capture":1,"internal_profile":2}}`
}

// TestRotateNowCommand pins `rotate now`: one control round trip, the printed
// accounting, and the rotate verb the daemon receives.
func TestRotateNowCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	fake := newRotateFakeControl(t, dir, map[string]string{
		"rotate": `{"marked":2,"skipped":1,"epoch":7}`,
	})

	out, err := runRotate(t, cfgPath, "now")
	require.NoError(t, err)
	assert.Contains(t, out, "marked 2, skipped 1")
	assert.Contains(t, out, "epoch 7")
	assert.Equal(t, []string{"rotate"}, fake.seen())
}

// TestStatusLiveCommand pins `status --live`: the human render of the fake
// socket object and the byte-identical machine form under --json.
func TestStatusLiveCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	newRotateFakeControl(t, dir, map[string]string{"status": rotateStatusReply()})

	out, err := runRotate(t, cfgPath, "status", "--live")
	require.NoError(t, err)
	assert.Contains(t, out, "readiness: ready")
	assert.Contains(t, out, "active=1 opaque=0")
	assert.Contains(t, out, "epoch: 4")
	assert.Contains(t, out, "slot 0 -> de-01")

	jsonOut, err := runRotate(t, cfgPath, "status", "--live", "--json")
	require.NoError(t, err)
	var decoded struct {
		Readiness     string `json:"readiness"`
		RotationEpoch uint64 `json:"rotation_epoch"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "ready", decoded.Readiness)
	assert.Equal(t, uint64(4), decoded.RotationEpoch)
}

// TestStatusOfflineCommand pins the daemon-free path: config plus the
// persisted return-state.json, never the control socket.
func TestStatusOfflineCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	statePath := filepath.Join(dir, "rotate", "return-state.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(statePath), 0o700))
	require.NoError(t, os.WriteFile(statePath, []byte(
		`{"version":1,"saved_at":"2026-12-12T00:00:00Z",`+
			`"nodes":[{"key":"pool-de-01","due_at":"2026-12-12T01:00:00Z","policy":"fixed"}],`+
			`"gates":[{"scope":"pool","gate":"chatgpt","due_at":"2026-12-12T02:00:00Z"}]}`,
	), 0o600))

	out, err := runRotate(t, cfgPath, "status")
	require.NoError(t, err, "offline status must work with no daemon")
	assert.Contains(t, out, "offline")
	assert.Contains(t, out, "pool-de-01 cooling until 2026-12-12T01:00:00Z (fixed)")
	assert.Contains(t, out, "pool/chatgpt gate until 2026-12-12T02:00:00Z")

	jsonOut, err := runRotate(t, cfgPath, "status", "--json")
	require.NoError(t, err)
	var decoded struct {
		Mode   string `json:"mode"`
		Daemon bool   `json:"daemon"`
		State  struct {
			Nodes []struct {
				Key string `json:"key"`
			} `json:"nodes"`
		} `json:"state"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &decoded))
	assert.Equal(t, "offline", decoded.Mode)
	assert.False(t, decoded.Daemon)
	require.Len(t, decoded.State.Nodes, 1)
	assert.Equal(t, "pool-de-01", decoded.State.Nodes[0].Key)
}

// TestRotateCmdNoSecrets pins the hard negative: no rotate command, live or
// offline, prints the control token or any key material.
func TestRotateCmdNoSecrets(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	fake := newRotateFakeControl(t, dir, map[string]string{
		"rotate": `{"marked":1,"skipped":0,"epoch":2}`,
		"status": rotateStatusReply(),
	})

	outputs := map[string]string{}
	for name, args := range map[string][]string{
		"now":       {"now"},
		"live":      {"status", "--live"},
		"live-json": {"status", "--live", "--json"},
		"offline":   {"status"},
		"policies":  {"policies"},
		"ca-path":   {"ca", "path"},
		"ca-export": {"ca", "export"},
	} {
		out, err := runRotate(t, cfgPath, args...)
		require.NoError(t, err, "%s: %s", name, out)
		outputs[name] = out
	}
	require.NotEmpty(t, fake.seen())

	export := outputs["ca-export"]
	assert.Contains(t, export, "SHA-256 fingerprint:")
	assert.NotContains(t, export, "PRIVATE KEY")
	for name, out := range outputs {
		assert.NotContains(t, out, fake.token, "%s must not print the control token", name)
		assert.NotContains(t, out, "password", "%s must not print slot passwords", name)
	}
}

// TestRotatePoliciesCommand pins the offline compiler listing: name, kind and
// the pool reference, with no listener started.
func TestRotatePoliciesCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, `
[[rotate.return_policy]]
name = "cool30"
kind = "fixed"
cooldown = "30m"

[rotate.pool]
return = "cool30"
`)

	out, err := runRotate(t, cfgPath, "policies")
	require.NoError(t, err)
	assert.Contains(t, out, "cool30")
	assert.Contains(t, out, "fixed")
	assert.Contains(t, out, "pool")
}

// TestRotateCAPathCommand pins the Task 8 delegation: the certificate path is
// printed and the export carries the fingerprint without the key.
func TestRotateCAPathCommand(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")

	out, err := runRotate(t, cfgPath, "ca", "path")
	require.NoError(t, err)
	certPath := strings.TrimSpace(out)
	assert.Equal(t, filepath.Join(dir, "rotate", "ca.pem"), certPath)
	_, statErr := os.Stat(certPath)
	require.NoError(t, statErr, "the CA certificate must exist after `ca path`")

	export, err := runRotate(t, cfgPath, "ca", "export")
	require.NoError(t, err)
	assert.Contains(t, export, certPath)
	assert.Contains(t, export, "SHA-256 fingerprint:")
	assert.NotContains(t, export, "PRIVATE KEY")
}

// TestRotateExitCodes pins the documented mapping: 0 success, 1 runtime
// failure (daemon down), 2 usage/config error.
func TestRotateExitCodes(t *testing.T) {
	assert.Zero(t, cli.RotateExitCode(nil))

	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	out, err := runRotate(t, cfgPath, "now")
	require.Error(t, err, "no daemon means a runtime failure")
	assert.Equal(t, 1, cli.RotateExitCode(err))
	assert.Contains(t, err.Error(), "daemon not running", "output: %s", out)

	out, err = runRotate(t, cfgPath, "status", "--live")
	require.Error(t, err)
	assert.Equal(t, 1, cli.RotateExitCode(err))
	assert.Contains(t, err.Error(), "daemon not running", "output: %s", out)

	missing := filepath.Join(dir, "absent.toml")
	out, err = runRotate(t, missing, "now")
	require.Error(t, err)
	assert.Equal(t, 2, cli.RotateExitCode(err), "output: %s", out)

	newRotateFakeControl(t, dir, map[string]string{
		"rotate": `{"marked":0,"skipped":0,"epoch":1}`,
	})
	_, err = runRotate(t, cfgPath, "now")
	require.NoError(t, err)
	assert.Zero(t, cli.RotateExitCode(err))
}

// TestRotateUsageFailuresExitTwo pins the cobra-level usage failures: an
// unknown flag or an unexpected positional argument anywhere in the rotate
// subtree is a usage error (2), never a runtime one (1).
func TestRotateUsageFailuresExitTwo(t *testing.T) {
	dir := rotateShortDir(t)
	cfgPath := rotateWriteConfig(t, dir, "")
	for _, row := range []struct {
		name string
		args []string
	}{
		{name: "unknown flag on now", args: []string{"now", "--bogus"}},
		{name: "unknown flag on status", args: []string{"status", "--bogus"}},
		{name: "unknown flag on policies", args: []string{"policies", "--bogus"}},
		{name: "unknown flag on ca path", args: []string{"ca", "path", "--bogus"}},
		{name: "unknown flag on ca export", args: []string{"ca", "export", "--bogus"}},
		{name: "unexpected arg on now", args: []string{"now", "extra"}},
		{name: "unexpected arg on status", args: []string{"status", "extra"}},
		{name: "unexpected arg on policies", args: []string{"policies", "extra"}},
		{name: "unexpected arg on ca path", args: []string{"ca", "path", "extra"}},
		{name: "unexpected arg on ca export", args: []string{"ca", "export", "extra"}},
		{name: "unknown rotate subcommand", args: []string{"bogus"}},
		{name: "unknown ca subcommand", args: []string{"ca", "bogus"}},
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
