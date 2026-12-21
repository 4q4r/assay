package rotate

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type controlFixture struct {
	control *ControlServer
	dataDir string
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GOTMPDIR")
	if base == "" {
		if cache := os.Getenv("GOCACHE"); cache != "" {
			base = filepath.Dir(cache)
		}
	}
	dir, err := os.MkdirTemp(base, "assay-ctl-") //nolint:usetesting // unix socket path length limit
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newControlFixture(t *testing.T) *controlFixture {
	t.Helper()
	dir := shortSocketDir(t)
	logs := &safeLog{}
	core := &fakeCore{}
	engine := testEngine(t, core, 2)
	nodes := []model.SelectedNode{{Tag: "pool-test-01", Key: "k1", RTTMs: 10, Country: "NL", City: "Amsterdam"}, {Tag: "pool-test-02", Key: "k2", RTTMs: 20, Country: "DE", City: "Berlin"}}
	engine.Update(&model.Selection{Nodes: nodes}, map[string]*model.GeoRecord{"pool-test-01": {Country: "NL", City: "Amsterdam"}, "pool-test-02": {Country: "DE", City: "Berlin"}}, []string{"pool-test-01", "pool-test-02"})
	require.NoError(t, engine.ReapplyPins(context.Background()))
	server := NewServer(engine, ServerOptions{LogOut: logs})
	control, err := NewControlServer(server, dir, "127.0.0.1:1080", nil, logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() {
		_ = control.Close()
		require.NoError(t, server.Drain(context.Background()))
	})
	return &controlFixture{control: control, dataDir: dir}
}

func controlCallRaw(t *testing.T, socketPath, token, verb string) (map[string]any, error) {
	t.Helper()
	conn, err := (&net.Dialer{}).DialContext(context.Background(), "unix", socketPath)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	payload := map[string]any{"verb": verb, "token": token}
	require.NoError(t, json.NewEncoder(conn).Encode(payload))
	var out map[string]any
	err = json.NewDecoder(bufio.NewReader(conn)).Decode(&out)
	return out, err
}

func TestStatusVerbOnly(t *testing.T) {
	fx := newControlFixture(t)
	token, err := os.ReadFile(ControlTokenPath(fx.dataDir))
	require.NoError(t, err)

	resp, err := controlCallRaw(t, fx.control.SocketPath(), strings.TrimSpace(string(token)), "rotate")
	require.NoError(t, err)
	assert.Equal(t, "unknown_verb", resp["error"])
}

func TestStatusShape(t *testing.T) {
	fx := newControlFixture(t)
	token, err := os.ReadFile(ControlTokenPath(fx.dataDir))
	require.NoError(t, err)

	resp, err := controlCallRaw(t, fx.control.SocketPath(), strings.TrimSpace(string(token)), "status")
	require.NoError(t, err)
	require.NotContains(t, resp, "error")

	assert.Contains(t, resp, "readiness")
	assert.Contains(t, resp, "listener")
	assert.Contains(t, resp, "started_at")
	assert.Contains(t, resp, "slots")
	assert.Contains(t, resp, "counters")

	slots, ok := resp["slots"].([]any)
	require.True(t, ok)
	require.Len(t, slots, 2)
	slot0, ok := slots[0].(map[string]any)
	require.True(t, ok)
	for _, k := range []string{"index", "tag", "country", "city", "pinned", "hits", "failures", "repins", "last_failure"} {
		assert.Contains(t, slot0, k)
	}

	counters, ok := resp["counters"].(map[string]any)
	require.True(t, ok)
	for _, k := range []string{"hits", "retries", "hits_failed", "pins_applied", "pin_failures", "pool_empty", "udp_associations"} {
		assert.Contains(t, counters, k)
	}
}

// TestStatusShapeModes pins the mode-aware status shape: the object carries
// the rotation mode and the client table, every slot carries its owner and
// the counters carry auth_failures; the verb status is still the only one.
func TestStatusShapeModes(t *testing.T) {
	fx := newControlFixture(t)
	token, err := os.ReadFile(ControlTokenPath(fx.dataDir))
	require.NoError(t, err)
	bearer := strings.TrimSpace(string(token))

	resp, err := controlCallRaw(t, fx.control.SocketPath(), bearer, "status")
	require.NoError(t, err)
	require.NotContains(t, resp, "error")

	// mode keeps one meaning in the offline and the live object: the
	// rotation mode (call 28). The fixture engine runs per-hit.
	assert.Equal(t, string(ModePerHit), resp["mode"])

	// clients is always an array: empty in per-hit, never null.
	clients, ok := resp["clients"].([]any)
	require.True(t, ok, "clients must be a JSON array, got %T", resp["clients"])
	assert.Empty(t, clients)

	// Every slot carries the owner column.
	slots, ok := resp["slots"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, slots)
	slot0, ok := slots[0].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, slot0, "owner")

	// The counters carry auth_failures.
	counters, ok := resp["counters"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, counters, "auth_failures")

	// The verb status is still the only one.
	resp, err = controlCallRaw(t, fx.control.SocketPath(), bearer, "rotate")
	require.NoError(t, err)
	assert.Equal(t, "unknown_verb", resp["error"])
}

// TestStatusClientsWiredFromEngine proves that the control status object
// carries the engine's per-ip client table: a real ControlServer over a
// per-ip engine reports its assigned clients in clients, in address order.
func TestStatusClientsWiredFromEngine(t *testing.T) {
	core := &fakeCore{}
	engine := testEngineMode(t, core, 4, ModePerIP, nil)
	engine.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)
	dir := shortSocketDir(t)
	logs := &safeLog{}
	server := NewServer(engine, ServerOptions{LogOut: logs})
	control, err := NewControlServer(server, dir, "127.0.0.1:1080", nil, logs)
	require.NoError(t, err)
	require.NoError(t, control.Start(context.Background()))
	t.Cleanup(func() {
		_ = control.Close()
		require.NoError(t, server.Drain(context.Background()))
	})
	token, err := os.ReadFile(ControlTokenPath(dir))
	require.NoError(t, err)
	bearer := strings.TrimSpace(string(token))

	// One assigned client: the object carries exactly one record whose
	// client and node come from the engine.
	start(t, engine, ClientKey("192.168.1.5"))
	resp, err := controlCallRaw(t, control.SocketPath(), bearer, "status")
	require.NoError(t, err)
	require.NotContains(t, resp, "error")
	assert.Equal(t, string(ModePerIP), resp["mode"])
	clients, ok := resp["clients"].([]any)
	require.True(t, ok, "clients must be a JSON array, got %T", resp["clients"])
	require.Len(t, clients, 1)
	record, ok := clients[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "192.168.1.5", record["client"])
	assert.Equal(t, "a", record["node"])

	// A second assigned client: two records in address order, each with
	// its own node.
	start(t, engine, ClientKey("192.168.1.9"))
	resp, err = controlCallRaw(t, control.SocketPath(), bearer, "status")
	require.NoError(t, err)
	require.NotContains(t, resp, "error")
	clients, ok = resp["clients"].([]any)
	require.True(t, ok, "clients must be a JSON array, got %T", resp["clients"])
	require.Len(t, clients, 2)
	first, ok := clients[0].(map[string]any)
	require.True(t, ok)
	second, ok := clients[1].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "192.168.1.5", first["client"])
	assert.Equal(t, "192.168.1.9", second["client"])
	assert.Equal(t, "a", first["node"])
	assert.Equal(t, "b", second["node"])
}
