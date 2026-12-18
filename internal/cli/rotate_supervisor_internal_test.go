package cli

// Task 12 supervisor pins (design §12.1, §12.3, §18.5).
//
// Every test here is hermetic: no unit file, no real core process, no
// production port (18500-18999). The supervisor binds 127.0.0.1:0 (ephemeral)
// and the core is a fake gate/CoreAPI pair.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/model"
	"assay/internal/plugins"
	"assay/internal/rotate"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRotationGate is the core-health gate double: tests flip healthy and
// count the readiness consultations.
type fakeRotationGate struct {
	calls   atomic.Int64
	healthy atomic.Bool
}

func (g *fakeRotationGate) Healthy(context.Context) error {
	g.calls.Add(1)
	if g.healthy.Load() {
		return nil
	}
	return errors.New("core: not ready")
}

// fakeRotationCore is the rotate.CoreAPI double: it owns a static live-tag
// set and records the balancer overrides Acquire performs.
type fakeRotationCore struct {
	mu        sync.Mutex
	tags      []string
	overrides []string
}

func (c *fakeRotationCore) OverrideBalancerTarget(_ context.Context, balancer, target string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.overrides = append(c.overrides, balancer+"="+target)
	return nil
}

func (c *fakeRotationCore) ListOutbounds(context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.tags...), nil
}

// rotationTestDir returns a temp directory with a short absolute path: unix
// socket addresses are limited to roughly 104 bytes and t.TempDir() nests the
// long test name under TMPDIR. GOTMPDIR (always set for the test gates) is
// short and disk-backed; the probe falls back to the build cache parent.
//
//nolint:usetesting // t.TempDir() overflows the unix socket path limit.
func rotationTestDir(t *testing.T) string {
	t.Helper()
	base := os.Getenv("GOTMPDIR")
	if base == "" {
		if cache := os.Getenv("GOCACHE"); cache != "" {
			base = filepath.Dir(cache)
		}
	}
	dir, err := os.MkdirTemp(base, "assay-rot-sup-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// rotateTestConfig builds an enabled rotation config rooted in a temp dir.
// The listener binds an ephemeral port, so the test never touches the
// production band.
func rotateTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := rotationTestDir(t)
	return &config.Config{
		DataDir: dir,
		Rotate: config.RotateConfig{
			Listen:         "127.0.0.1:0",
			Slots:          2,
			AcquireTimeout: config.Duration{Duration: time.Second},
			ExhaustionWait: config.Duration{Duration: time.Second},
			IdleTimeout:    config.Duration{Duration: time.Minute},
			Pool:           config.RotatePoolConfig{Service: "all", Order: "rtt"},
		},
	}
}

// TestWatchReadiness503UntilHealthy pins the readiness snapshot (design §12.1
// step 2): a not-ready snapshot answers 503 with Retry-After; once the poller
// publishes healthy, the next connection is handed to the proxy untouched.
func TestWatchReadiness503UntilHealthy(t *testing.T) {
	listen := net.ListenConfig{}
	inner, err := listen.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := newReadinessListener(inner, nil, func(string, ...any) {})
	t.Cleanup(func() { _ = listener.Close() })

	// One Accept call spans the whole contract: the loop refuses while the
	// snapshot is not ready (the refusal happens inside Accept) and returns the
	// connection once the snapshot flips.
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	results := make(chan acceptResult, 1)
	go func() {
		c, aerr := listener.Accept()
		results <- acceptResult{conn: c, err: aerr}
	}()

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", inner.Addr().String())
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: rotation\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, rotationRetryAfter, resp.Header.Get("Retry-After"))
	require.NoError(t, resp.Body.Close())
	_ = conn.Close()

	listener.SetReady(true)
	client, err := dialer.DialContext(context.Background(), "tcp", inner.Addr().String())
	require.NoError(t, err)
	select {
	case result := <-results:
		require.NoError(t, result.err)
		require.NotNil(t, result.conn, "a healthy snapshot hands the connection to the proxy")
		_ = result.conn.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the healthy connection was never handed through")
	}
	_ = client.Close()
}

// TestWatchStartsAndStopsSupervisor pins the in-process lifecycle: start
// installs the pipeline sink, binds the listener and the control socket; Stop
// uninstalls the sink, unlinks the socket and closes the listener.
func TestWatchStartsAndStopsSupervisor(t *testing.T) {
	cfg := rotateTestConfig(t)
	gate := &fakeRotationGate{}
	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{
		core: &fakeRotationCore{},
		gate: gate,
	}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)

	require.NotNil(t, sup.engine, "N1: the control server is built over a non-nil engine")
	require.NotNil(t, sup.control)
	assert.NotNil(t, currentRotationState(),
		"the pipeline sink must be installed while the supervisor serves")
	assert.FileExists(t, sup.control.SocketPath())
	assert.Contains(t, out.String(), "rotation: supervisor live")

	addr := sup.listener.Addr().String()
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()
	require.Eventually(t, func() bool { return gate.calls.Load() > 0 }, 5*time.Second, 10*time.Millisecond,
		"the readiness listener must consult the core gate")

	sup.Stop()
	assert.Nil(t, currentRotationState(), "the sink is removed with the supervisor")
	_, statErr := os.Stat(sup.control.SocketPath())
	require.ErrorIs(t, statErr, os.ErrNotExist, "the control socket is unlinked")
	assert.Contains(t, out.String(), "rotation: supervisor stopped")
	closedTry := net.Dialer{Timeout: 500 * time.Millisecond}
	_, dialErr := closedTry.DialContext(context.Background(), "tcp", addr)
	assert.Error(t, dialErr, "the listener is closed")
}

// TestWatchSupervisorStartFailureUnwinds pins the N1 ownership invariant on the
// FAILURE path too: the control socket is opened by the supervisor alone, so a
// later start failure (the client-facing port is taken) must leave no socket,
// no installed pipeline sink and no goroutine behind — the returned error is
// the only trace.
func TestWatchSupervisorStartFailureUnwinds(t *testing.T) {
	cfg := rotateTestConfig(t)
	listen := net.ListenConfig{}
	blocker, err := listen.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = blocker.Close() })
	cfg.Rotate.Listen = blocker.Addr().String()

	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{
		core: &fakeRotationCore{},
		gate: &fakeRotationGate{},
	}, out)
	require.Error(t, err, "a taken client port must fail the start loud")
	require.Nil(t, sup, "no half-built supervisor is returned")
	require.NoFileExists(t, rotate.ControlSocketPath(cfg.DataDir),
		"the owner closed the socket it opened before the failure")
	require.Nil(t, currentRotationState(), "no sink survives a failed start")
	require.NotContains(t, out.String(), "timed out",
		"the unwind waits only on goroutines that actually started")
}

// TestWatchFlushStateOnShutdown pins the ordered shutdown flush: a released
// slot with a persisted return deadline reaches return-state.json before Stop
// returns.
func TestWatchFlushStateOnShutdown(t *testing.T) {
	cfg := rotateTestConfig(t)
	cfg.Rotate.Pool.Return = "cool30"
	cfg.Rotate.ReturnPolicies = []config.ReturnPolicyConfig{{
		Name:     "cool30",
		Kind:     "fixed",
		Cooldown: config.Duration{Duration: 30 * time.Minute},
	}}
	out := &syncWriter{}
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{
		core: &fakeRotationCore{tags: []string{"pool-de-01"}},
		gate: gate,
	}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)

	sel := &model.Selection{Nodes: []model.SelectedNode{{
		Tag: "pool-de-01", Key: "key-de-01", Country: "de", RTTMs: 20,
	}}}
	geo := map[string]*model.GeoRecord{
		"key-de-01": {Scheme: "vless", Host: "de.example", Port: 443, Alive: true},
	}
	sup.engine.Update(sel, geo, []string{"pool-de-01"})
	slot, err := sup.engine.Acquire(context.Background(), "session-1")
	require.NoError(t, err)
	require.NotNil(t, slot)
	sup.engine.Release(slot)

	sup.Stop()

	disk, err := rotate.Load(filepath.Join(rotate.StateDir(cfg.DataDir), "return-state.json"))
	require.NoError(t, err)
	require.NotEmpty(t, disk.Nodes, "shutdown must flush the persisted return deadline")
	assert.Equal(t, "key-de-01", disk.Nodes[0].Key)
	assert.Equal(t, "cool30", disk.Nodes[0].Policy)
}

// rotationHandleFunc adapts a func to the watch seam.
type rotationHandleFunc func()

func (f rotationHandleFunc) Stop() { f() }

// TestRotateGuardRemoved pins the Task 2 guard's removal at the daemon seam:
// an enabled [rotate] no longer fails with the temporary "not wired" error,
// and the supervisor is started and stopped exactly once around the scheduler.
func TestRotateGuardRemoved(t *testing.T) {
	dir := t.TempDir()
	sigs := make(chan os.Signal, 1)
	watchdogStarted := make(chan struct{})
	sdStarted := make(chan struct{})
	var starts, stops atomic.Int64
	out := &syncWriter{}
	dep := watchDeps{
		startWatchdog: func(string, io.Writer) (*plugins.Registry, io.Closer, error) {
			close(watchdogStarted)
			return plugins.NewRegistry(), fakeCloser{}, nil
		},
		signals: sigs,
		now:     time.Now,
		after: func(time.Duration) (<-chan time.Time, func()) {
			return make(chan time.Time), func() {}
		},
		sdNotify: func(io.Writer) func() {
			close(sdStarted)
			return func() {}
		},
		startRotation: func(got *config.Config, gate rotationCoreGate, sink io.Writer) (rotationHandle, error) {
			require.NotNil(t, got)
			require.NotNil(t, gate, "the supervisor receives the core gate")
			require.NotNil(t, sink)
			starts.Add(1)
			return rotationHandleFunc(func() {
				stops.Add(1)
				outf(sink, "rotation: stopped by the test seam\n")
			}), nil
		},
	}
	corePort := nextCoreTestPort()
	cfg := &config.Config{
		DataDir: dir,
		Plugins: config.PluginsConfig{Dir: dir + "/plugins"},
		Core: config.CoreConfig{
			XrayBin:   cliFakeBinary(t),
			SocksPort: corePort,
			HTTPPort:  corePort + 1,
			Loglevel:  "warning",
		},
		Rotate: config.RotateConfig{Listen: "127.0.0.1:0"},
	}
	done := make(chan error, 1)
	go func() { done <- runWatch(out, cfg, dep) }()
	<-watchdogStarted
	select {
	case <-sdStarted:
	case <-time.After(15 * time.Second):
		t.Fatalf("daemon never reached READY: %s", out.String())
	}
	sigs <- os.Interrupt
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not shut down")
	}
	text := out.String()
	assert.NotContains(t, text, "not wired in this build",
		"the temporary pre-wiring guard is gone")
	assert.EqualValues(t, 1, starts.Load(), "an enabled config starts the supervisor exactly once")
	assert.EqualValues(t, 1, stops.Load(), "shutdown stops the supervisor exactly once")
	stopIdx := strings.Index(text, "rotation: stopped by the test seam")
	cleanIdx := strings.Index(text, "watch: clean shutdown")
	require.Positive(t, stopIdx)
	require.Positive(t, cleanIdx)
	assert.Less(t, stopIdx, cleanIdx, "the supervisor stops before the daemon reports clean shutdown")
}

func TestOwnRenderKnobsPopulatesRotationRender(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := &config.Config{
		DataDir: dir,
		Rotate: config.RotateConfig{
			Listen: "127.0.0.1:18080",
			Slots:  3,
		},
	}

	knobs1, err := ownRenderKnobs(cfg)
	require.NoError(t, err)
	require.NotNil(t, knobs1.Rotation)
	assert.True(t, knobs1.Rotation.Enabled)
	assert.Equal(t, rotate.InternalHTTPPort, knobs1.Rotation.InternalPort)
	assert.Equal(t, rotate.InternalUDPPort, knobs1.Rotation.InternalUDPPort)
	assert.Equal(t, 3, knobs1.Rotation.Slots)
	require.Len(t, knobs1.Rotation.Accounts, 3)
	assert.NotEmpty(t, knobs1.Rotation.Accounts["rot-0"])
	assert.NotEmpty(t, knobs1.Rotation.Accounts["rot-1"])
	assert.NotEmpty(t, knobs1.Rotation.Accounts["rot-2"])

	knobs2, err := ownRenderKnobs(cfg)
	require.NoError(t, err)
	assert.Equal(t, knobs1.Rotation.Accounts, knobs2.Rotation.Accounts)
}
