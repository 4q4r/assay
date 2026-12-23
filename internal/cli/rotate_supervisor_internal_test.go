package cli

// Task 12 supervisor pins (the ring feed per design §4.3; the supervisor and
// drain bounds carry no design section).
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
	"assay/internal/store"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRotationGate is the core-health gate double: tests flip healthy and
// count the readiness consultations.
type fakeRotationGate struct {
	calls   atomic.Int64
	healthy atomic.Bool
	gen     atomic.Uint64
	genCh   chan uint64
	genOnce sync.Once
}

func (g *fakeRotationGate) Healthy(context.Context) error {
	g.calls.Add(1)
	if g.healthy.Load() {
		return nil
	}
	return errors.New("core: not ready")
}

func (g *fakeRotationGate) Generation() uint64 { return g.gen.Load() }

func (g *fakeRotationGate) GenerationChanges() <-chan uint64 {
	g.genOnce.Do(func() {
		if g.genCh == nil {
			g.genCh = make(chan uint64, 1)
		}
	})
	return g.genCh
}

func (g *fakeRotationGate) emitGeneration(v uint64) {
	g.gen.Store(v)
	g.genOnce.Do(func() {
		if g.genCh == nil {
			g.genCh = make(chan uint64, 1)
		}
	})
	ch := g.genCh
	select {
	case ch <- v:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- v:
		default:
		}
	}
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
func installVerifiedRotationState(t *testing.T, engine rotationEngine, cfg *config.Config) {
	t.Helper()
	p := newPaths(cfg)
	livePath := ownLivePath(p)
	require.NoError(t, os.MkdirAll(filepath.Dir(livePath), 0o750))
	liveRaw := []byte(`{"outbounds":[],"routing":{"rules":[]}}`)
	require.NoError(t, os.WriteFile(livePath, liveRaw, 0o600))
	sel := model.Selection{Nodes: []model.SelectedNode{{Key: "k1", Tag: "pool-de-01", Country: "de", City: "Berlin"}}}
	require.NoError(t, store.WriteLiveProvenance(ownLiveProvenancePath(p), &model.LiveProvenance{
		Schema:     model.LiveProvenanceSchema,
		LiveSHA256: store.LiveProvenanceDigest(liveRaw),
		Source:     model.LiveProvenanceSourceActivation,
		WrittenAt:  time.Now().UTC(),
		Selection:  sel,
	}))
	require.NoError(t, store.WriteNodes(p.nodes, []*model.Node{{Scheme: "vless", Host: "1.2.3.4", Port: 443, Key: "k1"}}))
	require.NoError(t, store.WriteGeo(p.geoBase, []*model.GeoRecord{{Scheme: "vless", Host: "1.2.3.4", Port: 443, Country: "de", City: "Berlin"}}))
	installRotationState(&rotationState{
		engine:   engine,
		live:     func(context.Context) ([]string, error) { return []string{"pool-de-01"}, nil },
		paths:    p,
		out:      io.Discard,
		status:   rotationLiveConfig{State: rotationLiveConfigVerified, Digest: store.LiveProvenanceDigest(liveRaw), Selection: &sel, Nodes: 1},
		lastGood: rotationLiveConfig{State: rotationLiveConfigVerified, Digest: store.LiveProvenanceDigest(liveRaw), Selection: &sel, Nodes: 1, Source: model.LiveProvenanceSourceActivation, WrittenAt: time.Now().UTC()},
	})
	t.Cleanup(uninstallRotationState)
}

func rotateTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := rotationTestDir(t)
	return &config.Config{
		DataDir: dir,
		Rotate: config.RotateConfig{
			Listen: "127.0.0.1:0",
			Mode:   "per-hit",
			Slots:  2,
			Pool:   config.RotatePoolConfig{Service: "all"},
		},
	}
}

// TestWatchReadiness503UntilHealthy pins the readiness snapshot: a not-ready
// snapshot answers 503 with Retry-After; once the poller
// publishes healthy, the next connection is handed to the proxy untouched.
func TestReapplyAfterGenerationChange(t *testing.T) {
	cfg := rotateTestConfig(t)
	gate := &fakeRotationGate{}
	engine := &fakeRotationEngine{pinsSet: true, pinsApplied: false}

	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{}, gate: gate}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	// Install fake after supervisor start: poller uses global sink hooks.
	installVerifiedRotationState(t, engine, cfg)

	// Healthy but pins not applied: supervisor must reapply and stay not-ready.
	gate.healthy.Store(true)
	gate.emitGeneration(1)
	require.Eventually(t, func() bool {
		engine.mu.Lock()
		defer engine.mu.Unlock()
		return engine.reapplyCalls >= 1
	}, 5*time.Second, 10*time.Millisecond)
	assert.False(t, sup.listener.ready.Load(), "must not become ready before pins are applied")

	engine.mu.Lock()
	engine.pinsApplied = true
	engine.mu.Unlock()
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond)

	// New generation requires another reapply.
	engine.mu.Lock()
	engine.pinsApplied = false
	engine.mu.Unlock()
	gate.emitGeneration(2)
	require.Eventually(t, func() bool {
		engine.mu.Lock()
		defer engine.mu.Unlock()
		return engine.reapplyCalls >= 2
	}, 5*time.Second, 10*time.Millisecond)

	// A stale pins-applied report must not hide a generation change: the core
	// restart drops the in-core overrides without touching engine state, so
	// the poller has to re-apply from the generation signal alone. The old
	// behaviour (re-apply only when the engine reports pins missing) never
	// fires here, so the growth below is the fix's discriminator.
	engine.mu.Lock()
	engine.pinsApplied = true
	engine.mu.Unlock()
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond)
	calls := func() int { engine.mu.Lock(); defer engine.mu.Unlock(); return engine.reapplyCalls }
	stableCalls := calls()
	gate.emitGeneration(3)
	// The counter grows INSIDE the poller round while the snapshot is
	// published only at the round's end (SetReady after applyReadiness
	// returns), so the counter wait below can return while the generation-3
	// round is still in flight — read readiness as a convergence, never at
	// one instant (CI run 50654887936, ubuntu-latest -race).
	require.Eventually(t, func() bool { return calls() > stableCalls }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond,
		"the re-apply for the new generation restores readiness")

	// Convergence check of the poller under a generation change that
	// completes during the re-apply: the hook bumps the generation during
	// every re-apply, so handling generation 4 hands generation 5 to a
	// second round before readiness converges again. This scenario alone
	// does NOT discriminate the generation re-read (it converges with the
	// re-read removed, review fix1 N1); the deterministic discriminator is
	// TestReadinessReapplyRaceWithNewGeneration below.
	engine.mu.Lock()
	engine.onReapply = func() { gate.emitGeneration(5) }
	engine.mu.Unlock()
	stableCalls = calls()
	gate.emitGeneration(4)
	require.Eventually(t, func() bool { return calls() >= stableCalls+2 }, 5*time.Second, 10*time.Millisecond,
		"the in-flight generation change must converge through a second re-apply round")
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond,
		"readiness converges after the newer generation has been re-applied")
}

// TestReadinessReapplyRaceWithNewGeneration pins the Minor-1 tightening
// deterministically: a generation that completes while the re-apply runs must
// not be published ready by that round — applyReadiness re-reads the gate's
// generation after a successful re-apply and leaves the newer one to the next
// round.
func TestReadinessReapplyRaceWithNewGeneration(t *testing.T) {
	cfg := rotateTestConfig(t)
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	gate.emitGeneration(7)
	engine := &fakeRotationEngine{pinsSet: true, pinsApplied: true}
	// The restart completes while the re-apply is in flight: the hook bumps
	// the generation before ReapplyPins returns.
	engine.onReapply = func() { gate.emitGeneration(8) }

	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{}, gate: gate}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	// Install the fake after supervisor start: the constructor installs its
	// own engine as the global sink (the sibling tests' ordering).
	installVerifiedRotationState(t, engine, cfg)

	st := &rotationReapplyState{lastGen: 6}
	assert.False(t, sup.applyReadiness(nil, 7, st),
		"the round that handled generation 7 must not publish readiness over generation 8")
	assert.Equal(t, uint64(7), st.lastGen, "the handled generation is recorded; the newer one stays pending")
	assert.True(t, sup.applyReadiness(nil, 8, st), "the next round covers the newer generation")
	assert.Equal(t, uint64(8), st.lastGen)
}

func TestReadinessRefusesUntilPinsApplied(t *testing.T) {
	cfg := rotateTestConfig(t)
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	engine := &fakeRotationEngine{pinsSet: true, pinsApplied: false}

	out := &syncWriter{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{}, gate: gate}, out)
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	// Install fake after supervisor start: poller uses global sink hooks.
	installVerifiedRotationState(t, engine, cfg)

	addr := sup.listener.Addr().String()
	dialer := net.Dialer{Timeout: 2 * time.Second}

	// HTTP refusal while not ready.
	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, "1", resp.Header.Get("Retry-After"))
	_ = resp.Body.Close()
	_ = conn.Close()

	// SOCKS5 refusal while not ready.
	conn2, err := dialer.DialContext(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_, err = conn2.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(conn2, method)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x05, 0x00}, method)
	_, err = conn2.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn2, reply)
	require.NoError(t, err)
	assert.Equal(t, byte(0x05), reply[0])
	assert.Equal(t, byte(0x01), reply[1])
	rest := make([]byte, 6)
	_, err = io.ReadFull(conn2, rest)
	require.NoError(t, err)
	_ = conn2.Close()

	engine.mu.Lock()
	engine.pinsApplied = true
	engine.mu.Unlock()
	gate.emitGeneration(1)
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond)
}

func TestWatchReadiness503UntilHealthy(t *testing.T) {
	listen := net.ListenConfig{}
	inner, err := listen.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := newReadinessListener(inner, nil, func(string, ...any) {})
	installFakeRotation(t, &fakeRotationEngine{pinsSet: true, pinsApplied: true})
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
		Rotate: config.RotateConfig{Listen: "127.0.0.1:0", Mode: "per-hit"},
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
			Mode:   "per-hit",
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

// TestRotationSupervisorWiresClientIdle pins the idle wiring of newEngine
// (part A review Minor 1): a per-ip configuration carrying client_idle
// reaches the engine as its client-idle duration, not the engine's
// DefaultClientIdle fallback.
func TestRotationSupervisorWiresClientIdle(t *testing.T) {
	cfg := rotateTestConfig(t)
	cfg.Rotate.Mode = "per-ip"
	cfg.Rotate.Slots = 2
	cfg.Rotate.ClientIdle = config.Duration{Duration: 17 * time.Minute}
	gate := &fakeRotationGate{}
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{}, gate: gate}, &syncWriter{})
	require.NoError(t, err)
	t.Cleanup(sup.Stop)

	require.NotNil(t, sup.engine, "the supervisor owns a real engine")
	assert.Equal(t, 17*time.Minute, sup.engine.ClientIdle(),
		"the configured client_idle reaches the engine")
}

// TestRotationSupervisorProxyAuth pins the proxy pair wiring of newProxy:
// a supervisor built from a configuration with a pair answers 407 Proxy
// Authentication Required with the challenge field to a plain request that
// carries no credentials.
func TestRotationSupervisorProxyAuth(t *testing.T) {
	cfg := rotateTestConfig(t)
	cfg.Rotate.Username = "proxy-user"
	cfg.Rotate.Password = "proxy-pass"
	seedVerifiedRotationFixture(t, cfg, []model.SelectedNode{{Tag: "pool-de-01", Key: "key-de-01", Country: "de", City: "Berlin", RTTMs: 20}}, map[string]*model.GeoRecord{"key-de-01": {Scheme: "vless", Host: "key-de-01.example", Port: 443, Alive: true, Country: "de", City: "Berlin"}}, []string{"pool-de-01"})
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{tags: []string{"pool-de-01"}}, gate: gate}, &syncWriter{})
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond)

	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", sup.listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, "GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	assert.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
	assert.Equal(t, `Basic realm="assay-rotate"`, resp.Header.Get("Proxy-Authenticate"),
		"the 407 carries the challenge realm")
	require.True(t, resp.Close, "the challenge closes the connection")

	// The challenge's Connection: close is consumed by net/http's response
	// parsing, so the close is asserted on the wire: the body is drained
	// through the response reader first, then the next raw read reports the
	// server's FIN.
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	buf := make([]byte, 64)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, readErr := conn.Read(buf)
	require.ErrorIs(t, readErr, io.EOF, "the server closes the connection after the challenge")
}

// TestRotationSupervisorPassesKeys pins the key wiring of newProxy: a
// supervisor built from a configuration with keys answers 403 forbidden
// without a key, and rotates with one — the key's pool filter lands on the
// requester's record in the supervisor's own engine.
func TestRotationSupervisorPassesKeys(t *testing.T) {
	cfg := rotateTestConfig(t)
	cfg.Rotate.Mode = "per-ip"
	cfg.Rotate.Slots = 2
	cfg.Rotate.Keys = []config.RotateKeyConfig{{
		Key:       "sup-key",
		Service:   "all",
		Countries: []string{"DE"},
	}}
	nodes := []model.SelectedNode{
		{Tag: "pool-de-01", Key: "de-01-key", Country: "DE", RTTMs: 10},
		{Tag: "pool-fr-01", Key: "fr-01-key", Country: "FR", RTTMs: 20},
	}
	seedVerifiedRotationFixture(t, cfg, nodes, map[string]*model.GeoRecord{
		"de-01-key": {Scheme: "vless", Host: "de-01-key.example", Port: 443, Alive: true, Country: "DE"},
		"fr-01-key": {Scheme: "vless", Host: "fr-01-key.example", Port: 443, Alive: true, Country: "FR"},
	}, []string{"pool-de-01", "pool-fr-01"})
	gate := &fakeRotationGate{}
	gate.healthy.Store(true)
	sup, err := newRotationSupervisor(cfg, rotationSupervisorDeps{core: &fakeRotationCore{tags: []string{"pool-de-01", "pool-fr-01"}}, gate: gate}, &syncWriter{})
	require.NoError(t, err)
	t.Cleanup(sup.Stop)
	require.Eventually(t, func() bool { return sup.listener.ready.Load() }, 5*time.Second, 10*time.Millisecond)

	listenAddr := sup.listener.Addr().String()

	// Without a key the endpoint refuses with 403 forbidden.
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", listenAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn, "GET /rotate HTTP/1.1\r\nHost: "+listenAddr+"\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.JSONEq(t, `{"ok":false,"error":"forbidden"}`, string(body),
		"the supervisor's endpoint refuses a missing key")
	_ = conn.Close()

	// With the key the rotation runs on the supervisor's own engine.
	conn2, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", listenAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn2.Close() })
	require.NoError(t, conn2.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = io.WriteString(conn2, "GET /rotate?key=sup-key HTTP/1.1\r\nHost: "+listenAddr+"\r\n\r\n")
	require.NoError(t, err)
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	body2, err := io.ReadAll(resp2.Body)
	require.NoError(t, err)
	require.NoError(t, resp2.Body.Close())
	assert.Equal(t, http.StatusOK, resp2.StatusCode)
	assert.JSONEq(t,
		`{"ok":true,"mode":"per-ip","client":"127.0.0.1","node":"pool-de-01","country":"DE","city":"","shared":false,"rotations":1}`,
		string(body2),
		"the supervisor's endpoint rotates with the key")

	clients := sup.engine.LiveClients()
	require.Len(t, clients, 1, "the requester's record carries the key's filter")
	assert.Equal(t, "all/DE", clients[0].Pool)
	assert.Equal(t, "pool-de-01", clients[0].Node)
	assert.EqualValues(t, 1, clients[0].Rotations)
}
