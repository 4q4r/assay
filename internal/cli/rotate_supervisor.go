package cli

// The rotation supervisor: one owner for the
// engine, the client-facing mixed proxy, the control socket and the pipeline
// sink. `assay watch` starts it after the core manager's bootstrap phase and
// stops it BEFORE the core.
//
//	start : engine (+secret/state) → proxy → control socket → pool seed →
//	        engine Run (the re-pin worker) → readiness listener (+ its poller)
//	stop  : stop accepting → control socket → bounded TCP session drain →
//	        root ctx → engine ctx → sink uninstall
//
// The readiness gate answers 503 + Retry-After from a cached snapshot until the
// core reports healthy, so a rotation listener never proxies into a dead core
// and Accept never waits on a health round trip.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/hotapply"
	"assay/internal/pool"
	"assay/internal/rotate"
)

const (
	// rotationRetryAfter is the Retry-After hint on a 503 readiness refusal.
	rotationRetryAfter = "1"
	// rotationShutdownGrace bounds every drain step of Stop: a wedged session
	// never blocks the daemon's shutdown indefinitely. It must stay below the
	// unit's TimeoutStopSec (1800s) and WatchdogSec (300s): the watchdog ping
	// keeps running during Stop, so a step that outlived either bound would turn
	// a bounded stop into a watchdog restart or a SIGKILL.
	rotationShutdownGrace = 5 * time.Second
	// readinessPollInterval is how often the ONE readiness poller refreshes
	// the cached snapshot. It matches the 503 Retry-After hint.
	readinessPollInterval = time.Second
	// readinessPollTimeout bounds one health pull. It matches the core
	// manager's own healthTimeout (10s), so a manager that honours
	// cancellation can never wedge the poller behind a dead core.
	readinessPollTimeout = 10 * time.Second
	// rotationRefuseDeadline bounds one 503 refusal: the write plus the bounded
	// drain that lets the close be graceful. It stays far below the unit's
	// TimeoutStopSec (1800s), and the 503's Retry-After makes clients retry
	// long before it matters.
	rotationRefuseDeadline = 2 * time.Second
	// readinessDrainBudget bounds how long a refusal reads back the bytes the
	// client already sent. It exists because closing a socket that still holds
	// unread inbound data is an ABORTIVE close: Windows answers with RST and
	// throws the peer's receive buffer away, so the client sees WSAECONNRESET
	// instead of the documented 503 + Retry-After (the windows-latest -race leg
	// this pins). The response is written FIRST, so the refusal stays immediate
	// and this budget only bounds the lingering close that
	// turns the RST into a FIN.
	readinessDrainBudget = 250 * time.Millisecond
	// readinessDrainLimit caps the bytes a refusal reads back before giving up
	// on a graceful close. One request head (or CONNECT preamble) fits; a peer
	// that streams more is abandoned at the cap, because an oversized request
	// must not hold the refusal goroutine.
	readinessDrainLimit = 8 << 10
	// rotateBalancerPrefix is the renderer's slot balancer prefix (design §4.3). The
	// engine pins one balancer per slot.
	rotateBalancerPrefix = "rot_"
)

// rotationCoreGate is the core-health seam the readiness listener consults. The
// daemon's *core.Manager satisfies it directly.
type rotationCoreGate interface {
	Healthy(ctx context.Context) error
	Generation() uint64
	GenerationChanges() <-chan uint64
}

// rotationHandle is the daemon's handle over a live supervisor.
type rotationHandle interface {
	Stop()
}

// rotationSupervisorDeps are the supervisor's injected seams: the core API the
// engine pins and the health gate the listener polls. Tests swap both.
type rotationSupervisorDeps struct {
	core rotate.CoreAPI
	gate rotationCoreGate
}

// defaultStartRotation wires the production supervisor: the engine talks to the
// core through the same exec-based hot-apply client the streaming coordinator
// uses, and the gate is the daemon's own core manager.
//
//nolint:ireturn // the narrow handle is the point: the daemon never sees the supervisor type.
func defaultStartRotation(cfg *config.Config, gate rotationCoreGate, out io.Writer) (rotationHandle, error) {
	return newRotationSupervisor(cfg, rotationSupervisorDeps{
		core: rotate.HotapplyCore{Client: hotapply.NewClient(coreXrayBin(cfg), cfg.Core.APIPort)},
		gate: gate,
	}, out)
}

// rotationSupervisor owns every rotation component the daemon needs.
type rotationSupervisor struct {
	cfg   *config.Config
	logs  io.Writer
	gate  rotationCoreGate
	state *rotationState

	engine   *rotate.Engine
	server   *rotate.Server
	control  *rotate.ControlServer
	listener *readinessListener

	// The roots are the supervisor's lifetime: the listener and the control
	// surface must observe ONE cancel, so they are held for the struct's whole
	// life by design (not request-scoped).
	//
	//nolint:containedctx // the daemon roots ARE the owner's lifetime, not a call scope.
	rootCtx    context.Context
	rootCancel context.CancelFunc
	// acceptCtx ends the ACCEPT loop alone. The sessions it already spawned
	// keep observing rootCtx until the drain has joined them, so closing the
	// listener never aborts an in-flight request.
	//
	//nolint:containedctx // the accept loop's lifetime, not a call scope.
	acceptCtx    context.Context
	acceptCancel context.CancelFunc
	//nolint:containedctx // the engine root outlives every caller and flushes state on cancel.
	engineCtx  context.Context
	engineStop context.CancelFunc
	// serveDone / engineDone / readyDone stay nil until their goroutine is
	// launched, so a start failure never makes Stop wait on a channel nobody
	// will close.
	serveDone  chan struct{}
	engineDone chan struct{}
	readyDone  chan struct{}

	// grace overrides rotationShutdownGrace in tests (zero = the constant).
	// Production never sets it: the documented bound stays the constant.
	grace time.Duration

	stopOnce sync.Once
}

// newRotationSupervisor builds and starts the supervisor. Every partial start
// failure unwinds what was already started, so a returned error never leaves a
// listener, a socket or a goroutine behind.
func newRotationSupervisor(
	cfg *config.Config, deps rotationSupervisorDeps, out io.Writer,
) (*rotationSupervisor, error) {
	if deps.core == nil {
		return nil, errors.New("rotate: supervisor requires a core API client")
	}
	if deps.gate == nil {
		return nil, errors.New("rotate: supervisor requires the core health gate")
	}
	sup := &rotationSupervisor{cfg: cfg, logs: out, gate: deps.gate}
	sup.rootCtx, sup.rootCancel = context.WithCancel(context.Background())
	sup.acceptCtx, sup.acceptCancel = context.WithCancel(sup.rootCtx)
	sup.engineCtx, sup.engineStop = context.WithCancel(context.Background())

	engine, err := sup.newEngine(deps.core)
	if err != nil {
		sup.Stop()
		return nil, err
	}
	sup.engine = engine
	// N1: the control server is ALWAYS built over this non-nil engine, and this
	// supervisor is the only owner that closes it (Stop).
	server := sup.newProxy(engine)
	sup.server = server
	if err := sup.startControl(server); err != nil {
		sup.Stop()
		return nil, err
	}
	installRotationState(sup.state)
	if sup.control != nil {
		sup.control.SetLiveConfigProvider(func() rotate.LiveConfigStatus {
			if sup.state == nil {
				return rotate.LiveConfigStatus{State: "unknown", Reason: "rotation sink is not installed"}
			}
			return sup.state.liveConfigStatus()
		})
	}
	sup.seedInitialPool()
	engineDone := make(chan struct{})
	sup.engineDone = engineDone
	go func() {
		defer close(engineDone)
		engine.Run(sup.engineCtx)
	}()
	if err := sup.startListener(server); err != nil {
		sup.Stop()
		return nil, err
	}

	addr := cfg.RotateListenAddress()
	if laddr, ok := sup.listener.Addr().(*net.TCPAddr); ok {
		addr = laddr.String()
	}
	outf(sup.logWriter(), "rotation: supervisor live on %s (slots=%d, control=%s)\n",
		addr, cfg.Rotate.Slots, sup.control.SocketPath())
	return sup, nil
}

// logWriter is the supervisor's log destination (never nil).
func (s *rotationSupervisor) logWriter() io.Writer {
	if s.logs == nil {
		return io.Discard
	}
	return s.logs
}

// newEngine maps the [rotate] block onto the engine's constructor inputs.
// Mode and ClientIdle come straight from the validated configuration: mode is
// required with the listener and client_idle only survives validation in
// per-ip, where an unset value becomes the engine's DefaultClientIdle. The
// selector mirrors [rotate.pool] one key at a time: the engine consumes the same
// predicates the render uses (design §4.8).
func (s *rotationSupervisor) newEngine(core rotate.CoreAPI) (*rotate.Engine, error) {
	cfg := s.cfg
	engine, err := rotate.New(rotate.EngineConfig{
		Slots:          cfg.Rotate.Slots,
		Mode:           rotate.Mode(cfg.Rotate.Mode),
		ClientIdle:     cfg.Rotate.ClientIdle.Duration,
		BalancerPrefix: rotateBalancerPrefix,
		Selector:       rotateSelector(cfg.Rotate.Pool),
		SecretFile:     rotate.SlotSecretFile(cfg.DataDir),
	}, rotate.EngineDeps{Core: core, LogOut: s.logWriter()})
	if err != nil {
		return nil, fmt.Errorf("rotate: engine: %w", err)
	}
	s.state = &rotationState{engine: engine, live: core.ListOutbounds, paths: newPaths(cfg), out: s.logWriter()}
	return engine, nil
}

// syncRing is the verified file-based feed door (F5 S4): it reads the verified
// live.json/provenance pair and updates the ring only when provenance is good.
func (s *rotationSupervisor) syncRing(ctx context.Context) rotationLiveConfig {
	st := currentRotationState()
	if st == nil {
		st = s.state
	}
	if st == nil {
		return rotationLiveConfig{State: rotationLiveConfigAbsent, Reason: "rotation sink is not installed"}
	}
	return st.feedFromProvenance(ctx)
}

// seedInitialPool populates the rotation ring at daemon startup from the
// verified live-config provenance. Missing/invalid provenance keeps the ring
// empty and readiness refusing (R4/T2).
func (s *rotationSupervisor) seedInitialPool() {
	if s.cfg == nil || s.cfg.DataDir == "" {
		return
	}
	_ = s.syncRing(context.Background())
}

// newProxy builds the client-facing server. The proxy pair flows straight
// from the validated configuration (design §4.8): validation guarantees both
// keys are set together and neither is empty, so an empty AuthUser here
// means the configuration deliberately carries no pair. The /rotate keys
// flow through rotateKeys: validation guarantees non-empty unique keys, and
// a key whose filter is no filter maps to a nil pool.
func (s *rotationSupervisor) newProxy(engine *rotate.Engine) *rotate.Server {
	return rotate.NewServer(engine, rotate.ServerOptions{
		LogOut:       s.logWriter(),
		AuthUser:     s.cfg.Rotate.Username,
		AuthPassword: s.cfg.Rotate.Password,
		Keys:         rotateKeys(s.cfg.Rotate.Keys),
	})
}

// serverDialForTest exposes the server dial seam for hermetic internal tests.
func (s *rotationSupervisor) serverDialForTest() func(context.Context, string, string) (net.Conn, error) {
	if s.server == nil {
		return (&net.Dialer{}).DialContext
	}
	return s.server.DialForTest()
}

// setServerDialForTest replaces the server dial seam for hermetic internal tests.
func (s *rotationSupervisor) setServerDialForTest(dial func(context.Context, string, string) (net.Conn, error)) {
	if s.server != nil {
		s.server.SetDialForTest(dial)
	}
}

// startControl binds the loopback Unix socket. The socket appears only after the
// token is loaded or generated (NewControlServer owns that ordering) and the
// parent directory is 0700.
func (s *rotationSupervisor) startControl(server *rotate.Server) error {
	control, err := rotate.NewControlServer(server, s.cfg.DataDir, s.cfg.RotateListenAddress(), nil, s.logWriter())
	if err != nil {
		return fmt.Errorf("rotate: control socket: %w", err)
	}
	if err := control.Start(s.rootCtx); err != nil {
		return fmt.Errorf("rotate: control socket: %w", err)
	}
	s.control = control
	return nil
}

// startListener binds the client-facing TCP listener behind the readiness gate
// and launches the ONE goroutine that refreshes its snapshot.
func (s *rotationSupervisor) startListener(server *rotate.Server) error {
	address := s.cfg.RotateListenAddress()
	listen := net.ListenConfig{}
	raw, err := listen.Listen(s.rootCtx, "tcp", address)
	if err != nil {
		return fmt.Errorf("rotate: listen on %s: %w", address, err)
	}
	logf := func(format string, args ...any) { outf(s.logWriter(), format, args...) }
	s.listener = newReadinessListener(raw, server, logf)
	s.startReadinessPoll()
	serveDone := make(chan struct{})
	s.serveDone = serveDone
	go func() {
		defer close(serveDone)
		if serveErr := server.Serve(s.acceptCtx, s.rootCtx, s.listener); serveErr != nil && s.acceptCtx.Err() == nil {
			outf(s.logWriter(), "rotation: listener serve failed: %v\n", serveErr)
		}
	}()
	return nil
}

// rotationReapplyState is the readiness poller's re-apply bookkeeping: the
// last core generation whose pins were re-applied, and whether the unknown
// generation (0) already had its one re-apply.
type rotationReapplyState struct {
	lastGen        uint64
	unknownGenDone bool
	lastDigest     string
}

// generationPending reports whether gen has not had its re-apply yet.
func generationPending(gen uint64, st *rotationReapplyState) bool {
	if gen == 0 {
		return !st.unknownGenDone
	}
	return gen != st.lastGen
}

// reapplyPinsBounded re-applies the sink's pins under the poll timeout.
func (s *rotationSupervisor) reapplyPinsBounded() error {
	reapplyCtx, reapplyCancel := context.WithTimeout(s.rootCtx, readinessPollTimeout)
	defer reapplyCancel()
	return reapplyRotationPins(reapplyCtx)
}

func (s *rotationSupervisor) syncRingBounded() rotationLiveConfig {
	ctx, cancel := context.WithTimeout(s.rootCtx, readinessPollTimeout)
	defer cancel()
	return s.syncRing(ctx)
}

// applyReadiness folds one poll round into the readiness snapshot: the core
// must be healthy, the live-config provenance verified, and the current
// generation fully pinned (R2/R4). Unverified provenance keeps readiness false
// but the poller keeps retrying.
func (s *rotationSupervisor) applyReadiness(healthErr error, gen uint64, st *rotationReapplyState) bool {
	if healthErr != nil {
		return false
	}
	live := rotationLiveConfig{}
	if s.state != nil {
		live = s.state.snapshot()
	}
	needSync := live.State != rotationLiveConfigVerified || (gen != 0 && generationPending(gen, st)) || (gen == 0 && !st.unknownGenDone)
	if !needSync && live.Digest != "" && live.Digest != st.lastDigest {
		needSync = true
	}
	if needSync {
		live = s.syncRingBounded()
	}
	if live.State != rotationLiveConfigVerified {
		return false
	}
	if live.Digest != "" {
		st.lastDigest = live.Digest
	}
	pinsApplied, ok := rotationPinsApplied()
	if !ok || (pinsApplied && !generationPending(gen, st)) {
		return true
	}
	// A core restart drops the in-core balancer overrides while the engine
	// still reports them applied, so a generation change alone forces the
	// re-apply (design §4.4); the engine's own flag covers selection changes
	// the engine has not pinned yet.
	switch err := s.reapplyPinsBounded(); {
	case err != nil:
		outf(s.logWriter(), "rotation: pin reapply failed for core generation %d: %v\n", gen, err)
	case gen == 0:
		st.unknownGenDone = true
	default:
		st.lastGen = gen
	}
	if applied, still := rotationPinsApplied(); !still || !applied {
		return false
	}
	// A newer generation may have completed while the re-apply ran; leave it
	// to the next round (already signalled) so readiness never admits hits
	// into a restart this round has not covered.
	if latest := s.gate.Generation(); latest != gen {
		return false
	}
	return true
}

// startReadinessPoll launches the single health poller behind the cached
// readiness snapshot. Accept never calls the gate
// directly: a slow health round trip can only delay the snapshot, never a
// client. New connections get 503 until the snapshot becomes healthy.
func (s *rotationSupervisor) startReadinessPoll() {
	done := make(chan struct{})
	s.readyDone = done
	go func() {
		defer close(done)
		interval := time.NewTicker(readinessPollInterval)
		defer interval.Stop()
		// The seed pins the pool for whatever core generation already runs, so
		// the poller starts with that generation recorded as re-applied.
		reapply := &rotationReapplyState{lastGen: s.gate.Generation()}
		genCh := s.gate.GenerationChanges()
		for {
			pollCtx, cancel := context.WithTimeout(s.rootCtx, readinessPollTimeout)
			healthErr := s.gate.Healthy(pollCtx)
			cancel()
			gen := s.gate.Generation()
			s.listener.SetReady(s.applyReadiness(healthErr, gen, reapply))
			select {
			case <-s.rootCtx.Done():
				return
			case <-genCh:
				// Re-evaluate readiness immediately on a new core generation.
			case <-interval.C:
			}
		}
	}()
}

func (s *rotationSupervisor) Stop() {
	s.stopOnce.Do(s.stop)
}

// shutdownGrace is the stop bound: rotationShutdownGrace unless a test overrides
// it (production never does).
func (s *rotationSupervisor) shutdownGrace() time.Duration {
	if s.grace > 0 {
		return s.grace
	}
	return rotationShutdownGrace
}

// waitDone awaits one shutdown channel, loudly bounded by the stop grace.
func (s *rotationSupervisor) waitDone(done chan struct{}, grace time.Duration, what string) {
	if done == nil {
		return
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		outf(s.logWriter(), "rotation: %s timed out after %s\n", what, grace)
	}
}

// stop is the once-only body of Stop.
func (s *rotationSupervisor) stop() {
	grace := s.shutdownGrace()
	// 1. Stop accepting. The listener closes and the accept loop returns; the
	// session context is deliberately NOT cancelled here, or the drain below
	// would abort the very sessions it is supposed to let finish.
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.acceptCancel != nil {
		s.acceptCancel()
	}
	// Drain (step 4) is safe only if this wait saw the accept loop return; on a
	// timeout the loop could still register past it (theoretical: Close unblocks Accept).
	s.waitDone(s.serveDone, grace, "TCP accept loop")
	// 2. Close the control socket and unlink it.
	if s.control != nil {
		_ = s.control.Close()
	}
	// 4. Drain the active TCP sessions up to the stop bound. On expiry Drain
	// closes the connections still registered and reports it, so a wedged
	// session can never block shutdown forever.
	if s.server != nil {
		drainCtx, cancel := context.WithTimeout(context.Background(), grace)
		if err := s.server.Drain(drainCtx); err != nil {
			outf(s.logWriter(), "rotation: TCP drain timed out after %s: %v\n", grace, err)
		}
		cancel()
	}
	// A forced abort is preferred to blocking shutdown, at a documented price: a
	// session still unwinding its defers when the drain expires can report its
	// hit after Engine.Run returned, so that one Report's counter update is
	// lost, and its response write races the close. No panic and no deadlock
	// either way — the drain closes the connections still registered at the
	// bound — only that one counter increment is missing.
	// 5. End the root context so the readiness poller stops.
	if s.rootCancel != nil {
		s.rootCancel()
	}
	s.waitDone(s.readyDone, grace, "readiness poller")
	// 6. Cancel the engine context and WAIT: Engine.Run flushes state before it returns.
	if s.engineStop != nil {
		s.engineStop()
	}
	s.waitDone(s.engineDone, grace, "engine shutdown")
	// 7. Stop the scheduler's feed last: a wave that is still finishing can
	// never write into a stopped engine.
	uninstallRotationState()
	outf(s.logWriter(), "rotation: supervisor stopped\n")
}

// rotateSelector maps [rotate.pool] onto the pool package's selector.
func rotateSelector(cfg config.RotatePoolConfig) pool.Selector {
	return pool.Selector{
		Service:   pool.Service(cfg.Service),
		Countries: append([]string(nil), cfg.Countries...),
	}
}

// rotateKeys maps [[rotate.keys]] onto the proxy's key list (design §4.6):
// a key whose filter is no filter — service all (or unset, which the pool
// package also reads as no constraint) and no countries — maps to a nil
// pool, the engine's global pool.
func rotateKeys(cfg []config.RotateKeyConfig) []rotate.RotateKey {
	keys := make([]rotate.RotateKey, 0, len(cfg))
	for _, entry := range cfg {
		var sel *pool.Selector
		if (entry.Service != "" && entry.Service != string(pool.ServiceAll)) || len(entry.Countries) > 0 {
			sel = &pool.Selector{
				Service:   pool.Service(entry.Service),
				Countries: append([]string(nil), entry.Countries...),
			}
		}
		keys = append(keys, rotate.RotateKey{Key: entry.Key, Pool: sel})
	}
	return keys
}

// readinessListener is the client-facing listener's readiness gate. The core
// health is NOT consulted here: one background poller refreshes a cached
// snapshot, so Accept never blocks on a health round trip and one slow check
// can never hold every connection in the backlog. A not-ready snapshot refuses
// in the client's own protocol and a ready one hands the untouched connection
// to the proxy.
type readinessListener struct {
	inner  net.Listener
	server *rotate.Server
	ready  atomic.Bool
	logf   func(format string, args ...any)

	refused sync.Once
}

// newReadinessListener wraps a bound TCP listener with the readiness snapshot.
// It starts NOT ready: a freshly bound listener refuses until the first healthy
// poll, never proxying into a core nobody has checked yet.
func newReadinessListener(
	inner net.Listener,
	server *rotate.Server,
	logf func(format string, args ...any),
) *readinessListener {
	return &readinessListener{inner: inner, server: server, logf: logf}
}

// SetReady publishes the poller's latest snapshot.
func (l *readinessListener) SetReady(ready bool) { l.ready.Store(ready) }

// Accept hands healthy connections through and refuses the rest with 503.
func (l *readinessListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		if l.ready.Load() {
			return conn, nil
		}
		// Untracked by design and needs no join: refuse is self-terminating at
		// rotationRefuseDeadline (2s) — one write plus a bounded drain that makes
		// the close graceful — it never touches the listener, and the listener is
		// loopback-only by construction: a non-loopback bind is rejected at
		// configuration load.
		go l.refuse(conn)
	}
}

// refuse answers one not-ready connection and closes it.
func (l *readinessListener) refuse(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	l.refused.Do(func() {
		if l.logf != nil {
			l.logf("rotation: core not ready — refusing connections until the health check passes\n")
		}
	})
	deadline := time.Now().Add(rotationRefuseDeadline)
	_ = conn.SetDeadline(deadline)
	sniffDeadline := time.Now().Add(50 * time.Millisecond)
	if sniffDeadline.After(deadline) {
		sniffDeadline = deadline
	}
	kind, rest, err := rotate.SniffProtocol(conn, sniffDeadline)
	if err != nil {
		// No bytes arrived (silent probe) or sniff failed: preserve the
		// historical HTTP 503 refusal for unknown/idle clients.
		kind = rotate.ProtocolHTTP
	}
	srv := l.server
	if srv == nil {
		srv = rotate.NewServer(nil, rotate.ServerOptions{})
	}
	switch kind {
	case rotate.ProtocolSOCKS5:
		srv.RefuseSOCKS5(conn, rest, deadline)
		return
	case rotate.ProtocolHTTP, rotate.ProtocolUnknown:
		srv.RefuseHTTP(conn, deadline)
		drainRefusedConn(conn, deadline)
	default:
		// Future protocol kinds: close silently rather than guessing.
		return
	}
}

// drainRefusedConn consumes the peer's pending inbound bytes before the caller
// closes, so the connection ends with FIN instead of RST: Windows discards the
// peer's receive buffer on an abortive close and the 503 never arrives
// (readinessDrainBudget). Both bounds apply: readinessDrainLimit bytes, and the
// smaller of readinessDrainBudget and whatever is left of rotationRefuseDeadline
// — a silent, oversized or wedged client cannot hold the refusal past its
// budget. Half-closing the write side first would add nothing: the response is
// already complete (Content-Length: 0) and the graceful close comes from
// consuming the inbound bytes, not from the order of the shutdown.
func drainRefusedConn(conn net.Conn, refuseDeadline time.Time) {
	if err := conn.SetReadDeadline(refusedDrainDeadline(time.Now(), refuseDeadline)); err != nil {
		return
	}
	buf := make([]byte, 1024)
	for drained := 0; drained < readinessDrainLimit; {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		drained += n
	}
}

// refusedDrainDeadline clamps the drain window to what is left of the refusal
// deadline. The drain may never extend a refusal past rotationRefuseDeadline,
// and a refusal whose write already consumed that deadline gets no drain at
// all: the read returns immediately instead of earning a second budget. A zero
// refusal deadline carries no bound of its own, so the budget alone applies:
// returning the zero time would DISABLE the read deadline (SetReadDeadline
// treats it as "no deadline") and leave the drain open-ended.
func refusedDrainDeadline(now, refuseDeadline time.Time) time.Time {
	drainBy := now.Add(readinessDrainBudget)
	if refuseDeadline.IsZero() || drainBy.Before(refuseDeadline) {
		return drainBy
	}
	return refuseDeadline
}

// Close closes the wrapped listener.
func (l *readinessListener) Close() error { return l.inner.Close() }

// Addr reports the wrapped listener's address.
func (l *readinessListener) Addr() net.Addr { return l.inner.Addr() }
