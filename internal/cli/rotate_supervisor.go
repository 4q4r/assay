package cli

// The rotation supervisor (design §12.1, §12.3, §18.5): one owner for the
// engine, the client-facing proxy, the control socket, the optional QUIC
// listener and the pipeline sink. `assay watch` starts it after the core
// manager's bootstrap phase and stops it BEFORE the core:
//
//	start : engine (+secret/state) → triggers → proxy → control socket →
//	        readiness listener (+ its poller) → optional QUIC → pipeline sink → live line
//	stop  : stop accepting → control socket → QUIC flows/GOAWAY → bounded TCP
//	        session drain → root ctx → engine ctx (state flush inside Run) → sink
//
// The readiness gate answers 503 + Retry-After from a cached snapshot until the
// core reports healthy, so a rotation listener never proxies into a dead core
// and Accept never waits on a health round trip (design §12.1 step 2).

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/hotapply"
	"assay/internal/mimicry"
	"assay/internal/pool"
	"assay/internal/quic"
	"assay/internal/rotate"
)

const (
	// rotationRetryAfter is the Retry-After hint on a 503 readiness refusal.
	rotationRetryAfter = "1"
	// rotationShutdownGrace bounds every drain step of Stop: a wedged session
	// or QUIC flow never blocks the daemon's shutdown indefinitely. It must
	// stay below the unit's TimeoutStopSec (1800s) and WatchdogSec (300s): the
	// watchdog ping keeps running during Stop, so a step that outlived either
	// bound would turn a bounded stop into a watchdog restart or a SIGKILL.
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
	// (design §12.1 step 2) and this budget only bounds the lingering close that
	// turns the RST into a FIN.
	readinessDrainBudget = 250 * time.Millisecond
	// readinessDrainLimit caps the bytes a refusal reads back before giving up
	// on a graceful close. One request head (or CONNECT preamble) fits; a peer
	// that streams more is abandoned at the cap, because an oversized request
	// must not hold the refusal goroutine.
	readinessDrainLimit = 8 << 10
	// rotateStateFileName is the engine's fixed persistence file name
	// (internal/rotate/stateFileName). rotate.state_file carries the DIRECTORY
	// plus this name; the config default spells exactly this path.
	rotateStateFileName = "return-state.json"
	// rotateBalancerPrefix is the renderer's slot balancer prefix (§3.3). The
	// engine pins one balancer per slot.
	rotateBalancerPrefix = "rot_"
)

// rotationCoreGate is the core-health seam the readiness listener consults. The
// daemon's *core.Manager satisfies it directly.
type rotationCoreGate interface {
	Healthy(ctx context.Context) error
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
	flows    rotate.FlowRegistry

	quicServer *quic.Server

	// The roots are the supervisor's lifetime: the listener, the control
	// surface and the QUIC loop must observe ONE cancel, so they are held for
	// the struct's whole life by design (not request-scoped).
	//
	//nolint:containedctx // the daemon roots ARE the owner's lifetime, not a call scope.
	rootCtx    context.Context
	rootCancel context.CancelFunc
	// acceptCtx ends the ACCEPT loop alone. The sessions it already spawned
	// keep observing rootCtx until the drain has joined them (design §12.1
	// step 3), so closing the listener never aborts an in-flight request.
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
	server, err := sup.newProxy(engine)
	if err != nil {
		sup.Stop()
		return nil, err
	}
	sup.server = server
	if err := sup.startControl(server); err != nil {
		sup.Stop()
		return nil, err
	}
	if err := sup.startListener(server); err != nil {
		sup.Stop()
		return nil, err
	}
	if err := sup.startQUIC(); err != nil {
		sup.Stop()
		return nil, err
	}

	installRotationState(sup.state)
	engineDone := make(chan struct{})
	sup.engineDone = engineDone
	go func() {
		defer close(engineDone)
		engine.Run(sup.engineCtx)
	}()

	port := cfg.Rotate.HTTPPort
	if addr, ok := sup.listener.Addr().(*net.TCPAddr); ok {
		port = addr.Port
	}
	outf(sup.logWriter(), "rotation: supervisor live on %s:%d (slots=%d, quic=%t, control=%s)\n",
		cfg.Rotate.Bind, port, cfg.Rotate.Slots, cfg.Rotate.QUIC.Enabled, sup.control.SocketPath())
	return sup, nil
}

// logWriter is the supervisor's log destination (never nil).
func (s *rotationSupervisor) logWriter() io.Writer {
	if s.logs == nil {
		return io.Discard
	}
	return s.logs
}

// newEngine maps the [rotate] block onto the engine's constructor inputs. The
// selector mirrors [rotate.pool] one key at a time: the engine consumes the same
// predicates the render uses (design §11.1).
func (s *rotationSupervisor) newEngine(core rotate.CoreAPI) (*rotate.Engine, error) {
	cfg := s.cfg
	statePath := config.ExpandHome(cfg.Rotate.StateFile)
	if base := filepath.Base(statePath); base != rotateStateFileName {
		return nil, fmt.Errorf(
			"rotate: state_file %s must be named %q — the engine writes that fixed file and "+
				"relative readiness/persistence assume it (design §6.5.6)", statePath, rotateStateFileName)
	}
	stateDir := filepath.Dir(statePath)
	triggerReturns := make(map[string]string, len(cfg.Rotate.Triggers))
	for _, trigger := range cfg.Rotate.Triggers {
		if trigger.Return != "" {
			triggerReturns[trigger.Name] = trigger.Return
		}
	}
	engineDeps := rotate.EngineDeps{Core: core, LogOut: s.logWriter(), ProbeDial: s.probeDialer()}
	if cfg.Rotate.Mimicry.Enabled {
		engineDeps.Mimicry = mimicry.NewWithOptions(mimicry.Options{
			Enabled:         true,
			Profile:         cfg.Rotate.Mimicry.Profile,
			H2:              cfg.Rotate.Mimicry.H2,
			OnReplayFailure: cfg.Rotate.Mimicry.OnReplayFailure,
			BluntMimicry:    cfg.Rotate.Mimicry.BluntMimicry,
			Logf: func(format string, args ...any) {
				outf(s.logWriter(), format, args...)
			},
		})
	}
	engine, err := rotate.New(rotate.EngineConfig{
		Slots:            cfg.Rotate.Slots,
		MaxConns:         cfg.Rotate.MaxConns,
		AcquireTimeout:   cfg.Rotate.AcquireTimeout.Duration,
		ExhaustionWait:   cfg.Rotate.ExhaustionWait.Duration,
		BalancerPrefix:   rotateBalancerPrefix,
		Selector:         rotateSelector(cfg.Rotate.Pool),
		SecretFile:       filepath.Join(stateDir, "slot-secret"),
		ProbeMaxParallel: cfg.Rotate.ProbeMaxParallel,
		StateFileDir:     stateDir,
		PoolReturn:       cfg.Rotate.Pool.Return,
		TriggerReturns:   triggerReturns,
		ReturnPolicies:   cfg.Rotate.ReturnPolicies,
		MimicryEnabled:   cfg.Rotate.Mimicry.Enabled,
	}, engineDeps)
	if err != nil {
		return nil, fmt.Errorf("rotate: engine: %w", err)
	}
	// The pipeline hooks need the live outbound set for R20 intersections. The
	// error path is logged by the hook itself (the ring keeps its pool).
	s.state = &rotationState{
		engine: engine,
		live:   core.ListOutbounds,
		out:    s.logWriter(),
	}
	// The CONNECT-UDP flow registry is built HERE (before the control socket)
	// so the control surface can install its rotate fan-out during Start and the
	// QUIC listener later consumes the same registry (§15.8.4).
	if cfg.Rotate.QUIC.Enabled {
		s.flows = rotate.NewFlowRegistry(engine, cfg.Rotate.QUIC.MaxFlows, s.logWriter())
		s.state.flows = s.flows
	}
	return engine, nil
}

// probeDialer opens the probe/extract connection to the loopback in-rot
// inbound. The renderer binds it on the core loopback address (render emits
// 127.0.0.1), and the proxy's own upstream dial uses the same address.
func (s *rotationSupervisor) probeDialer() func(ctx context.Context, _ *rotate.Slot) (net.Conn, error) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.Rotate.InternalPort))
	dialer := &net.Dialer{Timeout: s.cfg.Rotate.DialTimeout.Duration}
	return func(ctx context.Context, _ *rotate.Slot) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", address)
	}
}

// newProxy compiles the triggers and builds the client-facing server.
func (s *rotationSupervisor) newProxy(engine *rotate.Engine) (*rotate.Server, error) {
	triggers := make([]rotate.Trigger, 0, len(s.cfg.Rotate.Triggers))
	for _, trigger := range s.cfg.Rotate.Triggers {
		compiled := rotate.Trigger{Name: trigger.Name, SilentSwap: trigger.SilentSwap}
		if trigger.When != nil {
			when, err := rotate.Compile(*trigger.When)
			if err != nil {
				return nil, fmt.Errorf("rotate: trigger %q: %w", trigger.Name, err)
			}
			compiled.When = when
		}
		triggers = append(triggers, compiled)
	}
	server := rotate.NewServer(engine, s.cfg.Rotate, triggers, rotate.ServerOptions{
		LogOut: s.logWriter(),
	})
	return server, nil
}

// startControl binds the loopback Unix socket. The socket appears only after the
// token is loaded or generated (NewControlServer owns that ordering) and the
// parent directory is 0700.
func (s *rotationSupervisor) startControl(server *rotate.Server) error {
	policies := make([]string, 0, len(s.cfg.Rotate.ReturnPolicies))
	for _, policy := range s.cfg.Rotate.ReturnPolicies {
		policies = append(policies, policy.Name)
	}
	control, err := rotate.NewControlServer(server, s.cfg.Rotate, policies, s.logWriter())
	if err != nil {
		return fmt.Errorf("rotate: control socket: %w", err)
	}
	if err := control.Start(s.rootCtx); err != nil {
		return fmt.Errorf("rotate: control socket: %w", err)
	}
	s.control = control
	if s.flows != nil {
		control.SetFlowCloser(s.flows.CloseAll)
	}
	return nil
}

// startListener binds the client-facing TCP listener behind the readiness gate
// and launches the ONE goroutine that refreshes its snapshot.
func (s *rotationSupervisor) startListener(server *rotate.Server) error {
	address := net.JoinHostPort(s.cfg.Rotate.Bind, strconv.Itoa(s.cfg.Rotate.HTTPPort))
	listen := net.ListenConfig{}
	raw, err := listen.Listen(s.rootCtx, "tcp", address)
	if err != nil {
		return fmt.Errorf("rotate: listen on %s: %w", address, err)
	}
	logf := func(format string, args ...any) { outf(s.logWriter(), format, args...) }
	s.listener = newReadinessListener(raw, logf)
	s.startReadinessPoll()
	serveDone := make(chan struct{})
	s.serveDone = serveDone
	go func() {
		defer close(serveDone)
		// acceptCtx ends the accept loop alone; sessionCtx (the root) stays
		// alive until Stop's drain has joined the sessions it accepted.
		if serveErr := server.Serve(s.acceptCtx, s.rootCtx, s.listener); serveErr != nil && s.acceptCtx.Err() == nil {
			outf(s.logWriter(), "rotation: listener serve failed: %v\n", serveErr)
		}
	}()
	return nil
}

// startReadinessPoll launches the single health poller behind the cached
// readiness snapshot (design §12.1 step 2). Accept never calls the gate: a slow
// health round trip can only delay the snapshot, never a client, where a
// synchronous gate would hold every connection in the backlog behind it. The
// price is a deliberate, justified deviation from the strict reading of design
// §12.1 step 4 ("new connections get 503 until healthy"): the snapshot can stay
// healthy for up to readinessPollTimeout (10s) + readinessPollInterval (1s)
// after the core dies, and a client accepted inside that window is admitted
// instead of refused, then fails inside acquire: the balancer-override RPC to
// the dead core answers 502 Bad Gateway ("rotation acquire failed") and the
// slot index goes straight back. Only an empty or exhausted pool reaches that
// helper's 503 + Retry-After: 1, the answer the strict reading promises
// unconditionally. The slot is not the whole price: Acquire's override failure
// takes a node out of the ring — a cancelled acquire only cools it until the
// next lap (markCoolingLocked, engine.go:616-626), any other failure drops it
// until a later snapshot re-admits it, so a burst can drain the ring and
// recovery waits for the next wave's Update: Reconcile early-returns on an
// unchanged tag set (engine.go:389-391). When the core itself returns,
// rotation can therefore answer 503 "rotation pool exhausted" until that wave,
// whereas under the strict gate no client ever reaches Acquire and recovery is
// instant. Usually sub-second, because a dead core fails the health dial fast
// (Healthy dials the core's SOCKS port) and only a HUNG core costs the full
// timeout. A stale-unready window merely answers 503 for at most one cycle.
func (s *rotationSupervisor) startReadinessPoll() {
	done := make(chan struct{})
	s.readyDone = done
	go func() {
		defer close(done)
		interval := time.NewTicker(readinessPollInterval)
		defer interval.Stop()
		for {
			pollCtx, cancel := context.WithTimeout(s.rootCtx, readinessPollTimeout)
			healthErr := s.gate.Healthy(pollCtx)
			cancel()
			s.listener.SetReady(healthErr == nil)
			select {
			case <-s.rootCtx.Done():
				return
			case <-interval.C:
			}
		}
	}()
}

// startQUIC wires the opt-in CONNECT-UDP listener when [rotate.quic] is enabled:
// the rotation CA issues the leaf for the configured host, and the flow registry
// is the engine's only slot seam for datagrams.
func (s *rotationSupervisor) startQUIC() error {
	if !s.cfg.Rotate.QUIC.Enabled {
		return nil
	}
	stateDir := filepath.Dir(config.ExpandHome(s.cfg.Rotate.StateFile))
	ca, err := rotate.LoadOrCreateCA(stateDir)
	if err != nil {
		return fmt.Errorf("rotate: quic CA: %w", err)
	}
	leaf, err := ca.Leaf(s.cfg.Rotate.QUIC.Host)
	if err != nil {
		return fmt.Errorf("rotate: quic leaf for %q: %w", s.cfg.Rotate.QUIC.Host, err)
	}
	server, err := quic.New(quic.Options{
		Bind:            s.cfg.Rotate.QUIC.Bind,
		Port:            s.cfg.Rotate.QUIC.Port,
		TLS:             &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS13},
		InternalUDPPort: s.cfg.Rotate.InternalUDPPort,
		MaxUDPPayload:   s.cfg.Rotate.QUIC.MaxUDPPayload,
		IdleTimeout:     s.cfg.Rotate.IdleTimeout.Duration,
		MaxSessionAge:   s.cfg.Rotate.MaxSessionAge.Duration,
		RequireAuth:     s.cfg.Rotate.Username != "",
		Username:        s.cfg.Rotate.Username,
		Password:        s.cfg.Rotate.Password,
		Flows:           s.flows,
		LogOut:          s.logWriter(),
	})
	if err != nil {
		return fmt.Errorf("rotate: quic listener: %w", err)
	}
	packet, err := server.Listen()
	if err != nil {
		return fmt.Errorf("rotate: quic listener: %w", err)
	}
	s.quicServer = server
	go func() {
		if serveErr := server.Serve(packet); serveErr != nil {
			outf(s.logWriter(), "rotation: quic serve failed: %v\n", serveErr)
		}
	}()
	return nil
}

// Stop unwinds the supervisor in the design's fixed order and is idempotent
// (§12.1 step 3): stop accepting → close the control socket and unlink it →
// close the QUIC flows with a bounded drain → drain the active TCP sessions up
// to the stop bound → flush return-state.json → stop the scheduler (the
// pipeline sink). The session context stays alive until the drain has joined
// every accepted session, so closing the listener never aborts an in-flight
// request.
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
	// 3. Close the QUIC flows with a bounded drain.
	if s.quicServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), grace)
		_ = s.quicServer.Shutdown(shutdownCtx)
		cancel()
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
	// session still unwinding its defers when the drain expires can call
	// Engine.Release after Engine.Run returned (step 6), so its return deadline
	// reaches the debounced writer with no flusher left and is lost from
	// return-state.json. No panic and no deadlock either way — the slot pool is
	// buffered to its slot count, the dirty signal is a non-blocking cap-1 send,
	// and the probe queue is never closed — only that one write is missing.
	// 5. The root context now ends: the readiness poller and anything else
	// still observing it stop.
	if s.rootCancel != nil {
		s.rootCancel()
	}
	s.waitDone(s.readyDone, grace, "readiness poller")
	// 6. Cancel the engine context and WAIT: Engine.Run flushes
	// return-state.json inside Run before it returns.
	if s.engineStop != nil {
		s.engineStop()
	}
	s.waitDone(s.engineDone, grace, "engine shutdown")
	// 7. Stop the scheduler's feed last: a wave that is still finishing can
	// never write into a stopped engine.
	uninstallRotationState()
	outf(s.logWriter(), "rotation: supervisor stopped\n")
}

// rotateSelector maps [rotate.pool] onto the pool package's selector. The two
// structs mirror each other field by field; MinSpeedBPS is the one narrowing
// conversion (config int64 → selector int), clamped so an absurd floor can
// never wrap negative.
func rotateSelector(cfg config.RotatePoolConfig) pool.Selector {
	services := make([]pool.Service, 0, len(cfg.Services))
	for _, service := range cfg.Services {
		services = append(services, pool.Service(service))
	}
	return pool.Selector{
		Service:          pool.Service(cfg.Service),
		Services:         services,
		ServiceMode:      cfg.ServiceMode,
		Countries:        append([]string(nil), cfg.Countries...),
		ExcludeCountries: append([]string(nil), cfg.ExcludeCountries...),
		Cities:           append([]string(nil), cfg.Cities...),
		ExcludeCities:    append([]string(nil), cfg.ExcludeCities...),
		Order:            cfg.Order,
		Limit:            cfg.Limit,
		MinSpeedBPS:      clampSpeedFloor(cfg.MinSpeedBPS),
		MaxRTTMS:         cfg.MaxRTTMS,
	}
}

// clampSpeedFloor converts the configured int64 speed floor to the selector's
// int without an overflow wrap on 32-bit builds.
func clampSpeedFloor(value int64) int {
	switch {
	case value <= 0:
		return 0
	case value > int64(math.MaxInt):
		return math.MaxInt
	default:
		return int(value)
	}
}

// readinessListener is the client-facing listener's readiness gate. The core
// health is NOT consulted here: one background poller refreshes a cached
// snapshot, so Accept never blocks on a health round trip and one slow check
// can never hold every connection in the backlog (design §12.1 step 2). A
// not-ready snapshot gets the fixed 503 + Retry-After; a ready one hands the
// untouched connection to the proxy.
type readinessListener struct {
	inner net.Listener
	ready atomic.Bool
	logf  func(format string, args ...any)

	refused sync.Once
}

// newReadinessListener wraps a bound TCP listener with the readiness snapshot.
// It starts NOT ready: a freshly bound listener refuses until the first healthy
// poll, never proxying into a core nobody has checked yet.
func newReadinessListener(inner net.Listener, logf func(format string, args ...any)) *readinessListener {
	return &readinessListener{inner: inner, logf: logf}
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
		// loopback-only by default (rotate.bind 127.0.0.1) — a wider bind needs
		// allow_non_loopback plus credentials.
		go l.refuse(conn)
	}
}

// refuse answers one not-ready connection and closes it.
func (l *readinessListener) refuse(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	l.refused.Do(func() {
		if l.logf != nil {
			l.logf("rotation: core not ready — answering %s until the health check passes\n",
				http.StatusText(http.StatusServiceUnavailable))
		}
	})
	deadline := time.Now().Add(rotationRefuseDeadline)
	_ = conn.SetWriteDeadline(deadline)
	// Fixed response: no request is parsed (the client may be mid-CONNECT) and
	// the body is empty, so the refusal never waits on the request.
	_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\n"+
		"Retry-After: "+rotationRetryAfter+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	// The response is on the wire; read the pending request back so the close is
	// graceful instead of abortive (readinessDrainBudget).
	drainRefusedConn(conn, deadline)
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
