package cli

// The rotation supervisor (design §12.1, §12.3, §18.5): one owner for the
// engine, the client-facing proxy, the control socket, the optional QUIC
// listener and the pipeline sink. `assay watch` starts it after the core
// manager's bootstrap phase and stops it BEFORE the core:
//
//	start : engine (+secret/state) → triggers → proxy → control socket →
//	        readiness listener → optional QUIC → pipeline sink → live line
//	stop  : root ctx + HTTP listener → control socket → QUIC flows/GOAWAY →
//	        bounded TCP drain → engine ctx (state flush inside Run) → sink
//
// The readiness gate answers 503 + Retry-After until the core reports healthy,
// so a rotation listener never proxies into a dead core (design §12.1 step 2).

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
	// or QUIC flow never blocks the daemon's shutdown indefinitely.
	rotationShutdownGrace = 5 * time.Second
	// rotationRefuseDeadline bounds one 503 write.
	rotationRefuseDeadline = 2 * time.Second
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
	control  *rotate.ControlServer
	listener net.Listener
	flows    rotate.FlowRegistry

	quicServer *quic.Server

	// The two roots are the supervisor's lifetime: the listener, the control
	// surface and the QUIC loop must observe ONE cancel, so they are held for
	// the struct's whole life by design (not request-scoped).
	//
	//nolint:containedctx // the daemon roots ARE the owner's lifetime, not a call scope.
	rootCtx    context.Context
	rootCancel context.CancelFunc
	//nolint:containedctx // the engine root outlives every caller and flushes state on cancel.
	engineCtx  context.Context
	engineStop context.CancelFunc
	// serveDone / engineDone stay nil until their goroutine is launched, so a
	// start failure never makes Stop wait on a channel nobody will close.
	serveDone  chan struct{}
	engineDone chan struct{}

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

// startListener binds the client-facing TCP listener behind the readiness gate.
func (s *rotationSupervisor) startListener(server *rotate.Server) error {
	address := net.JoinHostPort(s.cfg.Rotate.Bind, strconv.Itoa(s.cfg.Rotate.HTTPPort))
	listen := net.ListenConfig{}
	raw, err := listen.Listen(s.rootCtx, "tcp", address)
	if err != nil {
		return fmt.Errorf("rotate: listen on %s: %w", address, err)
	}
	logf := func(format string, args ...any) { outf(s.logWriter(), format, args...) }
	gate := func(ctx context.Context) bool { return s.gate.Healthy(ctx) == nil }
	readiness := newReadinessListener(raw, gate, logf)
	s.listener = readiness
	serveDone := make(chan struct{})
	s.serveDone = serveDone
	go func() {
		defer close(serveDone)
		if serveErr := server.Serve(s.rootCtx, readiness); serveErr != nil && s.rootCtx.Err() == nil {
			outf(s.logWriter(), "rotation: listener serve failed: %v\n", serveErr)
		}
	}()
	return nil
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

// Stop unwinds the supervisor in the design's fixed order and is idempotent.
// It stops the listeners first (no new sessions), then the control socket, then
// the QUIC flows, waits for the TCP drain, and only then ends the engine — which
// flushes return-state.json inside Run. The pipeline sink is removed last, so a
// wave that is still finishing can never write into a stopped engine.
func (s *rotationSupervisor) Stop() {
	s.stopOnce.Do(s.stop)
}

// stop is the once-only body of Stop.
func (s *rotationSupervisor) stop() {
	if s.rootCancel != nil {
		s.rootCancel()
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.control != nil {
		_ = s.control.Close()
	}
	if s.quicServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), rotationShutdownGrace)
		_ = s.quicServer.Shutdown(shutdownCtx)
		cancel()
	}
	if s.serveDone != nil {
		select {
		case <-s.serveDone:
		case <-time.After(rotationShutdownGrace):
			outf(s.logWriter(), "rotation: TCP drain timed out after %s\n", rotationShutdownGrace)
		}
	}
	if s.engineStop != nil {
		s.engineStop()
	}
	if s.engineDone != nil {
		select {
		case <-s.engineDone:
		case <-time.After(rotationShutdownGrace):
			outf(s.logWriter(), "rotation: engine shutdown timed out after %s\n", rotationShutdownGrace)
		}
	}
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

// readinessListener is the client-facing listener's readiness gate: every
// accepted connection re-checks the core health synchronously. A not-ready core
// gets a self-describing 503 and the accept loop continues; a healthy core gets
// the untouched connection (design §12.1 step 2).
type readinessListener struct {
	inner net.Listener
	gate  func(ctx context.Context) bool
	logf  func(format string, args ...any)

	refused sync.Once
}

// newReadinessListener wraps a bound TCP listener with the health gate.
func newReadinessListener(
	inner net.Listener, gate func(ctx context.Context) bool, logf func(format string, args ...any),
) *readinessListener {
	return &readinessListener{inner: inner, gate: gate, logf: logf}
}

// Accept hands healthy connections through and refuses the rest with 503.
func (l *readinessListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		if l.gate == nil || l.gate(context.Background()) {
			return conn, nil
		}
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
	_ = conn.SetWriteDeadline(time.Now().Add(rotationRefuseDeadline))
	// Fixed response: no request is read (the client may be mid-CONNECT) and
	// the body is empty, so the refusal can never block on a slow client.
	_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\n"+
		"Retry-After: "+rotationRetryAfter+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// Close closes the wrapped listener.
func (l *readinessListener) Close() error { return l.inner.Close() }

// Addr reports the wrapped listener's address.
func (l *readinessListener) Addr() net.Addr { return l.inner.Addr() }
