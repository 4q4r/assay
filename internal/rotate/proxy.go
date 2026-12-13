package rotate

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"
)

const (
	proxyReadBuffer        = 16 << 10
	proxyDefaultInternal   = 10812
	proxyMaxInspectBytes   = 1 << 20
	proxyByteCeiling       = 1 << 30
	proxyStartLineHTTP11   = "HTTP/1.1"
	proxyUpgradeRelayGrace = time.Second
)

var (
	errSessionFinished = errors.New("rotate: client session finished")
	errTunnelClosed    = errors.New("rotate: tunnel is closed")
)

// Trigger is one compiled rotation trigger the handler evaluates (§8).
type Trigger struct {
	Name       string
	When       *Expr
	SilentSwap *bool // D9 tri-state override; nil inherits [rotate].silent_swap
}

// ServerOptions are the handler seams: Clock drives replay/session decisions,
// LogOut is the event sink (nil = discard) and Dial opens the upstream tunnel
// (nil = net.Dialer, tests inject net.Pipe fakes). caDir and originRoots are
// test seams for the interception CA and the origin trust anchors.
type ServerOptions struct {
	Clock       Clock
	LogOut      io.Writer
	Dial        func(ctx context.Context, network, address string) (net.Conn, error)
	caDir       string
	originRoots *x509.CertPool
}

// Server is the client-facing rotation proxy (§4.2). One ServeHTTP call is one
// client TCP session; the slot is acquired lazily at the first request head and
// held until the connection closes.
type Server struct {
	engine   *Engine
	cfg      config.RotateConfig
	triggers []Trigger
	// inspectBody records whether any configured trigger tree reads the
	// response body prefix. It is computed once at construction.
	inspectBody bool
	clock       Clock
	logOut      io.Writer
	dial        func(ctx context.Context, network, address string) (net.Conn, error)
	mitm        *interceptor
	mimicry     mimicry.Shim
	sessions    *sessionRegistry
}

// NewServer builds the client-facing rotation proxy from the merged engine, the
// [rotate] block and the compiled triggers. The interception CA is loaded on
// the first start where MITM or the QUIC listener needs it (§10.2).
func NewServer(engine *Engine, cfg config.RotateConfig, triggers []Trigger, opts ServerOptions) *Server {
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{}).DialContext
	}
	server := &Server{
		engine:   engine,
		cfg:      cfg,
		triggers: triggers,
		clock:    opts.Clock,
		logOut:   opts.LogOut,
		dial:     opts.Dial,
		sessions: newSessionRegistry(engine),
	}
	for i := range triggers {
		if triggers[i].When != nil && triggers[i].When.InspectsBody() {
			server.inspectBody = true
			break
		}
	}
	if cfg.Intercept || cfg.QUIC.Enabled {
		caDir := opts.caDir
		if caDir == "" && engine != nil {
			caDir = engine.cfg.StateFileDir
		}
		server.mitm = newInterceptor(cfg, caDir, opts.originRoots)
		if server.mitm.caErr != nil {
			server.logf("event=intercept_ca_failed err=%v\n", server.mitm.caErr)
		}
	}
	if cfg.Mimicry.Enabled {
		// Capture-first replay (§15.5). The shim snapshot is taken here so a
		// config reload replaces the whole server rather than mutating it.
		shimOpts := mimicry.Options{
			Enabled:         true,
			Profile:         cfg.Mimicry.Profile,
			H2:              cfg.Mimicry.H2,
			OnReplayFailure: cfg.Mimicry.OnReplayFailure,
			BluntMimicry:    cfg.Mimicry.BluntMimicry,
			SystemRoots:     opts.originRoots,
			Logf:            server.logf,
		}
		if server.mitm != nil {
			shimOpts.Counters = server.mitm
		}
		server.mimicry = mimicry.NewWithOptions(shimOpts)
		server.logf("event=intercept_enabled path=mimicry h2=%t\n", cfg.Mimicry.H2)
	} else if server.mitm != nil {
		// The Go TLS baseline: byte-faithful inside the tunnel but fingerprint
		// hostile outside it (§10.1).
		server.logf("event=intercept_enabled path=stealth-hostile\n")
	}
	return server
}

func (s *Server) logf(format string, args ...any) {
	if s.logOut == nil {
		return
	}
	_, _ = fmt.Fprintf(s.logOut, format, args...)
}

// Sessions exposes the server-owned session registry to the control surface;
// it is an explicit dependency, never a global.
//
//nolint:revive // the brief pins this accessor name and return; the registry stays package-private.
func (s *Server) Sessions() *sessionRegistry { return s.sessions }

func (s *Server) upstreamAddr() string {
	port := s.cfg.InternalPort
	if port == 0 {
		port = proxyDefaultInternal
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// Serve accepts client connections up to max_conns and hands each to a session
// goroutine. A permit is taken on accept, so the limit is a connection limit,
// not a request limit.
//
// acceptCtx ends the accept loop (the listener is normally closed first);
// sessionCtx is the lifetime every spawned session observes and must stay alive
// until Drain returns — closing the listener never aborts the sessions it
// already accepted (design §12.1 step 3). Each session is registered BEFORE its
// goroutine starts, so a Drain that begins after this loop returns cannot miss
// a just-accepted connection.
func (s *Server) Serve(acceptCtx, sessionCtx context.Context, listener net.Listener) error {
	maxConns := s.cfg.MaxConns
	if maxConns <= 0 {
		maxConns = 256
	}
	permits := make(chan struct{}, maxConns)
	for {
		if acceptCtx.Err() != nil {
			return nil //nolint:nilerr // loop guard: ctx cancellation ends the accept loop.
		}
		conn, err := listener.Accept()
		if err != nil {
			if acceptCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil //nolint:nilerr // listener shutdown is not a failure.
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return err
		}
		select {
		case permits <- struct{}{}:
		case <-acceptCtx.Done():
			_ = conn.Close()
			return nil
		}
		handle := s.sessions.register(conn)
		go func() {
			defer func() { <-permits }()
			defer s.sessions.unregister(handle)
			s.safeServe(func() { s.serveSession(sessionCtx, conn, handle) })
		}()
	}
}

// Drain waits until every session the accept loop registered has finished. The
// caller closes the listener and awaits Serve first, so no new registration can
// race the wait. When ctx expires the connections still registered are closed
// and ctx.Err() is returned (design §12.1 step 3: a wedged session is aborted at
// the stop bound, never waited on forever).
func (s *Server) Drain(ctx context.Context) error { return s.sessions.drain(ctx) }

// safeServe confines a handler panic to its connection: the stack is logged and
// the daemon keeps serving (§12.3). The caller's deferred conn.Close still runs
// during the unwind.
func (s *Server) safeServe(serve func()) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logf("event=rotation_panic panic=%v\n%s\n", recovered, debug.Stack())
		}
	}()
	serve()
}

// ServeHTTP runs one client session on callers that own the connection
// directly (tests, embedding). Serve registers its sessions before spawning and
// calls serveSession itself, so Drain covers every accepted connection; both
// entry points share the same body. Drain's precondition therefore binds this
// entry point too: a caller that registers concurrently must not call Drain.
// Production has no such caller — tests only.
func (s *Server) ServeHTTP(ctx context.Context, conn net.Conn) {
	handle := s.sessions.register(conn)
	defer s.sessions.unregister(handle)
	s.serveSession(ctx, conn, handle)
}

// serveSession runs one client session: keep-alive head loop, lazy slot
// acquisition, CONNECT tunnels and the plain replay pipeline. The caller owns
// registration and the connection close.
func (s *Server) serveSession(ctx context.Context, conn net.Conn, handle *sessionHandle) {
	defer func() { _ = conn.Close() }()
	conn = newDeadlineConn(conn, newIdleMeter(s.cfg.IdleTimeout.Duration))
	clientBR := bufio.NewReaderSize(conn, proxyReadBuffer)
	sessionStart := s.clock.Now()
	requests := 0
	var slot *Slot
	defer func() {
		if slot != nil {
			s.engine.Release(slot)
		}
	}()

	first := true
	for {
		if s.sessionExpired(sessionStart) {
			return
		}
		head, ok := s.acceptHead(conn, clientBR, first)
		if !ok {
			return
		}
		first = false
		method, target, version, ok := s.readRequestLine(conn, head)
		if !ok {
			return
		}
		s.engine.counters.Requests.Add(1)
		if !s.authorize(conn, head) {
			return
		}
		// Control-plane rotation boundary (§12.2): the epoch is applied once
		// per bump, before any slot use or origin dial. An in-flight response
		// was already delivered; the next request opens under the new exit. A
		// session with no slot only records the bump — its lazy acquire
		// already selects from the current pool.
		if s.engine != nil && handle.epochStale() {
			if slot != nil {
				slot = s.rotateForNextRequest(ctx, slot)
			}
		}
		if strings.EqualFold(method, "CONNECT") {
			s.handleConnect(ctx, conn, clientBR, head, method, target, &slot, handle)
			return
		}
		if !s.prepareSlot(ctx, conn, &slot, &requests) {
			return
		}
		keepAlive, err := s.handleRequest(ctx, conn, clientBR, head, method, target, version,
			&slot, sessionStart, requests+1, handle)
		if err != nil {
			return
		}
		requests++
		if !keepAlive {
			return
		}
	}
}

func (s *Server) sessionExpired(sessionStart time.Time) bool {
	maxAge := s.cfg.MaxSessionAge.Duration
	return maxAge > 0 && s.clock.Now().Sub(sessionStart) >= maxAge
}

// acceptHead reads one head within the session deadline regime: handshake_timeout
// covers the first client head only, idle_timeout covers every later read. The
// idle meter re-arms after a successful head so handshake never leaks into a
// body.
func (s *Server) acceptHead(conn net.Conn, clientBR *bufio.Reader, first bool) (*Head, bool) {
	if first {
		armHeadRead(conn, s.cfg.HandshakeTimeout.Duration)
	}
	head, err := readHead(clientBR)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isTimeoutError(err) {
			return nil, false
		}
		s.writeStatus(conn, http.StatusBadRequest, "Bad Request", nil, "malformed HTTP head\n")
		return nil, false
	}
	if first {
		rearmIdle(conn)
	}
	if head.Line == "PRI * HTTP/2.0" {
		s.writeStatus(conn, http.StatusHTTPVersionNotSupported, "HTTP Version Not Supported",
			nil, "HTTP/2 prior knowledge is not supported\n")
		return nil, false
	}
	return head, true
}

func (s *Server) readRequestLine(conn net.Conn, head *Head) (string, string, string, bool) {
	method, target, version, err := parseRequestLine(head.Line)
	if err != nil {
		s.writeStatus(conn, http.StatusBadRequest, "Bad Request", nil, "malformed request line\n")
		return "", "", "", false
	}
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		s.writeStatus(conn, http.StatusHTTPVersionNotSupported, "HTTP Version Not Supported",
			nil, "unsupported HTTP version\n")
		return "", "", "", false
	}
	return method, target, version, true
}

func (s *Server) authorize(conn net.Conn, head *Head) bool {
	if !s.authRequired() || s.authorized(head.Fields) {
		return true
	}
	s.writeStatus(conn, http.StatusProxyAuthRequired, "Proxy Authentication Required",
		[]HeaderField{{Name: "Proxy-Authenticate", Value: `Basic realm="assay"`}},
		"proxy authentication required\n")
	return false
}

func (s *Server) prepareSlot(ctx context.Context, conn net.Conn, slotPtr **Slot, requests *int) bool {
	if s.cfg.MaxSessionRequests > 0 && *requests >= s.cfg.MaxSessionRequests {
		*slotPtr = s.rotateForNextRequest(ctx, *slotPtr)
		*requests = 0
	}
	return s.ensureSlot(ctx, conn, slotPtr)
}

func (s *Server) ensureSlot(ctx context.Context, conn net.Conn, slotPtr **Slot) bool {
	if *slotPtr != nil {
		return true
	}
	acquired, err := s.acquire(ctx)
	if err != nil {
		s.writeAcquireFailure(conn, err)
		return false
	}
	*slotPtr = acquired
	return true
}

func (s *Server) acquire(ctx context.Context) (*Slot, error) {
	if s.cfg.AcquireTimeout.Duration > 0 {
		acquireCtx, cancel := context.WithTimeout(ctx, s.cfg.AcquireTimeout.Duration)
		defer cancel()
		return s.engine.Acquire(acquireCtx, "")
	}
	return s.engine.Acquire(ctx, "")
}

func (s *Server) rotateForNextRequest(ctx context.Context, slot *Slot) *Slot {
	rotated, err := s.engine.Rotate(ctx, slot, "")
	if err != nil {
		s.logf("event=rotation_failed reason=rotate\n")
		return nil
	}
	return rotated
}

// errEstablishTunnel marks a failed replacement-tunnel handshake inside
// RotateEstablished's open callback, so a replay call site answers it as a
// transport failure of the attempt rather than as a rotation of the slot.
var errEstablishTunnel = errors.New("replacement tunnel failed")

// rotateSlot rotates the live slot and opens the replacement upstream tunnel
// as one critical section (§9.7): the engine keeps the slot's establishment
// lock across the override and the CONNECT handshake, so a concurrent rotation
// cannot move the balancer between them. The opened tunnel is returned for the
// retry attempt. When the rotation itself fails, the R33 contract has already
// freed the index, so the caller falls back to a fresh acquisition and the
// returned tunnel is nil. A tunnel-open failure is returned as err so each
// caller reports it the way its own path reports transport failures.
func (s *Server) rotateSlot(
	ctx context.Context, conn net.Conn, slotPtr **Slot, trigger, hostport string,
) (*establishedTunnel, bool, error) {
	var tunnel *establishedTunnel
	rotated, err := s.engine.RotateEstablished(ctx, *slotPtr, trigger, nil, func(slot *Slot) error {
		opened, openedBR, openErr := s.openTunnel(ctx, slot, hostport)
		if openErr != nil {
			return fmt.Errorf("%w: %w", errEstablishTunnel, openErr)
		}
		tunnel = &establishedTunnel{conn: opened, br: openedBR}
		return nil
	})
	if err == nil {
		*slotPtr = rotated
		return tunnel, true, nil
	}
	*slotPtr = nil
	if errors.Is(err, errEstablishTunnel) {
		// The engine already freed the slot and cooled the new node; the
		// attempt then fails exactly like any other transport failure.
		return nil, true, err
	}
	s.logf("event=rotation_failed reason=rotate host=%s\n", logHost(hostport))
	if !s.ensureSlot(ctx, conn, slotPtr) {
		return nil, false, nil
	}
	return nil, true, nil
}

func (s *Server) writeAcquireFailure(w io.Writer, err error) {
	s.logf("event=rotation_acquire_failed\n")
	if errors.Is(err, ErrExhausted) || errors.Is(err, ErrPoolEmpty) {
		s.writeStatus(w, http.StatusServiceUnavailable, "Service Unavailable",
			[]HeaderField{{Name: "Retry-After", Value: "1"}}, "rotation pool exhausted\n")
		return
	}
	s.writeStatus(w, http.StatusBadGateway, "Bad Gateway", nil, "rotation acquire failed\n")
}

func (s *Server) writeStatus(w io.Writer, status int, reason string, extra []HeaderField, body string) {
	if conn, ok := w.(*deadlineConn); ok {
		// An idle read timeout leaves the shared deadline in the past. The
		// final error response still deserves a fresh budget before the close.
		conn.freshWriteDeadline(s.cfg.IdleTimeout.Duration)
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "%s %d %s\r\n", proxyStartLineHTTP11, status, reason)
	fmt.Fprintf(&builder, "Content-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n", len(body))
	for _, field := range extra {
		fmt.Fprintf(&builder, "%s: %s\r\n", field.Name, field.Value)
	}
	builder.WriteString("\r\n")
	builder.WriteString(body)
	_, _ = io.WriteString(w, builder.String())
}

func (s *Server) authRequired() bool {
	return s.cfg.Username != "" || s.cfg.Password != ""
}

func (s *Server) authorized(fields []HeaderField) bool {
	expected := []byte(s.cfg.Username + ":" + s.cfg.Password)
	for _, field := range fields {
		if !strings.EqualFold(field.Name, "Proxy-Authorization") {
			continue
		}
		scheme, encoded, ok := strings.Cut(field.Value, " ")
		if !ok || !strings.EqualFold(scheme, "Basic") {
			continue
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare(decoded, expected) == 1 {
			return true
		}
	}
	return false
}

// handleRequest routes one validated plain-HTTP request.
func (s *Server) handleRequest(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	head *Head,
	method, target, version string,
	slotPtr **Slot,
	sessionStart time.Time,
	requestNumber int,
	handle *sessionHandle,
) (bool, error) {
	originTarget, hostport, err := requestDestination(head, method, target)
	if err != nil {
		s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "invalid request target\n")
		return false, err
	}
	return s.forwardPlain(ctx, client, clientBR, head, method, originTarget, version, hostport,
		slotPtr, sessionStart, requestNumber, handle)
}

// forwardedFields strips hop-by-hop fields and, only when the client asked for
// an upgrade with the Connection: upgrade token (RFC 9110 §7.8), restores
// exactly one Upgrade field plus a synthesized Connection: Upgrade (§7.1, R41).
// A bare Upgrade field without the token stays stripped entirely.
func forwardedFields(fields []HeaderField) []HeaderField {
	forwarded := stripHopByHop(fields)
	upgrade, hasUpgrade := firstFieldValue(fields, "Upgrade")
	if hasUpgrade && upgrade != "" && headHasToken(fields, "Connection", "upgrade") {
		forwarded = append(forwarded,
			HeaderField{Name: "Upgrade", Value: upgrade},
			HeaderField{Name: "Connection", Value: "Upgrade"},
		)
	}
	return forwarded
}

// buildForwardedHead keeps the Head-shaped view the MITM path consumes; the
// plain path calls forwardedFields and writeForwardedHead directly, so a plain
// request allocates no Head and no start-line string.
func buildForwardedHead(method, target, version string, fields []HeaderField) *Head {
	return &Head{Line: method + " " + target + " " + version, Fields: forwardedFields(fields)}
}

// attemptOutcome is one received final response and the tunnel it arrived on.
type attemptOutcome struct {
	attempt    *plainAttempt
	prefix     bodyPrefix
	upstream   net.Conn
	upstreamBR *bufio.Reader
	start      time.Time
}

// forwardPlain runs the bounded replay pipeline for one plain HTTP request
// (§7.3, §9): one fresh upstream CONNECT per attempt, the ordered head, the
// buffered body and a pre-commit replay decision.
func (s *Server) forwardPlain(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	head *Head,
	method, originTarget, version, hostport string,
	slotPtr **Slot,
	sessionStart time.Time,
	requestNumber int,
	handle *sessionHandle,
) (bool, error) {
	retryDeadline := s.clock.Now().Add(s.cfg.RetryDeadline.Duration)
	retries := 0

	framing, err := requestFraming(head)
	if err != nil {
		s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "invalid request framing\n")
		return false, err
	}
	bodyless := framing.mode == framingNone
	bodyBuffer := newReplayBuffer(clampBytes(s.cfg.MaxReplayBody.Bytes))
	bodySent := false
	expectContinue := !bodyless && headHasToken(head.Fields, "Expect", "100-continue")
	forwarded := forwardedFields(head.Fields)

	var pending *establishedTunnel
	for {
		if !s.ensureSlot(ctx, client, slotPtr) {
			return false, nil
		}
		outcome, attemptErr := s.runAttempt(ctx, client, clientBR, forwarded, method, originTarget, version, hostport,
			*slotPtr, framing, expectContinue, &bodySent, bodyBuffer, pending, handle)
		if attemptErr != nil {
			return false, attemptErr
		}
		if outcome.attempt.status == http.StatusSwitchingProtocols {
			s.relayPlainUpgrade(client, clientBR, outcome.upstream, outcome.upstreamBR, outcome.attempt, handle)
			return false, nil
		}

		var trigger *Trigger
		if len(s.triggers) > 0 {
			// Facts exist only to feed trigger evaluation. With no compiled
			// triggers nothing can consume them, and building them costs a
			// header map plus a cookie parse per response.
			trigger = s.firstTrigger(s.responseFacts(outcome, sessionStart, requestNumber))
		}
		if trigger != nil && s.silentSwapEffective(trigger) &&
			canReplay(replayDecision{
				SilentSwap:   true,
				BodyBuffered: !bodyBuffer.Overflowed(),
				BytesWritten: 0,
				Retries:      retries,
				MaxRetries:   s.cfg.MaxRetries,
				Now:          s.clock.Now(),
				Deadline:     retryDeadline,
			}) {
			s.logf("event=rotation_replay transport=h1.1 method=%s host=%s attempt=%d\n",
				method, logHost(hostport), retries+2)
			s.engine.counters.Retries.Add(1)
			_ = outcome.upstream.Close()
			releaseUpstreamReader(outcome.upstreamBR)
			retries++
			opened, ok, openErr := s.rotateSlot(ctx, client, slotPtr, trigger.Name, hostport)
			if !ok {
				return false, nil
			}
			if openErr != nil {
				s.logTransportError(hostport)
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
				return false, openErr
			}
			pending = opened
			continue
		}

		return s.finishPlain(ctx, client, head, version, outcome, sessionStart, requestNumber, trigger, slotPtr)
	}
}

// finishPlain delivers the final response, records a trigger that only fired
// after the response was committed, and rotates the slot for the next request.
// It is the sole tail of forwardPlain so the replay loop stays readable.
func (s *Server) finishPlain(
	ctx context.Context,
	client net.Conn,
	head *Head,
	version string,
	outcome *attemptOutcome,
	sessionStart time.Time,
	requestNumber int,
	trigger *Trigger,
	slotPtr **Slot,
) (bool, error) {
	if deliverErr := s.deliverResponse(client, outcome.upstreamBR, outcome.attempt, outcome.prefix); deliverErr != nil {
		_ = outcome.upstream.Close()
		releaseUpstreamReader(outcome.upstreamBR)
		return false, deliverErr
	}
	if trigger == nil && len(s.triggers) > 0 {
		completion := s.responseFacts(outcome, sessionStart, requestNumber)
		completion.Total = s.clock.Now().Sub(outcome.start)
		if fired := s.firstTrigger(completion); fired != nil {
			trigger = fired
			s.engine.counters.ReplaySkipped.Add(1)
			s.engine.counters.SkipByReason.Add("committed")
			s.logf("event=rotation_replay_skipped reason=committed\n")
		}
	}
	keepAlive := s.clientKeepAlive(head, outcome.attempt.head, version)
	_ = outcome.upstream.Close()
	releaseUpstreamReader(outcome.upstreamBR)
	if trigger != nil {
		*slotPtr = s.rotateForNextRequest(ctx, *slotPtr)
	}
	return keepAlive, nil
}

// establishedTunnel is one upstream CONNECT whose 200 handshake is already
// complete: the exit is pinned and the balancer override cannot move it (§9.7).
type establishedTunnel struct {
	conn net.Conn
	br   *bufio.Reader
}

// attemptTunnel returns the upstream tunnel for one attempt: the one a
// rotation opened inside the establishment lock (§9.7), or a freshly opened
// one. A failed open is answered with the same 502 on both paths.
func (s *Server) attemptTunnel(
	ctx context.Context, client net.Conn, slot *Slot, hostport string, pending *establishedTunnel,
) (net.Conn, *bufio.Reader, error) {
	if pending != nil {
		return pending.conn, pending.br, nil
	}
	upstream, upstreamBR, err := s.openTunnel(ctx, slot, hostport)
	if err != nil {
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
		return nil, nil, err
	}
	return upstream, upstreamBR, nil
}

// runAttempt performs one upstream attempt: tunnel, head, body, final response
// and the bounded body inspection. Every failure is answered to the client and
// returned so the session ends.
func (s *Server) runAttempt(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	forwarded []HeaderField,
	method, target, version, hostport string,
	slot *Slot,
	framing bodyFraming,
	expectContinue bool,
	bodySent *bool,
	bodyBuffer *replayBuffer,
	pending *establishedTunnel,
	handle *sessionHandle,
) (*attemptOutcome, error) {
	upstream, upstreamBR, err := s.attemptTunnel(ctx, client, slot, hostport, pending)
	if err != nil {
		return nil, err
	}
	attemptStart := s.clock.Now()
	if writeErr := writeForwardedHead(upstream, method, target, version, forwarded); writeErr != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream write failed\n")
		return nil, writeErr
	}
	if expectContinue && !*bodySent {
		upgrade, finished := s.relayEarlyResponse(client, upstreamBR, method)
		if upgrade != nil {
			// §7.1/R42: after a 101 the connection is an opaque tunnel. It uses
			// the same relay and R35 deadlines as the post-body 101 path, and no
			// path may close the upstream instead.
			s.relayPlainUpgrade(client, clientBR, upstream, upstreamBR, upgrade, handle)
			return nil, errSessionFinished
		}
		if finished {
			_ = upstream.Close()
			releaseUpstreamReader(upstreamBR)
			return nil, errSessionFinished
		}
	}
	if bodyErr := s.sendBody(upstream, clientBR, framing, bodySent, bodyBuffer); bodyErr != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		if isFramingProtocolError(bodyErr) {
			// The same framing sentinels identify a malformed client body: on
			// the request leg that is a 400, not an origin failure (R40).
			s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "malformed request body framing\n")
			return nil, bodyErr
		}
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "request body relay failed\n")
		return nil, bodyErr
	}
	attempt, readErr := s.readFinalResponse(client, upstreamBR, method)
	if readErr != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		if errors.Is(readErr, errHeadTooLarge) {
			s.logf("event=rotation_head_overflow\n")
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream head too large\n")
			return nil, readErr
		}
		if isFramingProtocolError(readErr) {
			s.logUpstreamProtocol(hostport)
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream protocol error\n")
			return nil, readErr
		}
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream response failed\n")
		return nil, readErr
	}
	if attempt.status == http.StatusSwitchingProtocols {
		return &attemptOutcome{
			attempt: attempt, upstream: upstream, upstreamBR: upstreamBR, start: attemptStart,
		}, nil
	}
	prefix, prefixErr := readResponsePrefix(upstreamBR, attempt.framing, s.inspectLimit(attempt.framing))
	if prefixErr != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		if isFramingProtocolError(prefixErr) {
			s.logUpstreamProtocol(hostport)
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream protocol error\n")
			return nil, prefixErr
		}
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream body failed\n")
		return nil, prefixErr
	}
	return &attemptOutcome{
		attempt: attempt, prefix: prefix, upstream: upstream, upstreamBR: upstreamBR, start: attemptStart,
	}, nil
}

// sendBody relays the request body once, then replays the buffered copy on
// subsequent attempts.
func (s *Server) sendBody(
	upstream net.Conn,
	clientBR *bufio.Reader,
	framing bodyFraming,
	bodySent *bool,
	bodyBuffer *replayBuffer,
) error {
	if framing.mode == framingNone {
		*bodySent = true
		return nil
	}
	if *bodySent {
		_, err := upstream.Write(bodyBuffer.Body())
		return err
	}
	if err := s.sendRequestBody(upstream, clientBR, framing, bodyBuffer); err != nil {
		return err
	}
	*bodySent = true
	return nil
}

// responseFacts builds the immutable trigger input for one attempt (§8.1).
func (s *Server) responseFacts(
	outcome *attemptOutcome,
	sessionStart time.Time,
	requestNumber int,
) Facts {
	attempt := outcome.attempt
	headers := make(http.Header, len(attempt.head.Fields))
	for _, field := range attempt.head.Fields {
		headers.Add(field.Name, field.Value)
	}
	response := http.Response{Header: headers} //nolint:exhaustruct // only Header feeds Cookies().
	return Facts{
		Status:     attempt.status,
		Headers:    headers,
		Cookies:    response.Cookies(),
		BodyPrefix: outcome.prefix.facts,
		TTFB:       s.clock.Now().Sub(outcome.start),
		SessionAge: s.clock.Now().Sub(sessionStart),
		Requests:   requestNumber,
	}
}

func (s *Server) firstTrigger(facts Facts) *Trigger {
	for i := range s.triggers {
		trigger := &s.triggers[i]
		if trigger.When != nil && trigger.When.Eval(facts) {
			s.engine.counters.Triggers.Add(1)
			s.engine.counters.TriggerByName.Add(trigger.Name)
			return trigger
		}
	}
	return nil
}

func (s *Server) silentSwapEffective(trigger *Trigger) bool {
	if trigger != nil && trigger.SilentSwap != nil {
		return *trigger.SilentSwap
	}
	return s.cfg.SilentSwap
}

// inspectLimit is the response-body inspection budget for one origin framing.
// A configuration whose trigger trees never read the body prefix does not
// materialize the window: content-length and close bodies stream straight to
// the client. Chunked keeps the configured budget because its bounded walk is
// also the pre-commit framing validation (R40), and h2 passes bodyFraming{}
// because it carries no chunk framing.
//
// A zero budget also moves where an under-delivered Content-Length is noticed:
// the head is committed before the body is read, so a body shorter than its
// declared length surfaces as a short body followed by a connection close
// rather than as a pre-commit 502. That is the intended consequence of the
// commit-before-body ordering — bytes already on the wire are never retracted
// by injecting an error into a valid response — and the old 502 was a buffering
// artifact of the window, which only ever covered bodies below its limit.
func (s *Server) inspectLimit(framing bodyFraming) int {
	if !s.inspectBody && framing.mode != framingChunked {
		return 0
	}
	return int(min(s.cfg.InspectBody.Bytes, proxyMaxInspectBytes))
}

// clampBytes converts a configuration byte size to an int with a hard ceiling,
// so an absurd value can never wrap into a negative buffer size.
func clampBytes(value uint64) int {
	bounded := min(value, proxyByteCeiling)
	return int(bounded)
}

// proxyUpstreamReaderCapacity bounds the free list of upstream CONNECT readers.
// The readers stay reachable, so unlike sync.Pool they are not cleared by the
// garbage collector and the 16 KiB buffer stays deterministic.
const proxyUpstreamReaderCapacity = 64

// proxyUpstreamReaders is the free list of upstream CONNECT readers. Every
// forwarded request opens a fresh tunnel and reads its CONNECT answer through a
// reader that then carries the whole response, so the 16 KiB buffer is per
// request, not per session. Borrowing keeps it off the per-request allocation
// path. The tunnel that owns a borrow releases it only at a point where no
// goroutine can read it again: synchronously wherever the CONNECT handshake was
// the last read; in the opaque tunnel once the reader's upstream pump has
// returned (the pump's own result is what the relay receives); and, for a retry
// tunnel that fails before any pump is started on it, after that tunnel is
// closed. A relay whose pump may still be reading (the 101 upgrade, the client
// arm of the opaque relay) never releases it.
var proxyUpstreamReaders = make(chan *bufio.Reader, proxyUpstreamReaderCapacity)

// upstreamReader borrows the buffered reader for one upstream tunnel and points
// it at conn. Being reused, it starts with an empty buffer: bytes buffered for
// a tunnel that already ended are discarded exactly as they were when the
// reader itself was dropped.
func upstreamReader(conn net.Conn) *bufio.Reader {
	select {
	case reader := <-proxyUpstreamReaders:
		reader.Reset(conn)
		return reader
	default:
		return bufio.NewReaderSize(conn, proxyReadBuffer)
	}
}

// parkedReader is the source a released reader is reset onto: a read at the
// parked state returns io.EOF, so a stale pointer can never block on a closed
// connection. io.Discard is a writer, so the reader needs this one method.
type parkedReader struct{}

func (parkedReader) Read([]byte) (int, error) { return 0, io.EOF }

// releaseUpstreamReader returns a reader whose tunnel is finished to the free
// list, dropping it when the list is full. The reader is reset onto a parked
// source so it never keeps a closed connection reachable.
func releaseUpstreamReader(reader *bufio.Reader) {
	reader.Reset(parkedReader{})
	select {
	case proxyUpstreamReaders <- reader:
	default:
	}
}

// openTunnel dials the internal listener and completes the upstream CONNECT
// with the slot credentials (§7.3). Every call is one fresh tunnel.
func (s *Server) openTunnel(ctx context.Context, slot *Slot, hostport string) (net.Conn, *bufio.Reader, error) {
	if slot == nil {
		return nil, nil, errors.New("rotate: no slot for the upstream tunnel")
	}
	dialCtx := ctx
	if s.cfg.DialTimeout.Duration > 0 {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(ctx, s.cfg.DialTimeout.Duration)
		defer cancel()
	}
	conn, err := s.dial(dialCtx, "tcp", s.upstreamAddr())
	if err != nil {
		return nil, nil, err
	}
	tunneled := newDeadlineConn(conn, newIdleMeter(s.cfg.IdleTimeout.Duration))
	if _, err = tunneled.Write(slot.connectHead(hostport)); err != nil {
		_ = tunneled.Close()
		return nil, nil, err
	}
	tunneled.armHead(s.cfg.HandshakeTimeout.Duration)
	upstreamBR := upstreamReader(tunneled)
	// The CONNECT answer is only inspected, never re-emitted, so the raw copy
	// readRawHead would return is discarded. readHead runs the same scan with
	// wantRaw=false: same bytes consumed, same head and error.
	responseHead, err := readHead(upstreamBR)
	if err != nil {
		releaseUpstreamReader(upstreamBR)
		_ = tunneled.Close()
		return nil, nil, err
	}
	status, err := headStatus(responseHead.Line)
	if err != nil {
		releaseUpstreamReader(upstreamBR)
		_ = tunneled.Close()
		return nil, nil, err
	}
	if status != http.StatusOK {
		releaseUpstreamReader(upstreamBR)
		_ = tunneled.Close()
		return nil, nil, fmt.Errorf("rotate: upstream CONNECT answered %d", status)
	}
	tunneled.disarmHead()
	return tunneled, upstreamBR, nil
}

// sendRequestBody relays the client body once, teeing it into the replay
// buffer. Chunk framing is copied verbatim.
func (s *Server) sendRequestBody(
	upstream io.Writer,
	clientBR *bufio.Reader,
	framing bodyFraming,
	buffer *replayBuffer,
) error {
	capture := io.MultiWriter(upstream, buffer)
	switch framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		_, err := io.CopyN(capture, clientBR, framing.length)
		return err
	case framingChunked:
		return copyChunked(capture, clientBR)
	case framingClose:
		_, err := io.Copy(capture, clientBR)
		return err
	}
	return fmt.Errorf("rotate: unsupported request framing %d", framing.mode)
}

// plainAttempt is one received final response: its exact head bytes plus the
// parsed facts and body framing.
type plainAttempt struct {
	rawHead []byte
	head    *Head
	status  int
	framing bodyFraming
}

// readFinalResponse reads and relays interim 1xx answers until the final one
// (§15.4). Interim answers are not a commit point.
func (s *Server) readFinalResponse(
	client net.Conn,
	upstreamBR *bufio.Reader,
	requestMethod string,
) (*plainAttempt, error) {
	for {
		raw, head, err := readRawHead(upstreamBR)
		if err != nil {
			return nil, err
		}
		status, err := headStatus(head.Line)
		if err != nil {
			return nil, err
		}
		if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
			if _, writeErr := client.Write(raw); writeErr != nil {
				return nil, writeErr
			}
			continue
		}
		framing, err := responseFraming(head, status, requestMethod)
		if err != nil {
			return nil, err
		}
		return &plainAttempt{rawHead: raw, head: head, status: status, framing: framing}, nil
	}
}

// relayEarlyResponse handles an Expect: 100-continue request: the interim 100
// is relayed before the body is sent. A final response that arrives first is
// delivered immediately and reported as finished; the caller then ends the
// session. A 101 is returned to the caller so it can become an opaque tunnel
// (§7.1, R42) instead of being mistaken for a final response.
func (s *Server) relayEarlyResponse(
	client net.Conn,
	upstreamBR *bufio.Reader,
	method string,
) (*plainAttempt, bool) {
	for {
		raw, responseHead, err := readRawHead(upstreamBR)
		if err != nil {
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream read failed\n")
			return nil, true
		}
		status, err := headStatus(responseHead.Line)
		if err != nil {
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream read failed\n")
			return nil, true
		}
		if status == http.StatusContinue {
			if _, writeErr := client.Write(raw); writeErr != nil {
				return nil, true
			}
			return nil, false
		}
		if status == http.StatusSwitchingProtocols {
			framing, framingErr := responseFraming(responseHead, status, method)
			if framingErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream response failed\n")
				return nil, true
			}
			return &plainAttempt{rawHead: raw, head: responseHead, status: status, framing: framing}, true
		}
		if status >= 200 {
			framing, framingErr := responseFraming(responseHead, status, method)
			if framingErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream response failed\n")
				return nil, true
			}
			attempt := &plainAttempt{rawHead: raw, head: responseHead, status: status, framing: framing}
			prefix, prefixErr := readResponsePrefix(upstreamBR, framing, s.inspectLimit(framing))
			if prefixErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream body failed\n")
				return nil, true
			}
			_ = s.deliverResponse(client, upstreamBR, attempt, prefix)
			return nil, true
		}
		if _, writeErr := client.Write(raw); writeErr != nil {
			return nil, true
		}
	}
}

// bodyPrefix is the bounded body inspection window (§9.2): raw bytes still to
// be forwarded, the payload bytes facts see, whether the body ended there, and
// for a chunk larger than the inspection budget the number of raw bytes (data
// remainder plus the trailing CRLF) that must be relayed verbatim before the
// chunked walk resumes.
type bodyPrefix struct {
	raw      []byte
	facts    []byte
	complete bool
	pending  int64
}

// readResponsePrefix reads up to limit body bytes (or exactly the whole body
// when it is shorter) without writing anything to the client.
func readResponsePrefix(br *bufio.Reader, framing bodyFraming, limit int) (bodyPrefix, error) {
	if framing.mode == framingNone {
		return bodyPrefix{complete: true}, nil
	}
	if limit <= 0 {
		return bodyPrefix{}, nil
	}
	switch framing.mode {
	case framingContentLength:
		want := int(min(framing.length, int64(limit)))
		raw := make([]byte, want)
		if _, err := io.ReadFull(br, raw); err != nil {
			return bodyPrefix{}, err
		}
		return bodyPrefix{raw: raw, facts: raw, complete: int64(want) == framing.length}, nil
	case framingChunked:
		return readChunkedPrefix(br, limit)
	case framingClose:
		raw := make([]byte, limit)
		n, err := br.Read(raw)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return bodyPrefix{}, err
		}
		return bodyPrefix{raw: raw[:n], facts: raw[:n], complete: errors.Is(err, io.EOF)}, nil
	case framingNone:
		return bodyPrefix{complete: true}, nil
	}
	return bodyPrefix{}, nil
}

// readChunkedPrefix reads chunk framing up to the payload inspection limit. A
// chunk larger than the remaining budget is read only up to the budget: the
// rest is streamed verbatim by deliverResponse, never allocated. Framing lines
// are bounded by the 16 KiB head line cap.
func readChunkedPrefix(br *bufio.Reader, limit int) (bodyPrefix, error) {
	var raw, facts []byte
	for len(facts) < limit {
		line, err := readChunkLine(br)
		if err != nil {
			return bodyPrefix{}, err
		}
		raw = append(raw, line+"\r\n"...)
		size, err := parseChunkSize(line)
		if err != nil {
			return bodyPrefix{}, err
		}
		if size == 0 {
			raw, err = readChunkedTrailers(raw, br)
			if err != nil {
				return bodyPrefix{}, err
			}
			return bodyPrefix{raw: raw, facts: facts, complete: true}, nil
		}
		remaining := int64(limit - len(facts))
		if size > remaining {
			data := make([]byte, remaining)
			if _, err = io.ReadFull(br, data); err != nil {
				return bodyPrefix{}, err
			}
			raw = append(raw, data...)
			facts = append(facts, data...)
			return bodyPrefix{raw: raw, facts: facts, pending: size - remaining + 2}, nil
		}
		data := make([]byte, size)
		if _, err = io.ReadFull(br, data); err != nil {
			return bodyPrefix{}, err
		}
		raw = append(raw, data...)
		facts = append(facts, data...)
		if err = requireChunkCRLF(br); err != nil {
			return bodyPrefix{}, err
		}
		raw = append(raw, '\r', '\n')
	}
	return bodyPrefix{raw: raw, facts: facts}, nil
}

func readChunkedTrailers(raw []byte, br *bufio.Reader) ([]byte, error) {
	for {
		trailer, err := readChunkLine(br)
		if err != nil {
			return raw, err
		}
		raw = append(raw, trailer+"\r\n"...)
		if trailer == "" {
			return raw, nil
		}
	}
}

// proxyRelayBufferCapacity bounds the free list that keeps the remaining-body
// relay allocation-free. The buffers stay reachable, so unlike sync.Pool they
// are not cleared by the garbage collector and the per-response allocation is
// deterministic.
const proxyRelayBufferCapacity = 64

// proxyRelayBuffers is the streaming buffer free list for a content-length body
// that was not inspected. The relay needs a buffer because the client is a
// deadlineConn over a bufio.Reader, so io.CopyN can never splice and would
// allocate a limit reader plus a 32 KiB copy buffer for every response.
var proxyRelayBuffers = make(chan []byte, proxyRelayBufferCapacity)

// relayBuffer borrows a relay buffer, allocating only when the free list is
// empty, which caps the retained memory at proxyRelayBufferCapacity buffers.
func relayBuffer() []byte {
	select {
	case buffer := <-proxyRelayBuffers:
		return buffer
	default:
		return make([]byte, 32<<10)
	}
}

// releaseRelayBuffer returns a buffer to the free list, dropping it when the
// list is full.
func releaseRelayBuffer(buffer []byte) {
	select {
	case proxyRelayBuffers <- buffer:
	default:
	}
}

// relayContentLength forwards exactly remaining body bytes, mirroring
// io.CopyN's contract (io.EOF when the source ends early) without allocating.
func relayContentLength(dst io.Writer, src io.Reader, remaining int64) error {
	buffer := relayBuffer()
	defer releaseRelayBuffer(buffer)
	for remaining > 0 {
		chunk := buffer
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		read, err := src.Read(chunk)
		if read > 0 {
			written, writeErr := dst.Write(chunk[:read])
			if writeErr != nil {
				return writeErr
			}
			if written != read {
				return io.ErrShortWrite
			}
			remaining -= int64(read)
		}
		if err != nil {
			if remaining == 0 {
				return nil
			}
			return err
		}
	}
	return nil
}

// deliverResponse writes the origin head byte-identically, then the inspected
// prefix and the remaining body (no re-framing, no decompression).
func (s *Server) deliverResponse(
	client net.Conn,
	upstreamBR *bufio.Reader,
	attempt *plainAttempt,
	prefix bodyPrefix,
) error {
	if _, err := client.Write(attempt.rawHead); err != nil {
		return err
	}
	if len(prefix.raw) > 0 {
		if _, err := client.Write(prefix.raw); err != nil {
			return err
		}
	}
	if prefix.pending > 0 {
		if err := relayPendingChunk(client, upstreamBR, prefix.pending); err != nil {
			return err
		}
	}
	if prefix.complete {
		return nil
	}
	switch attempt.framing.mode {
	case framingContentLength:
		rest := attempt.framing.length - int64(len(prefix.raw))
		if rest > 0 {
			if err := relayContentLength(client, upstreamBR, rest); err != nil {
				return err
			}
		}
	case framingChunked:
		if err := copyChunked(client, upstreamBR); err != nil {
			return err
		}
	case framingClose:
		if _, err := io.Copy(client, upstreamBR); err != nil {
			return err
		}
	case framingNone:
	}
	return nil
}

// relayPendingChunk streams the unread remainder of an oversized chunk and
// still validates its terminator: chunk data must end in CRLF (§15.5). The
// data itself is never buffered or inspected.
func relayPendingChunk(dst io.Writer, src *bufio.Reader, pending int64) error {
	if pending > 2 {
		if _, err := io.CopyN(dst, src, pending-2); err != nil {
			return err
		}
	}
	return requireChunkCRLFTo(dst, src)
}

// requireChunkCRLFTo reads a chunk terminator, validates it, then forwards it.
func requireChunkCRLFTo(dst io.Writer, src *bufio.Reader) error {
	var terminator [2]byte
	if _, err := io.ReadFull(src, terminator[:]); err != nil {
		return err
	}
	if terminator != [2]byte{'\r', '\n'} {
		return errChunkTerminator
	}
	_, err := dst.Write(terminator[:])
	return err
}

// relayUpgrade forwards a 101 response and then relays both directions raw.
// The upgraded connection is an opaque tunnel under the same idle/hard deadline
// regime as CONNECT (§7.1, §12.3).
// relayPlainUpgrade marks the session opaque before handing a plain 101
// connection to the upgrade relay (§12.2): once the tunnel starts, a rotate
// arriving later counts the session skipped and never interrupts it.
func (s *Server) relayPlainUpgrade(
	client net.Conn,
	clientBR *bufio.Reader,
	upstream net.Conn,
	upstreamBR *bufio.Reader,
	attempt *plainAttempt,
	handle *sessionHandle,
) {
	if handle != nil {
		handle.markOpaque()
	}
	s.relayUpgrade(client, clientBR, upstream, upstreamBR, attempt)
}

func (s *Server) relayUpgrade(
	client net.Conn,
	clientBR *bufio.Reader,
	upstream net.Conn,
	upstreamBR *bufio.Reader,
	attempt *plainAttempt,
) {
	meter := newIdleMeter(s.cfg.IdleTimeout.Duration)
	attachMeter(client, meter)
	attachMeter(upstream, meter)
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		meter.setHard(time.Now().Add(maxAge))
	}
	if _, err := client.Write(attempt.rawHead); err != nil {
		_ = upstream.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientBR)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstreamBR)
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	_ = client.Close()
	timer := time.NewTimer(proxyUpgradeRelayGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// attachMeter moves a wrapped connection onto the relay's shared meter. TLS
// legs carry the tracked connection inside, so the unwrap is mandatory: a
// meter that registers nothing would make idle_timeout and max_session_age
// inert.
func attachMeter(conn net.Conn, meter *idleMeter) {
	if dc := unwrapDeadlineConn(conn); dc != nil {
		dc.rebind(meter)
	}
}

// unwrapDeadlineConn walks TLS and other wrappers down to the tracked
// deadlineConn. It gives up after a small bound so a wrapper cycle cannot spin.
func unwrapDeadlineConn(conn net.Conn) *deadlineConn {
	for range 8 {
		if dc, ok := conn.(*deadlineConn); ok {
			return dc
		}
		unwrapper, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		conn = unwrapper.NetConn()
	}
	return nil
}

// setSessionHard applies the absolute session cap through a wrapped leg.
func setSessionHard(conn net.Conn, deadline time.Time) {
	if dc := unwrapDeadlineConn(conn); dc != nil {
		dc.meter.setHard(deadline)
	}
}

func (s *Server) clientKeepAlive(requestHead, responseHead *Head, version string) bool {
	if headHasToken(requestHead.Fields, "Connection", "close") {
		return false
	}
	if headHasToken(responseHead.Fields, "Connection", "close") {
		return false
	}
	if version == "HTTP/1.0" && !headHasToken(requestHead.Fields, "Connection", "keep-alive") {
		return false
	}
	return true
}

func headHasToken(fields []HeaderField, name, token string) bool {
	for _, field := range fields {
		if !strings.EqualFold(field.Name, name) {
			continue
		}
		for candidate := range strings.SplitSeq(field.Value, ",") {
			if strings.EqualFold(strings.TrimSpace(candidate), token) {
				return true
			}
		}
	}
	return false
}

func (s *Server) logTransportError(hostport string) {
	s.logf("event=rotation_transport_error class=transport host=%s\n", logHost(hostport))
}

// isFramingProtocolError reports a malformed peer head or body framing
// (including conflicting Content-Length duplicates): a 400 on the request leg,
// a 502 on the response leg, never a transport failure. errHeadTooLarge belongs
// here for over-long client chunk lines; an over-long upstream response head is
// still handled by the explicit branch in runAttempt before this check, so its
// 502 answer is unchanged.
func isFramingProtocolError(err error) bool {
	for _, protocolErr := range []error{
		errHeadBadLineEnding,
		errHeadTooLarge,
		errHeadLineTooLong,
		errHeadTooManyFields,
		errHeadObsFold,
		errHeadNUL,
		errHeadFramingConflict,
		errHeadMalformedField,
		errHeadEmptyLine,
		errHeadConflictingContentLength,
		errChunkSize,
		errChunkTerminator,
	} {
		if errors.Is(err, protocolErr) {
			return true
		}
	}
	return false
}

func (s *Server) logUpstreamProtocol(hostport string) {
	s.logf("event=rotation_upstream_protocol host=%s\n", logHost(hostport))
}

func logHost(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// idleMeter owns the absolute deadlines shared by every connection of one
// session or tunnel. Activity in either direction re-arms all attached
// connections, so idle_timeout means "no bytes in either direction". The hard
// cap implements max_session_age for tunnels and upgraded connections.
type idleMeter struct {
	mu    sync.Mutex
	conns []net.Conn
	idle  time.Duration
	hard  time.Time
	last  time.Time
}

// newIdleMeter uses the wall clock: the Clock seam drives replay/session
// decisions, never socket deadlines.
func newIdleMeter(idle time.Duration) *idleMeter {
	return &idleMeter{idle: idle, last: time.Now()}
}

func (m *idleMeter) register(conn net.Conn) {
	m.mu.Lock()
	m.conns = append(m.conns, conn)
	m.armLocked()
	m.mu.Unlock()
}

func (m *idleMeter) remove(conn net.Conn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for index, candidate := range m.conns {
		if candidate == conn {
			m.conns = append(m.conns[:index], m.conns[index+1:]...)
			return
		}
	}
}

// touch records activity and re-arms every attached connection. Re-arming a
// blocked read is how traffic in the other direction keeps it alive.
func (m *idleMeter) touch() {
	m.mu.Lock()
	m.last = time.Now()
	m.armLocked()
	m.mu.Unlock()
}

// setHard installs the absolute tunnel cap; the zero time removes it.
func (m *idleMeter) setHard(deadline time.Time) {
	m.mu.Lock()
	m.hard = deadline
	m.armLocked()
	m.mu.Unlock()
}

func (m *idleMeter) armLocked() {
	deadline := time.Time{}
	if m.idle > 0 {
		deadline = m.last.Add(m.idle)
	}
	if !m.hard.IsZero() && (deadline.IsZero() || m.hard.Before(deadline)) {
		deadline = m.hard
	}
	for _, conn := range m.conns {
		_ = conn.SetDeadline(deadline)
	}
}

// deadlineConn refreshes its shared idle meter after every byte it moves.
// headDeadline is a read-only override used while a budgeted head is read: it
// is re-applied before each read so activity touches cannot extend handshake.
type deadlineConn struct {
	net.Conn

	meter *idleMeter

	mu           sync.Mutex
	headDeadline time.Time
}

func newDeadlineConn(conn net.Conn, meter *idleMeter) *deadlineConn {
	meter.register(conn)
	return &deadlineConn{Conn: conn, meter: meter}
}

func (c *deadlineConn) Read(p []byte) (int, error) {
	c.applyHeadDeadline()
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.meter.touch()
	}
	return n, err
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.meter.touch()
	}
	return n, err
}

// armHead budgets the next head reads; disarmHead returns the connection to the
// idle/hard deadline regime.
func (c *deadlineConn) armHead(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	c.mu.Lock()
	c.headDeadline = time.Now().Add(timeout)
	c.mu.Unlock()
	c.applyHeadDeadline()
}

func (c *deadlineConn) disarmHead() {
	c.mu.Lock()
	c.headDeadline = time.Time{}
	c.mu.Unlock()
	c.meter.touch()
}

// freshWriteDeadline gives a final error response a write budget even when a
// read timeout already pushed the shared deadline into the past.
func (c *deadlineConn) freshWriteDeadline(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(timeout))
}

func (c *deadlineConn) applyHeadDeadline() {
	c.mu.Lock()
	deadline := c.headDeadline
	c.mu.Unlock()
	if !deadline.IsZero() {
		_ = c.SetReadDeadline(deadline)
	}
}

// rebind moves the wrapped connection to another meter. It is called only
// before the relay pumps start.
func (c *deadlineConn) rebind(meter *idleMeter) {
	c.meter.remove(c.Conn)
	c.meter = meter
	meter.register(c.Conn)
}

// armHeadRead applies a handshake budget to a deadlineConn, including one
// wrapped by a capture prefix (R70) or a buffered reader; other conn types
// (test doubles) keep the raw SetReadDeadline behaviour.
func armHeadRead(conn net.Conn, timeout time.Duration) {
	if dc := unwrapDeadlineConn(conn); dc != nil {
		dc.armHead(timeout)
		return
	}
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
}

func rearmIdle(conn net.Conn) {
	if dc := unwrapDeadlineConn(conn); dc != nil {
		dc.disarmHead()
	}
}

// handleConnect is the opaque CONNECT path (§4.2, §9.5): honest upstream 200,
// then the bidirectional relay with the pre-first-server-byte retry window.
func (s *Server) handleConnect(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	head *Head,
	method, target string,
	slotPtr **Slot,
	handle *sessionHandle,
) {
	_, hostport, err := requestDestination(head, method, target)
	if err != nil {
		s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "CONNECT requires host:port\n")
		return
	}
	if s.mitm != nil {
		switch s.mitm.action(hostport) {
		case interceptTLS:
			s.handleIntercept(ctx, client, clientBR, hostport, handle)
			return
		case interceptBypass:
			s.logf("event=intercept_bypass host=%s\n", logHost(hostport))
		case interceptOpaque:
		}
	}
	if !s.ensureSlot(ctx, client, slotPtr) {
		return
	}
	upstream, upstreamBR, tunnelErr := s.openTunnel(ctx, *slotPtr, hostport)
	if tunnelErr != nil {
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream tunnel failed\n")
		return
	}
	if _, writeErr := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); writeErr != nil {
		// No relay was started, so this goroutine is the only reader the
		// borrowed reader ever had: it goes back to the free list.
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		return
	}
	// The opaque tunnel runs to session end: mark before the relay so a rotate
	// arriving while it is open only counts it skipped (§12.2).
	if handle != nil {
		handle.markOpaque()
	}
	s.relayTunnel(ctx, client, clientBR, upstream, upstreamBR, slotPtr, hostport)
}

// tunnelState shares the commit flag and retained client bytes between the two
// relay pumps.
type tunnelState struct {
	mu        sync.Mutex
	committed bool
	retained  []byte
	limit     int
}

func (t *tunnelState) retain(p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.committed {
		return
	}
	remaining := t.limit - len(t.retained)
	if remaining <= 0 {
		return
	}
	t.retained = append(t.retained, p[:min(remaining, len(p))]...)
}

func (t *tunnelState) markCommitted() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.committed = true
	t.retained = nil
}

func (t *tunnelState) isCommitted() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.committed
}

func (t *tunnelState) retainedBytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.retained...)
}

type tunnelResult struct {
	fromClient bool
	err        error
	timeout    bool
}

// tunnelRelay owns the current upstream connection. Client bytes are retained
// and forwarded under one lock, so a replay on a fresh tunnel can never
// interleave with a concurrent forward (§9.5).
type tunnelRelay struct {
	mu             sync.Mutex
	cond           *sync.Cond
	upstream       net.Conn
	closed         bool
	state          *tunnelState
	writesInFlight int
	generation     uint64
}

func newTunnelRelay(upstream net.Conn, state *tunnelState) *tunnelRelay {
	relay := &tunnelRelay{upstream: upstream, state: state}
	relay.cond = sync.NewCond(&relay.mu)
	return relay
}

// write forwards one client chunk and records it for a possible replay. The
// retain happens before the forward: a chunk that never reaches the origin is
// replayed, at worst once more than the origin saw (§9.5 allows the duplicate).
// A write caught by a tunnel rewrite is reported as success: reattach replays
// the retained chunk on the fresh tunnel.
func (r *tunnelRelay) write(p []byte) error {
	r.mu.Lock()
	for r.upstream == nil && !r.closed {
		r.cond.Wait()
	}
	dst := r.upstream
	closed := r.closed
	generation := r.generation
	if closed || dst == nil {
		r.mu.Unlock()
		return errTunnelClosed
	}
	r.writesInFlight++
	r.mu.Unlock()

	r.state.retain(p)
	_, err := dst.Write(p)

	r.mu.Lock()
	r.writesInFlight--
	if r.writesInFlight == 0 {
		r.cond.Broadcast()
	}
	superseded := generation != r.generation
	r.mu.Unlock()
	if err != nil && superseded {
		return nil
	}
	return err
}

// detach removes the current upstream and returns it to the caller for closing.
// It also marks every in-flight write as superseded, so a failed write to the
// old tunnel is not treated as a client-side failure.
func (r *tunnelRelay) detach() net.Conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.generation++
	conn := r.upstream
	r.upstream = nil
	return conn
}

// reattach installs a fresh upstream and replays every retained byte before any
// new client chunk can be forwarded. It waits for in-flight writes instead of
// polling, so a chunk cannot be dropped between the retain and the replay.
func (r *tunnelRelay) reattach(conn net.Conn) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.writesInFlight > 0 && !r.closed {
		r.cond.Wait()
	}
	if r.closed {
		return errTunnelClosed
	}
	replay := r.state.retainedBytes()
	r.upstream = conn
	r.cond.Broadcast()
	if len(replay) == 0 {
		return nil
	}
	_, err := conn.Write(replay)
	return err
}

func (r *tunnelRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.upstream != nil {
		_ = r.upstream.Close()
		r.upstream = nil
	}
	r.cond.Broadcast()
}

// relayTunnel relays bytes both ways and, while the upstream has not sent a
// single byte, reopens the tunnel and replays the retained client bytes on a
// transport error (§9.5). The client pump survives rewrites of the relay.
func (s *Server) relayTunnel(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	upstream net.Conn,
	upstreamBR *bufio.Reader,
	slotPtr **Slot,
	hostport string,
) {
	state := &tunnelState{limit: clampBytes(s.cfg.OpaqueRetryBuffer.Bytes)}
	relay := newTunnelRelay(upstream, state)
	defer relay.close()

	relayStart := time.Now()
	meter := newIdleMeter(s.cfg.IdleTimeout.Duration)
	attachMeter(client, meter)
	attachMeter(upstream, meter)
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		meter.setHard(relayStart.Add(maxAge))
	}
	retryDeadline := s.clock.Now().Add(s.cfg.RetryDeadline.Duration)
	retries := 0
	clientDone := make(chan tunnelResult, 1)
	clientRunning := true
	go func() {
		clientDone <- pumpClientToRelay(clientBR, relay)
		close(clientDone)
	}()

	for {
		upstreamDone := make(chan tunnelResult, 1)
		go func() {
			upstreamDone <- pumpUpstreamToClient(upstreamBR, client, state)
			close(upstreamDone)
		}()

		var first tunnelResult
		select {
		case first = <-upstreamDone:
		case first = <-clientDone:
			clientRunning = false
		}
		if old := relay.detach(); old != nil {
			_ = old.Close()
		}
		// A result from the upstream pump proves that pump returned; the reader
		// goes back to the free list here, once, so every exit below is covered:
		// the committed short-circuit, the retry gate (budget or deadline), a
		// failed rotation, a failed retry dial and a failed reattach. Nothing
		// below dereferences upstreamBR before it is reassigned to freshBR, and
		// the client arm releases nothing because its pump may still be running.
		releaseSupersededReader(first, upstreamBR)
		if first.fromClient || state.isCommitted() {
			return
		}
		if !s.tunnelRetryAllowed(first, state, retries, retryDeadline) {
			return
		}

		s.logf("event=rotation_tunnel_retry host=%s attempt=%d\n", logHost(hostport), retries+2)
		retries++
		s.engine.counters.Retries.Add(1)
		opened, ok, openErr := s.rotateSlot(ctx, client, slotPtr, "", hostport)
		if !ok {
			return
		}
		if openErr != nil {
			s.logTransportError(hostport)
			return
		}
		var fresh net.Conn
		var freshBR *bufio.Reader
		if opened != nil {
			fresh, freshBR = opened.conn, opened.br
		} else {
			var dialErr error
			fresh, freshBR, dialErr = s.openTunnel(ctx, *slotPtr, hostport)
			if dialErr != nil {
				s.logTransportError(hostport)
				return
			}
		}
		attachMeter(fresh, meter)
		if reattachErr := relay.reattach(fresh); reattachErr != nil {
			// The fresh tunnel never got an upstream pump, so its reader is
			// dead here and goes back to the free list.
			_ = fresh.Close()
			releaseUpstreamReader(freshBR)
			return
		}
		// The superseded reader was already released above, on the arm that
		// proved its pump returned; the fresh tunnel owns freshBR from here.
		upstreamBR = freshBR
		if !clientRunning {
			clientDone = make(chan tunnelResult, 1)
			go func() {
				clientDone <- pumpClientToRelay(clientBR, relay)
				close(clientDone)
			}()
			clientRunning = true
		}
	}
}

// releaseSupersededReader returns the reader of an upstream pump that has
// provably returned to the free list. Only the upstream arm carries that proof:
// the pump goroutine sends pumpUpstreamToClient's own return value, and
// pumpClientToRelay has exactly two returns, both with fromClient=true, so a
// fromClient=false result can only be that send. On the client arm the upstream
// pump may still be reading, so that arm releases nothing.
func releaseSupersededReader(first tunnelResult, reader *bufio.Reader) {
	if !first.fromClient {
		releaseUpstreamReader(reader)
	}
}

func (s *Server) tunnelRetryAllowed(
	first tunnelResult,
	state *tunnelState,
	retries int,
	deadline time.Time,
) bool {
	return !first.timeout &&
		len(state.retainedBytes()) > 0 &&
		retries < s.cfg.MaxRetries &&
		s.clock.Now().Before(deadline)
}

// pumpClientToRelay is the single client reader for the tunnel's lifetime: it
// stops only when the relay is closed or the client side fails.
func pumpClientToRelay(src *bufio.Reader, relay *tunnelRelay) tunnelResult {
	buf := make([]byte, proxyReadBuffer)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if writeErr := relay.write(buf[:n]); writeErr != nil {
				return tunnelResult{fromClient: true, err: writeErr, timeout: isTimeoutError(writeErr)}
			}
		}
		if err != nil {
			return tunnelResult{fromClient: true, err: err, timeout: isTimeoutError(err)}
		}
	}
}

func pumpUpstreamToClient(src *bufio.Reader, dst net.Conn, state *tunnelState) tunnelResult {
	buf := make([]byte, proxyReadBuffer)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			state.markCommitted()
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
				return tunnelResult{err: writeErr, timeout: isTimeoutError(writeErr)}
			}
		}
		if err != nil {
			return tunnelResult{err: err, timeout: isTimeoutError(err)}
		}
	}
}
