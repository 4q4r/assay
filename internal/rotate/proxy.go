package rotate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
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
	"sync/atomic"
	"time"
)

const (
	proxyReadBuffer        = 16 << 10
	proxyMaxInspectBytes   = 1 << 20
	proxyByteCeiling       = 1 << 30
	proxyStartLineHTTP11   = "HTTP/1.1"
	proxyUpgradeRelayGrace = time.Second
	// proxyAuthRealm is the challenge realm of the client-facing proxy pair
	// (design §4.8).
	proxyAuthRealm = "assay-rotate"
)

var (
	proxyUpstreamReaders = make(chan *bufio.Reader, 64)

	errTunnelClosed     = errors.New("rotate: tunnel is closed")
	errUpstreamZeroByte = errors.New("rotate: upstream closed before first byte")
)

// ServerOptions are the handler seams.
type ServerOptions struct {
	Clock            Clock
	LogOut           io.Writer
	Dial             func(ctx context.Context, network, address string) (net.Conn, error)
	IdleTimeout      time.Duration
	HandshakeTimeout time.Duration
	// AuthUser and AuthPassword are the client-facing proxy pair (design
	// §4.8). An empty AuthUser configures no pair: every request is proxied
	// without credentials.
	AuthUser     string
	AuthPassword string
	// Keys is the closed /rotate?key=... authorization list (design §4.7).
	// An empty list opens /rotate (possible on loopback listeners only); a
	// key with a nil Pool selects the engine's pool.
	Keys []RotateKey
}

// Server is the client-facing mixed rotation proxy.
type Server struct {
	engine           *Engine
	clock            Clock
	logOut           io.Writer
	dial             func(ctx context.Context, network, address string) (net.Conn, error)
	sessions         *sessionRegistry
	internalUDPPort  int
	startedAt        time.Time
	activeConns      atomic.Int64
	idleTimeout      time.Duration
	handshakeTimeout time.Duration
	authUser         string
	authPassword     string
	keys             []RotateKey
}

// NewServer builds the client-facing rotation proxy.
func NewServer(engine *Engine, opts ServerOptions) *Server {
	if opts.Clock == nil {
		opts.Clock = realClock{}
	}
	if opts.Dial == nil {
		opts.Dial = (&net.Dialer{}).DialContext
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = idleTimeout
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = handshakeTimeout
	}
	return &Server{
		engine:           engine,
		clock:            opts.Clock,
		logOut:           opts.LogOut,
		dial:             opts.Dial,
		sessions:         newSessionRegistry(),
		startedAt:        opts.Clock.Now(),
		idleTimeout:      opts.IdleTimeout,
		handshakeTimeout: opts.HandshakeTimeout,
		authUser:         opts.AuthUser,
		authPassword:     opts.AuthPassword,
		keys:             append([]RotateKey(nil), opts.Keys...),
	}
}

// logf writes one formatted event to the journal. The caller's format ends
// with the newline that terminates the event line: logf adds none.
func (s *Server) logf(format string, args ...any) {
	if s.logOut == nil {
		return
	}
	_, _ = fmt.Fprintf(s.logOut, format, args...)
}

// DialForTest exposes the upstream dial seam for same-package/internal tests.
func (s *Server) DialForTest() func(ctx context.Context, network, address string) (net.Conn, error) {
	return s.dial
}

// RefuseHTTP answers a not-ready HTTP client with the fixed 503 refusal.
func (s *Server) RefuseHTTP(conn net.Conn, deadline time.Time) {
	_ = conn.SetWriteDeadline(deadline)
	_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\n"+
		"Retry-After: "+rotationRetryAfter+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (s *Server) engineFirstByteTimeout() time.Duration {
	if s == nil || s.engine == nil {
		return DefaultFirstByteTimeout
	}
	return s.engine.FirstByteTimeout()
}

// SetDialForTest replaces the upstream dial seam for same-package/internal tests.
func (s *Server) SetDialForTest(dial func(ctx context.Context, network, address string) (net.Conn, error)) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	s.dial = dial
}

// Sessions exposes the server-owned session registry to the control surface;
// it is an explicit dependency, never a global.
//
//nolint:revive // the brief pins this accessor name and return; the registry stays package-private.
func (s *Server) Sessions() *sessionRegistry { return s.sessions }

func (s *Server) upstreamAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(InternalHTTPPort))
}

// mode returns the server's rotation mode: per-hit when no engine is set.
func (s *Server) mode() Mode {
	if s == nil || s.engine == nil {
		return ModePerHit
	}
	return s.engine.Mode()
}

// clientKey returns the normalized peer IP of the connection: the client's
// identity (design §4.2). ok is false for addresses without an IP.
func (s *Server) clientKey(conn net.Conn) (ClientKey, bool) {
	return NormalizeClientAddr(conn.RemoteAddr())
}

// startHit opens the slot sequence of one hit: the destination cursor in
// per-hit mode, the client's own exit with failover candidates otherwise.
// The returned hit must be finished with End.
//
//nolint:ireturn // the slot source is an interface by design: *Hit and *ClientHit share it
func (s *Server) startHit(ctx context.Context, conn net.Conn, key string) slotSource {
	if s.mode() == ModePerHit {
		return s.engine.StartHit(key)
	}
	clientKey, _ := s.clientKey(conn)
	return s.engine.StartClientHit(ctx, clientKey)
}

// refusePerIPWithoutIdentity closes a per-ip session whose peer carries no
// IP: the connection cannot be identified as a client (call 29). It reports
// whether the session was refused.
func (s *Server) refusePerIPWithoutIdentity(conn net.Conn) bool {
	if s.mode() != ModePerIP {
		return false
	}
	if _, ok := s.clientKey(conn); ok {
		return false
	}
	s.logf("event=rotation_client_unknown stage=session_start\n")
	return true
}

// clientFacingIP returns the IP the client reached the proxy on: the local
// address of the control connection, IPv4-mapped forms unmapped. It falls
// back to 127.0.0.1 when the address carries no IP (test fakes).
func (s *Server) clientFacingIP(conn net.Conn) net.IP {
	addr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || addr.IP == nil {
		return net.IPv4(127, 0, 0, 1).To4()
	}
	if v4 := addr.IP.To4(); v4 != nil {
		return v4
	}
	return addr.IP
}

// authConfigured reports whether a client-facing proxy pair is configured
// (design §4.8): an empty user means no pair.
func (s *Server) authConfigured() bool {
	return s.authUser != ""
}

// countAuthFailure counts one refused authentication attempt and logs the
// event name and the protocol only: the presented value never reaches the
// log (design §4.8 — counted, never throttled, never logged with the value).
func (s *Server) countAuthFailure(proto string) {
	if s.engine != nil {
		s.engine.counters.AuthFailures.Add(1)
	}
	s.logf("event=rotation_auth_failed proto=%s\n", proto)
}

// proxyAuthOK evaluates a presented Proxy-Authorization field against the
// configured pair. presented reports whether the request carried the field
// at all (a missing field is a first challenge, not a failure); ok reports
// whether the presented Basic credentials match. The scheme is matched
// case-insensitively, the credentials are standard base64, and the decoded
// user:password splits at the first colon. The username and the password are
// both compared before the result is known: the two constant-time results
// are both computed first and only then combined, so no early exit depends
// on which part differed. (Go's & operator is not defined on bool operands,
// so the bitwise-AND wording is realized as a combine over pre-computed
// results.)
//
//nolint:nonamedreturns // the plan pins this exact signature: (presented, ok bool)
func proxyAuthOK(fields []HeaderField, user, pass string) (presented, ok bool) {
	value, present := firstFieldValue(fields, "Proxy-Authorization")
	if !present {
		return false, false
	}
	scheme, credentials, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return true, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(credentials))
	if err != nil {
		return true, false
	}
	name, secret, hasColon := strings.Cut(string(decoded), ":")
	if !hasColon {
		return true, false
	}
	userMatch := subtle.ConstantTimeCompare([]byte(name), []byte(user)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(secret), []byte(pass)) == 1
	return true, userMatch && passMatch
}

// authorizeRequest enforces the proxy pair on one request of a connection
// that is not authorized yet (design §4.8). A connection of a server
// without a pair is never refused. A valid Basic field authorizes the
// connection for the rest of its life (*authorized is set). A refused
// request is answered 407 with the challenge field; the session then
// returns, which closes the connection before any upstream dial.
func (s *Server) authorizeRequest(conn net.Conn, head *Head, authorized *bool) bool {
	if *authorized || !s.authConfigured() {
		return true
	}
	presented, ok := proxyAuthOK(head.Fields, s.authUser, s.authPassword)
	if ok {
		*authorized = true
		return true
	}
	if presented {
		s.countAuthFailure("http")
	}
	s.writeStatus(conn, http.StatusProxyAuthRequired, "Proxy Authentication Required",
		[]HeaderField{{Name: "Proxy-Authenticate", Value: "Basic realm=\"" + proxyAuthRealm + "\""}},
		"proxy authentication required\n")
	return false
}

// Serve accepts client connections up to maxConns and hands each to a session
// goroutine. A permit is taken on accept, so the limit is a connection limit,
// not a request limit.
//
// acceptCtx ends the accept loop (the listener is normally closed first);
// sessionCtx is the lifetime every spawned session observes and must stay alive
// until Drain returns — closing the listener never aborts the sessions it
// already accepted; the drain joins them at stop). Each session is registered BEFORE its
// goroutine starts, so a Drain that begins after this loop returns cannot miss
// a just-accepted connection.
func (s *Server) Serve(acceptCtx, sessionCtx context.Context, listener net.Listener) error {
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
// and ctx.Err() is returned (a wedged session is aborted at
// the stop bound, never waited on forever).
func (s *Server) Drain(ctx context.Context) error { return s.sessions.drain(ctx) }

// safeServe confines a handler panic to its connection: the stack is logged and
// the daemon keeps serving. The caller's deferred conn.Close still runs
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
// acquisition, CONNECT tunnels and the plain replay pipeline.
//
//nolint:cyclop // one decision point per session contract step; the auth gate is part B's only addition
func (s *Server) serveSession(
	ctx context.Context,
	conn net.Conn,
	_ *sessionHandle,
) {
	defer func() { _ = conn.Close() }()
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)
	if s.refusePerIPWithoutIdentity(conn) {
		return
	}
	conn = newDeadlineConn(conn, newIdleMeter(s.idleTimeoutDuration()))
	// The session reader is borrowed from the shared 16 KiB free list (Reset
	// drops any bytes buffered by a previous session) and returned exactly
	// once, in the deferred release below. Every goroutine that reads from it
	// is joined before this point: the CONNECT relay's client pump is awaited
	// inside relayTunnel's final select, and handleRequest reports
	// readerOwned when the HTTP-upgrade path took ownership — relayUpgrade
	// then releases the reader itself when both pumps have returned, or
	// deliberately drops it when the upgrade grace expires.
	clientBR := upstreamReader(conn)
	defer func() { releaseUpstreamReader(clientBR) }()

	armHeadRead(conn, s.handshakeTimeoutDuration())
	firstByte, peekErr := clientBR.Peek(1)
	if peekErr != nil {
		if !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, io.ErrUnexpectedEOF) && !isTimeoutError(peekErr) {
			s.logf("event=rotation_session_dropped stage=first_byte err=%v\n", peekErr)
		}
		return
	}
	if firstByte[0] == socks5Version {
		s.handleSOCKS5(ctx, conn, clientBR)
		return
	}
	if !looksLikeHTTPRequestStart(firstByte[0]) {
		// Neither SOCKS5 nor an HTTP method byte: close without writing
		// anything (design §4.1). An HTTP status line would be noise to a
		// TLS or binary client.
		s.logf("event=rotation_non_http_probe first_byte=0x%02x\n", firstByte[0])
		return
	}

	first := true
	authorized := false
	for {
		head, ok := s.acceptHead(conn, clientBR, first)
		if !ok {
			return
		}
		first = false
		method, target, version, ok := s.readRequestLine(conn, head)
		if !ok {
			return
		}
		// The /rotate endpoint is dispatched before the proxy pair gate and
		// before the CONNECT dispatch: the pair neither protects nor
		// authorizes rotation (design §4.7, §4.8). A handled request was
		// answered; keepAlive says whether the session loop goes on. The
		// signature carries no context by plan; the rotate call bounds
		// itself by dialTimeout, never by the session lifetime.
		//nolint:contextcheck
		if handled, keepAlive := s.rotateRequest(conn, head, method, target, version); handled {
			if !keepAlive {
				return
			}
			continue
		}
		// The proxy pair is checked after the request line and before the
		// CONNECT dispatch: every request of a connection that is not
		// authorized yet — plain or CONNECT — is answered 407 and the
		// session closes before any dispatch (design §4.8). /rotate never
		// reaches this gate: it is answered above without the pair and
		// grants nothing.
		if !s.authorizeRequest(conn, head, &authorized) {
			return
		}
		if strings.EqualFold(method, "CONNECT") {
			s.handleConnect(ctx, conn, clientBR, head, target)
			return
		}
		keepAlive, readerOwned, err := s.handleRequest(ctx, conn, clientBR, head, method, target, version)
		// Invariant: readerOwned is only ever returned together with
		// keepAlive == false — reader ownership transfers exactly when the
		// session is over (both HTTP-upgrade paths end it). Pinned by
		// TestUpgradeOwnershipImpliesSessionEnd.
		if readerOwned {
			// relayUpgrade took the reader: it releases (or deliberately
			// drops) it itself; nil here disarms the deferred release.
			clientBR = nil
		}
		if err != nil || !keepAlive {
			return
		}
	}
}

func (s *Server) acceptHead(conn net.Conn, clientBR *bufio.Reader, first bool) (*Head, bool) {
	if first {
		armHeadRead(conn, s.handshakeTimeoutDuration())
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
		s.writeStatus(
			conn,
			http.StatusHTTPVersionNotSupported,
			"HTTP Version Not Supported",
			nil,
			"HTTP/2 prior knowledge is not supported\n",
		)
		return nil, false
	}
	return head, true
}

func (s *Server) idleTimeoutDuration() time.Duration {
	if s == nil || s.idleTimeout <= 0 {
		return idleTimeout
	}
	return s.idleTimeout
}

func (s *Server) handshakeTimeoutDuration() time.Duration {
	if s == nil || s.handshakeTimeout <= 0 {
		return handshakeTimeout
	}
	return s.handshakeTimeout
}

func (s *Server) writeStatus(w io.Writer, status int, reason string, extra []HeaderField, body string) {
	_, _ = fmt.Fprintf(
		w,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n",
		status,
		reason,
		len(body),
	)
	for _, field := range extra {
		_, _ = io.WriteString(w, field.Name+": "+field.Value+"\r\n")
	}
	_, _ = io.WriteString(w, "\r\n")
	_, _ = io.WriteString(w, body)
}

// writeJSONStatus answers with one JSON line (design §4.7): the status line,
// Content-Type: application/json, Content-Length, and Connection: close —
// unless extra already carries a Connection field, which is how the /rotate
// success passes its keep-alive decision. The body is the JSON encoding of
// value followed by one newline; Content-Length counts both.
func (s *Server) writeJSONStatus(w io.Writer, status int, reason string, extra []HeaderField, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", status, reason)
	buf.WriteString("Content-Type: application/json\r\n")
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(payload))
	connection := false
	for _, field := range extra {
		if strings.EqualFold(field.Name, "Connection") {
			connection = true
		}
		buf.WriteString(field.Name + ": " + field.Value + "\r\n")
	}
	if !connection {
		buf.WriteString("Connection: close\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(payload)
	_, err = w.Write(buf.Bytes())
	return err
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

// looksLikeHTTPRequestStart reports whether a first byte can begin an HTTP/1.x
// proxy request method. It is the ONE start-byte predicate for the mixed
// listener: serveSession's sniff and the readiness refusal's SniffProtocol
// classify with the same set.
func looksLikeHTTPRequestStart(b byte) bool {
	switch b {
	case 'A', 'B', 'C', 'D', 'G', 'H', 'L', 'M', 'N', 'O', 'P', 'R', 'S', 'T', 'U':
		return true
	default:
		return false
	}
}

// requestHostPort resolves the destination for one client request target from
// the REAL request head: the Host header carries the origin-form destination
// (design §4.1 origin-form forwarding), the absolute-form and CONNECT targets
// carry their own host:port.
func requestHostPort(head *Head, target string, isConnect bool) (string, string, string, error) {
	method := "GET"
	if isConnect {
		method = "CONNECT"
	}
	originTarget, hostport, err := requestDestination(head, method, target)
	if err != nil {
		return "", "", "", err
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", "", "", err
	}
	return originTarget, rotationKey(host, port), hostport, nil
}

// boundedCapture writes to dst and retains only the first limit bytes.
// Once more than limit bytes are seen, the retained copy is dropped.
type boundedCapture struct {
	dst      io.Writer
	limit    int
	retained []byte
	overflow bool
}

func newBoundedCapture(dst io.Writer, limit int) *boundedCapture {
	return &boundedCapture{dst: dst, limit: limit}
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	n, err := b.dst.Write(p)
	if n > 0 && !b.overflow {
		remaining := b.limit - len(b.retained)
		switch {
		case remaining <= 0:
			b.overflow = true
			b.retained = nil
		case n > remaining:
			b.overflow = true
			b.retained = nil
		default:
			b.retained = append(b.retained, p[:n]...)
		}
	}
	return n, err
}

func (b *boundedCapture) Retained() []byte {
	if b.overflow {
		return nil
	}
	return append([]byte(nil), b.retained...)
}

func (b *boundedCapture) CanReplay() bool  { return !b.overflow && len(b.retained) <= b.limit }
func (b *boundedCapture) Overflowed() bool { return b.overflow }
func (b *boundedCapture) Len() int {
	if b.overflow {
		return b.limit + 1
	}
	return len(b.retained)
}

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

type attemptOutcome struct {
	attempt    *plainAttempt
	prefix     bodyPrefix
	upstream   net.Conn
	upstreamBR *bufio.Reader
}

//
//nolint:gocognit,gocyclo,cyclop,funlen,maintidx // request retry/first-flight state machine
func (s *Server) handleRequest(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	head *Head,
	method, target, version string,
) (bool, bool, error) {
	originTarget, key, hostport, err := requestHostPort(head, target, false)
	if err != nil {
		if errors.Is(err, errInvalidHostAuthority) {
			// RFC 9112 §3.2: an invalid Host field value is answered by the
			// proxy itself with 400; no upstream tunnel is opened for it.
			s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "malformed request target\n")
			return false, false, err
		}
		// The request line parses, but the target is not a routable proxy
		// request (e.g. origin-form without a Host header): the line never
		// parsed as an HTTP/1.x proxy request, so the connection is closed
		// without a response (design §4.1).
		return false, false, err
	}
	hit := s.startHit(ctx, client, key)
	defer hit.End()
	framing, err := requestFraming(head)
	if err != nil {
		s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "invalid request framing\n")
		return false, false, err
	}
	forwarded := forwardedFields(head.Fields)
	expectContinue := framing.mode != framingNone && headHasToken(head.Fields, "Expect", "100-continue")
	bodyCapture := newBoundedCapture(io.Discard, firstFlightBytes)
	var sentBody []byte
	sentBodyKnown := false

	var (
		lastErr   error
		handedOut bool // the loop received a slot: a hit that fails now did so after its attempts
	)
	for range maxAttempts {
		slot, err := hit.NextSlot()
		if err != nil {
			lastErr = err
			break
		}
		handedOut = true
		upstream, upstreamBR, err := s.openTunnel(ctx, slot, hostport)
		if err != nil {
			lastErr = err
			hit.Report(slot, AttemptConnectFailed)
			continue
		}
		if err := writeForwardedHead(upstream, method, originTarget, version, forwarded); err != nil {
			_ = upstream.Close()
			releaseUpstreamReader(upstreamBR)
			lastErr = err
			hit.Report(slot, AttemptConnectFailed)
			continue
		}
		if expectContinue {
			attemptResp, prefix, continued, earlyErr := s.relayEarlyResponse(client, upstreamBR, method)
			if earlyErr != nil {
				_ = upstream.Close()
				releaseUpstreamReader(upstreamBR)
				lastErr = earlyErr
				if !sentBodyKnown && bodyCapture.CanReplay() && !bodyCapture.Overflowed() {
					hit.Report(slot, AttemptZeroByte)
					continue
				}
				hit.Report(slot, AttemptZeroByte)
				if s.engine != nil {
					s.engine.counters.HitsFailed.Add(1)
				}
				return false, false, lastErr
			}
			if !continued && attemptResp != nil {
				hit.Report(slot, AttemptDelivered)
				if attemptResp.status == http.StatusSwitchingProtocols {
					s.relayUpgrade(client, clientBR, upstream, upstreamBR, attemptResp)
					return false, true, nil
				}
				outcome := &attemptOutcome{attempt: attemptResp, prefix: prefix, upstream: upstream, upstreamBR: upstreamBR}
				keepAlive, finishErr := s.finishPlain(client, head, version, outcome)
				return keepAlive, false, finishErr
			}
		}
		if framing.mode != framingNone {
			var bodyErr error
			if sentBodyKnown {
				_, bodyErr = upstream.Write(sentBody)
			} else {
				bodyCapture = newBoundedCapture(upstream, firstFlightBytes)
				bodyErr = s.sendRequestBodyCapture(bodyCapture, clientBR, framing)
				if bodyErr == nil {
					sentBodyKnown = true
					sentBody = bodyCapture.Retained()
				}
			}
			if bodyErr != nil {
				_ = upstream.Close()
				releaseUpstreamReader(upstreamBR)
				if isFramingProtocolError(bodyErr) {
					s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "malformed request body framing\n")
					return false, false, bodyErr
				}
				// Body bytes may already have been committed to upstream; do not retry.
				hit.Report(slot, AttemptConnectFailed)
				if s.engine != nil {
					s.engine.counters.HitsFailed.Add(1)
				}
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
				return false, false, bodyErr
			}
		}
		if conn, ok := upstream.(*deadlineConn); ok {
			conn.armHead(s.engineFirstByteTimeout())
		}
		attemptResp, readErr := s.readFinalResponse(client, upstreamBR, method)
		rearmIdleErr(upstream)
		if readErr != nil {
			_ = upstream.Close()
			releaseUpstreamReader(upstreamBR)
			lastErr = readErr
			if isFramingProtocolError(readErr) || errors.Is(readErr, errHeadConflictingContentLength) {
				hit.Report(slot, AttemptDelivered)
				if s.engine != nil {
					s.engine.counters.HitsFailed.Add(1)
				}
				s.logUpstreamProtocol(hostport)
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream protocol error\n")
				return false, false, readErr
			}
			canRetry := (!sentBodyKnown || len(sentBody) <= firstFlightBytes) &&
				bodyCapture.CanReplay() && !bodyCapture.Overflowed()
			retryableRead := errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) ||
				isTimeoutError(readErr) || errors.Is(readErr, errUpstreamZeroByte)
			if retryableRead && canRetry {
				result := AttemptZeroByte
				if isTimeoutError(readErr) {
					result = AttemptTimeout
				}
				hit.Report(slot, result)
				continue
			}
			if s.engine != nil {
				s.engine.counters.HitsFailed.Add(1)
			}
			// no retry once a replay is impossible or bytes were committed beyond cap
			if isTimeoutError(readErr) {
				hit.Report(slot, AttemptTimeout)
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
				return false, false, readErr
			}
			// A client-side timeout on the body stream is not an upstream failure.
			if isTimeoutError(errors.Join(readErr, context.Cause(ctx))) || isClientBodyReadError(readErr) {
				hit.Report(slot, AttemptZeroByte)
				return false, false, readErr
			}
			hit.Report(slot, AttemptZeroByte)
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
			return false, false, readErr
		}
		if attemptResp.status == http.StatusSwitchingProtocols {
			hit.Report(slot, AttemptDelivered)
			s.relayUpgrade(client, clientBR, upstream, upstreamBR, attemptResp)
			return false, true, nil
		}
		respLimit := 0
		if attemptResp.framing.mode == framingChunked {
			respLimit = firstFlightBytes
		}
		if dc, ok := upstream.(*deadlineConn); ok {
			dc.armHead(s.idleTimeoutDuration())
		}
		prefix, prefixErr := readResponsePrefix(upstreamBR, attemptResp.framing, respLimit)
		if dc, ok := upstream.(*deadlineConn); ok {
			dc.disarmHead()
			rearmIdle(dc)
		}
		if prefixErr != nil {
			_ = upstream.Close()
			releaseUpstreamReader(upstreamBR)
			if s.engine != nil {
				s.engine.counters.HitsFailed.Add(1)
			}
			// Response head was already received, so upstream bytes were delivered.
			hit.Report(slot, AttemptDelivered)
			if isFramingProtocolError(prefixErr) || errors.Is(prefixErr, errHeadConflictingContentLength) {
				s.logUpstreamProtocol(hostport)
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream protocol error\n")
				return false, false, prefixErr
			}
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
			return false, false, prefixErr
		}
		hit.Report(slot, AttemptDelivered)
		outcome := &attemptOutcome{attempt: attemptResp, prefix: prefix, upstream: upstream, upstreamBR: upstreamBR}
		keepAlive, finishErr := s.finishPlain(client, head, version, outcome)
		return keepAlive, false, finishErr
	}
	// Both endings count the hit only if the loop handed out a slot: a hit
	// that never received one is no hit, whatever refused it — hits does not
	// count it, and neither does hits_failed.
	if errors.Is(lastErr, ErrPoolEmpty) {
		s.countFailedHit(handedOut)
		s.writeStatus(client, http.StatusServiceUnavailable, "Service Unavailable",
			[]HeaderField{{Name: "Retry-After", Value: rotationRetryAfter}}, "rotation pool is empty\n")
		keepAlive := s.clientKeepAlive(head, nil, version)
		if keepAlive {
			rearmIdle(client)
			return true, false, nil
		}
		return false, false, lastErr
	}
	s.countFailedHit(handedOut)
	s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream connection failed\n")
	keepAlive := s.clientKeepAlive(head, nil, version)
	if keepAlive {
		rearmIdle(client)
		return true, false, nil
	}
	return false, false, lastErr
}

func (s *Server) sendRequestBodyCapture(dst io.Writer, clientBR *bufio.Reader, framing bodyFraming) error {
	switch framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		_, err := io.CopyN(dst, clientBR, framing.length)
		return err
	case framingChunked:
		return copyChunked(dst, clientBR)
	case framingClose:
		_, err := io.Copy(dst, clientBR)
		return err
	}
	return nil
}

func (s *Server) finishPlain(client net.Conn, head *Head, version string, outcome *attemptOutcome) (bool, error) {
	if err := s.deliverResponse(client, outcome.upstreamBR, outcome.attempt, outcome.prefix); err != nil {
		_ = outcome.upstream.Close()
		releaseUpstreamReader(outcome.upstreamBR)
		return false, err
	}
	keepAlive := s.clientKeepAlive(head, outcome.attempt.head, version)
	_ = outcome.upstream.Close()
	releaseUpstreamReader(outcome.upstreamBR)
	if keepAlive {
		rearmIdle(client)
	}
	return keepAlive, nil
}

func (s *Server) openTunnel(ctx context.Context, slot *Slot, hostport string) (net.Conn, *bufio.Reader, error) {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := s.dial(dialCtx, "tcp", s.upstreamAddr())
	cancel()
	if err != nil {
		return nil, nil, err
	}
	tunneled := newDeadlineConn(conn, newIdleMeter(s.idleTimeoutDuration()))
	if err := tunneled.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	tunneled.armHead(s.handshakeTimeoutDuration())
	auth := basicAuth(slot.User, slot.Pass)
	connectLine := fmt.Sprintf(
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		hostport,
		hostport,
		auth,
	)
	if _, err := io.WriteString(tunneled, connectLine); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := upstreamReader(tunneled)
	raw, head, err := readRawHead(br)
	if err != nil {
		releaseUpstreamReader(br)
		_ = conn.Close()
		return nil, nil, err
	}
	status, err := headStatus(head.Line)
	if err != nil {
		releaseUpstreamReader(br)
		_ = conn.Close()
		return nil, nil, err
	}
	if status != http.StatusOK {
		releaseUpstreamReader(br)
		_ = conn.Close()
		return nil, nil, fmt.Errorf("rotate: upstream CONNECT status %d (%s)", status, strings.TrimSpace(string(raw)))
	}
	_ = tunneled.SetDeadline(time.Time{})
	tunneled.disarmHead()
	return tunneled, br, nil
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
// of the response. Interim answers are not a commit point.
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
// is relayed before the body is sent. A final response that arrives before the
// body is returned to the caller for normal delivery; a 101 is returned for
// upgrade relay. Errors are reported to the client and returned as terminal.
func (s *Server) relayEarlyResponse(
	client net.Conn,
	upstreamBR *bufio.Reader,
	method string,
) (*plainAttempt, bodyPrefix, bool, error) {
	for {
		raw, responseHead, err := readRawHead(upstreamBR)
		if err != nil {
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream read failed\n")
			return nil, bodyPrefix{}, false, err
		}
		status, err := headStatus(responseHead.Line)
		if err != nil {
			s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream read failed\n")
			return nil, bodyPrefix{}, false, err
		}
		if status == http.StatusContinue {
			if _, writeErr := client.Write(raw); writeErr != nil {
				return nil, bodyPrefix{}, false, writeErr
			}
			return nil, bodyPrefix{}, true, nil
		}
		if status == http.StatusSwitchingProtocols {
			framing, framingErr := responseFraming(responseHead, status, method)
			if framingErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream response failed\n")
				return nil, bodyPrefix{}, false, framingErr
			}
			return &plainAttempt{rawHead: raw, head: responseHead, status: status, framing: framing}, bodyPrefix{}, false, nil
		}
		if status >= 200 {
			framing, framingErr := responseFraming(responseHead, status, method)
			if framingErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream response failed\n")
				return nil, bodyPrefix{}, false, framingErr
			}
			attempt := &plainAttempt{rawHead: raw, head: responseHead, status: status, framing: framing}
			prefix, prefixErr := readResponsePrefix(upstreamBR, framing, 0)
			if prefixErr != nil {
				s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream body failed\n")
				return nil, bodyPrefix{}, false, prefixErr
			}
			return attempt, prefix, false, nil
		}
		if _, writeErr := client.Write(raw); writeErr != nil {
			return nil, bodyPrefix{}, false, writeErr
		}
	}
}

// bodyPrefix is the bounded body relay window: raw bytes still to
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
// still validates its terminator: chunk data must end in CRLF. The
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
// The upgraded connection is an opaque tunnel under idle deadlines.

// relayUpgrade relays a 101 Switching Protocols response in both directions.
// It takes ownership of both buffered readers from the caller: when both
// relay pumps have returned (the first <-done plus the select below), the
// readers go back to the free lists; when the upgrade grace expires, a pump
// may still hold its reader, so both are dropped — never returned — and no
// live goroutine can observe a recycled reader.
func (s *Server) relayUpgrade(
	client net.Conn,
	clientBR *bufio.Reader,
	upstream net.Conn,
	upstreamBR *bufio.Reader,
	attempt *plainAttempt,
) {
	meter := newIdleMeter(s.idleTimeoutDuration())
	attachMeter(client, meter)
	attachMeter(upstream, meter)
	if _, err := client.Write(attempt.rawHead); err != nil {
		// No pump goroutine exists yet, so both readers are untouched and can
		// go straight back to the free lists.
		_ = upstream.Close()
		releaseUpstreamReader(clientBR)
		releaseUpstreamReader(upstreamBR)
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
		releaseUpstreamReader(clientBR)
		releaseUpstreamReader(upstreamBR)
	case <-timer.C:
	}
}

// attachMeter moves a wrapped connection onto the relay's shared meter. The
// unwrap is what lets the meter register the tracked connection: a meter that
// registers nothing would make idle_timeout and max_session_age inert.
func attachMeter(conn net.Conn, meter *idleMeter) {
	if dc := unwrapDeadlineConn(conn); dc != nil {
		dc.rebind(meter)
	}
}

// unwrapDeadlineConn walks wrappers that expose their underlying connection
// down to the tracked deadlineConn. It gives up after a small bound so a
// wrapper cycle cannot spin.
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

func (s *Server) clientKeepAlive(requestHead, responseHead *Head, version string) bool {
	if requestHead == nil {
		return false
	}
	if headHasToken(requestHead.Fields, "Connection", "close") {
		return false
	}
	if responseHead == nil {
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

func isClientBodyReadError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return isTimeoutError(err)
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
	// Re-arm before writing so a timeout/error response can still be sent after
	// an idle read deadline fired. Writes are activity for idle_timeout.
	c.meter.touch()
	n, err := c.Conn.Write(p)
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
// wrapped by another connection; other conn types (test doubles) keep the raw
// SetReadDeadline behaviour.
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

func rearmIdleErr(conn net.Conn) {
	rearmIdle(conn)
}

// handleConnect is the opaque CONNECT path (§4.2, §4.5): honest upstream 200,
// then the bidirectional relay with the pre-first-server-byte retry window.
func (s *Server) handleConnect(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	head *Head,
	target string,
) {
	_, key, hostport, err := requestHostPort(head, target, true)
	if err != nil {
		s.writeStatus(client, http.StatusBadRequest, "Bad Request", nil, "malformed CONNECT target\n")
		return
	}
	hit := s.startHit(ctx, client, key)
	defer hit.End()
	var (
		slot       *Slot
		upstream   net.Conn
		upstreamBR *bufio.Reader
		lastErr    error
		handedOut  bool // the loop received a slot: a hit that fails now did so after its attempts
	)
	for range maxAttempts {
		slot, err = hit.NextSlot()
		if err != nil {
			lastErr = err
			break
		}
		handedOut = true
		upstream, upstreamBR, err = s.openTunnel(ctx, slot, hostport)
		if err == nil {
			break
		}
		lastErr = err
		hit.Report(slot, AttemptConnectFailed)
		upstream, upstreamBR = nil, nil
	}
	if err != nil {
		// A CONNECT refused before any slot is no hit: nothing is counted.
		s.countFailedHit(handedOut)
		if errors.Is(lastErr, ErrPoolEmpty) {
			s.writeStatus(client, http.StatusServiceUnavailable, "Service Unavailable",
				[]HeaderField{{Name: "Retry-After", Value: rotationRetryAfter}}, "rotation pool is empty\n")
			return
		}
		s.writeStatus(client, http.StatusServiceUnavailable, "Service Unavailable",
			[]HeaderField{{Name: "Retry-After", Value: rotationRetryAfter}}, "upstream connection failed\n")
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		return
	}
	s.relayTunnel(ctx, client, clientBR, upstream, upstreamBR, &slot, hostport, hit)
	_ = head
}

// tunnelState shares the commit flag and retained client bytes between the two
// relay pumps.
type tunnelState struct {
	mu        sync.Mutex
	committed bool
	retained  []byte
	limit     int
	overflow  bool
	sawWrite  bool
	writeCh   chan struct{}
}

func (t *tunnelState) writeSeenC() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sawWrite {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	if t.writeCh == nil {
		t.writeCh = make(chan struct{})
	}
	return t.writeCh
}

func (t *tunnelState) retain(p []byte) {
	if len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.sawWrite {
		t.sawWrite = true
		if t.writeCh != nil {
			close(t.writeCh)
			t.writeCh = nil
		}
	}
	if t.committed {
		return
	}
	remaining := t.limit - len(t.retained)
	if remaining <= 0 {
		t.overflow = true
		t.retained = nil
		return
	}
	if len(p) > remaining {
		t.overflow = true
		t.retained = nil
		return
	}
	t.retained = append(t.retained, p...)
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

func (t *tunnelState) canRetry() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.committed && !t.overflow && len(t.retained) > 0 && len(t.retained) <= t.limit
}

func (t *tunnelState) clientSentAnything() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sawWrite || len(t.retained) > 0 || t.overflow
}

type tunnelResult struct {
	fromClient bool
	err        error
	timeout    bool
}

// tunnelRelay owns the current upstream connection. Client bytes are retained
// and forwarded under one lock, so a replay on a fresh tunnel can never
// interleave with a concurrent forward (§4.5).
type tunnelRelay struct {
	mu               sync.Mutex
	cond             *sync.Cond
	upstream         net.Conn
	closed           bool
	state            *tunnelState
	writesInFlight   int
	generation       uint64
	firstByteTimeout time.Duration
	firstByteArmed   bool
}

func newTunnelRelay(upstream net.Conn, state *tunnelState, firstByteTimeout time.Duration) *tunnelRelay {
	relay := &tunnelRelay{upstream: upstream, state: state, firstByteTimeout: firstByteTimeout}
	relay.cond = sync.NewCond(&relay.mu)
	return relay
}

// write forwards one client chunk and records it for a possible replay. The
// retain happens before the forward: a chunk that never reaches the origin is
// replayed, at worst once more than the origin saw (§4.5 allows the duplicate).
// A write caught by a tunnel rewrite is reported as success: reattach replays
// the retained chunk on the fresh tunnel.
//
//nolint:cyclop,gocognit,gocyclo // bounded tunnel write/retry coordination
func (r *tunnelRelay) write(p []byte) error {
	retained := false
	for {
		r.mu.Lock()
		retainedDuringDetachWait := false
		for r.upstream == nil && !r.closed {
			if !retained {
				// Retain before waiting so idle-then-first-client-bytes can wake the
				// retry waiter even while the old upstream is detached.
				r.mu.Unlock()
				r.state.retain(p)
				retained = true
				r.mu.Lock()
				retainedDuringDetachWait = true
				if !r.state.canRetry() {
					// Retain overflow/commit means this chunk cannot be replayed safely.
					r.mu.Unlock()
					return errTunnelClosed
				}
				continue
			}
			r.cond.Wait()
		}
		dst := r.upstream
		closed := r.closed
		generation := r.generation
		if retainedDuringDetachWait && !closed && dst != nil && !r.state.isCommitted() && r.state.canRetry() {
			// reattach() holds r.mu across replay and only leaves dst installed on
			// successful replay. The retained prefix (including p) was already sent.
			r.mu.Unlock()
			return nil
		}
		arm := !r.firstByteArmed && r.firstByteTimeout > 0 && len(p) > 0 && dst != nil
		if arm {
			r.firstByteArmed = true
		}
		if closed || dst == nil {
			r.mu.Unlock()
			return errTunnelClosed
		}
		r.writesInFlight++
		r.mu.Unlock()

		if !retained {
			r.state.retain(p)
			retained = true
		}
		_, err := dst.Write(p)
		if arm {
			armHeadRead(dst, r.firstByteTimeout)
		}

		r.mu.Lock()
		r.writesInFlight--
		if r.writesInFlight == 0 {
			r.cond.Broadcast()
		}
		superseded := generation != r.generation
		retryable := !r.closed && r.state.canRetry()
		committed := r.state.isCommitted()
		if err != nil && !superseded && retryable {
			if r.upstream == dst {
				r.upstream = nil
				r.cond.Broadcast()
			}
		}
		r.mu.Unlock()

		if err == nil {
			return nil
		}
		if superseded {
			// The tunnel was replaced while this write was in flight. The bytes are
			// already retained and reattach() replays the retained prefix. Do not
			// surface this detached-upstream write error to the client pump: doing so
			// can win the idle-wait race and drop the first-client-bytes retry window.
			// The next write will wait for reattach/close as needed.
			if committed || !retryable {
				return err
			}
			return nil
		}
		if !retryable {
			return err
		}
		r.mu.Lock()
		for !r.closed && r.state.canRetry() && r.upstream == nil {
			r.cond.Wait()
		}
		closed = r.closed
		hasUpstream := r.upstream != nil
		canRetryNow := r.state.canRetry()
		committed = r.state.isCommitted()
		r.mu.Unlock()
		if committed || closed || !canRetryNow || !hasUpstream {
			return err
		}
		// loop retries the retained chunk on the fresh upstream
	}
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
	r.firstByteArmed = false
	r.cond.Broadcast()
	if len(replay) == 0 {
		return nil
	}
	_, err := conn.Write(replay)
	if err == nil && r.firstByteTimeout > 0 {
		armHeadRead(conn, r.firstByteTimeout)
		r.firstByteArmed = true
	}
	if err != nil {
		r.upstream = nil
		r.cond.Broadcast()
	}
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

func (s *Server) waitForClientBytesOrClose(
	clientDone <-chan tunnelResult,
	state *tunnelState,
	relay *tunnelRelay,
	upConn net.Conn,
	upBR *bufio.Reader,
) bool {
	waitCh := state.writeSeenC()
	select {
	case <-clientDone:
		relay.detach()
		_ = upConn.Close()
		releaseUpstreamReader(upBR)
		return false
	case <-waitCh:
		relay.detach()
		_ = upConn.Close()
		releaseUpstreamReader(upBR)
		return true
	}
}

// countFailedHit counts one hit that failed after its attempts, provided the
// hit received a slot. A request refused before any slot is no hit: hits
// does not count it, and neither does hits_failed, so hits_failed can never
// exceed hits. The tunnel relay passes true: its hit holds the slot of an
// open tunnel. A server without an engine counts nothing.
func (s *Server) countFailedHit(slotHandedOut bool) {
	if slotHandedOut && s.engine != nil {
		s.engine.counters.HitsFailed.Add(1)
	}
}

// nextTunnelAttempt opens the hit's next tunnel: the next slot the hit has
// left, up to maxAttempts attempts in total. ok is false when none opened —
// the hit had no slot left, an attempt failed at the core connect stage, or
// every attempt was already used. The function counts nothing: a hit that
// ends here failed, and the caller counts it once as a failed hit.
func (s *Server) nextTunnelAttempt(
	ctx context.Context,
	hit slotSource,
	hostport string,
	attemptsUsed *int,
) (*Slot, net.Conn, *bufio.Reader, bool) {
	for *attemptsUsed < maxAttempts {
		*attemptsUsed++
		nextSlot, err := hit.NextSlot()
		if err != nil {
			return nil, nil, nil, false
		}
		nextConn, nextBR, err := s.openTunnel(ctx, nextSlot, hostport)
		if err == nil {
			return nextSlot, nextConn, nextBR, true
		}
		if hit != nil {
			hit.Report(nextSlot, AttemptConnectFailed)
		}
		if nextConn != nil {
			_ = nextConn.Close()
		}
		releaseUpstreamReader(nextBR)
	}
	return nil, nil, nil, false
}

// relayTunnel relays bytes both ways after a CONNECT 200 response.
// First-flight retry is bounded to pre-first-upstream-byte and only when
// client payload was retained (<=8 KiB) and another slot can be tried.
//
//nolint:gocognit,cyclop,nestif,funlen // bounded first-flight retry state machine
func (s *Server) relayTunnel(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	upstream net.Conn,
	upstreamBR *bufio.Reader,
	slotPtr **Slot,
	hostport string,
	hit slotSource,
) {
	state := &tunnelState{limit: firstFlightBytes}
	relay := newTunnelRelay(upstream, state, s.engineFirstByteTimeout())
	defer relay.close()

	var upstreamMu sync.Mutex
	currentUpstream := upstream
	currentBR := upstreamBR
	currentSlot := *slotPtr
	attemptsUsed := 1
	setCurrent := func(c net.Conn, br *bufio.Reader, sl *Slot) {
		upstreamMu.Lock()
		currentUpstream = c
		currentBR = br
		currentSlot = sl
		upstreamMu.Unlock()
	}
	getCurrent := func() (net.Conn, *bufio.Reader, *Slot) {
		upstreamMu.Lock()
		defer upstreamMu.Unlock()
		return currentUpstream, currentBR, currentSlot
	}

	clientDone := make(chan tunnelResult, 1)
	go func() {
		clientDone <- pumpClientToRelay(clientBR, relay)
		close(clientDone)
	}()

	upstreamDone := make(chan bool, 1) // true = close client session now
	go func() {
		closeSession := true
		defer func() { upstreamDone <- closeSession }()
		for {
			upConn, upBR, upSlot := getCurrent()
			res := pumpUpstreamToClient(upConn, upBR, client, state, hit, upSlot, s.engineFirstByteTimeout())
			if res.err == nil || state.isCommitted() {
				return
			}
			// Upstream closed/failed before first upstream byte.
			if !state.clientSentAnything() {
				if !s.waitForClientBytesOrClose(clientDone, state, relay, upConn, upBR) {
					// The reader was released inside the wait helper; the
					// current tracking must not hand it out again.
					setCurrent(nil, nil, upSlot)
					closeSession = false
					return
				}
				setCurrent(nil, nil, upSlot) // released inside the wait helper
				if hit != nil && upSlot != nil {
					result := AttemptZeroByte
					if res.timeout {
						result = AttemptTimeout
					}
					hit.Report(upSlot, result)
				}
				if !state.canRetry() || len(state.retainedBytes()) == 0 {
					if s.engine != nil {
						s.engine.counters.HitsFailed.Add(1)
					}
					return
				}
				nextSlot, nextConn, nextBR, ok := s.nextTunnelAttempt(ctx, hit, hostport, &attemptsUsed)
				if !ok {
					s.countFailedHit(true)
					return
				}
				if err := relay.reattach(nextConn); err != nil {
					_ = nextConn.Close()
					releaseUpstreamReader(nextBR)
					if s.engine != nil {
						s.engine.counters.HitsFailed.Add(1)
					}
					return
				}
				setCurrent(nextConn, nextBR, nextSlot)
				if slotPtr != nil {
					*slotPtr = nextSlot
				}
				continue
			}
			if !state.canRetry() || len(state.retainedBytes()) == 0 {
				if hit != nil && upSlot != nil && !state.isCommitted() {
					result := AttemptZeroByte
					if res.timeout {
						result = AttemptTimeout
					}
					hit.Report(upSlot, result)
				}
				if s.engine != nil {
					s.engine.counters.HitsFailed.Add(1)
				}
				return
			}
			relay.detach()
			_ = upConn.Close()
			releaseUpstreamReader(upBR)
			// The old reader is gone from the pool lifecycle; nil the tracking
			// so the final release cannot return it twice.
			setCurrent(nil, nil, upSlot)
			if hit != nil && upSlot != nil {
				result := AttemptZeroByte
				if res.timeout {
					result = AttemptTimeout
				}
				hit.Report(upSlot, result)
			}
			nextSlot, nextConn, nextBR, ok := s.nextTunnelAttempt(ctx, hit, hostport, &attemptsUsed)
			if !ok {
				s.countFailedHit(true)
				return
			}
			if err := relay.reattach(nextConn); err != nil {
				_ = nextConn.Close()
				releaseUpstreamReader(nextBR)
				if s.engine != nil {
					s.engine.counters.HitsFailed.Add(1)
				}
				return
			}
			setCurrent(nextConn, nextBR, nextSlot)
			if slotPtr != nil {
				*slotPtr = nextSlot
			}
		}
	}()

	relayTunnelEnd(clientDone, upstreamDone, relay, client, getCurrent)
	// Both pumps have returned, so no goroutine touches the current reader
	// anymore. The retry paths nil the tracking whenever they release a
	// reader, so this returns the live reader to the free list exactly once
	// per tunnel — the return that was missing and starved the list to
	// fallback allocations.
	_, currentBR, _ = getCurrent()
	releaseUpstreamReader(currentBR)
}

// relayTunnelEnd waits for the tunnel to finish and joins both pumps. On
// return, no goroutine touches the tunnel's connections or buffered readers,
// which is what lets the caller return the current upstream reader — and the
// serving loop, right after, return the session reader — to the free lists.
// The client pump is awaited explicitly in the close-session branch: it reads
// from the session's reader until the relay or client close unblocks it, and
// the channel is closed after the send, so that receive never blocks once the
// pump is gone.
func relayTunnelEnd(
	clientDone <-chan tunnelResult,
	upstreamDone <-chan bool,
	relay *tunnelRelay,
	client net.Conn,
	getCurrent func() (net.Conn, *bufio.Reader, *Slot),
) {
	select {
	case closeSession := <-upstreamDone:
		if closeSession {
			relay.close()
			_ = client.Close()
			<-clientDone
		}
		// closeSession==false: clientDone already finished (idle timeout/close);
		// leave client/relay lifecycle to the deferred cleanup.
	case <-clientDone:
		relay.close()
		upConn, _, _ := getCurrent()
		if upConn != nil {
			_ = upConn.Close()
		}
		<-upstreamDone
	}
}

func releaseUpstreamReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	select {
	case proxyUpstreamReaders <- br:
	default:
	}
}

func upstreamReader(conn net.Conn) *bufio.Reader {
	select {
	case br := <-proxyUpstreamReaders:
		br.Reset(conn)
		return br
	default:
		return bufio.NewReaderSize(conn, proxyReadBuffer)
	}
}

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func pumpClientToRelay(src *bufio.Reader, relay *tunnelRelay) tunnelResult {
	// The pump is the only owner of this buffer: borrowed from the shared
	// relay free list for the tunnel's lifetime, released when the pump
	// returns. The 16 KiB working view keeps the read chunking identical to a
	// dedicated allocation.
	buf := relayBuffer()
	working := buf[:proxyReadBuffer]
	defer releaseRelayBuffer(buf)
	for {
		n, err := src.Read(working)
		if n > 0 {
			if writeErr := relay.write(working[:n]); writeErr != nil {
				return tunnelResult{fromClient: true, err: writeErr, timeout: isTimeoutError(writeErr)}
			}
		}
		if err != nil {
			return tunnelResult{fromClient: true, err: err, timeout: isTimeoutError(err)}
		}
	}
}

func pumpUpstreamToClient(
	srcConn net.Conn,
	src *bufio.Reader,
	dst net.Conn,
	state *tunnelState,
	hit slotSource,
	slot *Slot,
	firstByteTimeout time.Duration,
) tunnelResult {
	// Same buffer ownership as pumpClientToRelay: borrowed for the tunnel's
	// lifetime, released when this pump returns.
	buf := relayBuffer()
	working := buf[:proxyReadBuffer]
	defer releaseRelayBuffer(buf)
	first := true
	for {
		if first && firstByteTimeout > 0 && state.clientSentAnything() {
			armHeadRead(srcConn, firstByteTimeout)
		}
		n, err := src.Read(working)
		if n > 0 {
			if first {
				state.markCommitted()
				if hit != nil && slot != nil {
					hit.Report(slot, AttemptDelivered)
				}
				rearmIdle(srcConn)
				first = false
			}
			if _, writeErr := dst.Write(working[:n]); writeErr != nil {
				return tunnelResult{err: writeErr, timeout: isTimeoutError(writeErr)}
			}
		}
		if err != nil {
			return tunnelResult{err: err, timeout: isTimeoutError(err)}
		}
	}
}
