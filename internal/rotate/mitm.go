package rotate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"

	"golang.org/x/net/http2"
)

const (
	// alpnH2 and alpnHTTP11 are ALPN protocol identifiers, not HTTP versions.
	alpnH2     = "h2"
	alpnHTTP11 = "http/1.1"
)

// The h2 types below are the deprecated x/net/http2 surface. Go 1.27 points at
// net/http equivalents, but net/http.NewClientConn dials its own connection and
// http.Server.Serve cannot take over an already-verified TLS connection, so the
// x/net seam remains the only way to bridge two independently negotiated legs.
//
//nolint:staticcheck // x/net/http2 is the only seam over a pre-verified conn.
type (
	h2ClientConn    = http2.ClientConn
	h2Transport     = http2.Transport
	h2Server        = http2.Server
	h2ServeConnOpts = http2.ServeConnOpts
)

// interceptAction decides how handleConnect treats one CONNECT target (§10.5).
type interceptAction uint8

const (
	// interceptOpaque keeps the tunnel encrypted end to end.
	interceptOpaque interceptAction = iota
	// interceptTLS terminates TLS with a CA-issued leaf.
	interceptTLS
	// interceptBypass matches intercept_bypass: opaque plus a loud event.
	interceptBypass
)

// interceptor owns the MITM decision and the local CA. The CA is generated on
// the first start where interception (or the QUIC listener) is enabled.
type interceptor struct {
	cfg         config.RotateConfig
	ca          *CA
	caErr       error
	originRoots *x509.CertPool

	// Mimicry counters (§15.5). The labelled family is only touched on the
	// capture path, so the pool hot path is unaffected.
	mimicryPassthrough  NamedCounters // mimicry_passthrough_total{reason}
	mimicryUnknownDrops atomic.Uint64 // mimicry_unknown_ext_dropped_total
}

// MimicryPassthrough implements mimicry.Counters.
func (i *interceptor) MimicryPassthrough(reason string) { i.mimicryPassthrough.Add(reason) }

// MimicryUnknownExtensionDropped implements mimicry.Counters.
func (i *interceptor) MimicryUnknownExtensionDropped() { i.mimicryUnknownDrops.Add(1) }

// newInterceptor loads or creates the CA and records a failure instead of
// panicking: a broken CA is answered loudly on every intercepted CONNECT.
func newInterceptor(cfg config.RotateConfig, caDir string, originRoots *x509.CertPool) *interceptor {
	guard := &interceptor{cfg: cfg, originRoots: originRoots}
	guard.ca, guard.caErr = LoadOrCreateCA(caDir)
	return guard
}

// leafFor mints or returns the cached leaf for the client's SNI/IP (§10.2).
func (i *interceptor) leafFor(host string) (*tls.Certificate, error) {
	return i.ca.Leaf(host)
}

// action classifies a CONNECT target before any upstream tunnel is opened.
func (i *interceptor) action(target string) interceptAction {
	if !i.cfg.Intercept {
		return interceptOpaque
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return interceptOpaque
	}
	port, err := strconv.Atoi(portText)
	if err != nil || !slices.Contains(i.cfg.InterceptPorts, port) {
		return interceptOpaque
	}
	if i.bypassed(host) {
		return interceptBypass
	}
	return interceptTLS
}

// bypassed matches intercept_bypass entries: exact hosts and *. suffixes,
// ASCII-case-insensitively, with a trailing dot ignored.
func (i *interceptor) bypassed(host string) bool {
	lowered := normalizeLeafHost(host)
	for _, entry := range i.cfg.InterceptBypass {
		pattern := strings.ToLower(strings.TrimSpace(entry))
		pattern = strings.TrimSuffix(pattern, ".")
		switch {
		case pattern == "":
			continue
		case strings.HasPrefix(pattern, "*."):
			suffix := pattern[1:]
			if len(lowered) > len(suffix) && strings.HasSuffix(lowered, suffix) {
				return true
			}
		case lowered == pattern:
			return true
		}
	}
	return false
}

// streamGate counts one session's h2 stream handlers so the connection
// goroutine can wait for them before the session releases its slot. A bare
// sync.WaitGroup cannot express this: Add on a zero counter must happen before
// Wait, and the h2 server starts handlers from its own goroutines, one of
// which can still be entering after ServeConn has returned.
type streamGate struct {
	mu      sync.Mutex
	closed  bool
	streams sync.WaitGroup
}

// begin registers an in-flight stream. It reports false once the gate is
// closed, where the h2 connection is gone and the stream has no client left
// to answer.
func (g *streamGate) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.streams.Add(1)
	return true
}

func (g *streamGate) done() { g.streams.Done() }

// closeAndWait refuses new streams, then waits for the in-flight ones.
func (g *streamGate) closeAndWait() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.streams.Wait()
}

// mitmSession owns the rotation slot of one intercepted client session. The h2
// server runs one goroutine per stream, so every slot read, rotation and
// release is serialized here.
type mitmSession struct {
	mu        sync.Mutex
	slot      *Slot
	pending   *mitmAttempt
	originErr error
	requests  atomic.Int64
	streams   streamGate

	// handle is the connection's control-surface registration (§12.2): the
	// session applies one re-point per rotation epoch bump and marks itself
	// opaque before a 101 relay.
	handle *sessionHandle

	// replay is the immutable capture-bound replay state (§15.5); deadline is
	// the absolute session cap (R71) and uaOnce keeps the UA consistency check
	// to one event per session (§15.6.2).
	replay   *sessionReplay
	deadline time.Time
	uaOnce   sync.Once
}

func (m *mitmSession) acquire(ctx context.Context, s *Server) (*Slot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slot != nil {
		return m.slot, nil
	}
	slot, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	m.slot = slot
	return slot, nil
}

func (m *mitmSession) rotate(ctx context.Context, s *Server, trigger string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slot == nil {
		slot, err := s.acquire(ctx)
		if err != nil {
			return err
		}
		m.slot = slot
		return nil
	}
	rotated, err := s.engine.Rotate(ctx, m.slot, trigger)
	if err != nil {
		m.slot = nil
		return err
	}
	m.slot = rotated
	return nil
}

// rotateEstablished rotates the session slot and opens the replacement tunnel
// as one critical section (§9.7): the engine holds the slot's establishment
// lock across the override and the CONNECT handshake, so the exit cannot move
// between them. The origin TLS handshake completes outside the lock, when the
// retry attempt asks for the tunnel. A nil tunnel means the session had to
// acquire a slot first; the caller then opens its own tunnel through
// nextOrigin.
func (m *mitmSession) rotateEstablished(
	ctx context.Context,
	s *Server,
	trigger, hostport string,
) (*establishedTunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.slot == nil {
		slot, err := s.acquire(ctx)
		if err != nil {
			return nil, err
		}
		m.slot = slot
		return nil, nil
	}
	var tunnel *establishedTunnel
	rotated, err := s.engine.RotateEstablished(ctx, m.slot, trigger, nil, func(slot *Slot) error {
		conn, br, openErr := s.openTunnel(ctx, slot, hostport)
		if openErr != nil {
			return fmt.Errorf("%w: %w", errEstablishTunnel, openErr)
		}
		// The intercepted leg keeps the connection only: the CONNECT handshake is
		// the last read through the reader, and the origin leg is TLS over the
		// raw connection, so the borrow ends here.
		releaseUpstreamReader(br)
		tunnel = &establishedTunnel{conn: conn}
		return nil
	})
	if err != nil {
		m.slot = nil
		return nil, err
	}
	m.slot = rotated
	return tunnel, nil
}

// repoint applies a control-plane rotation at the session's next request or
// stream boundary (§12.2): exactly once per epoch bump, serialized on the
// session mutex. The stale pending origin is closed and never reused across
// the re-point; a pre-rotation establishment error is cleared. In-flight
// streams that already hold an attempt keep their connection untouched.
func (m *mitmSession) repoint(ctx context.Context, s *Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handle == nil || !m.handle.epochStale() {
		return
	}
	if m.pending != nil {
		m.pending.close()
		m.pending = nil
	}
	m.originErr = nil
	if m.slot == nil {
		return
	}
	rotated, err := s.engine.Rotate(ctx, m.slot, "")
	if err != nil {
		s.logf("event=rotation_failed reason=rotate\n")
		m.slot = nil
		return
	}
	m.slot = rotated
}

// markOpaque marks the underlying connection registration opaque for the rest
// of the session (MITM 101 relay).
func (m *mitmSession) markOpaque() {
	if m.handle != nil {
		m.handle.markOpaque()
	}
}

func (m *mitmSession) release(s *Server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil {
		m.pending.close()
		m.pending = nil
	}
	if m.slot != nil {
		s.engine.Release(m.slot)
		m.slot = nil
	}
}

// establish completes the session-scoped origin handshake (§10.5 step 4) on
// the tunnel opened before the client leg was terminated, so a certificate or
// ALPN failure is known before any request is read.
func (m *mitmSession) establish(
	ctx context.Context,
	s *Server,
	hostport string,
	tunnel net.Conn,
	captured []string,
) {
	attempt, err := s.originAttemptFromTunnel(ctx, tunnel, hostport, captured, m.replay)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.originErr = err
		return
	}
	m.pending = attempt
}

// nextOrigin hands the session-scoped connection to the first request and
// dials a fresh one for every later request or retry, so a rotation never
// disturbs a connection another stream is using (§9.7).
func (m *mitmSession) nextOrigin(
	ctx context.Context,
	s *Server,
	hostport string,
	captured []string,
) (*mitmAttempt, error) {
	m.mu.Lock()
	if m.pending != nil {
		attempt := m.pending
		m.pending = nil
		m.mu.Unlock()
		return attempt, nil
	}
	establishErr := m.originErr
	m.mu.Unlock()
	if establishErr != nil {
		return nil, establishErr
	}
	slot, err := m.acquire(ctx, s)
	if err != nil {
		return nil, err
	}
	return s.openOriginAttempt(ctx, slot, hostport, captured, m.replay)
}

// handleIntercept terminates the client TLS leg, replays the captured ALPN
// list at the origin and serves the decrypted requests (§10.5).
func (s *Server) handleIntercept(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	hostport string,
	handle *sessionHandle,
) {
	host := logHost(hostport)
	if s.mitm == nil {
		return
	}
	if s.mitm.caErr != nil {
		s.logf("event=intercept_ca_failed host=%s err=%v\n", host, s.mitm.caErr)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "interception CA failed\n")
		return
	}
	sessionStart := s.clock.Now()
	session := &mitmSession{handle: handle}
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		session.deadline = sessionStart.Add(maxAge)
	}
	defer session.release(s)
	// R71: the session deadline also cancels origin-side work, so a stalled
	// origin handshake or response cannot hold the slot past the cap.
	sessionCtx := ctx
	if !session.deadline.IsZero() {
		var cancel context.CancelFunc
		sessionCtx, cancel = context.WithDeadline(ctx, session.deadline)
		defer cancel()
	}
	// §10.5 steps 1-2: the upstream CONNECT is opened before the client leg is
	// terminated, so a failed slot or tunnel is a plain CONNECT error.
	slot, err := session.acquire(ctx, s)
	if err != nil {
		s.writeAcquireFailure(client, err)
		return
	}
	tunnel, tunnelBR, err := s.openTunnel(ctx, slot, hostport)
	if err != nil {
		s.logTransportError(hostport)
		s.writeStatus(client, http.StatusBadGateway, "Bad Gateway", nil, "upstream tunnel failed\n")
		return
	}
	// The client leg is TLS over the raw connection: the CONNECT handshake is
	// the last read through the buffered reader.
	releaseUpstreamReader(tunnelBR)
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		_ = tunnel.Close()
		return
	}
	// R70: bytes buffered past the CONNECT head are the ClientHello, not an
	// error. The capture reads through the buffered reader and the same bytes
	// are fed back to tls.Server verbatim.
	tlsSource, proceed := s.captureHandoff(ctx, client, clientBR, tunnel, session, host, sessionStart)
	if !proceed {
		return
	}
	var offered []string
	// The leaf follows the client's SNI, not the CONNECT host: a CONNECT to an
	// IP literal still has to serve a certificate for the name the client
	// verifies. The CONNECT host is only the fallback when the ClientHello
	// carries no server_name (§10.2).
	serverConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{alpnH2, alpnHTTP11},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			leaf, leafErr := s.leafForClient(host, &offered, hello)
			if leafErr != nil {
				return nil, leafErr
			}
			return &tls.Config{
				Certificates: []tls.Certificate{*leaf},
				MinVersion:   tls.VersionTLS12,
				NextProtos:   []string{alpnH2, alpnHTTP11},
			}, nil
		},
	}
	// handshake_timeout covers the client TLS handshake; the established
	// session then returns to the idle_timeout regime (§7.5).
	armHeadRead(tlsSource, s.cfg.HandshakeTimeout.Duration)
	clientTLS := tls.Server(tlsSource, serverConfig)
	handshakeErr := clientTLS.HandshakeContext(ctx)
	rearmIdle(tlsSource)
	if handshakeErr != nil {
		_ = tunnel.Close()
		s.logf("event=intercept_tls_failed host=%s err=%v\n", host, handshakeErr)
		return
	}
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		// The cap is absolute from the session start and must reach through
		// the TLS wrapper to the tracked connection (§12.3, R65).
		setSessionHard(clientTLS, sessionStart.Add(maxAge))
	}
	negotiated := clientTLS.ConnectionState().NegotiatedProtocol
	if negotiated != alpnH2 {
		negotiated = alpnHTTP11
	}
	session.establish(sessionCtx, s, hostport, tunnel, offered)
	if session.originErr != nil {
		s.logf("event=intercept_origin_failed host=%s err=%v\n", host, session.originErr)
	}
	tlsBR := bufio.NewReaderSize(clientTLS, proxyReadBuffer)
	if negotiated == alpnH2 {
		s.serveH2(sessionCtx, clientTLS, hostport, offered, session, sessionStart)
		return
	}
	s.serveMITMH1(sessionCtx, clientTLS, tlsBR, hostport, offered, session, sessionStart)
}

// leafForClient resolves the leaf for the name the client verifies: its SNI,
// or the CONNECT host when the ClientHello carries none (§10.2). It records
// the ALPN list the client offered.
func (s *Server) leafForClient(host string, offered *[]string, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	*offered = append([]string(nil), hello.SupportedProtos...)
	name := strings.TrimSpace(hello.ServerName)
	if name == "" {
		name = host
	}
	return s.mitm.leafFor(name)
}

// captureHandoff applies R70 and §15.5 step 0: it consumes the buffered
// ClientHello, decides the replay action, and either relays a non-replayable
// session byte-exactly (proceed=false) or hands tls.Server a connection that
// replays the captured bytes (proceed=true).
func (s *Server) captureHandoff(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	tunnel net.Conn,
	session *mitmSession,
	host string,
	sessionStart time.Time,
) (net.Conn, bool) {
	tlsSource := client
	if clientBR != nil {
		tlsSource = &bufferedReaderConn{Conn: client, src: clientBR}
	}
	if s.mimicry == nil || !s.cfg.Mimicry.Enabled {
		return tlsSource, true
	}
	capture, captureErr := s.mimicry.Capture(tlsSource)
	if captureErr != nil {
		s.logf("event=mimicry_capture_failed host=%s err=%v\n", host, captureErr)
		// The CONNECT 200 has already been sent to the client, so no HTTP
		// status is possible any more: closing the tunnel makes the client
		// observe an EOF (or a TLS read failure) instead of a silent hang or a
		// downgraded connection. This is the designed outcome, not a missing
		// error path.
		_ = tunnel.Close()
		return nil, false
	}
	action, _ := mimicry.Decide(capture, s.cfg.Mimicry.OnReplayFailure,
		s.cfg.Mimicry.Profile != "")
	session.replay = &sessionReplay{
		shim:       s.mimicry,
		capture:    capture,
		action:     action,
		policy:     s.cfg.Mimicry.OnReplayFailure,
		profileSet: s.cfg.Mimicry.Profile != "",
	}
	if action == mimicry.ActionPassthrough {
		// Byte-exact P0 fallback (§15.5 step 0): nothing beyond 200 has been
		// sent to the client, so relaying the captured bytes into the open
		// tunnel is exact rather than a downgrade.
		s.logf("event=mimicry_passthrough reason=%s host=%s\n", capture.Verdict, host)
		if s.mitm != nil {
			s.mitm.MimicryPassthrough(capture.Verdict)
		}
		s.relayMimicryPassthrough(ctx, client, clientBR, capture, tunnel, sessionStart)
		return nil, false
	}
	// Replay/profile continue to the client handshake and fail at the origin
	// seam where the answer is a classified 502.
	return &prefixConn{Conn: tlsSource, prefix: capture.Raw}, true
}

// bufferedReaderConn serves bytes already buffered past the CONNECT head before
// touching the socket (R70): a client that pipelines CONNECT and ClientHello
// must not be dropped.
type bufferedReaderConn struct {
	net.Conn

	src *bufio.Reader
}

func (c *bufferedReaderConn) Read(p []byte) (int, error) {
	if c.src != nil {
		return c.src.Read(p)
	}
	return c.Conn.Read(p)
}

// NetConn exposes the tracked connection to the deadline unwrapper.
func (c *bufferedReaderConn) NetConn() net.Conn { return c.Conn }

// prefixConn replays the captured ClientHello into the TLS server and then
// reads the remaining transported bytes. tls.Server sees exactly the wire
// bytes the client sent.
type prefixConn struct {
	net.Conn

	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		read := copy(p, c.prefix)
		c.prefix = c.prefix[read:]
		return read, nil
	}
	return c.Conn.Read(p)
}

// NetConn exposes the tracked connection to the deadline unwrapper.
func (c *prefixConn) NetConn() net.Conn { return c.Conn }

// sessionReplay is the immutable capture-bound replay state of one intercepted
// session (§15.5): the same spec serves every upstream connection, including
// rotation retries.
type sessionReplay struct {
	shim       mimicry.Shim
	capture    *mimicry.Capture
	action     mimicry.Action
	policy     string
	profileSet bool
}

// originDecision re-validates the stored action at the origin seam. A
// passthrough that reaches this point has already completed the client
// handshake, so it degrades to fail with reason=late (§15.5 step 6).
func (r *sessionReplay) originDecision() (mimicry.Action, error) {
	switch r.action {
	case mimicry.ActionReplay, mimicry.ActionProfile:
		return r.action, nil
	case mimicry.ActionPassthrough:
		return mimicry.DecideAfterHandshake(r.capture, r.policy, r.profileSet)
	case mimicry.ActionFail:
		return mimicry.ActionFail, mimicry.FailError(r.capture, r.policy)
	default:
		return mimicry.ActionFail, mimicry.FailError(r.capture, r.policy)
	}
}

// relayMimicryPassthrough relays a non-replayable session byte-exactly: the
// captured ClientHello is written into the open tunnel, then both directions
// stream untouched (P0, §15.5 step 0). The session cap and idle timeout still
// apply through the shared meter.
func (s *Server) relayMimicryPassthrough(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	capture *mimicry.Capture,
	tunnel net.Conn,
	sessionStart time.Time,
) {
	meter := newIdleMeter(s.cfg.IdleTimeout.Duration)
	attachMeter(client, meter)
	attachMeter(tunnel, meter)
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		meter.setHard(sessionStart.Add(maxAge))
	}
	if _, err := tunnel.Write(capture.Raw); err != nil {
		_ = tunnel.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(tunnel, clientBR)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, tunnel)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	_ = tunnel.Close()
	_ = client.Close()
	timer := time.NewTimer(proxyUpgradeRelayGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// mitmRequest is one intercepted request in a transport-neutral shape: the
// ordered head is replayed on an h1.1 origin leg, the header map on an h2 leg.
type mitmRequest struct {
	method  string
	target  string
	version string
	fields  []HeaderField
	header  http.Header
	host    string
}

func mitmRequestFromHead(head *Head, method, target, version string) *mitmRequest {
	forwarded := buildForwardedHead(method, target, version, head.Fields)
	host, _ := firstFieldValue(forwarded.Fields, "Host")
	return &mitmRequest{
		method:  method,
		target:  target,
		version: proxyStartLineHTTP11,
		fields:  forwarded.Fields,
		header:  headerFromFields(forwarded.Fields),
		host:    host,
	}
}

func mitmRequestFromHTTP(request *http.Request) *mitmRequest {
	header := make(http.Header, len(request.Header))
	for name, values := range request.Header {
		if hopByHopNames[strings.ToLower(name)] {
			continue
		}
		for _, value := range values {
			header.Add(name, value)
		}
	}
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	slices.Sort(names)
	fields := make([]HeaderField, 0, len(header)+1)
	fields = append(fields, HeaderField{Name: "Host", Value: request.Host})
	for _, name := range names {
		for _, value := range header[name] {
			fields = append(fields, HeaderField{Name: name, Value: value})
		}
	}
	return &mitmRequest{
		method:  request.Method,
		target:  request.URL.RequestURI(),
		version: proxyStartLineHTTP11,
		fields:  fields,
		header:  header,
		host:    request.Host,
	}
}

func (r *mitmRequest) h1Head() *Head {
	return &Head{Line: r.method + " " + r.target + " " + r.version, Fields: r.fields}
}

func (r *mitmRequest) h2Request(hostport string) (*http.Request, error) {
	target, err := url.ParseRequestURI(r.target)
	if err != nil {
		return nil, fmt.Errorf("rotate: intercept target %q: %w", r.target, err)
	}
	target.Scheme = schemeHTTPS
	target.Host = hostport
	header := r.header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	return &http.Request{
		Method: r.method,
		URL:    target,
		Host:   r.host,
		Header: header,
	}, nil
}

// mitmBody is the request body of one intercepted request: wire bytes from an
// h1.1 client or an already-bounded buffer from an h2 client.
type mitmBody struct {
	framing  bodyFraming
	wire     *bufio.Reader
	buffer   *replayBuffer
	raw      []byte
	rest     io.Reader
	overflow bool
	sent     bool
}

func newMITMWireBody(wire *bufio.Reader, framing bodyFraming, limit int) *mitmBody {
	return &mitmBody{framing: framing, wire: wire, buffer: newReplayBuffer(limit)}
}

func newMITMBufferedBody(prefix, tail []byte, rest io.Reader) *mitmBody {
	body := &mitmBody{raw: prefix, overflow: rest != nil}
	if rest != nil {
		body.rest = io.MultiReader(bytes.NewReader(tail), rest)
	}
	return body
}

// replayable reports whether the body can be sent again on a fresh attempt.
func (b *mitmBody) replayable() bool {
	if b.overflow {
		return false
	}
	if b.buffer != nil {
		return !b.buffer.Overflowed()
	}
	return b.rest == nil
}

// send relays the body to an h1.1 origin leg, retaining a replayable copy.
func (b *mitmBody) send(dst io.Writer) error {
	if b.sent {
		if b.rest != nil {
			return errors.New("rotate: intercept body is not replayable")
		}
		if len(b.raw) > 0 {
			_, err := dst.Write(b.raw)
			return err
		}
		if b.buffer != nil {
			_, err := dst.Write(b.buffer.Body())
			return err
		}
		return nil
	}
	b.sent = true
	if b.buffer == nil {
		if len(b.raw) > 0 {
			if _, err := dst.Write(b.raw); err != nil {
				return err
			}
		}
		if b.rest != nil {
			_, err := io.Copy(dst, b.rest)
			return err
		}
		return nil
	}
	capture := io.MultiWriter(dst, b.buffer)
	switch b.framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		_, err := io.CopyN(capture, b.wire, b.framing.length)
		return err
	case framingChunked:
		return copyChunked(capture, b.wire)
	case framingClose:
		_, err := io.Copy(capture, b.wire)
		return err
	}
	return fmt.Errorf("rotate: unsupported request framing %d", b.framing.mode)
}

// h2Reader returns the reader and declared length for an h2 origin leg. The
// second attempt of a wire body reads the retained buffer instead of the wire.
func (b *mitmBody) h2Reader() (io.ReadCloser, int64) {
	if b.sent {
		if b.rest != nil {
			return io.NopCloser(io.MultiReader(bytes.NewReader(b.raw), b.rest)), -1
		}
		if b.buffer != nil {
			retained := b.buffer.Body()
			return io.NopCloser(bytes.NewReader(retained)), int64(len(retained))
		}
		return io.NopCloser(bytes.NewReader(b.raw)), int64(len(b.raw))
	}
	b.sent = true
	if b.buffer == nil {
		if len(b.raw) == 0 && b.rest == nil {
			return http.NoBody, 0
		}
		return io.NopCloser(io.MultiReader(bytes.NewReader(b.raw), b.rest)), -1
	}
	switch b.framing.mode {
	case framingNone:
		return http.NoBody, 0
	case framingContentLength:
		return io.NopCloser(io.TeeReader(io.LimitReader(b.wire, b.framing.length), b.buffer)), b.framing.length
	case framingChunked:
		return io.NopCloser(io.TeeReader(httputil.NewChunkedReader(b.wire), b.buffer)), -1
	case framingClose:
		return io.NopCloser(io.TeeReader(b.wire, b.buffer)), -1
	}
	return http.NoBody, 0
}

// mitmAttempt is one origin exchange: an h1.1 message or an h2 stream.
type mitmAttempt struct {
	conn     net.Conn
	br       *bufio.Reader
	alpn     string
	rawHead  []byte
	head     *Head
	status   int
	header   http.Header
	framing  bodyFraming
	prefix   bodyPrefix
	h2conn   *h2ClientConn
	h2shaped mimicry.H2Conn
	h2resp   *http.Response
	start    time.Time
	replay   *sessionReplay
}

// close releases the attempt's origin connection and any unread h2 stream.
func (a *mitmAttempt) close() {
	if a.h2resp != nil {
		_ = a.h2resp.Body.Close()
	}
	if a.h2conn != nil {
		_ = a.h2conn.Close()
	}
	if a.h2shaped != nil {
		_ = a.h2shaped.Close()
	}
	if a.conn != nil {
		_ = a.conn.Close()
	}
}

// deliveryPrefix is the decoded body prefix written to a client.
func (a *mitmAttempt) deliveryPrefix() []byte {
	return a.prefix.facts
}

// handshakeBudget caps the origin handshake by handshake_timeout and by the
// session deadline (R71): a stalled handshake must not outlive the session cap.
func handshakeBudget(ctx context.Context, configured time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0
		}
		if configured <= 0 || remaining < configured {
			return remaining
		}
	}
	return configured
}

// originTLSDial performs the origin TLS client handshake over an already-open
// in-rot tunnel with exactly the client's ALPN list in the client's order
// (D21). Verification is always on. A replay session replaces only this
// handshake and never falls back to Go's crypto/tls (§15.5).
func (s *Server) originTLSDial(
	ctx context.Context,
	tunnel net.Conn,
	target string,
	alpn []string,
	replay *sessionReplay,
) (net.Conn, string, error) {
	budget := handshakeBudget(ctx, s.cfg.HandshakeTimeout.Duration)
	if replay != nil {
		return replayOriginTLSDial(ctx, tunnel, target, replay, budget)
	}
	if err := ctx.Err(); err != nil {
		_ = tunnel.Close()
		return nil, "", err
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		_ = tunnel.Close()
		return nil, "", err
	}
	var roots *x509.CertPool
	if s.mitm != nil {
		roots = s.mitm.originRoots
	}
	tlsConfig := &tls.Config{
		ServerName: host,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
		NextProtos: append([]string(nil), alpn...),
	}
	// handshake_timeout covers the origin TLS handshake; the tunnel then
	// returns to its idle_timeout regime (§7.5).
	armHeadRead(tunnel, budget)
	conn := tls.Client(tunnel, tlsConfig)
	if err = conn.HandshakeContext(ctx); err != nil {
		_ = tunnel.Close()
		return nil, "", err
	}
	rearmIdle(tunnel)
	return conn, conn.ConnectionState().NegotiatedProtocol, nil
}

// replayOriginTLSDial performs the captured ClientHello replay (§15.5 steps
// 1-5) with verification always on and ALPN exactly as captured.
func replayOriginTLSDial(
	ctx context.Context,
	tunnel net.Conn,
	target string,
	replay *sessionReplay,
	handshakeTimeout time.Duration,
) (net.Conn, string, error) {
	action, decisionErr := replay.originDecision()
	if decisionErr != nil {
		_ = tunnel.Close()
		return nil, "", decisionErr
	}
	if err := ctx.Err(); err != nil {
		_ = tunnel.Close()
		return nil, "", err
	}
	if action != mimicry.ActionReplay && action != mimicry.ActionProfile {
		_ = tunnel.Close()
		return nil, "", mimicry.FailError(replay.capture, replay.policy)
	}
	armHeadRead(tunnel, handshakeTimeout)
	conn, err := replay.shim.ReplayDial(ctx, replay.capture, target, tunnel)
	if err != nil {
		return nil, "", err
	}
	rearmIdle(tunnel)
	negotiated, ok := conn.(interface{ NegotiatedProtocol() string })
	if !ok {
		_ = conn.Close()
		return nil, "", errors.New("rotate: replay connection does not expose ALPN")
	}
	protocol := negotiated.NegotiatedProtocol()
	if replay.capture != nil {
		// R68: an origin that selects a non-h2 protocol the client did not
		// offer alone is a classified failure, never a silent h1.1.
		if err = mimicry.CheckNegotiatedALPN(replay.capture.ALPN, protocol); err != nil {
			_ = conn.Close()
			return nil, "", err
		}
	} else if protocol != alpnH2 {
		protocol = alpnHTTP11
	}
	return conn, protocol, nil
}

// originAttemptFromTunnel builds one attempt around a verified origin leg.
func (s *Server) originAttemptFromTunnel(
	ctx context.Context,
	tunnel net.Conn,
	hostport string,
	captured []string,
	replay *sessionReplay,
) (*mitmAttempt, error) {
	conn, alpn, err := s.originTLSDial(ctx, tunnel, hostport, captured, replay)
	if err != nil {
		return nil, err
	}
	// R71: every attempt conn is capped at the absolute session deadline, so a
	// handler blocked on origin I/O cannot hold the slot past max_session_age.
	if deadline, ok := ctx.Deadline(); ok {
		setSessionHard(conn, deadline)
	}
	return &mitmAttempt{conn: conn, alpn: alpn, start: s.clock.Now(), replay: replay}, nil
}

// openOriginAttempt opens one fresh in-rot tunnel and verifies the origin leg
// with exactly the client's ALPN list (§10.5 step 4).
func (s *Server) openOriginAttempt(
	ctx context.Context,
	slot *Slot,
	hostport string,
	captured []string,
	replay *sessionReplay,
) (*mitmAttempt, error) {
	tunnel, tunnelBR, err := s.openTunnel(ctx, slot, hostport)
	if err != nil {
		return nil, err
	}
	// The origin leg is TLS over the raw connection: the CONNECT handshake is the
	// last read through the buffered reader.
	releaseUpstreamReader(tunnelBR)
	return s.originAttemptFromTunnel(ctx, tunnel, hostport, captured, replay)
}

// exchangeMITM performs one request on an already-verified origin connection.
func (s *Server) exchangeMITM(
	ctx context.Context,
	attempt *mitmAttempt,
	hostport string,
	request *mitmRequest,
	body *mitmBody,
	interim io.Writer,
) error {
	attempt.start = s.clock.Now()
	if attempt.alpn == alpnH2 {
		return s.exchangeMITMH2Origin(ctx, attempt, hostport, request, body)
	}
	attempt.alpn = alpnHTTP11
	if err := writeHead(attempt.conn, request.h1Head()); err != nil {
		return err
	}
	if err := body.send(attempt.conn); err != nil {
		return err
	}
	attempt.br = bufio.NewReaderSize(attempt.conn, proxyReadBuffer)
	return s.readMITMResponse(attempt, request.method, interim)
}

func (s *Server) exchangeMITMH2Origin(
	ctx context.Context,
	attempt *mitmAttempt,
	hostport string,
	request *mitmRequest,
	body *mitmBody,
) error {
	if s.mimicryH2Enabled() && attempt.replay != nil {
		return s.exchangeMITMH2Shaped(ctx, attempt, hostport, request, body)
	}
	outgoing, err := request.h2Request(hostport)
	if err != nil {
		return err
	}
	outgoing.Body, outgoing.ContentLength = body.h2Reader()
	if outgoing.Body == http.NoBody {
		outgoing.Body = nil
	}
	// http2.Transport.NewClientConn is deprecated in favour of
	// http.Transport.NewClientConn, which cannot wrap an already-verified TLS
	// connection; the x/net constructor is the only seam for a wrapped conn.
	transport := &h2Transport{}
	clientConn, err := transport.NewClientConn(attempt.conn) //nolint:staticcheck // see comment above.
	if err != nil {
		return err
	}
	attempt.h2conn = clientConn
	// The attempt owns the body and closes it in attempt.close().
	response, err := clientConn.RoundTrip(outgoing) //nolint:bodyclose // see comment above.
	if err != nil {
		return err
	}
	attempt.h2resp = response
	attempt.status = response.StatusCode
	attempt.header = response.Header.Clone()
	prefix, complete, err := readMITMPrefix(response.Body, s.inspectLimit(bodyFraming{mode: framingNone}))
	if err != nil {
		return err
	}
	attempt.prefix = bodyPrefix{facts: prefix, raw: prefix, complete: complete}
	return nil
}

// mimicryH2Enabled reports whether the D21 shape is active: h2 is negotiated in
// MITM regardless, but only an enabled mimicry session with h2 shaping uses the
// capture-shaped client; otherwise the baseline Task 8 leg runs.
func (s *Server) mimicryH2Enabled() bool {
	return s.mimicry != nil && s.cfg.Mimicry.Enabled && s.cfg.Mimicry.H2
}

// exchangeMITMH2Shaped performs one request on the capture-shaped h2 client
// built over x/net/http2.Framer + hpack (§15.4.1). It never uses
// http2.Transport and never downgrades.
func (s *Server) exchangeMITMH2Shaped(
	ctx context.Context,
	attempt *mitmAttempt,
	hostport string,
	request *mitmRequest,
	body *mitmBody,
) error {
	client, err := attempt.replay.shim.H2Client(attempt.replay.capture)
	if err != nil {
		return err
	}
	shaped, err := client.Connect(attempt.conn)
	if err != nil {
		return err
	}
	attempt.h2shaped = shaped
	authority := request.host
	if authority == "" {
		authority = hostport
	}
	shapedRequest := &mimicry.H2Request{
		Method:        request.method,
		Scheme:        schemeHTTPS,
		Authority:     authority,
		Path:          request.target,
		ContentLength: -1,
	}
	for _, field := range request.fields {
		if strings.EqualFold(field.Name, "Host") {
			continue
		}
		shapedRequest.Headers = append(shapedRequest.Headers,
			mimicry.H2Header{Name: field.Name, Value: field.Value})
	}
	reader, length := body.h2Reader()
	if reader != http.NoBody {
		shapedRequest.Body = reader
		shapedRequest.ContentLength = length
	}
	response, err := shaped.RoundTrip(ctx, shapedRequest)
	if err != nil {
		return err
	}
	attempt.h2resp = &http.Response{
		StatusCode:    response.Status,
		Header:        response.Headers.Clone(),
		Body:          response.Body,
		ContentLength: -1,
	}
	if encoded := response.Headers.Get("Content-Length"); encoded != "" {
		if parsed, parseErr := strconv.ParseInt(encoded, 10, 64); parseErr == nil {
			attempt.h2resp.ContentLength = parsed
		}
	}
	attempt.status = response.Status
	attempt.header = response.Headers.Clone()
	prefix, complete, err := readMITMPrefix(response.Body, s.inspectLimit(bodyFraming{mode: framingNone}))
	if err != nil {
		return err
	}
	attempt.prefix = bodyPrefix{facts: prefix, raw: prefix, complete: complete}
	return nil
}

// mitmOriginStatus maps a failed origin establishment to the status the inner
// request gets: a pool failure is retryable, a TLS failure is fatal (§10.4).
func mitmOriginStatus(err error) int {
	if errors.Is(err, ErrExhausted) || errors.Is(err, ErrPoolEmpty) {
		return http.StatusServiceUnavailable
	}
	return http.StatusBadGateway
}

// mitmOriginBody is the plain-text body matching mitmOriginStatus.
func mitmOriginBody(err error) string {
	if errors.Is(err, ErrExhausted) || errors.Is(err, ErrPoolEmpty) {
		return "rotation pool exhausted\n"
	}
	return "origin TLS failed\n"
}

// readMITMPrefix reads up to limit body bytes, reporting whether the body ended.
func readMITMPrefix(reader io.Reader, limit int) ([]byte, bool, error) {
	if limit <= 0 {
		return nil, false, nil
	}
	buf := make([]byte, limit)
	read, err := io.ReadFull(reader, buf)
	switch {
	case err == nil:
		return buf[:read], false, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:read], true, nil
	default:
		return nil, false, err
	}
}

// readMITMResponse reads the final origin response, relaying interim answers.
func (s *Server) readMITMResponse(attempt *mitmAttempt, method string, interim io.Writer) error {
	for {
		raw, head, err := readRawHead(attempt.br)
		if err != nil {
			return err
		}
		status, err := headStatus(head.Line)
		if err != nil {
			return err
		}
		if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
			if interim != nil {
				if _, err = interim.Write(raw); err != nil {
					return err
				}
			}
			continue
		}
		framing, err := responseFraming(head, status, method)
		if err != nil {
			return err
		}
		attempt.rawHead = raw
		attempt.head = head
		attempt.status = status
		attempt.framing = framing
		attempt.header = headerFromFields(head.Fields)
		if status == http.StatusSwitchingProtocols {
			return nil
		}
		prefix, err := readResponsePrefix(attempt.br, framing, s.inspectLimit(framing))
		if err != nil {
			return err
		}
		attempt.prefix = prefix
		return nil
	}
}

// mitmFacts builds the trigger input of one intercepted attempt.
func (s *Server) mitmFacts(attempt *mitmAttempt, sessionStart time.Time, requestNumber int) Facts {
	headers := attempt.header
	if headers == nil {
		headers = make(http.Header)
	}
	response := http.Response{Header: headers} //nolint:exhaustruct // only Header feeds Cookies().
	return Facts{
		Status:     attempt.status,
		Headers:    headers,
		Cookies:    response.Cookies(),
		BodyPrefix: attempt.deliveryPrefix(),
		TTFB:       s.clock.Now().Sub(attempt.start),
		SessionAge: s.clock.Now().Sub(sessionStart),
		Requests:   requestNumber,
	}
}

// checkUAMismatch logs event=mimicry_ua_mismatch at most once per session when
// the first request's User-Agent claims a family other than the captured one.
// It never changes the replay, the profile, or the shape (§15.6.2).
func (s *Server) checkUAMismatch(session *mitmSession, hostport, userAgent string) {
	if session == nil || session.replay == nil || session.replay.capture == nil {
		return
	}
	capture := session.replay.capture
	claimed, mismatch := mimicry.UAMismatch(capture, userAgent)
	if !mismatch {
		return
	}
	session.uaOnce.Do(func() {
		s.logf("event=mimicry_ua_mismatch host=%s captured=%s ua=%s\n",
			logHost(hostport), capture.FamilyName(), claimed)
	})
}

// headerFieldValue returns the first field with the given name, ignoring case.
func headerFieldValue(fields []HeaderField, name string) string {
	for _, field := range fields {
		if strings.EqualFold(field.Name, name) {
			return field.Value
		}
	}
	return ""
}

// serveMITMH1 runs the ordered HTTP/1.1 loop inside the intercepted session.
func (s *Server) serveMITMH1(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	hostport string,
	captured []string,
	session *mitmSession,
	sessionStart time.Time,
) {
	for {
		_, head, err := readRawHead(clientBR)
		if err != nil {
			return
		}
		method, target, version, err := parseRequestLine(head.Line)
		if err != nil {
			s.writeMITMStatus(client, http.StatusBadRequest, "malformed request line\n")
			return
		}
		s.checkUAMismatch(session, hostport, headerFieldValue(head.Fields, "User-Agent"))
		framing, err := requestFraming(head)
		if err != nil {
			s.writeMITMStatus(client, http.StatusBadRequest, "invalid request framing\n")
			return
		}
		if !s.serveMITMH1Request(ctx, client, clientBR, hostport, captured, session, sessionStart,
			head, method, target, version, framing) {
			return
		}
	}
}

func (s *Server) serveMITMH1Request(
	ctx context.Context,
	client net.Conn,
	clientBR *bufio.Reader,
	hostport string,
	captured []string,
	session *mitmSession,
	sessionStart time.Time,
	head *Head,
	method, target, version string,
	framing bodyFraming,
) bool {
	requestNumber := int(session.requests.Add(1))
	// Control-plane rotation boundary (§12.2): one re-point per epoch bump per
	// session, before this request dials its origin.
	session.repoint(ctx, s)
	retryDeadline := s.clock.Now().Add(s.cfg.RetryDeadline.Duration)
	retries := 0
	request := mitmRequestFromHead(head, method, target, version)
	body := newMITMWireBody(clientBR, framing, clampBytes(s.cfg.MaxReplayBody.Bytes))
	var opened *establishedTunnel

	for {
		attempt, err := s.h1OriginAttempt(ctx, session, opened, hostport, captured)
		if err != nil {
			s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
			s.writeMITMStatus(client, mitmOriginStatus(err), mitmOriginBody(err))
			return false
		}
		if err = s.exchangeMITM(ctx, attempt, hostport, request, body, client); err != nil {
			attempt.close()
			s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
			s.writeMITMStatus(client, mitmOriginStatus(err), mitmOriginBody(err))
			return false
		}
		if attempt.status == http.StatusSwitchingProtocols {
			s.logf("event=intercept_upgrade_opaque host=%s\n", logHost(hostport))
			session.markOpaque()
			s.relayMITMUpgrade(client, clientBR, attempt, sessionStart)
			return false
		}
		trigger := s.firstTrigger(s.mitmFacts(attempt, sessionStart, requestNumber))
		if s.mitmReplayable(trigger, body, retries, retryDeadline) {
			s.logf("event=rotation_replay transport=h1.1 method=%s host=%s attempt=%d\n",
				method, logHost(hostport), retries+2)
			s.engine.counters.Retries.Add(1)
			attempt.close()
			retries++
			opened, err = session.rotateEstablished(ctx, s, trigger.Name, hostport)
			if err != nil {
				s.answerH1RotationFailure(client, hostport, err)
				return false
			}
			continue
		}
		if err = s.deliverMITMToH1(client, attempt); err != nil {
			attempt.close()
			return false
		}
		if trigger == nil {
			trigger = s.committedTrigger(attempt, sessionStart, requestNumber)
			if trigger != nil {
				s.engine.counters.ReplaySkipped.Add(1)
				s.engine.counters.SkipByReason.Add("committed")
				s.logf("event=rotation_replay_skipped reason=committed\n")
			}
		}
		keepAlive := s.clientKeepAlive(head, responseHeadOf(attempt), version)
		if attempt.alpn == alpnH2 && attempt.h2resp != nil && attempt.h2resp.ContentLength < 0 {
			keepAlive = false
		}
		attempt.close()
		if trigger != nil {
			if err = session.rotate(ctx, s, trigger.Name); err != nil {
				return false
			}
		}
		return keepAlive
	}
}

// h1OriginAttempt returns the origin attempt for one h1 request attempt: the
// tunnel the rotation opened for a replay, or a session-scoped connection.
func (s *Server) h1OriginAttempt(
	ctx context.Context,
	session *mitmSession,
	opened *establishedTunnel,
	hostport string,
	captured []string,
) (*mitmAttempt, error) {
	if opened != nil {
		return s.originAttemptFromTunnel(ctx, opened.conn, hostport, captured, session.replay)
	}
	return session.nextOrigin(ctx, s, hostport, captured)
}

// answerH1RotationFailure writes the client answer for a failed replay
// rotation: a failed establishment is an origin-connection failure, any other
// rotation error is a 503.
func (s *Server) answerH1RotationFailure(client net.Conn, hostport string, err error) {
	if errors.Is(err, errEstablishTunnel) {
		s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
		s.writeMITMStatus(client, mitmOriginStatus(err), mitmOriginBody(err))
		return
	}
	s.logf("event=rotation_failed reason=rotate host=%s\n", logHost(hostport))
	s.writeMITMStatus(client, http.StatusServiceUnavailable, "rotation failed\n")
}

// mitmReplayable is the replay gate for one intercepted attempt: the same
// canReplay decision as the plain pipeline, before any byte reached the client.
func (s *Server) mitmReplayable(
	trigger *Trigger,
	body *mitmBody,
	retries int,
	retryDeadline time.Time,
) bool {
	if trigger == nil {
		return false
	}
	return canReplay(replayDecision{
		SilentSwap:   s.silentSwapEffective(trigger),
		BodyBuffered: body.replayable(),
		BytesWritten: 0,
		Retries:      retries,
		MaxRetries:   s.cfg.MaxRetries,
		Now:          s.clock.Now(),
		Deadline:     retryDeadline,
	})
}

// committedTrigger evaluates the completion facts after the response is
// delivered: a fire there can no longer replay (§9.3).
func (s *Server) committedTrigger(attempt *mitmAttempt, sessionStart time.Time, requestNumber int) *Trigger {
	completion := s.mitmFacts(attempt, sessionStart, requestNumber)
	completion.Total = s.clock.Now().Sub(attempt.start)
	return s.firstTrigger(completion)
}

// responseHeadOf returns a non-nil head for the keep-alive decision.
func responseHeadOf(attempt *mitmAttempt) *Head {
	if attempt.head != nil {
		return attempt.head
	}
	return &Head{}
}

// relayMITMUpgrade passes the 101 through and turns the rest of the session
// into an opaque relay (§10.5 step 7). Both legs are moved onto one meter so
// idle_timeout and the absolute session cap cover the wrapped TLS connections.
func (s *Server) relayMITMUpgrade(
	client net.Conn,
	clientBR *bufio.Reader,
	attempt *mitmAttempt,
	sessionStart time.Time,
) {
	meter := newIdleMeter(s.cfg.IdleTimeout.Duration)
	attachMeter(client, meter)
	attachMeter(attempt.conn, meter)
	if maxAge := s.cfg.MaxSessionAge.Duration; maxAge > 0 {
		meter.setHard(sessionStart.Add(maxAge))
	}
	if _, err := client.Write(attempt.rawHead); err != nil {
		attempt.close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(attempt.conn, clientBR)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, attempt.br)
		done <- struct{}{}
	}()
	<-done
	attempt.close()
	_ = client.Close()
	timer := time.NewTimer(proxyUpgradeRelayGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// deliverMITMToH1 writes one origin response to the intercepted h1.1 client.
func (s *Server) deliverMITMToH1(client net.Conn, attempt *mitmAttempt) error {
	if attempt.alpn == alpnH2 {
		return s.deliverH2ToH1(client, attempt)
	}
	plain := &plainAttempt{
		rawHead: attempt.rawHead,
		head:    attempt.head,
		status:  attempt.status,
		framing: attempt.framing,
	}
	return s.deliverResponse(client, attempt.br, plain, attempt.prefix)
}

func (s *Server) deliverH2ToH1(client net.Conn, attempt *mitmAttempt) error {
	fields := responseFields(attempt.header)
	closeDelimited := attempt.h2resp != nil && attempt.h2resp.ContentLength < 0
	if _, ok := firstFieldValue(fields, "Content-Length"); !ok && closeDelimited {
		fields = append(fields, HeaderField{Name: "Connection", Value: "close"})
	}
	head := &Head{
		Line:   fmt.Sprintf("%s %d %s", proxyStartLineHTTP11, attempt.status, http.StatusText(attempt.status)),
		Fields: fields,
	}
	if err := writeHead(client, head); err != nil {
		return err
	}
	if _, err := client.Write(attempt.deliveryPrefix()); err != nil {
		return err
	}
	if attempt.h2resp == nil {
		return nil
	}
	_, err := io.Copy(client, attempt.h2resp.Body)
	return err
}

// deliverMITMToH2 writes one origin response to an h2 stream. Nothing is
// written before the replay decision, so the first DATA frame is the commit.
func (s *Server) deliverMITMToH2(w http.ResponseWriter, attempt *mitmAttempt) error {
	header := w.Header()
	for name, values := range attempt.header {
		if hopByHopNames[strings.ToLower(name)] {
			continue
		}
		for _, value := range values {
			header.Add(name, value)
		}
	}
	w.WriteHeader(attempt.status)
	if _, err := w.Write(attempt.deliveryPrefix()); err != nil {
		return err
	}
	if attempt.h2resp != nil {
		_, err := io.Copy(w, attempt.h2resp.Body)
		return err
	}
	return s.copyH1BodyToH2(w, attempt)
}

// copyH1BodyToH2 relays the rest of an h1.1 origin body as h2 DATA frames.
func (s *Server) copyH1BodyToH2(w io.Writer, attempt *mitmAttempt) error {
	switch attempt.framing.mode {
	case framingNone:
		return nil
	case framingContentLength:
		remaining := attempt.framing.length - int64(len(attempt.prefix.facts))
		if remaining <= 0 {
			return nil
		}
		return relayContentLength(w, attempt.br, remaining)
	case framingChunked:
		decoded := httputil.NewChunkedReader(io.MultiReader(bytes.NewReader(attempt.prefix.raw), attempt.br))
		if _, err := io.CopyN(io.Discard, decoded, int64(len(attempt.prefix.facts))); err != nil {
			return err
		}
		_, err := io.Copy(w, decoded)
		return err
	case framingClose:
		_, err := io.Copy(w, attempt.br)
		return err
	}
	return fmt.Errorf("rotate: unsupported response framing %d", attempt.framing.mode)
}

// serveH2 serves the intercepted client's h2 streams concurrently.
func (s *Server) serveH2(
	ctx context.Context,
	client net.Conn,
	hostport string,
	captured []string,
	session *mitmSession,
	sessionStart time.Time,
) {
	// http2.Server.ServeConn is deprecated in favour of http.Server.Serve,
	// which cannot take over an existing TLS connection; this is the only seam.
	server := &h2Server{}
	//nolint:staticcheck // x/net/http2 is the only seam over an existing TLS conn.
	server.ServeConn(client, &h2ServeConnOpts{
		Context: ctx,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if !session.streams.begin() {
				return
			}
			defer session.streams.done()
			s.handleMITMH2Stream(ctx, w, request, hostport, captured, session, sessionStart)
		}),
	})
	session.streams.closeAndWait()
}

func (s *Server) handleMITMH2Stream(
	ctx context.Context,
	w http.ResponseWriter,
	request *http.Request,
	hostport string,
	captured []string,
	session *mitmSession,
	sessionStart time.Time,
) {
	requestNumber := int(session.requests.Add(1))
	// Control-plane rotation boundary (§12.2): the mutex inside repoint makes
	// concurrent streams rotate exactly once per epoch bump; streams already
	// holding an attempt keep their connection.
	session.repoint(ctx, s)
	body, err := s.readMITMH2Body(request.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	_ = request.Body.Close()
	intercepted := mitmRequestFromHTTP(request)
	s.checkUAMismatch(session, hostport, request.Header.Get("User-Agent"))
	retryDeadline := s.clock.Now().Add(s.cfg.RetryDeadline.Duration)
	retries := 0
	var opened *establishedTunnel
	for {
		var attempt *mitmAttempt
		if opened != nil {
			attempt, err = s.originAttemptFromTunnel(ctx, opened.conn, hostport, captured, session.replay)
		} else {
			attempt, err = session.nextOrigin(ctx, s, hostport, captured)
		}
		if err != nil {
			s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
			w.WriteHeader(mitmOriginStatus(err))
			return
		}
		if err = s.exchangeMITM(ctx, attempt, hostport, intercepted, body, nil); err != nil {
			attempt.close()
			s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
			w.WriteHeader(mitmOriginStatus(err))
			return
		}
		trigger := s.firstTrigger(s.mitmFacts(attempt, sessionStart, requestNumber))
		if s.mitmReplayable(trigger, body, retries, retryDeadline) {
			// R72: %s is stream=<id> when the id is observable. Go's
			// http2.Server.ServeConn never surfaces it to the handler, so the
			// field is logged as "unavailable" rather than silently dropped.
			s.logf("event=rotation_replay transport=h2 stream=%s method=%s host=%s attempt=%d\n",
				s.h2StreamID(request), request.Method, logHost(hostport), retries+2)
			s.engine.counters.Retries.Add(1)
			attempt.close()
			retries++
			opened, err = session.rotateEstablished(ctx, s, trigger.Name, hostport)
			if err != nil {
				if errors.Is(err, errEstablishTunnel) {
					// The replacement tunnel failed to open: the same answer
					// as any other origin-connection failure.
					s.logf("event=intercept_origin_failed host=%s err=%v\n", logHost(hostport), err)
					w.WriteHeader(mitmOriginStatus(err))
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			continue
		}
		if err = s.deliverMITMToH2(w, attempt); err != nil {
			attempt.close()
			return
		}
		if trigger == nil {
			completion := s.mitmFacts(attempt, sessionStart, requestNumber)
			completion.Total = s.clock.Now().Sub(attempt.start)
			if fired := s.firstTrigger(completion); fired != nil {
				trigger = fired
				s.engine.counters.ReplaySkipped.Add(1)
				s.engine.counters.SkipByReason.Add("committed")
				s.logf("event=rotation_replay_skipped reason=committed\n")
			}
		}
		attempt.close()
		if trigger != nil {
			if err = session.rotate(ctx, s, trigger.Name); err != nil {
				return
			}
		}
		return
	}
}

// h2StreamID reports the client-initiated h2 stream id for a replay log line
// (§9.7). net/http's h2 server does not expose the id to a handler and offers
// no hijack seam, so the value is documented as unavailable (R72) instead of
// being guessed from frame arrival order, which is wrong under concurrency.
func (s *Server) h2StreamID(*http.Request) string {
	return "unavailable"
}

// readMITMH2Body buffers up to max_replay_body and streams the remainder.
func (s *Server) readMITMH2Body(source io.Reader) (*mitmBody, error) {
	limit := clampBytes(s.cfg.MaxReplayBody.Bytes)
	buffered := make([]byte, limit+1)
	read, err := io.ReadFull(source, buffered)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if read <= limit {
		return newMITMBufferedBody(buffered[:read], nil, nil), nil
	}
	return newMITMBufferedBody(buffered[:limit], buffered[limit:], source), nil
}

// writeMITMStatus answers an error inside the already-terminated h1.1 client
// leg. h2 errors are answered on the stream (w.WriteHeader) instead.
func (s *Server) writeMITMStatus(client net.Conn, status int, body string) {
	// The session cap can expire exactly when an origin-side failure has to be
	// reported; give the classified error response its own write budget.
	if dc := unwrapDeadlineConn(client); dc != nil {
		dc.freshWriteDeadline(s.cfg.IdleTimeout.Duration)
	}
	s.writeStatus(client, status, http.StatusText(status), nil, body)
}

// headerFromFields builds the header view of an ordered h1.1 head.
func headerFromFields(fields []HeaderField) http.Header {
	header := make(http.Header, len(fields))
	for _, field := range fields {
		header.Add(field.Name, field.Value)
	}
	return header
}

// responseFields converts an h2 response header map to an ordered h1.1 field
// list, dropping connection-specific fields.
func responseFields(header http.Header) []HeaderField {
	fields := make([]HeaderField, 0, len(header))
	for name, values := range header {
		if hopByHopNames[strings.ToLower(name)] {
			continue
		}
		for _, value := range values {
			fields = append(fields, HeaderField{Name: name, Value: value})
		}
	}
	slices.SortFunc(fields, func(left, right HeaderField) int {
		return strings.Compare(left.Name, right.Name)
	})
	return fields
}
