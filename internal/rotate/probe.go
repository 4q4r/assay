package rotate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"
)

// Bounded probe/extract request defaults (§6.5.4).
// schemeHTTP and schemeHTTPS name the two probe transport paths; the ordered
// writer and the h2 pseudo-header scheme share them.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

const (
	probeDefaultTimeout      = 10 * time.Second
	probeDefaultResponseBody = 64 << 10
	probeReadBufferBytes     = 16 << 10
	probeQueueFactor         = 2
	probeRetryDelay          = 250 * time.Millisecond
	probeProxyAuthPrefix     = "Basic "
	probeMaxRedirects        = 5
)

// ProbeRequest is the bounded HTTP request shared by probes and from=request
// extracts (§17.5): only http/https, size-capped, redirects off unless the
// config opts in.
type ProbeRequest struct {
	URL             string
	Method          string
	Headers         map[string]string
	Body            []byte
	Timeout         time.Duration
	MaxResponseBody uint64
	FollowRedirects bool
}

// ProbeResult is the bounded response observation a probe matcher or extract
// selector consumes.
type ProbeResult struct {
	Status     int
	Headers    http.Header
	Cookies    []*http.Cookie
	BodyPrefix []byte
	TTFB       time.Duration
	Total      time.Duration
}

// newProbeRequest validates the configured request. A nil table is allowed
// (a trigger-sourced extract has no request); the caller decides whether the
// kind requires one.
func newProbeRequest(cfg *config.ProbeRequestConfig) (*ProbeRequest, error) {
	if cfg == nil {
		return nil, nil
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("request url %q: %w", cfg.URL, err)
	}
	switch parsed.Scheme {
	case schemeHTTP, schemeHTTPS:
	default:
		return nil, fmt.Errorf("request url %q must use http or https", cfg.URL)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("request url %q has no host", cfg.URL)
	}
	method := cfg.Method
	if method == "" {
		method = http.MethodGet
	}
	request := &ProbeRequest{
		URL:             cfg.URL,
		Method:          strings.ToUpper(method),
		Body:            []byte(cfg.Body),
		Timeout:         cfg.Timeout.Duration,
		MaxResponseBody: cfg.MaxResponseBody.Bytes,
		FollowRedirects: cfg.FollowRedirects,
	}
	if request.Timeout <= 0 {
		request.Timeout = probeDefaultTimeout
	}
	if request.MaxResponseBody == 0 {
		request.MaxResponseBody = probeDefaultResponseBody
	}
	if len(cfg.Headers) > 0 {
		request.Headers = make(map[string]string, len(cfg.Headers))
		maps.Copy(request.Headers, cfg.Headers)
	}
	return request, nil
}

func (r *ProbeRequest) applyDefaults() {
	if r.Timeout <= 0 {
		r.Timeout = probeDefaultTimeout
	}
	if r.MaxResponseBody == 0 {
		r.MaxResponseBody = probeDefaultResponseBody
	}
	if r.Method == "" {
		r.Method = http.MethodGet
	}
}

// doProbe issues the bounded request chain through the node's exit. A response
// is read directly from the proxy connection, so a redirect is followed only
// when follow_redirects is set: at most probeMaxRedirects hops, http/https
// targets only, the response body cap re-applied per hop, and the same
// reserved slot/exit for every hop.
func (e *Engine) doProbe(ctx context.Context, slot *Slot, request ProbeRequest) (ProbeResult, error) {
	request.applyDefaults()
	current := request
	for followed := 0; ; {
		result, err := e.probeHop(ctx, slot, current)
		if err != nil {
			return ProbeResult{}, err
		}
		if !request.FollowRedirects || !isRedirectStatus(result.Status) {
			return result, nil
		}
		location := result.Headers.Get("Location")
		if location == "" {
			return result, nil
		}
		if followed >= probeMaxRedirects {
			return ProbeResult{}, fmt.Errorf(
				"rotate: probe exceeded %d redirects", probeMaxRedirects)
		}
		target, err := resolveProbeRedirect(current.URL, location)
		if err != nil {
			return ProbeResult{}, err
		}
		followed++
		// The loop stays GET on every hop, so a redirect target never receives
		// the configured request body.
		current.URL = target
		current.Method = http.MethodGet
		current.Body = nil
	}
}

// probeHop issues one bounded request through the node's exit on its own
// connection. Redirects are handled by doProbe, never here.
//
// Every hop dials the rotation inbound and speaks the target scheme itself
// (§15.7): an HTTPS target is tunneled with CONNECT and carries a real origin
// TLS handshake, an HTTP target stays absolute-form for in-rot to route. The
// hop never reuses a client session, cookie jar or credentials beyond the
// configured headers plus the reserved slot's tunnel credential.
func (e *Engine) probeHop(ctx context.Context, slot *Slot, request ProbeRequest) (ProbeResult, error) {
	if e.dialProbe == nil {
		return ProbeResult{}, errors.New("rotate: probe dialer is not configured")
	}
	target, err := url.Parse(request.URL)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe url %q: %w", request.URL, err)
	}
	conn, err := e.dialProbe(ctx, slot)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe dial: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := e.clock.Now().Add(request.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe deadline: %w", err)
	}

	start := e.clock.Now()
	var result ProbeResult
	switch target.Scheme {
	case schemeHTTPS:
		result, err = e.probeHTTPS(ctx, slot, conn, target, request, start)
	case schemeHTTP:
		result, err = e.probeHTTP(slot, conn, target, request, start)
	default:
		err = fmt.Errorf("rotate: probe url %q must use http or https", request.URL)
	}
	if err != nil {
		return ProbeResult{}, err
	}
	result.Total = e.clock.Now().Sub(start)
	return result, nil
}

// probeHostPort returns the CONNECT authority for an HTTPS target.
func probeHostPort(target *url.URL) (string, error) {
	host := target.Hostname()
	if host == "" {
		return "", fmt.Errorf("rotate: probe url %q has no host", target.String())
	}
	port := target.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port), nil
}

// probeAuthHeader builds the reserved slot's Basic tunnel credential.
func probeAuthHeader(slot *Slot) (string, error) {
	if slot == nil {
		return "", errors.New("rotate: probe request has no slot")
	}
	return probeProxyAuthPrefix + base64.StdEncoding.EncodeToString([]byte(slot.User+":"+slot.Pass)), nil
}

// probeConfiguredFields returns the configured request headers in
// deterministic name order. Host, Content-Length and Proxy-Authorization are
// never taken from the table: the transport sets the first two itself and the
// tunnel credential must never reach the origin (§15.7).
func probeConfiguredFields(request ProbeRequest) []HeaderField {
	names := make([]string, 0, len(request.Headers))
	for name := range request.Headers {
		switch {
		case strings.EqualFold(name, "Host"),
			strings.EqualFold(name, "Content-Length"),
			strings.EqualFold(name, "Proxy-Authorization"):
		default:
			names = append(names, name)
		}
	}
	slices.Sort(names)
	fields := make([]HeaderField, 0, len(names)+1)
	for _, name := range names {
		fields = append(fields, HeaderField{Name: name, Value: request.Headers[name]})
	}
	if len(request.Body) > 0 {
		fields = append(fields, HeaderField{Name: "Content-Length", Value: strconv.Itoa(len(request.Body))})
	}
	return fields
}

// probeOriginHead assembles one origin request head: Host first, then the
// configured fields in deterministic order. targetURI is origin-form for a
// tunneled request and absolute-form for a plaintext proxy request.
func probeOriginHead(method, targetURI, host string, request ProbeRequest) *Head {
	fields := make([]HeaderField, 0, len(request.Headers)+2)
	fields = append(fields, HeaderField{Name: "Host", Value: host})
	fields = append(fields, probeConfiguredFields(request)...)
	return &Head{Line: method + " " + targetURI + " " + proxyStartLineHTTP11, Fields: fields}
}

// probeHTTP sends one absolute-form request through the rotation inbound and
// reads the origin response over the plaintext leg.
func (e *Engine) probeHTTP(
	slot *Slot, conn net.Conn, target *url.URL, request ProbeRequest, start time.Time,
) (ProbeResult, error) {
	auth, err := probeAuthHeader(slot)
	if err != nil {
		return ProbeResult{}, err
	}
	head := probeOriginHead(request.Method, target.String(), target.Host, request)
	head.Fields = append(head.Fields, HeaderField{Name: "Proxy-Authorization", Value: auth})
	if err := writeHead(conn, head); err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe write: %w", err)
	}
	if err := writeProbeBody(conn, request); err != nil {
		return ProbeResult{}, err
	}
	return e.readProbeResponse(conn, request, start)
}

// probeHTTPS tunnels to the target with CONNECT, performs the origin TLS
// handshake and then issues the request on the negotiated protocol.
func (e *Engine) probeHTTPS(
	ctx context.Context, slot *Slot, conn net.Conn, target *url.URL, request ProbeRequest, start time.Time,
) (ProbeResult, error) {
	hostport, err := probeHostPort(target)
	if err != nil {
		return ProbeResult{}, err
	}
	auth, err := probeAuthHeader(slot)
	if err != nil {
		return ProbeResult{}, err
	}
	connect := &Head{
		Line: http.MethodConnect + " " + hostport + " " + proxyStartLineHTTP11,
		Fields: []HeaderField{
			{Name: "Host", Value: hostport},
			{Name: "Proxy-Authorization", Value: auth},
		},
	}
	if err := writeHead(conn, connect); err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe CONNECT write: %w", err)
	}
	tunnel, err := probeReadConnect(conn, hostport)
	if err != nil {
		return ProbeResult{}, err
	}
	origin, capture, err := e.probeOriginTLS(ctx, tunnel, hostport)
	if err != nil {
		return ProbeResult{}, err
	}
	switch protocol := probeNegotiatedProtocol(origin); protocol {
	case alpnH2:
		return e.probeHTTPSH2(ctx, origin, capture, target, request, start)
	case "", alpnHTTP11:
	default:
		// The ordered h1.1 writer only speaks http/1.1; any other selection is
		// a loud failure rather than a silent protocol violation.
		return ProbeResult{}, fmt.Errorf("rotate: probe origin selected unsupported ALPN %q", protocol)
	}
	head := probeOriginHead(request.Method, target.RequestURI(), target.Host, request)
	if err := writeHead(origin, head); err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe origin write: %w", err)
	}
	if err := writeProbeBody(origin, request); err != nil {
		return ProbeResult{}, err
	}
	return e.readProbeResponse(origin, request, start)
}

// writeProbeBody writes the configured request body exactly once. The length
// was already announced by probeOriginHead.
func writeProbeBody(w io.Writer, request ProbeRequest) error {
	if len(request.Body) == 0 {
		return nil
	}
	if _, err := w.Write(request.Body); err != nil {
		return fmt.Errorf("rotate: probe body write: %w", err)
	}
	return nil
}

// probeReadConnect reads the rotation inbound's CONNECT answer and returns the
// tunnel continuation. Every byte past the response head belongs to the origin
// TLS handshake, so the tunnel is served through the same buffered reader.
func probeReadConnect(conn net.Conn, hostport string) (net.Conn, error) {
	reader := bufio.NewReaderSize(conn, probeReadBufferBytes)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("rotate: probe CONNECT read: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rotate: probe CONNECT %s answered %d", hostport, response.StatusCode)
	}
	// A CONNECT 200 carries no message body; framing headers here would make
	// the response object consume tunnel bytes, so they are refused loudly.
	if response.ContentLength > 0 || len(response.TransferEncoding) > 0 {
		return nil, fmt.Errorf("rotate: probe CONNECT %s carried a message body", hostport)
	}
	return &bufferedReaderConn{Conn: conn, src: reader}, nil
}

// probeOriginTLS performs the origin handshake for an internal request (§15.7).
// With the mimicry shim enabled the ClientHello is a recent capture for the
// same host or the configured profile — never Go's default; without it the
// probe uses Go's verified handshake with the system roots and offers http/1.1
// only, because no shaped h2 client exists on that path.
func (e *Engine) probeOriginTLS(
	ctx context.Context, tunnel net.Conn, hostport string,
) (net.Conn, *mimicry.Capture, error) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, nil, fmt.Errorf("rotate: probe target %q: %w", hostport, err)
	}
	if e.mimicry != nil && e.cfg.MimicryEnabled {
		origin, capture, dialErr := e.mimicry.InternalReplayDial(ctx, hostport, tunnel)
		if dialErr != nil {
			return nil, nil, fmt.Errorf("rotate: probe internal replay: %w", dialErr)
		}
		return origin, capture, nil
	}
	config := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{alpnHTTP11},
	}
	origin := tls.Client(tunnel, config)
	if err := origin.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("rotate: probe origin handshake: %w", err)
	}
	return origin, nil, nil
}

// probeNegotiatedProtocol returns the ALPN the origin selected. The replay shim
// exposes it through NegotiatedProtocol; crypto/tls through ConnectionState.
func probeNegotiatedProtocol(conn net.Conn) string {
	if negotiated, ok := conn.(interface{ NegotiatedProtocol() string }); ok {
		return negotiated.NegotiatedProtocol()
	}
	if tlsConn, ok := conn.(*tls.Conn); ok {
		return tlsConn.ConnectionState().NegotiatedProtocol
	}
	return ""
}

// probeHTTPSH2 issues one request on the capture-shaped h2 client (§15.4.1).
// The capture handed back by InternalReplayDial keeps the h2 shape in the same
// family as the replayed ClientHello; a nil capture is the profile fallback.
func (e *Engine) probeHTTPSH2(
	ctx context.Context, origin net.Conn, capture *mimicry.Capture,
	target *url.URL, request ProbeRequest, start time.Time,
) (ProbeResult, error) {
	if e.mimicry == nil {
		return ProbeResult{}, errors.New("rotate: probe origin selected h2 without a mimicry client")
	}
	client, err := e.mimicry.H2Client(capture)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe h2 client: %w", err)
	}
	shaped, err := client.Connect(origin)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe h2 connect: %w", err)
	}
	defer func() { _ = shaped.Close() }()
	shapedRequest := &mimicry.H2Request{
		Method:        request.Method,
		Scheme:        schemeHTTPS,
		Authority:     target.Host,
		Path:          target.RequestURI(),
		ContentLength: -1,
	}
	for _, field := range probeConfiguredFields(request) {
		shapedRequest.Headers = append(shapedRequest.Headers,
			mimicry.H2Header{Name: field.Name, Value: field.Value})
	}
	if len(request.Body) > 0 {
		shapedRequest.Body = bytes.NewReader(request.Body)
		shapedRequest.ContentLength = int64(len(request.Body))
	}
	response, err := shaped.RoundTrip(ctx, shapedRequest)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe h2 round trip: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	ttfb := e.clock.Now().Sub(start)
	body, err := readBoundedBody(response.Body, request.MaxResponseBody)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe body: %w", err)
	}
	headers := response.Headers.Clone()
	return ProbeResult{
		Status:     response.Status,
		Headers:    headers,
		Cookies:    (&http.Response{Header: headers}).Cookies(),
		BodyPrefix: body,
		TTFB:       ttfb,
	}, nil
}

// readProbeResponse reads one bounded h1.1 response from the origin leg.
func (e *Engine) readProbeResponse(
	conn net.Conn, request ProbeRequest, start time.Time,
) (ProbeResult, error) {
	reader := bufio.NewReaderSize(conn, probeReadBufferBytes)
	response, err := http.ReadResponse(reader, &http.Request{Method: request.Method})
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe read: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	ttfb := e.clock.Now().Sub(start)
	body, err := readBoundedBody(response.Body, request.MaxResponseBody)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: probe body: %w", err)
	}
	return ProbeResult{
		Status:     response.StatusCode,
		Headers:    response.Header.Clone(),
		Cookies:    response.Cookies(),
		BodyPrefix: body,
		TTFB:       ttfb,
	}, nil
}

// isRedirectStatus reports the statuses follow_redirects understands.
func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// resolveProbeRedirect resolves one Location against the current hop and
// applies the same SSRF scheme/host checks as the original request URL.
func resolveProbeRedirect(base, location string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("rotate: probe redirect base %q: %w", base, err)
	}
	target, err := baseURL.Parse(location)
	if err != nil {
		return "", fmt.Errorf("rotate: probe redirect location %q: %w", location, err)
	}
	switch target.Scheme {
	case schemeHTTP, schemeHTTPS:
	default:
		return "", fmt.Errorf("rotate: probe redirect %q must use http or https", location)
	}
	if target.Host == "" {
		return "", fmt.Errorf("rotate: probe redirect %q has no host", location)
	}
	return target.String(), nil
}

// readBoundedBody reads at most limit bytes and never fails on a truncated
// stream: a body cap is a bound, not an error.
func readBoundedBody(body io.Reader, limit uint64) ([]byte, error) {
	limit = min(limit, math.MaxInt64)
	read, err := io.ReadAll(io.LimitReader(body, int64(limit)))
	if err != nil {
		return nil, fmt.Errorf("read bounded body: %w", err)
	}
	return read, nil
}

// factsFromProbe turns a probe observation into the shared matcher input. The
// same Facts type and Expr evaluator serve triggers and probes (§6.5.4).
func factsFromProbe(result *ProbeResult) *Facts {
	if result == nil {
		return nil
	}
	return &Facts{
		Status:     result.Status,
		Headers:    result.Headers,
		Cookies:    result.Cookies,
		BodyPrefix: result.BodyPrefix,
		TTFB:       result.TTFB,
		Total:      result.Total,
	}
}

// probeJob carries one queued probe or extract execution. The plan generation
// makes a completion for a superseded plan a no-op.
type probeJob struct {
	kind      jobKind
	key       string
	policy    *Policy
	step      *Policy
	stepIndex int
	gen       uint64
}

// probeWorker drains the bounded job channel. There are probe_max_parallel
// workers; the reserved-slot semaphore is taken inside the request path, so
// probe and extract requests share one global budget.
type probeWorker struct {
	engine *Engine
}

func (w *probeWorker) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-w.engine.probeJobs:
			w.engine.runProbeJob(ctx, job)
		}
	}
}

// rateLimiter is a clock-seam token bucket: a fixed interval per request, no
// external dependency (§6.5.4).
type rateLimiter struct {
	mu     sync.Mutex
	perSec float64
	next   time.Time
}

func newRateLimiter(perSec float64) *rateLimiter {
	return &rateLimiter{perSec: perSec}
}

func (r *rateLimiter) wait(ctx context.Context, clock Clock) error {
	if r == nil || r.perSec <= 0 {
		return nil
	}
	r.mu.Lock()
	now := clock.Now()
	if r.next.Before(now) {
		r.next = now
	}
	delay := r.next.Sub(now)
	r.next = r.next.Add(time.Duration(float64(time.Second) / r.perSec))
	r.mu.Unlock()
	if delay <= 0 {
		return nil
	}
	timer := clock.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Policy) prepareLimiters() {
	if p.RatePerSec > 0 {
		p.limit = newRateLimiter(p.RatePerSec)
		p.hasRate = true
	}
	if p.Concurrency > 0 {
		p.conc = make(chan struct{}, p.Concurrency)
	}
}

func (p *Policy) acquireConcurrency(ctx context.Context) error {
	if p.conc == nil {
		return nil
	}
	select {
	case p.conc <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Policy) releaseConcurrency() {
	if p.conc != nil {
		<-p.conc
	}
}

// --- engine probe/extract execution --------------------------------------

// enqueueJobLocked hands a probe/extract job to the bounded queue. A full queue
// falls back to one scheduler retry, so a burst never blocks a release. The
// caller holds e.mu.
func (e *Engine) enqueueJobLocked(state *nodeState, key string, plan ReturnPlan) {
	if e.probeJobs == nil {
		return
	}
	job := probeJob{
		kind:      plan.Job,
		key:       key,
		policy:    plan.Policy,
		step:      plan.StepPolicy,
		stepIndex: plan.Step,
		gen:       state.planGen,
	}
	select {
	case e.probeJobs <- job:
	default:
		e.enqueueLocked(schedulerEntry{
			due: e.clock.Now().Add(probeRetryDelay), key: key, gen: state.planGen, job: plan.Job,
		})
	}
}

// runProbeJob executes one queued probe or extract request through the node's
// exit, then applies the result to the owning pool. Every completion is
// generation-guarded: a result for a superseded plan is dropped.
func (e *Engine) runProbeJob(ctx context.Context, job probeJob) {
	policy := job.policy
	if job.step != nil {
		policy = job.step
	}
	if policy == nil || policy.Request == nil {
		return
	}
	e.probeInFlight.Add(1)
	defer e.probeInFlight.Add(-1)
	if err := policy.acquireConcurrency(ctx); err != nil {
		return
	}
	defer policy.releaseConcurrency()
	if err := policy.limit.wait(ctx, e.clock); err != nil {
		return
	}
	tag, ok := e.jobTarget(job)
	if !ok {
		return
	}
	result, doErr := e.probeThrough(ctx, job.key, tag, *policy.Request)
	if doErr != nil && ctx.Err() != nil {
		return // shutdown: not evidence against the node
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	index, ok := e.indexByKey[job.key]
	if !ok || index >= len(e.states) {
		return
	}
	state := &e.states[index]
	if state.status != nodeCooling || state.planGen != job.gen {
		return
	}
	now := e.clock.Now()
	if job.kind == jobExtract {
		e.extractResultLocked(state, job, policy, result, doErr, now)
		return
	}
	e.probeResultLocked(state, job, policy, result, doErr, now)
}

// jobTarget validates that the plan generation is still current and returns
// the node tag to pin the reserved slot to.
func (e *Engine) jobTarget(job probeJob) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	index, ok := e.indexByKey[job.key]
	if !ok || index >= len(e.states) {
		return "", false
	}
	state := &e.states[index]
	if state.status != nodeCooling || state.planGen != job.gen {
		return "", false
	}
	snapshot := e.snapshot.Load()
	if snapshot == nil || index >= len(snapshot.Candidates) {
		return "", false
	}
	return snapshot.Candidates[index].Tag, true
}

// probeThrough acquires a reserved probe slot, pins its balancer to the node
// tag, and runs the bounded request. The slot is always returned and its
// binding cleared; the request never consumes a client slot or retry budget.
func (e *Engine) probeThrough(
	ctx context.Context, key, tag string, request ProbeRequest,
) (ProbeResult, error) {
	if e.reservedFree == nil {
		return ProbeResult{}, errors.New("rotate: no reserved probe slot is configured")
	}
	// The reserved semaphore (cap probe_max_parallel) is the global internal
	// request budget; taking it first keeps the reserved-slot pool from ever
	// competing with client traffic (§5.3).
	if e.probeSem != nil {
		select {
		case e.probeSem <- struct{}{}:
		case <-ctx.Done():
			return ProbeResult{}, ctx.Err()
		}
		defer func() { <-e.probeSem }()
	}
	index, _, err := e.reservedFree.acquire(ctx, e.clock, e.cfg.AcquireTimeout)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("rotate: reserved slot: %w", err)
	}
	e.establish[index].Lock()
	defer e.establish[index].Unlock()

	definition := e.slots[index]
	e.mu.Lock()
	e.slotEpoch++
	epoch := e.slotEpoch
	e.bindings[index] = slotBinding{key: key, epoch: epoch}
	e.mu.Unlock()
	if err := e.core.OverrideBalancerTarget(ctx, definition.balancer, tag); err != nil {
		e.mu.Lock()
		e.bindings[index] = slotBinding{}
		e.mu.Unlock()
		e.reservedFree.give(index)
		return ProbeResult{}, fmt.Errorf("rotate: probe override %s -> %s: %w",
			definition.balancer, tag, err)
	}
	slot := &Slot{
		Index:       index,
		User:        definition.user,
		Pass:        definition.pass,
		OutboundTag: tag,
		AcquiredAt:  e.clock.Now(),
		epoch:       epoch,
	}
	result, doErr := e.probeDo(ctx, slot, request)
	e.mu.Lock()
	e.bindings[index] = slotBinding{}
	e.mu.Unlock()
	e.reservedFree.give(index)
	return result, doErr
}

// probeResultLocked applies one probe attempt: pass returns the node, fail
// backs off, exhausted attempts follow on_exhausted, and a chain step failure
// is terminal for the chain.
func (e *Engine) probeResultLocked(
	state *nodeState, job probeJob, policy *Policy, result ProbeResult, doErr error, now time.Time,
) {
	e.counters.ProbeAttempts.Add(1)
	attempt := state.attempt + 1
	passed := doErr == nil && policy.Match != nil && policy.Match.Eval(*factsFromProbe(&result))
	status := 0
	if doErr == nil {
		status = result.Status
	}
	e.logf("event=probe_attempt node=%s policy=%s attempt=%d status=%d match=%t",
		e.tagLocked(job.key), policyLabel(policy), attempt, status, passed)
	if passed {
		e.logf("event=probe_pass node=%s policy=%s attempt=%d",
			e.tagLocked(job.key), policyLabel(policy), attempt)
		state.attempt = 0
		if job.policy.Kind == PolicyChain {
			e.advanceChainLocked(state, job.key, now)
			return
		}
		e.returnNodeLocked(state, job.key)
		return
	}
	e.counters.ProbeFailures.Add(1)
	state.attempt = attempt
	if attempt >= policy.probeAttempts() {
		if job.policy.Kind == PolicyChain {
			e.chainFailLocked(state, job.key, job.policy, "probe_failed", now)
			return
		}
		if policy.exhaustedEvicts() {
			e.logf("event=probe_evict node=%s policy=%s attempts=%d",
				e.tagLocked(job.key), policyLabel(policy), attempt)
			e.evictNodeLocked(state, job.key, policy, "probe_exhausted")
			return
		}
		plan := ReturnPlan{
			Policy: policy, Action: ReturnCool, Attempt: attempt,
			Due: now.Add(policy.BackoffMax), Job: jobProbe,
		}
		e.installPlanLocked(state, job.key, plan)
		return
	}
	plan := ReturnPlan{
		Policy: job.policy, Action: ReturnCool, Attempt: attempt,
		Due: now.Add(policy.probeBackoff(attempt, policy.random)), Job: jobProbe,
	}
	if job.policy.Kind == PolicyChain {
		plan.StepPolicy = policy
		plan.Step = job.stepIndex
	}
	e.installPlanLocked(state, job.key, plan)
}

// extractResultLocked applies one extract request. A successful parse yields
// the return instant (clamped and skewed by the spec); a failure follows
// on_missing and is always counted/logged, and a chain step failure is
// terminal for the chain.
func (e *Engine) extractResultLocked(
	state *nodeState, job probeJob, policy *Policy, result ProbeResult, doErr error, now time.Time,
) {
	var plan ReturnPlan
	if doErr != nil {
		plan = policy.missingPlan(now, extractReasonRequestError)
	} else {
		plan = policy.Plan(PlanContext{Now: now, Probe: &result})
	}
	if isExtractFailureReason(plan.Reason) {
		e.recordExtractFailureLocked(job.key, policy, plan.Reason)
	}
	if plan.Action == ReturnEvict && job.policy.Kind == PolicyChain {
		e.chainFailLocked(state, job.key, job.policy, plan.Reason, now)
		return
	}
	if job.policy.Kind == PolicyChain && plan.Action == ReturnCool {
		plan.Policy = job.policy
		plan.Step = job.stepIndex
		plan.StepPolicy = policy
	}
	e.installPlanLocked(state, job.key, plan)
}
