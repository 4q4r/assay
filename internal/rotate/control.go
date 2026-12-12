package rotate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"
)

// Control-surface contract (§12.2): one newline-terminated JSON object per
// connection, at most 4 KiB, token-gated, loopback Unix stream socket only.
// There is no TCP listener, no OS signal, and no unbounded read.
const (
	controlMaxBody          = 4 << 10
	controlTimeout          = 2 * time.Second
	controlReadChunk        = 1024
	controlTokenBytes       = 32
	controlTokenHexLen      = controlTokenBytes * 2
	controlSocketMode       = 0o600
	controlDirMode          = 0o700
	controlTokenMode        = 0o600
	controlTempPattern      = "control-token-*.tmp"
	controlRotateVerb       = "rotate"
	controlStatusVerb       = "status"
	controlReadyState       = "ready"
	controlDrainState       = "draining"
	controlErrorUnauth      = "unauthorized"
	controlErrorBadJSON     = "malformed"
	controlErrorBigBody     = "oversized"
	controlErrorVerb        = "unknown_verb"
	controlErrorUnavailable = "unavailable"
)

// errControlAlreadyLive refuses startup when another daemon owns the socket.
var errControlAlreadyLive = errors.New(
	"rotate: control socket is owned by a live daemon")

// errControlClosed refuses a Start that races a Close: the server is already
// shut down and the freshly bound listener is discarded.
var errControlClosed = errors.New("rotate: control server is closed")

// errControlOversized marks a control request beyond the 4 KiB contract.
var errControlOversized = errors.New("rotate: control request is oversized")

// ControlServer is the loopback control surface: a Unix stream listener that
// answers token-gated rotate/status verbs. NewServer's owner wires it; the
// handler never contacts a session, never waits for one, and never opens a
// tunnel itself.
type ControlServer struct {
	server   *Server
	cfg      config.RotateConfig
	policies []string
	logs     io.Writer

	socket string
	token  []byte

	sem      chan struct{}
	closer   atomic.Pointer[func(string)]
	draining atomic.Bool
	closed   chan struct{}
	once     sync.Once

	listenMu sync.Mutex
	listener net.Listener
	// owned is set only after this instance bound the socket. Close unlinks
	// the path only when owned: a second daemon that failed Start with
	// errControlAlreadyLive must never delete the live owner's socket (§12.2).
	owned bool
}

// NewControlServer validates the socket contract and loads (or creates) the
// token. It performs no listening: Start binds the socket.
func NewControlServer(
	server *Server, cfg config.RotateConfig, policies []string, logs io.Writer,
) (*ControlServer, error) {
	socket, err := resolveControlSocket(cfg.Control.Socket)
	if err != nil {
		return nil, err
	}
	token, err := loadOrCreateControlToken(config.ExpandHome(cfg.Control.TokenFile))
	if err != nil {
		return nil, err
	}
	control := &ControlServer{
		server:   server,
		cfg:      cfg,
		policies: append([]string(nil), policies...),
		logs:     logs,
		socket:   socket,
		token:    []byte(token),
		sem:      make(chan struct{}, 1),
		closed:   make(chan struct{}),
	}
	return control, nil
}

// SetFlowCloser installs the optional QUIC flow-close hook (Task 11). The hook
// runs asynchronously after a successful rotate and can never block the reply.
func (c *ControlServer) SetFlowCloser(fn func(reason string)) {
	if fn == nil {
		c.closer.Store(nil)
		return
	}
	c.closer.Store(&fn)
}

// SocketPath reports the bound (or to-be-bound) control socket path.
func (c *ControlServer) SocketPath() string { return c.socket }

// Start binds the socket and serves until ctx is cancelled or Close is
// called. A stale socket from a crashed daemon is taken over; a live one is a
// startup error.
func (c *ControlServer) Start(ctx context.Context) error {
	listener, err := listenControlSocket(ctx, c.socket)
	if err != nil {
		return err
	}
	c.listenMu.Lock()
	if c.draining.Load() {
		// Close raced this Start and already consumed the close latch.
		// Production calls Start then Close sequentially; this recheck only
		// closes the window where Close lands while Start is binding, so the
		// listener can never outlive the closed server.
		c.listener = nil
		c.owned = false
		c.listenMu.Unlock()
		_ = listener.Close()
		if removeErr := os.Remove(c.socket); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			return fmt.Errorf("%w: remove control socket %s: %w",
				errControlClosed, c.socket, removeErr)
		}
		return errControlClosed
	}
	c.listener = listener
	c.owned = true
	c.listenMu.Unlock()
	go c.serve(ctx, listener)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-c.closed:
		}
	}()
	return nil
}

// Close stops the listener, unlinks the socket if this instance bound it, and
// releases the semaphore. It is idempotent.
func (c *ControlServer) Close() error {
	var closeErr error
	c.once.Do(func() {
		c.draining.Store(true)
		c.listenMu.Lock()
		listener := c.listener
		owned := c.owned
		c.owned = false
		c.listenMu.Unlock()
		if listener != nil {
			closeErr = listener.Close()
		}
		// Only a path this instance bound may be unlinked (§12.2): an
		// instance that never started, or that lost Start to a live daemon,
		// leaves whatever sits at the path untouched.
		if owned {
			if err := os.Remove(c.socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
				if closeErr == nil {
					closeErr = err
				}
			}
		}
		close(c.closed)
	})
	return closeErr
}

// serve accepts control connections until the listener closes. Every
// connection runs in its own goroutine; a handler panic is confined there.
func (c *ControlServer) serve(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			c.logf("event=rotation_control_accept_failed err=%v\n", err)
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			c.handle(conn)
		}()
	}
}

// handle answers exactly one control request. The one-connection semaphore
// keeps control traffic from starving the proxy, the 2 s deadline bounds a
// stalled peer, and a panic closes only this connection.
func (c *ControlServer) handle(conn net.Conn) {
	defer func() {
		if recovered := recover(); recovered != nil {
			c.logf("event=rotation_control_panic panic=%v\n%s\n", recovered, debug.Stack())
		}
	}()
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-time.After(controlTimeout):
		return
	}
	if err := conn.SetDeadline(time.Now().Add(controlTimeout)); err != nil {
		return
	}
	raw, err := readControlBody(conn)
	if err != nil {
		if errors.Is(err, errControlOversized) {
			c.writeError(conn, controlErrorBigBody)
		}
		return
	}
	var request controlRequest
	if err := json.Unmarshal(raw, &request); err != nil || request.Verb == "" {
		c.writeError(conn, controlErrorBadJSON)
		return
	}
	if !c.authorized(request.Token) {
		c.writeError(conn, controlErrorUnauth)
		return
	}
	switch request.Verb {
	case controlRotateVerb:
		c.handleRotate(conn)
	case controlStatusVerb:
		c.handleStatus(conn)
	default:
		c.writeError(conn, controlErrorVerb)
	}
}

// controlRequest is the request shape: token + verb, nothing else.
type controlRequest struct {
	Token string `json:"token"`
	Verb  string `json:"verb"`
}

// controlErrorReply is the stable error shape.
type controlErrorReply struct {
	Error string `json:"error"`
}

// authorized compares the supplied token with the stored one after a length
// check, in constant time.
func (c *ControlServer) authorized(token string) bool {
	candidate := []byte(token)
	if len(candidate) != len(c.token) {
		return false
	}
	return subtle.ConstantTimeCompare(candidate, c.token) == 1
}

// readControlBody reads one newline-terminated body of at most 4 KiB without
// ever buffering more: the oversized case is rejected as soon as the limit is
// crossed.
func readControlBody(conn io.Reader) ([]byte, error) {
	buf := make([]byte, 0, controlMaxBody)
	chunk := make([]byte, controlReadChunk)
	for {
		n, err := conn.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if len(buf) > controlMaxBody {
				return nil, errControlOversized
			}
			if index := bytes.IndexByte(buf, '\n'); index >= 0 {
				return bytes.TrimSpace(buf[:index]), nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

// rotateReply is the rotate verb's answer.
type rotateReply struct {
	Marked  int    `json:"marked"`
	Skipped int    `json:"skipped"`
	Epoch   uint64 `json:"epoch"`
}

// handleRotate bumps the process-wide epoch and answers immediately with the
// session accounting: every non-opaque registered session is marked, every
// opaque tunnel is skipped. It never contacts a session. A server assembled
// without an engine cannot bump anything and answers the stable error instead
// of panicking into a closed connection.
func (c *ControlServer) handleRotate(conn net.Conn) {
	var (
		engine   *Engine
		sessions *sessionRegistry
	)
	if c.server != nil {
		engine = c.server.engine
		sessions = c.server.sessions
	}
	if engine == nil {
		c.writeError(conn, controlErrorUnavailable)
		c.logf("event=rotation_control verb=rotate error=%s\n", controlErrorUnavailable)
		return
	}
	epoch := engine.RequestRotation()
	active, opaque := 0, 0
	if sessions != nil {
		active, opaque = sessions.Counts()
	}
	marked := active - opaque
	reply := rotateReply{Marked: marked, Skipped: opaque, Epoch: epoch}
	c.writeJSON(conn, reply)
	c.logf("event=rotation_control verb=rotate epoch=%d marked=%d skipped=%d\n",
		epoch, marked, opaque)
	c.closeFlows(controlRotateVerb)
}

// closeFlows runs the optional flow-close hook asynchronously after the reply;
// a panic inside it is confined to its goroutine.
func (c *ControlServer) closeFlows(reason string) {
	closer := c.closer.Load()
	if closer == nil {
		return
	}
	fn := *closer
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				c.logf("event=rotation_flow_close_panic panic=%v\n%s\n", recovered, debug.Stack())
			}
		}()
		fn(reason)
	}()
}

// Status shapes. Field names are documented in the task report; the object
// never carries the token, slot passwords, captures or probe headers.
type controlStatus struct {
	Readiness     string                `json:"readiness"`
	Listener      controlListenerStatus `json:"listener"`
	QUIC          controlQUICStatus     `json:"quic"`
	Pool          controlPoolStatus     `json:"pool"`
	Sessions      controlSessionStatus  `json:"sessions"`
	Slots         []LiveSlot            `json:"slots"`
	RotationEpoch uint64                `json:"rotation_epoch"`
	Gates         []GateInfo            `json:"gates"`
	NextReturn    *time.Time            `json:"next_return"`
	Policies      []string              `json:"policies"`
	Counters      controlCounterStatus  `json:"counters"`
	Mimicry       controlMimicryStatus  `json:"mimicry"`
}

type controlListenerStatus struct {
	Enabled bool   `json:"enabled"`
	Bind    string `json:"bind"`
	Port    int    `json:"port"`
}

type controlQUICStatus struct {
	Enabled     bool `json:"enabled"`
	Port        int  `json:"port"`
	ActiveFlows int  `json:"active_flows"`
}

type controlPoolStatus struct {
	Available int `json:"available"`
	InUse     int `json:"in_use"`
	Cooling   int `json:"cooling"`
	Removed   int `json:"removed"`
}

type controlSessionStatus struct {
	Active int `json:"active"`
	Opaque int `json:"opaque"`
}

type controlCounterStatus struct {
	Acquires         uint64 `json:"acquires"`
	Releases         uint64 `json:"releases"`
	Cycles           uint64 `json:"cycles"`
	Exhausted        uint64 `json:"exhausted"`
	PoolEmpty        uint64 `json:"pool_empty"`
	Waits            uint64 `json:"waits"`
	WaitMillis       uint64 `json:"wait_ms_total"`
	Overrides        uint64 `json:"overrides"`
	OverrideFailures uint64 `json:"override_failures"`
	Requests         uint64 `json:"requests"`
	Triggers         uint64 `json:"triggers"`
	Retries          uint64 `json:"retries"`
	ReplaySkipped    uint64 `json:"replay_skipped"`
	Cooling          int64  `json:"cooling"`
	ProbeAttempts    uint64 `json:"probe_attempts"`
	ProbeFailures    uint64 `json:"probe_failures"`
	ExtractFailures  uint64 `json:"extract_failures"`
	GateHits         uint64 `json:"gate_hits"`
}

type controlMimicryStatus struct {
	InternalCapture uint64 `json:"internal_capture"`
	InternalProfile uint64 `json:"internal_profile"`
}

// status assembles the live object from engine accessors and the session
// registry; every value is a copy and secret-free.
func (c *ControlServer) status() controlStatus {
	var engine *Engine
	var sessions *sessionRegistry
	var shim mimicry.Shim
	if c.server != nil {
		engine = c.server.engine
		sessions = c.server.sessions
		shim = c.server.mimicry
	}
	status := controlStatus{
		Readiness: controlReadyState,
		Listener: controlListenerStatus{
			Enabled: c.cfg.Enabled,
			Bind:    c.cfg.Bind,
			Port:    c.cfg.HTTPPort,
		},
		QUIC: controlQUICStatus{
			Enabled: c.cfg.QUIC.Enabled,
			Port:    c.cfg.QUIC.Port,
		},
		Slots:    []LiveSlot{},
		Gates:    []GateInfo{},
		Policies: append([]string{}, c.policies...),
	}
	if c.draining.Load() {
		status.Readiness = controlDrainState
	}
	if engine != nil {
		available, inUse, cooling, removed := engine.PoolCounts()
		status.Pool = controlPoolStatus{
			Available: available,
			InUse:     inUse,
			Cooling:   cooling,
			Removed:   removed,
		}
		status.Slots = engine.LiveSlots()
		status.RotationEpoch = engine.RotationEpoch()
		status.Gates = engine.Gates()
		if next := engine.NextReturn(); !next.IsZero() {
			utc := next.UTC()
			status.NextReturn = &utc
		}
		status.Counters = controlCounterStatus{
			Acquires:         engine.counters.Acquires.Load(),
			Releases:         engine.counters.Releases.Load(),
			Cycles:           engine.counters.Cycles.Load(),
			Exhausted:        engine.counters.Exhausted.Load(),
			PoolEmpty:        engine.counters.PoolEmpty.Load(),
			Waits:            engine.counters.Waits.Load(),
			WaitMillis:       engine.counters.WaitMillis.Load(),
			Overrides:        engine.counters.Overrides.Load(),
			OverrideFailures: engine.counters.OverrideFailures.Load(),
			Requests:         engine.counters.Requests.Load(),
			Triggers:         engine.counters.Triggers.Load(),
			Retries:          engine.counters.Retries.Load(),
			ReplaySkipped:    engine.counters.ReplaySkipped.Load(),
			Cooling:          engine.counters.Cooling.Load(),
			ProbeAttempts:    engine.counters.ProbeAttempts.Load(),
			ProbeFailures:    engine.counters.ProbeFailures.Load(),
			ExtractFailures:  engine.counters.ExtractFailures.Load(),
			GateHits:         engine.counters.GateHits.Load(),
		}
	}
	if sessions != nil {
		active, opaque := sessions.Counts()
		status.Sessions = controlSessionStatus{Active: active, Opaque: opaque}
	}
	if shim != nil {
		captures, profiles := shim.InternalReplayCounts()
		status.Mimicry = controlMimicryStatus{
			InternalCapture: captures,
			InternalProfile: profiles,
		}
	}
	return status
}

// handleStatus writes the live status object.
func (c *ControlServer) handleStatus(conn net.Conn) {
	c.writeJSON(conn, c.status())
}

// writeJSON writes one JSON object plus a newline within the write deadline.
func (c *ControlServer) writeJSON(conn net.Conn, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(controlTimeout))
	_, _ = conn.Write(append(raw, '\n'))
}

// writeError writes the stable error shape.
func (c *ControlServer) writeError(conn net.Conn, code string) {
	c.writeJSON(conn, controlErrorReply{Error: code})
}

func (c *ControlServer) logf(format string, args ...any) {
	if c.logs == nil {
		return
	}
	_, _ = fmt.Fprintf(c.logs, format, args...)
}

// resolveControlSocket validates the §12.2 socket contract: an absolute .sock
// path under the data dir, never a TCP address. The parent must be an existing
// directory or creatable as one.
func resolveControlSocket(socket string) (string, error) {
	expanded := config.ExpandHome(socket)
	if expanded == "" {
		return "", errors.New("rotate: control socket path is empty")
	}
	if strings.Contains(expanded, "://") {
		return "", errors.New("rotate: control socket must be a unix socket path, not a TCP address")
	}
	if !filepath.IsAbs(expanded) {
		return "", errors.New("rotate: control socket must be an absolute unix socket path")
	}
	if !strings.HasSuffix(expanded, ".sock") {
		return "", errors.New("rotate: control socket must end in .sock")
	}
	dir := filepath.Dir(expanded)
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		return "", fmt.Errorf("rotate: control socket parent %s is not a directory", dir)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("rotate: control socket parent %s: %w", dir, err)
	}
	return expanded, nil
}

// listenControlSocket binds the socket: a stale socket is unlinked and taken
// over, a live one refuses startup, and a non-socket path is never deleted.
func listenControlSocket(ctx context.Context, socket string) (net.Listener, error) {
	dir := filepath.Dir(socket)
	if err := os.MkdirAll(dir, controlDirMode); err != nil {
		return nil, fmt.Errorf("rotate: create control socket dir %s: %w", dir, err)
	}
	info, err := os.Lstat(socket)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf(
				"rotate: control socket path %s exists and is not a unix socket", socket)
		}
		dialer := &net.Dialer{Timeout: controlTimeout}
		probe, dialErr := dialer.DialContext(ctx, "unix", socket)
		if dialErr == nil {
			_ = probe.Close()
			return nil, errControlAlreadyLive
		}
		if !isStaleSocketError(dialErr) {
			// A timeout or permission failure may belong to a live owner:
			// refuse loudly and leave the path alone.
			return nil, fmt.Errorf("rotate: probe control socket %s: %w", socket, dialErr)
		}
		if removeErr := os.Remove(socket); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			return nil, fmt.Errorf("rotate: remove stale control socket %s: %w", socket, removeErr)
		}
	case errors.Is(err, fs.ErrNotExist):
	default:
		return nil, fmt.Errorf("rotate: inspect control socket %s: %w", socket, err)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", socket)
	if err != nil {
		return nil, fmt.Errorf("rotate: listen control socket %s: %w", socket, err)
	}
	if err := os.Chmod(socket, controlSocketMode); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("rotate: chmod control socket %s: %w", socket, err)
	}
	return listener, nil
}

// loadOrCreateControlToken reads the 64-hex-char token, creating it atomically
// (temp file + rename, 0600) on first start. The token is never logged and
// never printed by any command.
func loadOrCreateControlToken(path string) (string, error) {
	if path == "" {
		return "", errors.New("rotate: control token path is empty")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		token := strings.TrimSpace(string(raw))
		if !validControlToken(token) {
			return "", fmt.Errorf(
				"rotate: control token %s is not %d lowercase hex characters",
				path, controlTokenHexLen)
		}
		if chmodErr := os.Chmod(path, controlTokenMode); chmodErr != nil {
			return "", fmt.Errorf("rotate: chmod control token %s: %w", path, chmodErr)
		}
		return token, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("rotate: read control token %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, controlDirMode); err != nil {
		return "", fmt.Errorf("rotate: create control token dir %s: %w", dir, err)
	}
	buf := make([]byte, controlTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("rotate: generate control token: %w", err)
	}
	token := hex.EncodeToString(buf)
	temp, err := os.CreateTemp(dir, controlTempPattern)
	if err != nil {
		return "", fmt.Errorf("rotate: create control token temp file in %s: %w", dir, err)
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if err := temp.Chmod(controlTokenMode); err != nil {
		cleanup()
		return "", fmt.Errorf("rotate: chmod control token temp file %s: %w", tempName, err)
	}
	if _, err := temp.WriteString(token + "\n"); err != nil {
		cleanup()
		return "", fmt.Errorf("rotate: write control token temp file %s: %w", tempName, err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("rotate: sync control token temp file %s: %w", tempName, err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return "", fmt.Errorf("rotate: close control token temp file %s: %w", tempName, err)
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return "", fmt.Errorf("rotate: rename control token %s: %w", path, err)
	}
	return token, nil
}

// validControlToken reports the documented token shape: 32 random bytes as
// lowercase hex.
func validControlToken(token string) bool {
	if len(token) != controlTokenHexLen {
		return false
	}
	for _, char := range token {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}
