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
)

// Control-surface contract: one newline-terminated JSON object per
// connection, at most 4 KiB, token-gated, loopback Unix stream socket only.
const (
	controlMaxBody     = 4 << 10
	controlTimeout     = 2 * time.Second
	controlReadChunk   = 1024
	controlTokenBytes  = 32
	controlTokenHexLen = controlTokenBytes * 2
	controlSocketMode  = 0o600
	controlDirMode     = 0o700
	controlTokenMode   = 0o600
	controlTempPattern = "control-token-*.tmp"
	controlStatusVerb  = "status"
	controlReadyState  = "ready"
	controlDrainState  = "draining"
	controlErrorUnauth = "unauthorized"
	controlErrorBadReq = "malformed"
	controlErrorBig    = "oversized"
	controlErrorVerb   = "unknown_verb"
)

var (
	errControlAlreadyLive = errors.New("rotate: control socket is owned by a live daemon")
	errControlClosed      = errors.New("rotate: control server is closed")
	errControlOversized   = errors.New("rotate: control request is oversized")
)

// ControlServer answers status requests over a Unix socket.
type ControlServer struct {
	server *Server
	listen string
	logs   io.Writer

	socket string
	token  []byte

	sem      chan struct{}
	draining atomic.Bool
	closed   chan struct{}
	once     sync.Once

	listenMu sync.Mutex
	listener net.Listener
	owned    bool

	liveConfigMu sync.RWMutex
	liveConfig   func() LiveConfigStatus
}

// NewControlServer loads or creates the control token.
func NewControlServer(server *Server, dataDir, listen string, _ []string, logs io.Writer) (*ControlServer, error) {
	socket, err := resolveControlSocket(ControlSocketPath(dataDir))
	if err != nil {
		return nil, err
	}
	token, err := loadOrCreateControlToken(ControlTokenPath(dataDir))
	if err != nil {
		return nil, err
	}
	return &ControlServer{
		server: server,
		listen: listen,
		logs:   logs,
		socket: socket,
		token:  []byte(token),
		sem:    make(chan struct{}, 1),
		closed: make(chan struct{}),
	}, nil
}

// SocketPath reports the control socket path.
func (c *ControlServer) SocketPath() string { return c.socket }

// SetLiveConfigProvider installs the additive live-config status provider.
func (c *ControlServer) SetLiveConfigProvider(fn func() LiveConfigStatus) {
	c.liveConfigMu.Lock()
	c.liveConfig = fn
	c.liveConfigMu.Unlock()
}

// Start binds the socket and serves until ctx is cancelled or Close is called.
func (c *ControlServer) Start(ctx context.Context) error {
	listener, err := listenControlSocket(ctx, c.socket)
	if err != nil {
		return err
	}
	c.listenMu.Lock()
	if c.draining.Load() {
		c.listener = nil
		c.owned = false
		c.listenMu.Unlock()
		_ = listener.Close()
		_ = os.Remove(c.socket)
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

// Close stops the listener and unlinks the socket if owned.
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
		if owned {
			if err := os.Remove(c.socket); err != nil && !errors.Is(err, fs.ErrNotExist) && closeErr == nil {
				closeErr = err
			}
		}
		close(c.closed)
	})
	return closeErr
}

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
	_ = conn.SetDeadline(time.Now().Add(controlTimeout))
	raw, err := readControlBody(conn)
	if err != nil {
		if errors.Is(err, errControlOversized) {
			c.writeError(conn, controlErrorBig)
		}
		return
	}
	var request controlRequest
	if err := json.Unmarshal(raw, &request); err != nil || request.Verb == "" {
		c.writeError(conn, controlErrorBadReq)
		return
	}
	if !c.authorized(request.Token) {
		c.writeError(conn, controlErrorUnauth)
		return
	}
	switch request.Verb {
	case controlStatusVerb:
		c.handleStatus(conn)
	default:
		c.writeError(conn, controlErrorVerb)
	}
}

type controlRequest struct {
	Token string `json:"token"`
	Verb  string `json:"verb"`
}

type controlErrorReply struct {
	Error string `json:"error"`
}

func (c *ControlServer) authorized(token string) bool {
	candidate := []byte(token)
	if len(candidate) != len(c.token) {
		return false
	}
	return subtle.ConstantTimeCompare(candidate, c.token) == 1
}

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

// LiveConfigStatus is the additive live-config provenance view (F5 R7).
type LiveConfigStatus struct {
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	Source    string `json:"source,omitempty"`
	WrittenAt string `json:"written_at,omitempty"`
	Nodes     int    `json:"nodes,omitempty"`
}

type controlStatus struct {
	Readiness  string               `json:"readiness"`
	Listener   string               `json:"listener"`
	Mode       Mode                 `json:"mode"`
	StartedAt  time.Time            `json:"started_at"`
	Slots      []LiveSlot           `json:"slots"`
	Clients    []ClientStatus       `json:"clients"`
	Counters   controlCounterStatus `json:"counters"`
	LiveConfig *LiveConfigStatus    `json:"live_config,omitempty"`
}

type controlCounterStatus struct {
	Hits            uint64 `json:"hits"`
	Retries         uint64 `json:"retries"`
	HitsFailed      uint64 `json:"hits_failed"`
	PinsApplied     uint64 `json:"pins_applied"`
	PinFailures     uint64 `json:"pin_failures"`
	PoolEmpty       uint64 `json:"pool_empty"`
	AuthFailures    uint64 `json:"auth_failures"`
	UDPAssociations uint64 `json:"udp_associations"`
}

func (c *ControlServer) status() controlStatus {
	status := controlStatus{
		Readiness: controlReadyState,
		Listener:  c.listen,
		Slots:     []LiveSlot{},
		Clients:   []ClientStatus{},
	}
	if c.draining.Load() {
		status.Readiness = controlDrainState
	}
	if c.server != nil {
		status.StartedAt = c.server.startedAt
		if c.server.engine != nil {
			status.Mode = c.server.engine.Mode()
			status.Slots = c.server.engine.LiveSlots()
			status.Clients = c.server.engine.LiveClients()
			status.Counters = controlCounterStatusFrom(c.server.engine.Counters())
		}
	}
	if status.Clients == nil {
		status.Clients = []ClientStatus{}
	}
	c.liveConfigMu.RLock()
	liveFn := c.liveConfig
	c.liveConfigMu.RUnlock()
	if liveFn != nil {
		live := liveFn()
		status.LiveConfig = &live
	}
	return status
}

func controlCounterStatusFrom(s Counters) controlCounterStatus {
	return controlCounterStatus(s)
}

func (c *ControlServer) handleStatus(conn net.Conn) { c.writeJSON(conn, c.status()) }

func (c *ControlServer) writeJSON(conn net.Conn, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(controlTimeout))
	_, _ = conn.Write(append(raw, '\n'))
}

func (c *ControlServer) writeError(conn net.Conn, code string) {
	c.writeJSON(conn, controlErrorReply{Error: code})
}

func (c *ControlServer) logf(format string, args ...any) {
	if c.logs == nil {
		return
	}
	_, _ = fmt.Fprintf(c.logs, format, args...)
}

func resolveControlSocket(socket string) (string, error) {
	expanded := expandHome(socket)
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

func expandHome(path string) string {
	if path == "" || path[0] != '~' {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[1:])
}

func listenControlSocket(ctx context.Context, socket string) (net.Listener, error) {
	dir := filepath.Dir(socket)
	if err := os.MkdirAll(dir, controlDirMode); err != nil {
		return nil, fmt.Errorf("rotate: create control socket dir %s: %w", dir, err)
	}
	info, err := os.Lstat(socket)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("rotate: control socket path %s exists and is not a unix socket", socket)
		}
		dialer := &net.Dialer{Timeout: controlTimeout}
		probe, dialErr := dialer.DialContext(ctx, "unix", socket)
		if dialErr == nil {
			_ = probe.Close()
			return nil, errControlAlreadyLive
		}
		if !isStaleSocketError(dialErr) {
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

func loadOrCreateControlToken(path string) (string, error) {
	if path == "" {
		return "", errors.New("rotate: control token path is empty")
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		token := strings.TrimSpace(string(raw))
		if !validControlToken(token) {
			return "", fmt.Errorf("rotate: control token %s is not %d lowercase hex characters", path, controlTokenHexLen)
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
	cleanup := func() { _ = temp.Close(); _ = os.Remove(tempName) }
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
