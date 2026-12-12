package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// loopbackBind is the only bind family the listener and the relay contract
// permit: the CONNECT-UDP listener is loopback-facing by design (§15.8) and
// the relay always dials the loopback in-rot-udp inbound.
const loopbackBind = "127.0.0.1"

// Defaults for the optional Options fields. Production supplies every value
// from [rotate.quic] and the enclosing [rotate] table; the defaults keep the
// listener usable in tests and are never a silent production fallback.
const (
	defaultInternalUDPPort = 10813
	defaultMaxUDPPayload   = 1200
	defaultIdleTimeout     = 30 * time.Second
)

// Flow is one rotation slot held by a CONNECT-UDP flow (design §15.8.4). The
// listener only reads the slot identity; the rotation package owns acquisition
// and release. Close is idempotent and the first close reason wins, so a
// rotate/shutdown fan-out is never overwritten by the handler's own verdict.
type Flow interface {
	SlotIndex() int
	SlotUser() string
	SlotPassword() string
	Done() <-chan struct{}
	CloseReason() string
	Close(reason string)
}

// FlowStarter acquires exactly one rotation slot for a new CONNECT-UDP flow.
// ErrCapacity means the flow ceiling or the slot pool is exhausted; the
// listener answers 503 and never reuses a slot.
type FlowStarter interface {
	StartFlow(ctx context.Context, target string) (Flow, error)
}

// ErrCapacity classifies a refused flow acquisition.
var ErrCapacity = errors.New("quic: flow capacity exhausted")

// Options configures one CONNECT-UDP listener. TLS is the leaf issued by the
// rotation CA for the configured host; Flows is the rotation slot seam.
type Options struct {
	// Bind is the loopback address the UDP socket binds; Port 0 picks an
	// ephemeral port (tests) and production binds [rotate.quic].port.
	Bind string
	Port int
	// TLS is the CONNECT-UDP leaf. It must not be nil.
	TLS *tls.Config
	// InternalUDPPort is the loopback in-rot-udp SOCKS port every flow's
	// association dials.
	InternalUDPPort int
	// MaxUDPPayload is the per-flow UDP payload cap; larger datagrams are
	// dropped and counted, never truncated or fragmented.
	MaxUDPPayload int
	// IdleTimeout closes a flow that exchanged no datagrams for that long.
	IdleTimeout time.Duration
	// MaxSessionAge bounds a flow's total lifetime; zero means unbounded.
	MaxSessionAge time.Duration
	// RequireAuth enables the listener's Basic proxy authentication.
	RequireAuth bool
	Username    string
	Password    string
	// Flows is the mandatory rotation slot seam.
	Flows FlowStarter
	// RelayDialer opens the SOCKS5 UDP association; nil uses the real
	// loopback dialer.
	RelayDialer RelayDialer
	// LogOut receives the classified event lines; nil discards them.
	LogOut io.Writer
}

// Stats is a snapshot of the listener's datagram and relay counters
// (design §16.2). Field names mirror the quic_* metric families.
type Stats struct {
	DatagramsIn      uint64
	DatagramsOut     uint64
	DroppedOversize  uint64
	DroppedQueue     uint64
	DroppedMalformed uint64
	DroppedPeerMax   uint64
	RelayErrors      uint64
}

// serverCounters is the atomic backing store for Stats; flows increment it
// without a lock.
type serverCounters struct {
	datagramsIn      atomic.Uint64
	datagramsOut     atomic.Uint64
	droppedOversize  atomic.Uint64
	droppedQueue     atomic.Uint64
	droppedMalformed atomic.Uint64
	droppedPeerMax   atomic.Uint64
	relayErrors      atomic.Uint64
}

// snapshot loads every counter into the exported shape.
func (c *serverCounters) snapshot() Stats {
	return Stats{
		DatagramsIn:      c.datagramsIn.Load(),
		DatagramsOut:     c.datagramsOut.Load(),
		DroppedOversize:  c.droppedOversize.Load(),
		DroppedQueue:     c.droppedQueue.Load(),
		DroppedMalformed: c.droppedMalformed.Load(),
		DroppedPeerMax:   c.droppedPeerMax.Load(),
		RelayErrors:      c.relayErrors.Load(),
	}
}

// logSink serialises event lines: the handler, the flow pumps and the relay
// may log concurrently while a test captures the stream.
type logSink struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *logSink) printf(format string, args ...any) {
	if l == nil || l.w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintf(l.w, format, args...)
}

// Server is one CONNECT-UDP listener. It serves exactly the extended-CONNECT
// connect-udp protocol and never any other HTTP surface.
type Server struct {
	opts  Options
	h3    *http3.Server
	logs  *logSink
	stats serverCounters

	handlers sync.WaitGroup

	mu     sync.Mutex
	packet net.PacketConn
	flows  map[Flow]struct{}
	closed bool
}

// New validates the listener options and builds the HTTP/3 server. It never
// binds a socket: Listen and Serve do that.
func New(opts Options) (*Server, error) {
	if opts.TLS == nil {
		return nil, errors.New("quic: TLS config is required")
	}
	if opts.Flows == nil {
		return nil, errors.New("quic: flow starter is required")
	}
	if opts.Bind == "" {
		opts.Bind = loopbackBind
	}
	if opts.InternalUDPPort == 0 {
		opts.InternalUDPPort = defaultInternalUDPPort
	}
	if opts.MaxUDPPayload == 0 {
		opts.MaxUDPPayload = defaultMaxUDPPayload
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = defaultIdleTimeout
	}
	if opts.RelayDialer == nil {
		opts.RelayDialer = NewSOCKS5Dialer()
	}
	server := &Server{
		opts:  opts,
		logs:  &logSink{w: opts.LogOut},
		flows: make(map[Flow]struct{}),
	}
	server.h3 = &http3.Server{
		TLSConfig:       opts.TLS,
		Handler:         server,
		EnableDatagrams: true,
	}
	return server, nil
}

// Listen binds the UDP socket on Bind:Port and returns it for Serve.
func (s *Server) Listen() (net.PacketConn, error) {
	address := net.JoinHostPort(s.opts.Bind, strconv.Itoa(s.opts.Port))
	packet, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", address)
	if err != nil {
		return nil, fmt.Errorf("quic: listen udp %s: %w", address, err)
	}
	s.mu.Lock()
	s.packet = packet
	s.mu.Unlock()
	return packet, nil
}

// Addr reports the bound UDP address, or nil before Listen.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.packet == nil {
		return nil
	}
	return s.packet.LocalAddr()
}

// Serve runs the HTTP/3 server on the bound packet connection until Close or
// Shutdown. It returns the server's terminal error.
func (s *Server) Serve(packet net.PacketConn) error {
	s.mu.Lock()
	if s.packet == nil {
		s.packet = packet
	}
	s.mu.Unlock()
	return s.h3.Serve(packet)
}

// Shutdown closes every live flow with reason=shutdown, waits for the request
// handlers (the flow tunnels) to return, bounded by ctx, and stops the
// listener. The HTTP/3 GOAWAY drain alone is not enough: it waits for the
// client to close its QUIC connection, but a live tunnel is only released when
// the flow closes, which this method already did. Closing the flows first is
// therefore what lets the drain complete.
func (s *Server) Shutdown(ctx context.Context) error {
	s.closeFlows(closeReasonShutdown)
	drained := make(chan struct{})
	go func() {
		s.handlers.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-ctx.Done():
	}
	return s.stop()
}

// Close closes every live flow and the HTTP/3 server immediately. It is safe
// to call more than once.
func (s *Server) Close() error {
	s.closeFlows(closeReasonShutdown)
	return s.stop()
}

// stop closes the HTTP/3 server and the bound packet connection.
func (s *Server) stop() error {
	err := s.h3.Close()
	s.mu.Lock()
	packet := s.packet
	s.packet = nil
	s.mu.Unlock()
	if packet != nil {
		err = errors.Join(err, packet.Close())
	}
	return err
}

// Stats snapshots the listener counters.
func (s *Server) Stats() Stats { return s.stats.snapshot() }

// register adds a live flow to the shutdown fan-out set. A listener already
// closing refuses the flow: the caller closes it and answers 503.
func (s *Server) register(flow Flow) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.flows[flow] = struct{}{}
	return true
}

// unregister drops a finished flow from the fan-out set.
func (s *Server) unregister(flow Flow) {
	s.mu.Lock()
	delete(s.flows, flow)
	s.mu.Unlock()
}

// closeFlows fans out one close reason to every live flow. It marks the
// listener closed so a racing handler cannot register a new flow, and it
// closes the snapshot outside the lock because Flow.Close reaches the
// rotation engine.
func (s *Server) closeFlows(reason string) {
	s.mu.Lock()
	s.closed = true
	flows := make([]Flow, 0, len(s.flows))
	for flow := range s.flows {
		flows = append(flows, flow)
	}
	s.mu.Unlock()
	for _, flow := range flows {
		flow.Close(reason)
	}
}

// logf writes one classified event line; payload bytes are never logged.
func (s *Server) logf(format string, args ...any) { s.logs.printf(format, args...) }
