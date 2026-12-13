package quic

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// ErrRelayAuth classifies a refused SOCKS5 authentication. The handler maps it
// to the assoc_auth close reason; every other dial/associate failure is
// assoc_dial (§15.8.6). The relay never falls back to an unauthenticated
// association: without the slot's rot-<i> identity the in-rot-udp router could
// not select the slot balancer, so an unauthenticated hop fails closed.
var ErrRelayAuth = errors.New("quic: relay authentication rejected")

// Relay is one flow's internal UDP association: a SOCKS5 UDP ASSOCIATE whose
// control connection stays open for the flow's lifetime.
type Relay interface {
	// Send encapsulates one UDP payload for the flow's target and writes it
	// to the association.
	Send(payload []byte) error
	// Receive reads the next datagram from the association. It returns once
	// ctx ends or the association is closed.
	Receive(ctx context.Context) ([]byte, error)
	// Close tears the association down: the control connection and the UDP
	// socket. It is idempotent.
	Close() error
}

// RelaySpec is one association request. Target is the CONNECT-UDP target; it
// is encoded verbatim into every SOCKS5 UDP request header.
type RelaySpec struct {
	Addr     string
	Username string
	Password string
	Target   string
}

// RelayDialer opens the loopback SOCKS5 association. Tests substitute fakes;
// production uses NewSOCKS5Dialer.
type RelayDialer interface {
	Dial(ctx context.Context, spec RelaySpec) (Relay, error)
}

// SOCKS5 wire constants (RFC 1928, RFC 1929).
const (
	socksVersion         = 0x05
	socksMethodUserPass  = 0x02
	socksMethodNoAccept  = 0xff
	socksCmdAssociate    = 0x03
	socksReplySucceeded  = 0x00
	socksATYPIPv4        = 0x01
	socksATYPDomain      = 0x03
	socksATYPIPv6        = 0x04
	socksUserPassVersion = 0x01
)

// socks5Dialer is the production RelayDialer.
type socks5Dialer struct{}

// NewSOCKS5Dialer returns the loopback SOCKS5 UDP association dialer.
func NewSOCKS5Dialer() RelayDialer { return &socks5Dialer{} } //nolint:ireturn // RelayDialer seam

// Dial opens the control connection to the in-rot-udp inbound, authenticates
// as the slot identity, sends UDP ASSOCIATE and binds the local UDP socket the
// association relays through.
func (d *socks5Dialer) Dial(ctx context.Context, spec RelaySpec) (Relay, error) { //nolint:ireturn // RelayDialer seam
	if spec.Target == "" {
		return nil, errors.New("quic: relay target is required")
	}
	target, err := encodeSOCKSAddr(spec.Target)
	if err != nil {
		return nil, fmt.Errorf("quic: encode relay target: %w", err)
	}
	control, err := (&net.Dialer{}).DialContext(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, fmt.Errorf("quic: dial relay %s: %w", spec.Addr, err)
	}
	relay, err := handshakeRelay(ctx, control, spec, target)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	return relay, nil
}

// handshakeRelay performs the SOCKS5 method negotiation, the username/password
// subnegotiation, and the UDP ASSOCIATE exchange on the control connection.
func handshakeRelay( //nolint:ireturn // the Relay seam is the association contract
	ctx context.Context, control net.Conn, spec RelaySpec, target []byte,
) (Relay, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(deadline)
	}
	reader := bufio.NewReader(control)
	if err := negotiateAuth(reader, control, spec); err != nil {
		return nil, err
	}
	relayAddr, err := associate(reader, control)
	if err != nil {
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("quic: bind relay udp socket: %w", err)
	}
	return &socksRelay{
		control:   control,
		udp:       udp,
		relayAddr: relayAddr,
		target:    target,
		done:      make(chan struct{}),
	}, nil
}

// negotiateAuth offers only username/password authentication. The slot
// identity is the only way the in-rot-udp router can select the flow's
// balancer, so no-auth is neither offered nor accepted: an anonymous
// association fails closed instead of silently losing the slot targeting.
func negotiateAuth(reader *bufio.Reader, control net.Conn, spec RelaySpec) error {
	if _, err := control.Write([]byte{socksVersion, 1, socksMethodUserPass}); err != nil {
		return fmt.Errorf("quic: relay method negotiation: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(reader, reply); err != nil {
		return fmt.Errorf("quic: relay method reply: %w", err)
	}
	if reply[0] != socksVersion {
		return fmt.Errorf("quic: relay method reply: unexpected version %d", reply[0])
	}
	switch reply[1] {
	case socksMethodUserPass:
		return authenticateRelay(reader, control, spec)
	case socksMethodNoAccept:
		return fmt.Errorf("%w: no acceptable method", ErrRelayAuth)
	default:
		return fmt.Errorf("%w: relay selected method %#x", ErrRelayAuth, reply[1])
	}
}

// authenticateRelay performs the RFC 1929 username/password subnegotiation.
func authenticateRelay(reader *bufio.Reader, control net.Conn, spec RelaySpec) error {
	if len(spec.Username) > 255 || len(spec.Password) > 255 {
		return fmt.Errorf("%w: credentials exceed the subnegotiation bound", ErrRelayAuth)
	}
	request := make([]byte, 0, 3+len(spec.Username)+len(spec.Password))
	request = append(request, socksUserPassVersion, byte(len(spec.Username))) //nolint:gosec // bounded above
	request = append(request, spec.Username...)
	request = append(request, byte(len(spec.Password))) //nolint:gosec // bounded above
	request = append(request, spec.Password...)
	if _, err := control.Write(request); err != nil {
		return fmt.Errorf("quic: relay auth write: %w", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(reader, reply); err != nil {
		return fmt.Errorf("quic: relay auth reply: %w", err)
	}
	if reply[0] != socksUserPassVersion || reply[1] != 0 {
		return fmt.Errorf("%w: status %#x", ErrRelayAuth, reply[1])
	}
	return nil
}

// associate sends UDP ASSOCIATE 0.0.0.0:0 and decodes the relay address.
func associate(reader *bufio.Reader, control net.Conn) (*net.UDPAddr, error) {
	request := []byte{socksVersion, socksCmdAssociate, 0, socksATYPIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(request); err != nil {
		return nil, fmt.Errorf("quic: relay associate write: %w", err)
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("quic: relay associate reply: %w", err)
	}
	if header[0] != socksVersion {
		return nil, fmt.Errorf("quic: relay associate reply: unexpected version %d", header[0])
	}
	if header[1] != socksReplySucceeded {
		return nil, fmt.Errorf("quic: relay associate refused with reply %#x", header[1])
	}
	host, port, err := decodeSOCKSAddr(reader, header[3])
	if err != nil {
		return nil, fmt.Errorf("quic: relay associate address: %w", err)
	}
	if port == 0 {
		return nil, errors.New("quic: relay associate returned port 0")
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		// RFC 1928 allows an unspecified BND.ADDR; the relay is reachable on
		// the address the control connection already terminated on.
		remote, ok := control.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return nil, errors.New("quic: relay associate address is unspecified")
		}
		ip = remote.IP
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

// socksRelay is the live association.
type socksRelay struct {
	control   net.Conn
	udp       *net.UDPConn
	relayAddr *net.UDPAddr
	target    []byte
	// frame is the per-association send scratch. Send is driven only by the
	// flow's single association writer, and WriteToUDP copies into the kernel
	// before returning, so the same frame is reused for every datagram.
	frame []byte

	closeOnce sync.Once
	done      chan struct{}
}

// Send encapsulates the payload with the SOCKS5 UDP request header for the
// flow's target and writes it to the association.
func (r *socksRelay) Send(payload []byte) error {
	frame := r.frame[:0]
	frame = append(frame, 0, 0, 0) // Reserved (two bytes) then FRAG: no fragmentation here
	frame = append(frame, r.target...)
	frame = append(frame, payload...)
	r.frame = frame
	if _, err := r.udp.WriteToUDP(frame, r.relayAddr); err != nil {
		return fmt.Errorf("quic: relay udp write: %w", err)
	}
	return nil
}

// Receive reads the next associated datagram. The association is keyed on the
// control connection, not on the UDP source address, so datagrams from a
// rebound relay address are accepted (§15.8.4 NAT rebinding). FRAG != 0 is
// dropped: the proxy never reassembles. The returned payload is a fresh copy:
// it must outlive the 64 KiB stack read buffer and the next Receive.
func (r *socksRelay) Receive(ctx context.Context) ([]byte, error) {
	buffer := make([]byte, 65535)
	for {
		n, _, err := r.udp.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			select {
			case <-r.done:
				return nil, net.ErrClosed
			default:
			}
			return nil, fmt.Errorf("quic: relay udp read: %w", err)
		}
		payload, ok := decapsulateSOCKS(buffer[:n])
		if !ok {
			continue
		}
		return append([]byte(nil), payload...), nil
	}
}

// Close closes the UDP socket and the control connection: the association ends
// when the control connection closes.
func (r *socksRelay) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		close(r.done)
		closeErr = errors.Join(r.udp.Close(), r.control.Close())
	})
	return closeErr
}

// encodeSOCKSAddr encodes host:port as a SOCKS5 address field (ATYP + address
// + big-endian port).
func encodeSOCKSAddr(address string) ([]byte, error) {
	host, portString, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portString)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %q is not usable", portString)
	}
	out := make([]byte, 0, 1+16+2)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, socksATYPIPv4)
			out = append(out, ip4...)
		} else {
			out = append(out, socksATYPIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if host == "" || len(host) > 255 {
			return nil, fmt.Errorf("host %q is not encodable", host)
		}
		out = append(out, socksATYPDomain, byte(len(host))) //nolint:gosec // bounded above
		out = append(out, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

// decodeSOCKSAddr decodes one SOCKS5 address field and returns host and port.
func decodeSOCKSAddr(reader io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case socksATYPIPv4:
		raw := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", 0, err
		}
		host = net.IP(raw).String()
	case socksATYPIPv6:
		raw := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", 0, err
		}
		host = net.IP(raw).String()
	case socksATYPDomain:
		length := make([]byte, 1)
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", 0, err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", 0, err
		}
		host = string(raw)
	default:
		return "", 0, fmt.Errorf("unsupported address type %#x", atyp)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(reader, port); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(port)), nil
}

// decapsulateSOCKS strips the SOCKS5 UDP request header and returns the
// payload. A malformed header or a fragmented datagram is dropped.
func decapsulateSOCKS(frame []byte) ([]byte, bool) {
	if len(frame) < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return nil, false
	}
	offset := 4
	switch frame[3] {
	case socksATYPIPv4:
		offset += net.IPv4len
	case socksATYPIPv6:
		offset += net.IPv6len
	case socksATYPDomain:
		if len(frame) < offset+1 {
			return nil, false
		}
		offset += 1 + int(frame[offset])
	default:
		return nil, false
	}
	if len(frame) < offset+2 {
		return nil, false
	}
	return frame[offset+2:], true
}
