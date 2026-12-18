package rotate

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

// ErrRelayAuth reports that the upstream SOCKS5 server rejected authentication.
var ErrRelayAuth = errors.New("rotate: relay authentication rejected")

// UDPAssociateSpec describes one upstream SOCKS5 UDP ASSOCIATE dial.
type UDPAssociateSpec struct {
	Addr string
	// Dial optionally supplies the TCP dialer for the SOCKS5 control
	// connection. When nil, net.Dialer is used.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

type socksUDPRelay struct {
	control  net.Conn
	udp      *net.UDPConn
	relay    *net.UDPAddr
	closeOne sync.Once
	done     chan struct{}
}

// DialUDPAssociate opens a SOCKS5 control connection and returns a UDP relay.
func DialUDPAssociate( //nolint:ireturn // interface seam for tests/fakes
	ctx context.Context,
	spec UDPAssociateSpec,
	slot *Slot,
) (UDPRelay, error) {
	dial := spec.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	control, err := dial(ctx, "tcp", spec.Addr)
	if err != nil {
		return nil, err
	}
	relay, err := handshakeUDPAssociate(ctx, control, slot)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	return &socksUDPRelay{control: control, udp: local, relay: relay, done: make(chan struct{})}, nil
}

func handshakeUDPAssociate( //nolint:cyclop // fixed SOCKS5 handshake steps
	ctx context.Context,
	control net.Conn,
	slot *Slot,
) (*net.UDPAddr, error) {
	_ = ctx
	reader := bufio.NewReader(control)
	if _, err := control.Write([]byte{socks5Version, 0x01, socks5MethodNoAuthOrUserPass(slot)}); err != nil {
		return nil, err
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(reader, methodReply); err != nil {
		return nil, err
	}
	if methodReply[0] != socks5Version {
		return nil, fmt.Errorf("rotate: socks5 bad version %d", methodReply[0])
	}
	switch methodReply[1] {
	case 0x00:
		// no auth
	case 0x02:
		if err := authenticateSOCKS5(control, reader, slot); err != nil {
			return nil, err
		}
	default:
		return nil, ErrRelayAuth
	}

	req := []byte{socks5Version, socks5CmdAssociate, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(req); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(reader, head); err != nil {
		return nil, err
	}
	if head[0] != socks5Version || head[1] != socks5ReplyOK {
		return nil, fmt.Errorf("rotate: socks5 associate rejected: %#x", head[1])
	}
	host, err := readSOCKS5Host(reader, head[3])
	if err != nil {
		return nil, err
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBuf); err != nil {
		return nil, err
	}
	port := binary.BigEndian.Uint16(portBuf)
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		tcpAddr, ok := control.RemoteAddr().(*net.TCPAddr)
		if ok {
			ip = tcpAddr.IP
		}
	}
	return &net.UDPAddr{IP: ip, Port: int(port)}, nil
}

func socks5MethodNoAuthOrUserPass(slot *Slot) byte {
	if slot != nil && slot.User != "" {
		return 0x02
	}
	return 0x00
}

func authenticateSOCKS5(control net.Conn, reader *bufio.Reader, slot *Slot) error {
	if slot == nil {
		return ErrRelayAuth
	}
	user := slot.User
	pass := slot.Pass
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user))) //nolint:gosec // SOCKS5 auth fields are length-prefixed bytes
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass))) //nolint:gosec // SOCKS5 auth fields are length-prefixed bytes
	buf = append(buf, pass...)
	if _, err := control.Write(buf); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(reader, resp); err != nil {
		return err
	}
	if resp[1] != 0x00 {
		return ErrRelayAuth
	}
	return nil
}

func (r *socksUDPRelay) SendTo(payload []byte, addr *net.UDPAddr) error {
	frame := encodeSOCKS5UDPDatagram(addr, payload)
	_, err := r.udp.WriteToUDP(frame, r.relay)
	return err
}

func (r *socksUDPRelay) RecvFrom(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		_ = r.udp.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		buf := make([]byte, 65535)
		n, _, err := r.udp.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return nil, nil, err
		}
		//nolint:contextcheck // read loop has no request context
		payload, src, frag, ok := decodeSOCKS5UDPDatagram(context.Background(), buf[:n])
		if !ok || frag != 0 {
			continue
		}
		return payload, src, nil
	}
}

func (r *socksUDPRelay) Close() error {
	var err error
	r.closeOne.Do(func() {
		close(r.done)
		err = errors.Join(r.udp.Close(), r.control.Close())
	})
	return err
}

// ParseUDPAddr is a small helper used by tests and callers.
func ParseUDPAddr(addr string) (*net.UDPAddr, error) {
	host, portString, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("rotate: resolve %s: %w", host, err)
		}
		ip = ips[0].IP
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

var _ UDPRelay = (*socksUDPRelay)(nil)
