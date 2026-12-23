package rotate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"time"
)

const (
	socks5Version           = 0x05
	socks5MethodNoAuth      = 0x00
	socks5MethodUserPass    = 0x02
	socks5MethodNoAccept    = 0xff
	socks5AuthVersion       = 0x01
	socks5AuthStatusSuccess = 0x00
	socks5AuthStatusFailure = 0x01
	socks5CmdConnect        = 0x01
	socks5CmdBind           = 0x02
	socks5CmdAssociate      = 0x03
	socks5AtypIPv4          = 0x01
	socks5AtypDomain        = 0x03
	socks5AtypIPv6          = 0x04
	socks5ReplyOK           = 0x00
	socks5ReplyFail         = 0x01
	socks5ReplyCmdNotSup    = 0x07
	socks5ReplyAddrNotSup   = 0x08
)

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	if err := s.socks5Handshake(conn, br); err != nil {
		return
	}
	cmd, hostport, err := s.readSOCKS5Request(br)
	if err != nil {
		return
	}
	switch cmd {
	case socks5CmdConnect:
		s.handleSOCKS5Connect(ctx, conn, br, hostport)
	case socks5CmdAssociate:
		s.handleSOCKS5Associate(ctx, conn, hostport)
	case socks5CmdBind:
		_ = writeSOCKS5Reply(conn, socks5ReplyCmdNotSup, zeroSOCKSAddr())
	default:
		_ = writeSOCKS5Reply(conn, socks5ReplyCmdNotSup, zeroSOCKSAddr())
	}
}

func (s *Server) socks5Handshake(conn net.Conn, br *bufio.Reader) error {
	ver, err := br.ReadByte()
	if err != nil {
		return err
	}
	if ver != socks5Version {
		return fmt.Errorf("socks5: bad version %d", ver)
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return err
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	if s.authConfigured() {
		// With a pair the server offers the RFC 1929 username/password
		// method only (design §4.8); a client whose method list lacks it is
		// refused with 0xff as today.
		if !slices.Contains(methods, socks5MethodUserPass) {
			_, _ = conn.Write([]byte{socks5Version, socks5MethodNoAccept})
			return errors.New("socks5: no acceptable auth method")
		}
		if _, err := conn.Write([]byte{socks5Version, socks5MethodUserPass}); err != nil {
			return err
		}
		if !socks5UserPassAuth(conn, br, s.authUser, s.authPassword) {
			s.countAuthFailure("socks5")
			return errors.New("socks5: username/password authentication failed")
		}
		return nil
	}
	if slices.Contains(methods, socks5MethodNoAuth) {
		_, err := conn.Write([]byte{socks5Version, socks5MethodNoAuth})
		return err
	}
	_, _ = conn.Write([]byte{socks5Version, socks5MethodNoAccept})
	return errors.New("socks5: no acceptable auth method")
}

// socks5UserPassAuth runs the RFC 1929 username/password sub-negotiation for
// the just-selected 0x02 method: version 0x01, one-byte lengths, then the
// username and the password. The reply is 0x01 0x00 on success; on wrong
// credentials it is 0x01 0x01 and the caller closes the connection. Both
// parts are always compared before the result is known: the two
// constant-time results are both computed first and only then combined, so
// no early exit depends on which part differed. Protocol garbage — a wrong
// version or a truncated message — answers nothing and reports a failure.
//
//nolint:nonamedreturns // the plan pins this exact signature: (ok bool)
func socks5UserPassAuth(conn net.Conn, br *bufio.Reader, user, pass string) (ok bool) {
	ver, err := br.ReadByte()
	if err != nil || ver != socks5AuthVersion {
		return false
	}
	ulen, err := br.ReadByte()
	if err != nil {
		return false
	}
	uname := make([]byte, ulen)
	if _, err := io.ReadFull(br, uname); err != nil {
		return false
	}
	plen, err := br.ReadByte()
	if err != nil {
		return false
	}
	passwd := make([]byte, plen)
	if _, err := io.ReadFull(br, passwd); err != nil {
		return false
	}
	userMatch := subtle.ConstantTimeCompare(uname, []byte(user)) == 1
	passMatch := subtle.ConstantTimeCompare(passwd, []byte(pass)) == 1
	if userMatch && passMatch {
		_, err := conn.Write([]byte{socks5AuthVersion, socks5AuthStatusSuccess})
		return err == nil
	}
	_, _ = conn.Write([]byte{socks5AuthVersion, socks5AuthStatusFailure})
	return false
}

func (s *Server) readSOCKS5Request(br *bufio.Reader) (byte, string, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return 0, "", err
	}
	if head[0] != socks5Version {
		return 0, "", fmt.Errorf("socks5: bad version %d", head[0])
	}
	host, err := readSOCKS5Host(br, head[3])
	if err != nil {
		return 0, "", err
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return 0, "", err
	}
	port := binary.BigEndian.Uint16(portBuf)
	return head[1], net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func readSOCKS5Host(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case socks5AtypIPv4:
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	case socks5AtypDomain:
		n, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	case socks5AtypIPv6:
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return net.IP(buf).String(), nil
	default:
		return "", fmt.Errorf("socks5: unsupported atyp %#x", atyp)
	}
}

func zeroSOCKSAddr() *net.TCPAddr { return &net.TCPAddr{IP: net.IPv4zero, Port: 0} }

func writeSOCKS5Reply(conn net.Conn, rep byte, bind *net.TCPAddr) error {
	ip := bind.IP
	port := bind.Port
	atyp := byte(socks5AtypIPv4)
	var addr []byte
	switch {
	case ip == nil:
		addr = net.IPv4zero.To4()
	case ip.To4() != nil:
		atyp = socks5AtypIPv4
		addr = ip.To4()
	default:
		atyp = socks5AtypIPv6
		addr = ip.To16()
	}
	resp := make([]byte, 0, 4+len(addr)+2)
	resp = append(resp, socks5Version, rep, 0x00, atyp)
	resp = append(resp, addr...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port)) //nolint:gosec // port is a validated TCP/UDP port
	resp = append(resp, p[:]...)
	_, err := conn.Write(resp)
	return err
}

func (s *Server) handleSOCKS5Connect(ctx context.Context, conn net.Conn, br *bufio.Reader, hostport string) {
	hit := s.startHit(ctx, conn, hostport)
	defer hit.End()
	var (
		slot       *Slot
		upstream   net.Conn
		upstreamBR *bufio.Reader
		err        error
		handedOut  bool // the loop received a slot: a hit that fails now did so after its attempts
	)
	for range maxAttempts {
		slot, err = hit.NextSlot()
		if err != nil {
			break
		}
		handedOut = true
		upstream, upstreamBR, err = s.openTunnel(ctx, slot, hostport)
		if err == nil {
			break
		}
		hit.Report(slot, AttemptConnectFailed)
		upstream, upstreamBR = nil, nil
	}
	if err != nil {
		// A CONNECT refused before any slot is no hit: nothing is counted.
		s.countFailedHit(handedOut)
		_ = writeSOCKS5Reply(conn, socks5ReplyFail, zeroSOCKSAddr())
		return
	}
	if err := writeSOCKS5Reply(conn, socks5ReplyOK, zeroSOCKSAddr()); err != nil {
		_ = upstream.Close()
		releaseUpstreamReader(upstreamBR)
		return
	}
	s.relayTunnel(ctx, conn, br, upstream, upstreamBR, &slot, hostport, hit)
}

func (s *Server) handleSOCKS5Associate(ctx context.Context, conn net.Conn, _ string) {
	hit := s.startHit(ctx, conn, "udp-associate:0")
	defer hit.End()
	slot, err := hit.NextSlot()
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5ReplyFail, zeroSOCKSAddr())
		return
	}

	// The relay binds the address the client reached the proxy on and the
	// reply carries that address (design §4.9, O13).
	bindIP := s.clientFacingIP(conn)
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(bindIP.String(), "0"))
	if err != nil {
		_ = writeSOCKS5Reply(conn, socks5ReplyFail, zeroSOCKSAddr())
		return
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		_ = writeSOCKS5Reply(conn, socks5ReplyFail, zeroSOCKSAddr())
		return
	}
	defer func() { _ = udpConn.Close() }()

	addr := udpConn.LocalAddr().(*net.UDPAddr)
	replyAddr := &net.TCPAddr{IP: addr.IP, Port: addr.Port}
	if err := writeSOCKS5Reply(conn, socks5ReplyOK, replyAddr); err != nil {
		return
	}

	var counters *counterTotals
	if s.engine != nil {
		counters = &s.engine.counters
	}
	runUDPAssociation(ctx, udpConn, conn, slot, maxDatagram, idleTimeout, s.clock.Now, s.upstreamUDPDialer(), counters,
		udpClient{peerIP: controlPeerIP(conn), touch: hit.Touch})
}

// controlPeerIP returns the control connection's peer IP, IPv4-mapped forms
// unmapped; nil when the address carries no IP (test fakes), which makes the
// association accept datagrams from any source.
func controlPeerIP(conn net.Conn) net.IP {
	tcp, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return nil
	}
	if v4 := tcp.IP.To4(); v4 != nil {
		return v4
	}
	return tcp.IP
}

func (s *Server) upstreamUDPDialer() func(context.Context, string, *Slot) (UDPRelay, error) {
	return func(ctx context.Context, _ string, slot *Slot) (UDPRelay, error) {
		port := s.internalUDPPort
		if port == 0 {
			port = InternalUDPPort
		}
		spec := UDPAssociateSpec{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		if s.dial != nil {
			spec.Dial = s.dial
		}
		return DialUDPAssociate(ctx, spec, slot)
	}
}

// ProtocolKind is the wire protocol detected on a mixed listener connection.
type ProtocolKind int

const (
	// ProtocolUnknown means the first byte did not identify a supported protocol.
	ProtocolUnknown ProtocolKind = iota
	// ProtocolHTTP means the connection starts with an HTTP request line.
	ProtocolHTTP
	// ProtocolSOCKS5 means the connection starts with a SOCKS5 version byte.
	ProtocolSOCKS5
)

// SniffProtocol reads one byte and classifies the connection as SOCKS5 or HTTP.
// The returned rest slice contains the consumed byte and must be replayed ahead
// of the connection when handling the session.
func SniffProtocol(conn net.Conn, deadline time.Time) (ProtocolKind, []byte, error) {
	_ = conn.SetReadDeadline(deadline)
	var one [1]byte
	if _, err := io.ReadFull(conn, one[:]); err != nil {
		return ProtocolUnknown, nil, err
	}
	switch {
	case one[0] == socks5Version:
		return ProtocolSOCKS5, one[:], nil
	case looksLikeHTTPRequestStart(one[0]):
		return ProtocolHTTP, one[:], nil
	default:
		return ProtocolUnknown, one[:], nil
	}
}

// RefuseSOCKS5 answers a not-ready SOCKS5 client with a SOCKS5 failure reply.
// It never writes an HTTP status line.
func (s *Server) RefuseSOCKS5(conn net.Conn, rest []byte, deadline time.Time) {
	_ = conn.SetDeadline(deadline)
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(rest), conn))
	ver, err := br.ReadByte()
	if err != nil || ver != socks5Version {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Complete method negotiation so the client can receive the command reply.
	if _, err := conn.Write([]byte{socks5Version, socks5MethodNoAuth}); err != nil {
		return
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		return
	}
	if head[0] != socks5Version {
		return
	}
	if _, err := readSOCKS5Host(br, head[3]); err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	_ = writeSOCKS5Reply(conn, socks5ReplyFail, zeroSOCKSAddr())
}
