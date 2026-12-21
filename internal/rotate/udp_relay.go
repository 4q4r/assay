package rotate

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// UDPRelay is one association's upstream UDP channel. SendTo transmits a
// payload to a concrete destination; RecvFrom returns the reply payload and the
// source that sent it.
type UDPRelay interface {
	SendTo(payload []byte, addr *net.UDPAddr) error
	RecvFrom(ctx context.Context) ([]byte, *net.UDPAddr, error)
	Close() error
}

type udpRelayDialer func(ctx context.Context, addr string, slot *Slot) (UDPRelay, error)

type udpRelayEntry struct {
	relay UDPRelay
}

// udpClient scopes an association to one client: datagrams are accepted only
// from peerIP (nil = any source, the shape of the direct-association tests),
// and every relayed datagram in either direction calls touch (nil = none) to
// keep the client's record active in the engine (design §4.9, O16).
type udpClient struct {
	peerIP net.IP
	touch  func()
}

type udpAssociation struct {
	clientUDP   *net.UDPConn
	control     net.Conn
	slot        *Slot
	clientScope udpClient
	maxSize     int
	idle        time.Duration
	now         func() time.Time
	dial        udpRelayDialer
	counters    *counterTotals

	mu         sync.Mutex
	relays     map[string]*udpRelayEntry
	closed     bool
	lastAct    time.Time
	clientAddr *net.UDPAddr
	drops      uint64
}

func runUDPAssociation(
	ctx context.Context,
	clientUDP *net.UDPConn,
	control net.Conn,
	slot *Slot,
	maxSize int,
	idle time.Duration,
	now func() time.Time,
	dial udpRelayDialer,
	counters *counterTotals,
	client udpClient,
) {
	a := &udpAssociation{
		clientUDP:   clientUDP,
		control:     control,
		slot:        slot,
		clientScope: client,
		maxSize:     maxSize,
		idle:        idle,
		now:         now,
		dial:        dial,
		counters:    counters,
		relays:      map[string]*udpRelayEntry{},
		lastAct:     now(),
	}
	if counters != nil {
		counters.FlowsOpen.Add(1)
		counters.FlowsTotal.Add(1)
	}
	defer func() {
		if counters != nil {
			counters.FlowsOpen.Add(-1)
		}
	}()
	a.run(ctx)
}

func (a *udpAssociation) run(ctx context.Context) { //nolint:gocognit,cyclop // linear UDP association state machine
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer a.closeRelays()

	go func() {
		// End the association when the control connection closes.
		buf := make([]byte, 1)
		_, _ = a.control.Read(buf)
		cancel()
		// Unblock a blocking ReadFromUDP on platforms that do not honor the
		// read deadline reliably under cancellation.
		_ = a.clientUDP.Close()
	}()

	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.mu.Lock()
				idle := a.idle
				last := a.lastAct
				a.mu.Unlock()
				if idle > 0 && a.now().Sub(last) > idle {
					cancel()
					_ = a.clientUDP.Close()
					return
				}
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = a.clientUDP.SetReadDeadline(a.now().Add(250 * time.Millisecond))
		n, src, err := a.clientUDP.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				select {
				case <-ctx.Done():
					return
				default:
					a.mu.Lock()
					idle := a.idle
					last := a.lastAct
					a.mu.Unlock()
					if idle > 0 && a.now().Sub(last) > idle {
						return
					}
					continue
				}
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			return
		}
		if !a.accepts(src) {
			// Not the association's client: dropped and counted before
			// anything else happens (design §4.9).
			a.drop()
			continue
		}
		a.noteClient(src)
		a.touch()
		payload, dst, frag, ok := decodeSOCKS5UDPDatagram(ctx, buf[:n])
		if !ok || frag != 0 || len(payload) > a.maxSize {
			a.drop()
			continue
		}
		relay, err := a.relayFor(ctx, dst)
		if err != nil {
			continue
		}
		if err := relay.SendTo(payload, dst); err != nil {
			continue
		}
	}
}

// accepts reports whether a datagram from src belongs to the association's
// client: the source IP must be the control connection's peer IP. A client
// without a peer IP (nil) accepts any source.
func (a *udpAssociation) accepts(src *net.UDPAddr) bool {
	peer := a.clientScope.peerIP
	if peer == nil {
		return true
	}
	return src != nil && src.IP != nil && src.IP.Equal(peer)
}

func (a *udpAssociation) noteClient(addr *net.UDPAddr) {
	a.mu.Lock()
	a.clientAddr = cloneUDPAddr(addr)
	a.mu.Unlock()
}

func (a *udpAssociation) client() *net.UDPAddr {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cloneUDPAddr(a.clientAddr)
}

func (a *udpAssociation) drop() {
	a.mu.Lock()
	a.drops++
	a.mu.Unlock()
	if a.counters != nil {
		a.counters.UDPDrops.Add(1)
	}
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

func (a *udpAssociation) touch() {
	a.mu.Lock()
	a.lastAct = a.now()
	a.mu.Unlock()
	// Every relayed datagram in either direction counts as client activity
	// (O16). The hook is read without the lock: it is set once at
	// construction and never mutated.
	if a.clientScope.touch != nil {
		a.clientScope.touch()
	}
}

func (a *udpAssociation) relayFor( //nolint:ireturn // interface allows upstream fakes
	ctx context.Context,
	dst *net.UDPAddr,
) (UDPRelay, error) {
	key := dst.String()
	a.mu.Lock()
	if e, ok := a.relays[key]; ok {
		a.mu.Unlock()
		return e.relay, nil
	}
	a.mu.Unlock()

	relay, err := a.dial(ctx, key, a.slot)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = relay.Close()
		return nil, net.ErrClosed
	}
	if e, ok := a.relays[key]; ok {
		a.mu.Unlock()
		_ = relay.Close()
		return e.relay, nil
	}
	a.relays[key] = &udpRelayEntry{relay: relay}
	a.mu.Unlock()

	go a.pumpReplies(ctx, relay)
	return relay, nil
}

func (a *udpAssociation) pumpReplies(ctx context.Context, relay UDPRelay) {
	for {
		payload, src, err := relay.RecvFrom(ctx)
		if err != nil {
			return
		}
		if len(payload) > a.maxSize {
			a.drop()
			continue
		}
		client := a.client()
		if client == nil {
			continue
		}
		a.touch()
		frame := encodeSOCKS5UDPDatagram(src, payload)
		_, _ = a.clientUDP.WriteToUDP(frame, client)
	}
}

func (a *udpAssociation) closeRelays() {
	a.mu.Lock()
	a.closed = true
	relays := make([]UDPRelay, 0, len(a.relays))
	for _, e := range a.relays {
		relays = append(relays, e.relay)
	}
	a.mu.Unlock()
	for _, relay := range relays {
		_ = relay.Close()
	}
}

func encodeSOCKS5UDPDatagram(addr *net.UDPAddr, payload []byte) []byte {
	out := []byte{0x00, 0x00, 0x00}
	if ip4 := addr.IP.To4(); ip4 != nil {
		out = append(out, socks5AtypIPv4)
		out = append(out, ip4...)
	} else {
		out = append(out, socks5AtypIPv6)
		out = append(out, addr.IP.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(addr.Port)) //nolint:gosec // UDP/TCP port range
	out = append(out, p[:]...)
	out = append(out, payload...)
	return out
}

func decodeSOCKS5UDPDatagram(ctx context.Context, frame []byte) ([]byte, *net.UDPAddr, byte, bool) {
	if len(frame) < 4 {
		return nil, nil, 0, false
	}
	frag := frame[2]
	atyp := frame[3]
	pos := 4
	var ip net.IP
	switch atyp {
	case socks5AtypIPv4:
		if len(frame) < pos+4+2 {
			return nil, nil, frag, false
		}
		ip = net.IP(append([]byte(nil), frame[pos:pos+4]...))
		pos += 4
	case socks5AtypDomain:
		if len(frame) < pos+1 {
			return nil, nil, frag, false
		}
		l := int(frame[pos])
		pos++
		if len(frame) < pos+l+2 {
			return nil, nil, frag, false
		}
		host := string(frame[pos : pos+l])
		ip = net.ParseIP(host)
		if ip == nil {
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, nil, frag, false
			}
			ip = ips[0].IP
		}
		pos += l
	case socks5AtypIPv6:
		if len(frame) < pos+16+2 {
			return nil, nil, frag, false
		}
		ip = net.IP(append([]byte(nil), frame[pos:pos+16]...))
		pos += 16
	default:
		return nil, nil, frag, false
	}
	port := int(binaryBigEndianUint16(frame[pos : pos+2]))
	pos += 2
	return append([]byte(nil), frame[pos:]...), &net.UDPAddr{IP: ip, Port: port}, frag, true
}

func binaryBigEndianUint16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
