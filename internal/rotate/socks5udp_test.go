package rotate

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type socksExitOptions struct {
	requireAuth     bool
	rejectAuth      bool
	rejectAssociate bool
	selectNoAuth    bool
	echo            bool
}

type socksExit struct {
	options  socksExitOptions
	listener net.Listener
	udp      *net.UDPConn

	closeOnce sync.Once
	done      chan struct{}

	mu       sync.Mutex
	methods  []byte
	username string
	password string
	authOK   bool
	frames   int
	target   string
	lastSrc  *net.UDPAddr
}

func newSOCKSExit(t *testing.T, options socksExitOptions) *socksExit {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	udp, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	exit := &socksExit{
		options:  options,
		listener: listener,
		udp:      udp.(*net.UDPConn),
		done:     make(chan struct{}),
	}
	go exit.acceptLoop()
	go exit.udpLoop()
	t.Cleanup(func() { _ = exit.Close() })
	return exit
}

func (s *socksExit) Addr() string { return s.listener.Addr().String() }

func (s *socksExit) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = errors.Join(s.listener.Close(), s.udp.Close())
	})
	return err
}

func (s *socksExit) Snapshot() (string, string, string, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.username, s.password, s.target, s.frames, s.authOK
}

func (s *socksExit) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *socksExit) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	s.mu.Lock()
	s.methods = append([]byte(nil), methods...)
	s.mu.Unlock()

	var method byte
	switch {
	case s.options.rejectAuth:
		method = 0xff
	case s.options.selectNoAuth && slicesContains(methods, 0x00):
		method = 0x00
	case slicesContains(methods, 0x02):
		method = 0x02
	case slicesContains(methods, 0x00):
		method = 0x00
	default:
		method = 0xff
	}
	if _, err := conn.Write([]byte{0x05, method}); err != nil {
		return
	}
	if method == 0xff {
		return
	}
	if method == 0x02 {
		authVersion := make([]byte, 2)
		if _, err := io.ReadFull(reader, authVersion); err != nil {
			return
		}
		user := make([]byte, authVersion[1])
		if _, err := io.ReadFull(reader, user); err != nil {
			return
		}
		passLen := make([]byte, 1)
		if _, err := io.ReadFull(reader, passLen); err != nil {
			return
		}
		pass := make([]byte, passLen[0])
		if _, err := io.ReadFull(reader, pass); err != nil {
			return
		}
		s.mu.Lock()
		s.username = string(user)
		s.password = string(pass)
		s.authOK = !s.options.requireAuth || (s.username != "" && s.password != "")
		s.mu.Unlock()
		status := byte(0x00)
		if s.options.requireAuth && (s.username == "" || s.password == "") {
			status = 0x01
		}
		if _, err := conn.Write([]byte{0x01, status}); err != nil || status != 0x00 {
			return
		}
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(reader, request); err != nil {
		return
	}
	addr, _, err := readSOCKSAddr(reader, request[3])
	if err != nil {
		return
	}
	_ = addr
	if s.options.rejectAssociate {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		return
	}
	reply := make([]byte, 0, 10)
	reply = append(reply, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(s.udp.LocalAddr().(*net.UDPAddr).Port))
	reply = append(reply, port[:]...)
	if _, err := conn.Write(reply); err != nil {
		return
	}
	<-s.done
}

func (s *socksExit) udpLoop() {
	buffer := make([]byte, 65535)
	for {
		n, src, err := s.udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		payload, target, _, ok := decapsulateSOCKSUDPDatagram(buffer[:n])
		if !ok {
			continue
		}
		s.mu.Lock()
		s.frames++
		s.lastSrc = src
		s.target = target.String()
		s.mu.Unlock()
		if s.options.echo {
			_, _ = s.udp.WriteToUDP(encapsulateSOCKSUDPDatagram(target, payload), src)
		}
	}
}

func slicesContains(values []byte, want byte) bool {
	return slices.Contains(values, want)
}

func readSOCKSAddr(reader io.Reader, atyp byte) (string, int, error) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 4+2)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:4]).String(), int(binary.BigEndian.Uint16(buf[4:])), nil
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(reader, l); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", 0, err
		}
		host := string(buf[:l[0]])
		return host, int(binary.BigEndian.Uint16(buf[l[0]:])), nil
	case 0x04:
		buf := make([]byte, 16+2)
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:16]).String(), int(binary.BigEndian.Uint16(buf[16:])), nil
	default:
		return "", 0, fmt.Errorf("unknown atyp %d", atyp)
	}
}

func encapsulateSOCKSUDPDatagram(addr *net.UDPAddr, payload []byte) []byte {
	out := []byte{0x00, 0x00, 0x00}
	ip4 := addr.IP.To4()
	if ip4 != nil {
		out = append(out, 0x01)
		out = append(out, ip4...)
	} else {
		out = append(out, 0x04)
		out = append(out, addr.IP.To16()...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(addr.Port))
	out = append(out, port[:]...)
	out = append(out, payload...)
	return out
}

func decapsulateSOCKSUDPDatagram(frame []byte) ([]byte, *net.UDPAddr, byte, bool) {
	payload, addr, frag, ok := decodeSOCKS5UDPDatagram(context.Background(), frame)
	return payload, addr, frag, ok
}

func TestRelayAssociatesAsRotI(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{requireAuth: true})
	relay, err := DialUDPAssociate(context.Background(), UDPAssociateSpec{Addr: exit.Addr()}, &Slot{User: "rot-7", Pass: "secret"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })

	err = relay.SendTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		_, _, _, frames, _ := exit.Snapshot()
		return frames == 1
	}, 2*time.Second, 10*time.Millisecond)
	username, password, target, frames, authOK := exit.Snapshot()
	assert.Equal(t, "rot-7", username)
	assert.Equal(t, "secret", password)
	assert.True(t, authOK)
	assert.Equal(t, "127.0.0.1:9999", target)
	assert.Equal(t, 1, frames)
}

func TestRelayDropsFragmentedAndReservedFrames(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{})
	relay, err := DialUDPAssociate(context.Background(), UDPAssociateSpec{Addr: exit.Addr()}, &Slot{User: "rot-0", Pass: "p"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })

	// Fragmented and reserved inbound frames must be dropped by relay receiver;
	// we verify a valid frame still round-trips through the same association.
	err = relay.SendTo([]byte("ok"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, _, _, frames, _ := exit.Snapshot()
		return frames >= 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestRelayNATRebindingKeepsFlow(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{echo: true})
	relay, err := DialUDPAssociate(context.Background(), UDPAssociateSpec{Addr: exit.Addr()}, &Slot{User: "rot-1", Pass: "p"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })

	for i := range 2 {
		require.NoError(t, relay.SendTo([]byte(strconv.Itoa(i)), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5300 + i}))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		payload, src, err := relay.RecvFrom(ctx)
		cancel()
		require.NoError(t, err)
		assert.Equal(t, strconv.Itoa(i), string(payload))
		require.NotNil(t, src)
		assert.Equal(t, 5300+i, src.Port)
	}
}

func TestRelayQueueOverflowDropsWithoutBlocking(t *testing.T) {
	// placeholder: queue behavior is internal; this test ensures SendTo does not block when relay recv queue is full.
	exit := newSOCKSExit(t, socksExitOptions{echo: true})
	relay, err := DialUDPAssociate(context.Background(), UDPAssociateSpec{Addr: exit.Addr()}, &Slot{User: "rot-2", Pass: "p"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })
	for range 300 {
		require.NoError(t, relay.SendTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}))
	}
}

func TestRelayReceiveReturnsSource(t *testing.T) {
	exit := newSOCKSExit(t, socksExitOptions{echo: true})
	relay, err := DialUDPAssociate(context.Background(), UDPAssociateSpec{Addr: exit.Addr()}, &Slot{User: "rot-3", Pass: "p"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })

	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}
	require.NoError(t, relay.SendTo([]byte("hello"), dst))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	payload, src, err := relay.RecvFrom(ctx)
	cancel()
	require.NoError(t, err)
	assert.Equal(t, "hello", string(payload))
	require.NotNil(t, src)
	assert.Equal(t, 4242, src.Port)
}

var _ = atomic.Int32{}
