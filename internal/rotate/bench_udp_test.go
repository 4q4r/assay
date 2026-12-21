package rotate

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// Benchmarks for the UDP ASSOCIATE relay (design §6): one client datagram in,
// one reply datagram out per iteration, through a live association whose
// upstream is an in-process echo double. No real socket is bound beyond the
// loopback pair between the client and the association.

// echoItem is one datagram waiting to be echoed back by the upstream double.
type echoItem struct {
	payload []byte
	src     *net.UDPAddr
}

// echoUDPRelay is a UDPRelay double that bounces every SendTo payload back
// through RecvFrom with the original destination as the source, mirroring a
// UDP echo service seen from the relay.
type echoUDPRelay struct {
	queue chan echoItem
	done  chan struct{}
	once  sync.Once
}

func newEchoUDPRelay() *echoUDPRelay {
	return &echoUDPRelay{queue: make(chan echoItem, 64), done: make(chan struct{})}
}

func (e *echoUDPRelay) SendTo(payload []byte, addr *net.UDPAddr) error {
	item := echoItem{payload: append([]byte(nil), payload...), src: cloneUDPAddr(addr)}
	select {
	case e.queue <- item:
		return nil
	case <-e.done:
		return net.ErrClosed
	}
}

func (e *echoUDPRelay) RecvFrom(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	select {
	case item := <-e.queue:
		return item.payload, item.src, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-e.done:
		return nil, nil, net.ErrClosed
	}
}

func (e *echoUDPRelay) Close() error {
	e.once.Do(func() { close(e.done) })
	return nil
}

func benchUDPListener(b *testing.B) *net.UDPConn {
	b.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatalf("udp listen: %v", err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	return conn
}

// BenchmarkUDPRelay measures the association relay round trip: the client
// sends one SOCKS5-encapsulated datagram, the association forwards it to the
// upstream double and pumps the reply back to the client socket.
func BenchmarkUDPRelay(b *testing.B) {
	for _, size := range []int{64, maxDatagram} {
		b.Run(fmt.Sprintf("payload=%dB", size), func(b *testing.B) {
			clientUDP := benchUDPListener(b)
			serverUDP := benchUDPListener(b)
			controlServer, controlClient := net.Pipe()
			b.Cleanup(func() { _ = controlClient.Close() })

			relay := newEchoUDPRelay()
			b.Cleanup(func() { _ = relay.Close() })
			dial := func(context.Context, string, *Slot) (UDPRelay, error) { return relay, nil }

			ctx, cancel := context.WithCancel(context.Background())
			b.Cleanup(cancel)
			go runUDPAssociation(ctx, serverUDP, controlServer, &Slot{User: "rot-0", Pass: "p"},
				maxDatagram, 30*time.Second, time.Now, dial, nil, udpClient{})

			dst := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 443}
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i)
			}
			frame := encodeSOCKS5UDPDatagram(dst, payload)
			serverAddr := serverUDP.LocalAddr().(*net.UDPAddr)
			reply := make([]byte, len(frame)+64)

			for b.Loop() {
				if _, err := clientUDP.WriteToUDP(frame, serverAddr); err != nil {
					b.Fatalf("send: %v", err)
				}
				_ = clientUDP.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, _, err := clientUDP.ReadFromUDP(reply)
				if err != nil {
					b.Fatalf("recv: %v", err)
				}
				got, _, frag, ok := decodeSOCKS5UDPDatagram(context.Background(), reply[:n])
				if !ok || frag != 0 {
					b.Fatalf("reply not decodable: %d bytes", n)
				}
				if !bytes.Equal(got, payload) {
					b.Fatalf("reply payload mismatch: got %d bytes, want %d", len(got), len(payload))
				}
			}
		})
	}
}
