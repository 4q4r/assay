//go:build e2e

package rotate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/quic"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/yosida95/uritemplate/v3"
)

// e2eUDPExit is one fake SOCKS5 UDP exit: a TCP control listener that answers
// UDP ASSOCIATE and a UDP relay socket bound to a distinct loopback address.
// Every payload is forwarded to the shared UDP echo, which reports the source
// address it observed, so the test can prove which exit carried the flow.
type e2eUDPExit struct {
	id       string
	tag      string
	bindIP   net.IP
	listener net.Listener
	echo     *net.UDPAddr
	closed   chan struct{}
	once     sync.Once
}

// e2eNewUDPExit binds the control listener and starts the accept loop.
func e2eNewUDPExit(t *testing.T, id, tag string, bindIP net.IP, echo *net.UDPAddr) *e2eUDPExit {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	exit := &e2eUDPExit{id: id, tag: tag, bindIP: bindIP, listener: listener, echo: echo, closed: make(chan struct{})}
	t.Cleanup(exit.close)
	go exit.serve()
	return exit
}

// port is the control listener's TCP port, the address Xray's SOCKS outbound
// connects to.
func (e *e2eUDPExit) port() int { return e.listener.Addr().(*net.TCPAddr).Port }

func (e *e2eUDPExit) close() {
	e.once.Do(func() {
		close(e.closed)
		_ = e.listener.Close()
	})
}

func (e *e2eUDPExit) serve() {
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			return
		}
		go e.associate(conn)
	}
}

// associate performs the SOCKS5 method negotiation and the UDP ASSOCIATE
// exchange, then relays datagrams until the control connection closes.
func (e *e2eUDPExit) associate(control net.Conn) {
	defer control.Close()
	if err := e2eSocksGreeting(control); err != nil {
		return
	}
	command, _, err := e2eSocksRequest(control)
	if err != nil || command != 0x03 {
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: e.bindIP, Port: 0})
	if err != nil {
		return
	}
	defer relay.Close()
	local := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	copy(reply[4:8], e.bindIP.To4())
	binary.BigEndian.PutUint16(reply[8:], uint16(local.Port))
	if _, err := control.Write(reply); err != nil {
		return
	}
	controlClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, control)
		close(controlClosed)
	}()
	go func() {
		select {
		case <-controlClosed:
			_ = relay.Close()
		case <-e.closed:
			_ = relay.Close()
		}
	}()
	e.relay(relay)
}

// relay moves payloads between the SOCKS5 UDP encapsulation and the echo. The
// echo address identifies replies; every other datagram is a client request
// whose source becomes the reply destination.
func (e *e2eUDPExit) relay(relay *net.UDPConn) {
	buffer := make([]byte, 65535)
	var client *net.UDPAddr
	for {
		n, source, err := relay.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if source.Port == e.echo.Port && source.IP.Equal(e.echo.IP) {
			if client == nil {
				continue
			}
			if err := writeUDP(relay, e2eEncapsulate(source, buffer[:n]), client); err != nil {
				return
			}
			continue
		}
		payload, target, ok := e2eDecapsulate(buffer[:n])
		if !ok {
			continue
		}
		client = source
		if err := writeUDP(relay, payload, target); err != nil {
			return
		}
	}
}

func writeUDP(conn *net.UDPConn, payload []byte, dst *net.UDPAddr) error {
	_, err := conn.WriteToUDP(payload, dst)
	return err
}

// e2eSocksGreeting accepts the no-auth method (the fixture exits are local and
// unauthenticated; the outer in-rot-udp inbound carries the slot identity).
func e2eSocksGreeting(control net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(control, header); err != nil {
		return err
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(control, methods); err != nil {
		return err
	}
	_, err := control.Write([]byte{0x05, 0x00})
	return err
}

// e2eSocksRequest decodes one SOCKS5 request and returns its command and
// destination.
func e2eSocksRequest(control net.Conn) (byte, *net.UDPAddr, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(control, header); err != nil {
		return 0, nil, err
	}
	host, err := e2eReadSocksHost(control, header[3])
	if err != nil {
		return 0, nil, err
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(control, port); err != nil {
		return 0, nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return 0, nil, fmt.Errorf("e2e socks request: unresolved host %q", host)
	}
	return header[1], &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port))}, nil
}

func e2eReadSocksHost(control net.Conn, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		raw := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String(), nil
	case 0x04:
		raw := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return net.IP(raw).String(), nil
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(control, length); err != nil {
			return "", err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(control, raw); err != nil {
			return "", err
		}
		return string(raw), nil
	default:
		return "", fmt.Errorf("e2e socks request: unsupported address type %#x", atyp)
	}
}

// e2eEncapsulate prefixes a payload with the SOCKS5 UDP request header for dst.
func e2eEncapsulate(dst *net.UDPAddr, payload []byte) []byte {
	frame := make([]byte, 0, 4+len(dst.IP)+2+len(payload))
	frame = append(frame, 0, 0, 0)
	if ip4 := dst.IP.To4(); ip4 != nil {
		frame = append(frame, 0x01)
		frame = append(frame, ip4...)
	} else {
		frame = append(frame, 0x04)
		frame = append(frame, dst.IP.To16()...)
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(dst.Port))
	return append(frame, payload...)
}

// e2eDecapsulate strips the SOCKS5 UDP request header. Fragmented datagrams
// are dropped, mirroring the real proxy.
func e2eDecapsulate(frame []byte) ([]byte, *net.UDPAddr, bool) {
	if len(frame) < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return nil, nil, false
	}
	offset := 4
	var ip net.IP
	switch frame[3] {
	case 0x01:
		if len(frame) < offset+net.IPv4len+2 {
			return nil, nil, false
		}
		ip = net.IP(frame[offset : offset+net.IPv4len])
		offset += net.IPv4len
	case 0x04:
		if len(frame) < offset+net.IPv6len+2 {
			return nil, nil, false
		}
		ip = net.IP(frame[offset : offset+net.IPv6len])
		offset += net.IPv6len
	case 0x03:
		if len(frame) < offset+1 {
			return nil, nil, false
		}
		hostLength := int(frame[offset])
		offset++
		if len(frame) < offset+hostLength+2 {
			return nil, nil, false
		}
		host := string(frame[offset : offset+hostLength])
		offset += hostLength
		parsed := net.ParseIP(host)
		if parsed == nil {
			return nil, nil, false
		}
		ip = parsed
	default:
		return nil, nil, false
	}
	port := int(binary.BigEndian.Uint16(frame[offset : offset+2]))
	return frame[offset+2:], &net.UDPAddr{IP: ip, Port: port}, true
}

// e2eNewEcho starts the shared UDP echo. Its reply names the source address it
// observed and repeats the request payload.
func e2eNewEcho(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, source, readErr := conn.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			reply := fmt.Sprintf("exit=%s;echo=%s", source.IP.String(), buffer[:n])
			_, _ = conn.WriteToUDP([]byte(reply), source)
		}
	}()
	return conn, conn.LocalAddr().(*net.UDPAddr)
}

// e2eQUICTLS issues the CONNECT-UDP listener leaf for 127.0.0.1.
func e2eQUICTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: mustMarshalECKey(t, key)}),
	)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}
}

func mustMarshalECKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return der
}

// e2eMasqueRequest builds one authenticated CONNECT-UDP request through the
// listener's fixed URI template.
func e2eMasqueRequest(t *testing.T, ctx context.Context, template *uritemplate.Template, target, user, password string) *masque.Request {
	t.Helper()
	request, err := masque.NewRequest(ctx, template, target)
	require.NoError(t, err)
	credentials := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	request.Header().Set("Proxy-Authorization", "Basic "+credentials)
	return request
}

// e2eRandomCredentials mints per-run listener credentials: the fixture never
// carries a literal password.
func e2eRandomCredentials(t *testing.T) (string, string) {
	t.Helper()
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return "connect-udp-e2e", hex.EncodeToString(raw)
}

// TestConnectUDPE2E proves the §19.4 CONNECT-UDP path against the pinned core:
// a masque-go client sends datagrams to the UDP echo through a flow, the echo
// observes the selected exit's source address, the flow holds exactly one
// slot, rotate closes it, and the next flow lands on the other exit.
func TestConnectUDPE2E(t *testing.T) {
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	core := HotapplyCore{Client: fixture.client}
	liveTags, err := core.ListOutbounds(ctx)
	require.NoErrorf(t, err, "list outbounds failed; core log:\n%s", fixture.stderr.tail())
	require.Subset(t, liveTags, []string{"pool-udp-01", "pool-udp-02"})

	engine, err := New(EngineConfig{
		Slots:          2,
		MaxConns:       8,
		AcquireTimeout: 300 * time.Millisecond,
		BalancerPrefix: "rot_",
		SecretFile:     fixture.secretPath,
	}, EngineDeps{Core: core})
	require.NoError(t, err)
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-udp-01", Key: "connect-udp-e2e-key-01", RTTMs: 10},
		{Tag: "pool-udp-02", Key: "connect-udp-e2e-key-02", RTTMs: 20},
	}}, nil, liveTags)

	flows := newFlowSet(engine, 2, io.Discard)
	user, password := e2eRandomCredentials(t)
	server, err := quic.New(quic.Options{
		Port:            0,
		TLS:             e2eQUICTLS(t),
		InternalUDPPort: fixture.udpPort,
		MaxUDPPayload:   1200,
		IdleTimeout:     30 * time.Second,
		RequireAuth:     true,
		Username:        user,
		Password:        password,
		Flows:           flows,
	})
	require.NoError(t, err)
	packet, err := server.Listen()
	require.NoError(t, err)
	go func() { _ = server.Serve(packet) }()
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = server.Shutdown(shutdownCtx)
	})

	proxyAddr := server.Addr().String()
	template := uritemplate.MustNew(fmt.Sprintf("https://%s/udp/{target_host}/{target_port}/", proxyAddr))
	target := fmt.Sprintf("127.0.0.1:%d", fixture.echoAddr.Port)
	transport := &masque.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: true, // the E2E listener presents a throwaway loopback leaf.
		},
	}

	dial := func() (*masque.Conn, *http.Response) {
		request := e2eMasqueRequest(t, ctx, template, target, user, password)
		conn, response, dialErr := transport.Dial(request)
		require.NoErrorf(t, dialErr, "masque dial failed; core log:\n%s", fixture.stderr.tail())
		return conn, response
	}

	conn, response := dial()
	require.Equal(t, http.StatusOK, response.StatusCode)
	defer conn.Close()

	// One flow owns exactly one slot, pinned to pool-udp-01.
	assert.Equal(t, 1, flows.Count())
	live := engine.LiveSlots()
	require.Len(t, live, 1, "one flow holds one slot")
	assert.Equal(t, "pool-udp-01", live[0].Tag)
	_, inUse, _, _ := engine.PoolCounts()
	assert.Equal(t, 1, inUse)

	reply := e2eRoundTrip(t, conn, "ping-one")
	assert.Contains(t, reply, "exit=127.0.0.2", "the datagram must leave through the pinned exit")

	// rotate now closes the live flow and releases its slot.
	flows.CloseAll("rotate")
	require.Eventually(t, func() bool { return flows.Count() == 0 }, 5*time.Second, 20*time.Millisecond,
		"rotate must close the live flow")
	_, inUse, _, _ = engine.PoolCounts()
	assert.Zero(t, inUse)
	require.Eventually(t, func() bool { return len(engine.LiveSlots()) == 0 }, 5*time.Second, 20*time.Millisecond)

	// The closed tunnel must not keep delivering datagrams.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 1500)
	_, _, readErr := conn.ReadFrom(buffer)
	assert.Error(t, readErr, "a rotate-closed flow must stop relaying datagrams")

	// The next flow lands on the other exit.
	next, nextResponse := dial()
	require.Equal(t, http.StatusOK, nextResponse.StatusCode)
	defer next.Close()
	live = engine.LiveSlots()
	require.Len(t, live, 1)
	assert.Equal(t, "pool-udp-02", live[0].Tag)
	assert.Contains(t, e2eRoundTrip(t, next, "ping-two"), "exit=127.0.0.3",
		"the next flow must use the other exit")
}

// e2eRoundTrip exchanges one datagram over a masque connection.
func e2eRoundTrip(t *testing.T, conn *masque.Conn, payload string) string {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err := conn.WriteTo([]byte(payload), nil)
	require.NoError(t, err)
	buffer := make([]byte, 1500)
	n, _, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	return string(buffer[:n])
}
