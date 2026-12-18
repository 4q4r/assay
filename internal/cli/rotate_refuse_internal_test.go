package cli

// Readiness-refusal close semantics (design §12.1 step 2): a refusal writes the
// fixed 503 and then must consume the request the client already sent BEFORE it
// closes. Closing a socket that still holds unread inbound bytes is an ABORTIVE
// close: Windows answers with RST and throws the peer's receive buffer away, so
// the client surfaces WSAECONNRESET ("An existing connection was forcibly closed
// by the remote host") instead of the documented 503 + Retry-After — the
// windows-latest -race failure this file pins. net.Pipe is the probe because its
// writes complete only when the peer has read every byte, so "did the refusal
// consume the request?" is a deterministic question on every platform; no kernel
// receive buffer and no RST timing are involved.

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"assay/internal/config"
	"assay/internal/rotate"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refusalTestSlack absorbs scheduler and VM noise around a measured bound; the
// production bounds themselves are the constants under test.
const refusalTestSlack = 500 * time.Millisecond

// TestReadinessRefusalDrainsTheRequest pins the mechanism: the request write
// completes only if refuse reads it, so an implementation that writes the 503
// and closes immediately aborts the client's pending write here, exactly as
// Windows aborts it with RST. Refuse never touches the wrapped listener, so a
// nil inner listener is sufficient.
func TestReadinessRefusalDrainsTheRequest(t *testing.T) {
	listener := newReadinessListener(nil, rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{}), func(string, ...any) {})
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	refused := make(chan struct{})
	go func() {
		defer close(refused)
		listener.refuse(server)
	}()

	writeErr := make(chan error, 1)
	go func() {
		_, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: rotation\r\n\r\n")
		writeErr <- err
	}()

	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, rotationRetryAfter, resp.Header.Get("Retry-After"))
	require.NoError(t, resp.Body.Close())

	select {
	case err := <-writeErr:
		require.NoError(t, err,
			"the refusal must consume the request before closing; an abortive close loses the 503 on Windows")
	case <-time.After(5 * time.Second):
		t.Fatal("the client's request write never finished")
	}

	// The peer going away ends the drain: refuse must not wait out its budget.
	_ = client.Close()
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("refuse did not return after the peer closed")
	}
}

// TestReadinessRefusalAnswersBeforeDraining pins the order: the 503 is written
// before the drain, so even a client that has not sent a single byte is answered
// immediately instead of waiting out the drain budget (design §12.1 step 2,
// "fail loud, no hang").
func TestReadinessRefusalAnswersBeforeDraining(t *testing.T) {
	listener := newReadinessListener(nil, rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{}), func(string, ...any) {})
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	refused := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(refused)
		listener.refuse(server)
	}()

	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
	answered := time.Since(start)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	assert.Less(t, answered, readinessDrainBudget/2,
		"the 503 must precede the drain, so a silent client is answered immediately")
	t.Logf("silent client: 503 seen after %s (drain budget %s)", answered, readinessDrainBudget)

	_ = client.Close()
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("refuse did not return after the peer closed")
	}
}

// TestRefusedDrainDeadlineNeverOutlivesTheRefusal pins the clamp without a wall
// clock: the drain window is the smaller of its own budget and what remains of
// rotationRefuseDeadline, so the drain can never stretch a refusal.
func TestRefusedDrainDeadlineNeverOutlivesTheRefusal(t *testing.T) {
	now := time.Unix(0, 0)
	tests := []struct {
		name           string
		refuseDeadline time.Time
		want           time.Time
	}{
		{"budget fits inside the refusal deadline", now.Add(rotationRefuseDeadline), now.Add(readinessDrainBudget)},
		{"refusal deadline is nearer than the budget", now.Add(100 * time.Millisecond), now.Add(100 * time.Millisecond)},
		{"refusal deadline already passed", now.Add(-time.Second), now.Add(-time.Second)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, refusedDrainDeadline(now, test.refuseDeadline))
		})
	}
}

// TestRefusedDrainDeadlineBoundsAZeroDeadline pins the unbounded input: a zero
// refuseDeadline carries no bound of its own, and a zero time.Time handed to
// SetReadDeadline DISABLES the deadline instead of shortening it, so the drain
// would wait out a silent peer at the byte cap. The helper must always answer
// with a bounded instant, never the zero one.
func TestRefusedDrainDeadlineBoundsAZeroDeadline(t *testing.T) {
	now := time.Unix(0, 0)
	got := refusedDrainDeadline(now, time.Time{})
	assert.False(t, got.IsZero(), "a zero refusal deadline must not disable the drain deadline")
	assert.False(t, got.After(now.Add(readinessDrainBudget)),
		"the drain deadline must stay inside readinessDrainBudget: got now%+s", got.Sub(now))
}

// TestReadinessRefusalDrainIsBounded pins both escape hatches of the drain: a
// silent client ends at readinessDrainBudget, and a stream longer than
// readinessDrainLimit is abandoned at the cap. Neither may stretch the refusal
// towards rotationRefuseDeadline, and the response is always written first.
func TestReadinessRefusalDrainIsBounded(t *testing.T) {
	t.Run("silent client", func(t *testing.T) {
		listener := newReadinessListener(nil, rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{}), func(string, ...any) {})
		server, client := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })

		// The peer reads the 503 and then stays silent and open: only the drain
		// budget can end the refusal.
		go func() { _, _ = io.Copy(io.Discard, client) }()

		start := time.Now()
		listener.refuse(server)
		elapsed := time.Since(start)

		assert.GreaterOrEqual(t, elapsed, readinessDrainBudget*9/10,
			"the drain must run for its own budget instead of being skipped")
		assert.Less(t, elapsed, readinessDrainBudget+readinessDrainBudget/2,
			"a silent client must not hold the refusal past the drain budget")
		assert.Less(t, elapsed, rotationRefuseDeadline,
			"the whole refusal stays inside rotationRefuseDeadline")
		t.Logf("silent client: refuse returned after %s (budget %s, refuse deadline %s)",
			elapsed, readinessDrainBudget, rotationRefuseDeadline)
	})

	t.Run("over-cap client", func(t *testing.T) {
		listener := newReadinessListener(nil, rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{}), func(string, ...any) {})
		server, client := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })

		payload := bytes.Repeat([]byte{'x'}, readinessDrainLimit+4096)
		readErr := make(chan error, 1)
		writeErr := make(chan error, 1)
		require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
		go func() {
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
			if err == nil {
				_ = resp.Body.Close()
			}
			readErr <- err
			if err != nil {
				return
			}
			_, err = client.Write(payload)
			writeErr <- err
		}()

		refused := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(refused)
			listener.refuse(server)
		}()
		require.NoError(t, <-readErr, "the 503 must be written before any drain")
		select {
		case <-refused:
		case <-time.After(5 * time.Second):
			t.Fatal("refuse did not return at the byte cap")
		}
		elapsed := time.Since(start)

		assert.Less(t, elapsed, readinessDrainBudget,
			"an over-cap stream is abandoned at the cap, not waited out")
		select {
		case err := <-writeErr:
			require.Error(t, err, "bytes past readinessDrainLimit must stay unread")
		case <-time.After(5 * time.Second):
			t.Fatal("the over-cap write never finished")
		}
		t.Logf("over-cap client: refuse returned after %s (cap %d bytes, payload %d bytes)",
			elapsed, readinessDrainLimit, len(payload))
	})

	t.Run("peer that never reads", func(t *testing.T) {
		listener := newReadinessListener(nil, rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{}), func(string, ...any) {})
		server, client := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })

		// No reader at all: the write deadline owns the refusal and the drain is
		// clamped to whatever remains of it (nothing).
		start := time.Now()
		listener.refuse(server)
		elapsed := time.Since(start)

		assert.GreaterOrEqual(t, elapsed, rotationRefuseDeadline*9/10,
			"the write deadline, not the drain, must bound an unread refusal")
		assert.Less(t, elapsed, rotationRefuseDeadline+refusalTestSlack,
			"the drain must never extend the refusal past rotationRefuseDeadline")
		t.Logf("peer that never reads: refuse returned after %s (refuse deadline %s)",
			elapsed, rotationRefuseDeadline)
	})
}

func TestReadinessRefusalSOCKS5GetsSOCKS5Failure(t *testing.T) {
	srv := rotate.NewServer(nil, config.RotateConfig{}, nil, rotate.ServerOptions{})
	listener := newReadinessListener(nil, srv, func(string, ...any) {})
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	refused := make(chan struct{})
	go func() {
		defer close(refused)
		listener.refuse(server)
	}()

	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := io.WriteString(client, "\x05\x01\x00")
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(client, method)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x05, 0x00}, method, "must negotiate SOCKS5 no-auth, never HTTP")

	_, err = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(client, reply)
	require.NoError(t, err)
	assert.Equal(t, byte(0x05), reply[0])
	assert.Equal(t, byte(0x01), reply[1], "SOCKS5 general failure")
	assert.NotEqual(t, byte('H'), reply[0], "must never write raw HTTP to SOCKS5 client")
	rest := make([]byte, 6)
	_, err = io.ReadFull(client, rest)
	require.NoError(t, err)

	_ = client.Close()
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Fatal("refuse did not return")
	}
}
