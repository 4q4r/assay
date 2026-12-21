package rotate

// SOCKS5 username/password authentication tests (plan Task 3 part B, design
// §4.8, RFC 1929). The shared authFixture (proxy_auth_test.go) drives the
// real mixed-port Server: with a pair the method negotiation selects 0x02
// only and the RFC 1929 sub-negotiation gates every command; without a pair
// the no-auth contract of socks5_test.go stays untouched.

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// socksOfferMethods writes one method-negotiation request offering methods.
func socksOfferMethods(t *testing.T, conn net.Conn, methods ...byte) {
	t.Helper()
	req := append([]byte{socks5Version, byte(len(methods))}, methods...)
	_, err := conn.Write(req)
	require.NoError(t, err)
}

// readMethodSelection reads the server's two-byte method selection reply.
func readMethodSelection(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	reply := make([]byte, 2)
	_, err := io.ReadFull(br, reply)
	require.NoError(t, err)
	return reply
}

// socksSendUserPass writes the RFC 1929 username/password sub-negotiation
// and returns the server's two-byte reply.
func socksSendUserPass(t *testing.T, conn net.Conn, br *bufio.Reader, user, pass string) []byte {
	t.Helper()
	msg := make([]byte, 0, 2+len(user)+1+len(pass))
	msg = append(msg, socks5AuthVersion, byte(len(user)))
	msg = append(msg, user...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, pass...)
	_, err := conn.Write(msg)
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(br, reply)
	require.NoError(t, err)
	return reply
}

// TestSOCKS5AuthOfferedOnlyWithPair pins the method negotiation with a pair
// configured (design §4.8): the server selects method 0x02 only, and a
// client whose method list lacks 0x02 gets 0xff followed by a close.
func TestSOCKS5AuthOfferedOnlyWithPair(t *testing.T) {
	up := &fakeUpstream{tcp: true}
	f := newAuthFixture(t, up, "proxy-user", "proxy-pass")

	t.Run("a client offering username/password selects method 02", func(t *testing.T) {
		conn, br := dialAuth(t, f)
		socksOfferMethods(t, conn, socks5MethodUserPass)
		assert.Equal(t, []byte{socks5Version, socks5MethodUserPass}, readMethodSelection(t, br))
	})

	t.Run("a client offering both methods still selects 02", func(t *testing.T) {
		conn, br := dialAuth(t, f)
		socksOfferMethods(t, conn, socks5MethodNoAuth, socks5MethodUserPass)
		assert.Equal(t, []byte{socks5Version, socks5MethodUserPass}, readMethodSelection(t, br))
	})

	t.Run("a client offering only no-auth gets 0xff and a close", func(t *testing.T) {
		// A fresh fixture: the sibling subtests above abandon their 0x02
		// negotiations, and each abandoned negotiation is itself counted as
		// one auth failure (protocol garbage), which would pollute the shared
		// counter. The missing-credentials refusal must add nothing to a
		// counter that observed only it.
		onlyUp := &fakeUpstream{tcp: true}
		onlyF := newAuthFixture(t, onlyUp, "proxy-user", "proxy-pass")
		conn, br := dialAuth(t, onlyF)
		socksOfferMethods(t, conn, socks5MethodNoAuth)
		assert.Equal(t, []byte{socks5Version, socks5MethodNoAccept}, readMethodSelection(t, br))
		_, err := br.ReadByte()
		require.ErrorIs(t, err, io.EOF, "the connection closes after the refusal")
		assert.Zero(t, onlyF.engine.Counters().AuthFailures,
			"a client that never offers credentials is a challenge, not a failure")
	})
}

// assertSOCKS5WrongPairRefused drives one refused sub-negotiation with the
// presented pair user:pass and asserts the failure reply, the close, the
// count and the value-free log.
func assertSOCKS5WrongPairRefused(t *testing.T, user, pass string) {
	t.Helper()
	up := &fakeUpstream{tcp: true}
	f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
	conn, br := dialAuth(t, f)
	socksOfferMethods(t, conn, socks5MethodUserPass)
	require.Equal(t, []byte{socks5Version, socks5MethodUserPass}, readMethodSelection(t, br))
	reply := socksSendUserPass(t, conn, br, user, pass)
	assert.Equal(t, []byte{socks5AuthVersion, socks5AuthStatusFailure}, reply,
		"wrong credentials answer the RFC 1929 failure status")
	_, err := br.ReadByte()
	require.ErrorIs(t, err, io.EOF, "the connection closes after the failure")
	assert.Equal(t, uint64(1), f.engine.Counters().AuthFailures,
		"one refused sub-negotiation counts one auth failure")
	// Same battery as the HTTP helper: no form of the presented or the
	// configured pair may reach the log, the wire form included.
	presentedToken := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	configuredToken := base64.StdEncoding.EncodeToString([]byte("proxy-user:proxy-pass"))
	logs := f.logs.String()
	assert.Contains(t, logs, "event=rotation_auth_failed proto=socks5")
	assert.NotContains(t, logs, user, "the presented username must never be logged")
	assert.NotContains(t, logs, pass, "the presented password must never be logged")
	assert.NotContains(t, logs, presentedToken, "the presented base64 token must never be logged")
	assert.NotContains(t, logs, "Basic "+presentedToken,
		"the presented wire form must never be logged")
	assert.NotContains(t, logs, "proxy-user", "the configured username must never be logged")
	assert.NotContains(t, logs, "proxy-pass", "the configured password must never be logged")
	assert.NotContains(t, logs, configuredToken, "the configured base64 token must never be logged")
	assert.NotContains(t, logs, "Basic "+configuredToken,
		"the configured wire form must never be logged")
	attempts, _, _ := up.counters()
	assert.Zero(t, attempts, "refused credentials never dial upstream")
}

// TestSOCKS5AuthWrongCredentialsRefused pins the RFC 1929 failure path:
// wrong credentials get the failure status 0x01 0x01, the connection closes,
// one auth failure is counted, and neither the presented nor the configured
// value reaches the log.
func TestSOCKS5AuthWrongCredentialsRefused(t *testing.T) {
	t.Run("wrong password", func(t *testing.T) {
		assertSOCKS5WrongPairRefused(t, "proxy-user", "wrong-pass")
	})
	t.Run("wrong username", func(t *testing.T) {
		assertSOCKS5WrongPairRefused(t, "wrong-user", "proxy-pass")
	})
}

// TestSOCKS5AuthSuccessThenConnect pins the success path: the RFC 1929
// sub-negotiation is accepted with 0x01 0x00, and a following CONNECT is
// relayed through the upstream tunnel.
func TestSOCKS5AuthSuccessThenConnect(t *testing.T) {
	up := &fakeUpstream{tcp: true, tunnel: func(_ int, conn net.Conn, br *bufio.Reader, _ string) {
		_, _ = io.Copy(conn, br)
	}}
	f := newAuthFixture(t, up, "proxy-user", "proxy-pass")
	conn, br := dialAuth(t, f)
	socksOfferMethods(t, conn, socks5MethodUserPass)
	require.Equal(t, []byte{socks5Version, socks5MethodUserPass}, readMethodSelection(t, br))
	reply := socksSendUserPass(t, conn, br, "proxy-user", "proxy-pass")
	require.Equal(t, []byte{socks5AuthVersion, socks5AuthStatusSuccess}, reply,
		"the right pair answers the RFC 1929 success status")

	_, err := conn.Write(socksConnectRequest("example.com", 443))
	require.NoError(t, err)
	cmdReply := make([]byte, 10)
	_, err = io.ReadFull(br, cmdReply)
	require.NoError(t, err)
	require.EqualValues(t, socks5ReplyOK, cmdReply[1], "the CONNECT succeeds after authentication")

	_, err = io.WriteString(conn, "ping")
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(br, echo)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echo), "the authenticated tunnel relays bytes")

	connect := up.lastConnect(t)
	assert.Equal(t, "CONNECT example.com:443 HTTP/1.1", connect.Line,
		"the upstream tunnel carries the CONNECT target")
}
