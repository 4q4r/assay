package quic

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/quic-go/quic-go/http3"
)

// The listener's protocol contract (§15.8.1): exactly one extended CONNECT
// protocol at one URI template. Anything else is rejected, classified, and
// never reaches the rotation engine.
const (
	connectUDPProtocol = "connect-udp"
	udpTemplatePrefix  = "/udp/"
	capsuleSupport     = "?1"
	proxyRealm         = `Basic realm="assay"`
)

// errTarget is the target-validation verdict; the handler maps it to 400.
var errTarget = errors.New("quic: invalid CONNECT-UDP target")

// ServeHTTP implements the listener's complete HTTP surface: one extended
// CONNECT protocol, no ordinary requests, no WebTransport, no connect-ip.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handlers.Add(1)
	defer s.handlers.Done()
	if r.Method != http.MethodConnect || r.Proto != connectUDPProtocol {
		http.Error(w, "quic: only CONNECT connect-udp is supported", http.StatusNotImplemented)
		return
	}
	target, err := parseTarget(r.URL.Path)
	if err != nil {
		http.Error(w, "quic: invalid CONNECT-UDP target", http.StatusBadRequest)
		return
	}
	if s.opts.RequireAuth && !s.authorized(r) {
		w.Header().Set("Proxy-Authenticate", proxyRealm)
		http.Error(w, "quic: proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	s.serveUDP(w, r, target)
}

// serveUDP acquires the flow's one slot, associates the relay, opens the
// tunnel and relays until the runner returns. Every failure before the 200
// closes the acquired flow and answers a classified status.
func (s *Server) serveUDP(w http.ResponseWriter, r *http.Request, target string) {
	flow, err := s.opts.Flows.StartFlow(r.Context(), target)
	if err != nil {
		if errors.Is(err, ErrCapacity) {
			http.Error(w, "quic: flow capacity exhausted", http.StatusServiceUnavailable)
			return
		}
		s.logf("event=quic_flow_error error=%v\n", err)
		http.Error(w, "quic: flow acquisition failed", http.StatusBadGateway)
		return
	}
	if !s.register(flow) {
		flow.Close(closeReasonShutdown)
		http.Error(w, "quic: listener shutting down", http.StatusServiceUnavailable)
		return
	}
	defer s.unregister(flow)
	s.logf("event=quic_flow_open slot=%d\n", flow.SlotIndex())

	relay, err := s.opts.RelayDialer.Dial(r.Context(), RelaySpec{
		Addr:     net.JoinHostPort(loopbackBind, strconv.Itoa(s.opts.InternalUDPPort)),
		Username: flow.SlotUser(),
		Password: flow.SlotPassword(),
		Target:   target,
	})
	if err != nil {
		reason := closeReasonAssocDial
		if errors.Is(err, ErrRelayAuth) {
			reason = closeReasonAssocAuth
		}
		flow.Close(reason)
		s.logf("event=quic_relay_error reason=%s\n", reason)
		http.Error(w, "quic: relay association failed", http.StatusServiceUnavailable)
		return
	}

	datagrams, ok := clientDatagrams(w, r)
	if !ok {
		_ = relay.Close()
		flow.Close(closeReasonClientClose)
		return
	}
	stream, ok := openTunnel(w)
	if !ok {
		_ = relay.Close()
		flow.Close(closeReasonWriteError)
		return
	}
	defer func() { _ = stream.Close() }()

	runner := newFlowRunner(flowRunnerConfig{
		Flow:        flow,
		Client:      newClientIO(stream, datagrams, s.opts.MaxUDPPayload),
		Relay:       relay,
		MaxPayload:  s.opts.MaxUDPPayload,
		IdleTimeout: s.opts.IdleTimeout,
		MaxAge:      s.opts.MaxSessionAge,
		Stats:       &s.stats,
		Log:         s.logf,
	})
	flow.Close(runner.run(r.Context()))
	s.logf("event=quic_flow_close slot=%d reason=%s\n", flow.SlotIndex(), flow.CloseReason())
}

// clientDatagrams waits for the client's SETTINGS and reports whether HTTP
// Datagrams were negotiated. The capsule protocol is the fallback otherwise.
func clientDatagrams(w http.ResponseWriter, r *http.Request) (bool, bool) {
	settingser, ok := w.(http3.Settingser)
	if !ok {
		return false, r.Context().Err() == nil
	}
	select {
	case <-settingser.ReceivedSettings():
	case <-r.Context().Done():
		return false, false
	}
	settings := settingser.Settings()
	return settings != nil && settings.EnableDatagrams, true
}

// openTunnel sends the 200, advertises the Capsule Protocol as required by
// RFC 9297, flushes the response header and hijacks the stream. It returns
// false only if the writer cannot be taken over.
func openTunnel(w http.ResponseWriter) (*http3.Stream, bool) {
	w.Header().Set(http3.CapsuleProtocolHeader, capsuleSupport)
	w.WriteHeader(http.StatusOK)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		return nil, false
	}
	return streamer.HTTPStream(), true
}

// authorized checks the Basic proxy credentials with the TCP listener's realm
// and header names (§15.8.2).
func (s *Server) authorized(r *http.Request) bool {
	header := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.opts.Username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.Password)) == 1
	return userOK && passOK
}

// parseTarget validates the fixed URI template and returns the normalized
// host:port target. It rejects userinfo, non-numeric or out-of-range ports,
// extra path segments and a missing trailing slash.
func parseTarget(path string) (string, error) {
	rest, ok := strings.CutPrefix(path, udpTemplatePrefix)
	if !ok {
		return "", errTarget
	}
	host, tail, ok := strings.Cut(rest, "/")
	if !ok {
		return "", errTarget
	}
	portPart, ok := strings.CutSuffix(tail, "/")
	if !ok || portPart == "" || strings.Contains(portPart, "/") {
		return "", errTarget
	}
	port, err := strconv.Atoi(portPart)
	if err != nil || port < 1 || port > 65535 {
		return "", errTarget
	}
	if !validTargetHost(host) {
		return "", errTarget
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// validTargetHost accepts an IP literal or an RFC 1123-style DNS name. The
// template's host segment is the only free-form part of the target, so it is
// validated before anything reaches the relay.
func validTargetHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, char := range label {
			if !validHostChar(char) {
				return false
			}
		}
	}
	return true
}

// validHostChar is the DNS label alphabet: letters, digits, hyphen.
func validHostChar(char rune) bool {
	switch {
	case char >= 'a' && char <= 'z':
		return true
	case char >= 'A' && char <= 'Z':
		return true
	case char >= '0' && char <= '9':
		return true
	default:
		return char == '-'
	}
}
