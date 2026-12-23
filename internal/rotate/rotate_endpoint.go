package rotate

// The /rotate endpoint (design §4.7): the client-facing rotation request
// answered by the mixed listener itself. Classification runs in the session
// loop before the proxy pair gate and before the CONNECT dispatch; the pair
// neither protects nor authorizes rotation, and no rotate answer ever grants
// proxy access. Neither the request target nor the key is ever logged (call
// 17).

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"assay/internal/pool"
)

// rotatePath is the only request path the rotation endpoint answers.
const rotatePath = "/rotate"

// RotateKey is one entry of the closed /rotate?key=... authorization list
// (design §4.6). A nil Pool selects the engine's pool.
//
//nolint:revive // the plan's Task 5 interface fixes the name RotateKey
type RotateKey struct {
	Key  string
	Pool *pool.Selector // nil = the engine's pool
}

// rotateReply is the success body of /rotate: one JSON line, this field
// order (design §4.7).
type rotateReply struct {
	OK        bool   `json:"ok"`
	Mode      Mode   `json:"mode"`
	Client    string `json:"client"`
	Node      string `json:"node"`
	Country   string `json:"country"`
	City      string `json:"city"`
	Shared    bool   `json:"shared"`
	Rotations uint64 `json:"rotations"`
}

// rotateError is the refusal body of /rotate: one JSON line.
type rotateError struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// rotateRequest handles a /rotate request addressed to this proxy and
// reports handled; keepAlive says whether the session loop goes on (design
// §4.7). handled false means the target is not a local /rotate request: the
// ordinary proxy paths own it, including a malformed or missing Host (which
// keeps today's 400 and silent close) and any absolute-form /rotate whose
// authority is not the local address (which is forwarded).
//
// The engine call bounds itself by dialTimeout alone (design §4.7), never by
// the session lifetime, and the plan pins this exact signature without a
// context parameter; the named results and the flat answer chain are pinned
// with it.
//
//nolint:nonamedreturns,cyclop
func (s *Server) rotateRequest(conn net.Conn, head *Head, method, target, version string) (handled, keepAlive bool) {
	if strings.EqualFold(method, "CONNECT") {
		// CONNECT is never a rotate request: its target is host:port.
		return false, false
	}
	path, authority, ok := splitTargetPath(target)
	if !ok {
		return false, false
	}
	parsed, err := url.ParseRequestURI(path)
	if err != nil || parsed.Path != rotatePath {
		return false, false
	}
	if authority != "" {
		// Absolute form: local only when the authority equals the local
		// address of the connection (design §4.7); anything else is an
		// ordinary proxy request and is forwarded.
		if !sameAuthority(authority, conn.LocalAddr()) {
			return false, false
		}
	} else if _, _, hostErr := requestDestination(head, "GET", target); hostErr != nil {
		// Origin form: local once the Host is valid. A missing or malformed
		// Host keeps today's ordinary-path answer — the silent close and
		// the 400 respectively (design §4.7).
		return false, false
	}

	// From here the request is answered by the endpoint itself; the proxy
	// pair plays no role (design §4.8).
	if method != "GET" {
		// The method token is case-sensitive: only "GET" rotates.
		return true, s.answerRotateStatus(conn, http.StatusMethodNotAllowed, "Method Not Allowed",
			nil, rotateError{Error: "method not allowed"}, "method_not_allowed")
	}
	var keyPool *pool.Selector
	if len(s.keys) > 0 {
		// The key travels only in the key query parameter (O15); it is
		// compared verbatim, never trimmed or case-folded.
		matched, matchedOK := rotateKeyMatches(s.keys, parsed.Query().Get("key"))
		if !matchedOK {
			s.countAuthFailure("rotate-key")
			return true, s.answerRotateStatus(conn, http.StatusForbidden, "Forbidden",
				nil, rotateError{Error: "forbidden"}, "forbidden")
		}
		keyPool = matched
	}
	if s.mode() == ModePerHit {
		return true, s.answerRotateStatus(conn, http.StatusConflict, "Conflict",
			nil, rotateError{Error: "per-hit mode rotates on every hit"}, "per_hit_mode")
	}
	if !s.engine.PinsApplied() {
		return true, s.answerRotateStatus(conn, http.StatusServiceUnavailable, "Service Unavailable",
			[]HeaderField{{Name: "Retry-After", Value: rotationRetryAfter}}, rotateError{Error: "not ready"}, "not_ready")
	}

	// The engine call runs under a context bounded by dialTimeout: a core
	// stall must not hold the client connection longer than any pin.
	clientKey, _ := s.clientKey(conn)
	rotateCtx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	outcome, err := s.engine.RotateClient(rotateCtx, clientKey, keyPool)
	if err != nil {
		if errors.Is(err, ErrPoolEmpty) {
			return true, s.answerRotateStatus(conn, http.StatusServiceUnavailable, "Service Unavailable",
				[]HeaderField{{Name: "Retry-After", Value: rotationRetryAfter}}, rotateError{Error: "pool empty"}, "pool_empty")
		}
		// The internal outcome logs the engine's error text (review m1):
		// every error RotateClient returns is one of the four static
		// sentinels, none carrying the key or the target, so call 17 holds
		// on this path too.
		_ = s.writeJSONStatus(conn, http.StatusInternalServerError, "Internal Server Error",
			nil, rotateError{Error: "internal"})
		s.logf("event=rotation_rotate mode=%s outcome=internal err=%v\n", s.mode(), err)
		return true, false
	}

	// Success follows the client's keep-alive only when the request head
	// advertises no body (review M1): the endpoint never reads the body, so
	// a body-carrying request is answered with Connection: close and the
	// session ends after the answer — the unread body can never be parsed
	// as the next request on the connection. The keep-alive decision inputs
	// are otherwise the request head and the version, checked against a
	// response head that carries no close token.
	keepAlive = s.clientKeepAlive(head, rotateKeepAliveReply(), version) && !headAdvertisesBody(head)
	connection := "close"
	if keepAlive {
		connection = "keep-alive"
	}
	_ = s.writeJSONStatus(conn, http.StatusOK, "OK",
		[]HeaderField{{Name: "Connection", Value: connection}},
		rotateReply{
			OK:        true,
			Mode:      s.mode(),
			Client:    string(outcome.Client),
			Node:      outcome.Node,
			Country:   outcome.Country,
			City:      outcome.City,
			Shared:    outcome.Shared,
			Rotations: outcome.Rotations,
		})
	// The success line names the exit it granted — the owner, the slot and
	// the node — never the key or the target.
	s.logf("event=rotation_rotate mode=%s outcome=rotated client=%s slot=%d node=%s\n",
		s.mode(), ownerLabel(s.mode(), outcome.Client), outcome.Slot, outcome.Node)
	return true, keepAlive
}

// answerRotateStatus writes one rotate refusal and reports that the session
// ends: every refusal closes the connection (call 31). The log carries the
// event name, the mode and the outcome only — never the target or the key.
func (s *Server) answerRotateStatus(
	conn net.Conn,
	status int,
	reason string,
	extra []HeaderField,
	value rotateError,
	outcome string,
) bool {
	_ = s.writeJSONStatus(conn, status, reason, extra, value)
	s.logf("event=rotation_rotate mode=%s outcome=%s\n", s.mode(), outcome)
	return false
}

// rotateKeepAliveReply is the response head the endpoint reports to
// clientKeepAlive when it intends to keep the connection: the decision
// inputs are the request head and the version, and the check needs a
// response head that carries no close token.
func rotateKeepAliveReply() *Head {
	return &Head{Fields: []HeaderField{{Name: "Connection", Value: "keep-alive"}}}
}

// headAdvertisesBody reports whether the request head advertises a body
// (review M1): a Content-Length field with a value above zero, or any
// Transfer-Encoding field. The decision uses the request head alone — the
// endpoint never reads the body. The only framing failure that survives the
// head parser is conflicting duplicate Content-Length values, and an
// ambiguous framing cannot be trusted to be bodyless, so it counts as a
// body: the answer closes the connection either way.
func headAdvertisesBody(head *Head) bool {
	framing, err := requestFraming(head)
	return err != nil || framing.mode != framingNone
}

// splitTargetPath classifies one request target (RFC 9112 §3.2): an
// origin-form target is its own path with no authority; an absolute-form
// target contributes its request URI and its authority. ok is false when the
// target is neither origin-form nor a parseable absolute http URL — such a
// target is an ordinary proxy request. The shapes mirror
// requestDestination's own classification.
//
//nolint:nonamedreturns // the plan pins this exact signature
func splitTargetPath(target string) (path, authority string, ok bool) {
	if strings.HasPrefix(target, "/") {
		return target, "", true
	}
	parsed, err := url.Parse(target)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || !strings.EqualFold(parsed.Scheme, "http") {
		return "", "", false
	}
	requestURI := parsed.RequestURI()
	if requestURI == "" {
		requestURI = "/"
	}
	return requestURI, parsed.Host, true
}

// sameAuthority reports whether an absolute-form authority equals the local
// address of the connection (design §4.7): IPs are reduced to their unmapped
// form and rendered as text, names are lower-cased, a missing port is taken
// as 80, and the address is the connection's own LocalAddr. A local address
// that is not a TCP address (test fakes) never matches.
func sameAuthority(authority string, addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return false
	}
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		// No port: the default 80 applies.
		host, port = authority, "80"
	}
	return authorityHostText(host) == authorityHostText(tcp.IP.String()) && authorityPort(port) == tcp.Port
}

// authorityHostText normalizes one authority host: brackets stripped, a
// zone suffix dropped when the remainder is an IP, IPs unmapped and rendered
// as text, names lower-cased.
func authorityHostText(host string) string {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if cut, _, found := strings.Cut(host, "%"); found && net.ParseIP(cut) != nil {
		host = cut // the %zone of a scoped IPv6 literal is not part of the address
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		return ip.String()
	}
	return strings.ToLower(host)
}

// authorityPort parses one numeric authority port; text that is not a valid
// port number can never match a TCP port.
func authorityPort(port string) int {
	value, err := strconv.Atoi(port)
	if err != nil || value < 0 || value > 65535 {
		return -1
	}
	return value
}

// rotateKeyMatches evaluates the presented key against every configured key
// in constant time and combines the results only after the loop: no early
// exit depends on which entry matched (design §4.7). The key is compared
// verbatim — never trimmed or case-folded. The returned selector is the
// matched key's pool filter; nil selects the engine's pool.
func rotateKeyMatches(keys []RotateKey, presented string) (*pool.Selector, bool) {
	matches := make([]bool, len(keys))
	for i := range keys {
		matches[i] = subtle.ConstantTimeCompare([]byte(keys[i].Key), []byte(presented)) == 1
	}
	var sel *pool.Selector
	matched := false
	for i, m := range matches {
		if m && !matched {
			sel, matched = keys[i].Pool, true
		}
	}
	return sel, matched
}
