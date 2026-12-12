package mimicry

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Capture and replay limits (§15.5 step 0).
const (
	// CaptureCap bounds one capture: the buffered ClientHello and nothing past
	// it. The client preface is the only pre-handshake traffic a TLS client
	// sends, so 64 KiB is generous and still bounded.
	CaptureCap = 64 << 10
	// CacheSize bounds the per-process spec cache (§15.5 step 1).
	CacheSize = 1024
	// InternalCaptureTTL is the freshness window for reusing a captured hello
	// on probe/extract requests (§15.7).
	InternalCaptureTTL = 10 * time.Minute
	// captureReadTimeout bounds the capture read so a stalled client cannot
	// hold the session slot in the peek phase.
	captureReadTimeout = 10 * time.Second
)

// Replayability verdicts (§15.5 step 0), in classification order.
const (
	VerdictReplayable  = "replayable"
	VerdictUnparseable = "unparseable"
	VerdictECH         = "ech"
	VerdictPSK         = "psk"
	VerdictSplit       = "split"
)

// Browser families used by the HTTP/2 shaper (§15.4.1). Edge is Chromium.
const (
	FamilyChromium = "chrome"
	FamilyFirefox  = "firefox"
	FamilySafari   = "safari"
	FamilyUnknown  = "unknown"
)

// Policy outcomes for a capture that cannot be replayed (§15.5 step 6).
const (
	PolicyPassthrough = "passthrough"
	PolicyProfile     = "profile"
	PolicyFail        = "fail"
)

// Config key names, repeated in errors so a rejected setting is actionable.
const (
	KeyProfile         = "rotate.mimicry.profile"
	KeyEnabled         = "rotate.mimicry.enabled"
	KeyOnReplayFailure = "rotate.mimicry.on_replay_failure"
)

// Errors classified for the caller. Rotation answers a replayable capture
// failure with 502 and never falls back to Go's default TLS.
var (
	// ErrUnsupported is returned by every method of the nomimicry stub.
	ErrUnsupported = errors.New("mimicry: built with -tags nomimicry")
	// ErrNotReplayable marks a capture whose verdict is not replayable.
	ErrNotReplayable = errors.New("mimicry: client hello is not replayable")
	// ErrCaptureTooLarge is returned when the client preface exceeds CaptureCap.
	ErrCaptureTooLarge = errors.New("mimicry: client hello exceeds the 64 KiB capture cap")
	// ErrH2OutOfSubset marks an HTTP/2 sequence outside the shaped subset.
	ErrH2OutOfSubset = errors.New("mimicry: http/2 sequence is outside the shaped subset")
	// ErrALPNMismatch is the R68 classified failure: the origin selected a
	// protocol other than the one the captured list allowed as the sole
	// alternative. It is never treated as h1.1.
	ErrALPNMismatch = errors.New("mimicry: origin selected a non-h2 ALPN the client did not offer alone")
	// ErrSNIMismatch marks a capture whose SNI differs from the CONNECT target.
	ErrSNIMismatch = errors.New("mimicry: captured SNI differs from the CONNECT target")
	// ErrPassthroughLate marks the post-handshake degradation of the
	// passthrough policy: the client handshake already completed, so the only
	// remaining answer is a failure.
	ErrPassthroughLate = errors.New("mimicry: passthrough is unavailable after the client handshake")
)

// Class names carried by Error and consumed by rotation status mapping.
const (
	ClassCapture = "capture"
	ClassTLS     = "tls"
	ClassALPN    = "alpn"
	ClassH2      = "h2"
	ClassPolicy  = "policy"
)

// Error is a classified mimicry failure. The class is stable for logs and
// status mapping; the wrapped error keeps the transport detail.
type Error struct {
	Op    string
	Class string
	Err   error
}

func (e *Error) Error() string {
	if e.Op == "" {
		return fmt.Sprintf("mimicry: %s: %v", e.Class, e.Err)
	}
	return fmt.Sprintf("mimicry: %s: %s: %v", e.Op, e.Class, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

// ClassOf returns the classification of err, or "" when it carries none.
func ClassOf(err error) string {
	if classified, ok := errors.AsType[*Error](err); ok {
		return classified.Class
	}
	return ""
}

func classified(op, class string, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Op: op, Class: class, Err: err}
}

// Capture is one client ClientHello recorded on the MITM handoff. It carries
// only the bytes needed to replay the handshake; application data is never
// retained.
type Capture struct {
	// Raw is the exact wire prefix consumed from the client (TLS record
	// headers included). It is fed back to tls.Server and, on a passthrough
	// verdict, relayed byte-identically into the upstream tunnel.
	Raw []byte
	// Hello is the first handshake message (type, length, body) with any
	// record framing removed.
	Hello []byte
	// SNI and ALPN are the captured values; ALPN order is preserved.
	SNI  string
	ALPN []string
	// Family is the Chromium/Firefox/Safari family used for h2 shaping.
	Family string
	// Verdict is one of the Verdict* constants.
	Verdict string
	// Created is the capture time, used by the internal-request freshness rule.
	Created time.Time

	// spec is the *utls.ClientHelloSpec template in the replay build. It is
	// unexported so the common Capture type compiles without uTLS.
	spec any
}

// replayable reports whether the capture can drive a replay.
func (c *Capture) replayable() bool { return c != nil && c.Verdict == VerdictReplayable }

// FamilyName returns the shaping family, defaulting an unknown capture to
// FamilyUnknown (the h2 shaper refuses it loudly).
func (c *Capture) FamilyName() string {
	if c == nil || c.Family == "" {
		return FamilyUnknown
	}
	return c.Family
}

// Shim is the whole mimicry surface. The stub (replay_stub.go, build tag
// nomimicry) returns ErrUnsupported from every method; config load rejects
// enabled=true there.
type Shim interface {
	// Capture buffers the client's first bytes up to 64 KiB and stops at the
	// end of the ClientHello handshake message. It never retains application
	// data.
	Capture(conn net.Conn) (*Capture, error)
	// ReplayDial dials target through the provided tunnel with the captured
	// spec. A nil capture means the explicitly configured profile fallback.
	ReplayDial(ctx context.Context, capture *Capture, target string, tunnel net.Conn) (net.Conn, error)
	// InternalReplayDial dials target for the rotator's own probe/extract
	// request (§15.7). It replays a recent replayable capture for the same host
	// when one is younger than InternalCaptureTTL, otherwise it uses the
	// explicitly configured profile; it never uses Go's default ClientHello.
	// The returned capture is the one replayed (nil on the profile fallback),
	// so the caller can shape the h2 leg from the same family.
	InternalReplayDial(ctx context.Context, target string, tunnel net.Conn) (net.Conn, *Capture, error)
	// ResolveProfile resolves an explicitly configured profile name; there is
	// no default.
	ResolveProfile(name string) (Profile, error)
	// H2Client returns the capture-shaped origin-leg h2 client.
	H2Client(capture *Capture) (H2Client, error)
	// InternalReplayCounts reports the internal-request ClientHello sources
	// since process start: captures replayed and profile fallbacks. The
	// nomimicry stub returns zeros.
	InternalReplayCounts() (captures, profiles uint64)
}

// Profile is one explicitly configured browser profile. It is used only for
// the configured internal-request fallback and the "profile" replay policy,
// never as a session default.
type Profile struct {
	Name   string
	Family string
	// spec is the *utls.ClientHelloSpec template in the replay build.
	spec any
}

// H2Client is the shaped origin-leg HTTP/2 client factory: Connect binds the
// capture-derived shape to one already-verified TLS connection.
type H2Client interface {
	Connect(conn net.Conn) (H2Conn, error)
}

// H2Conn is one shaped h2 connection over a verified origin TLS leg.
type H2Conn interface {
	RoundTrip(ctx context.Context, request *H2Request) (*H2Response, error)
	Close() error
}

// H2Header is one ordinary header in emission order.
type H2Header struct {
	Name  string
	Value string
}

// H2Request is one shaped request. Headers are the ordinary fields in the
// client's arrival order; pseudo headers are derived from the four fields.
type H2Request struct {
	Method        string
	Scheme        string
	Authority     string
	Path          string
	Headers       []H2Header
	Body          io.Reader
	ContentLength int64 // -1 when unknown
}

// H2Response is the decoded response head plus the streaming body.
type H2Response struct {
	Status      int
	Headers     http.Header
	HeaderOrder []H2Header
	Body        io.ReadCloser
}

// Counters receives the mimicry event counters (§15.5 step 0, step 2). The
// zero/nil implementation is a no-op.
type Counters interface {
	MimicryPassthrough(reason string)
	MimicryUnknownExtensionDropped()
}

// Options carries the [rotate.mimicry] snapshot into the shim. It is a value
// copy taken at server construction, so a reload replaces the whole shim.
type Options struct {
	Enabled         bool
	Profile         string
	H2              bool
	OnReplayFailure string
	BluntMimicry    bool
	// SystemRoots is the origin trust store; nil means the system pool.
	SystemRoots *x509.CertPool
	// Logf is the event sink; nil discards.
	Logf func(format string, args ...any)
	// Counters receives the mimicry counters; nil discards.
	Counters Counters
	// now is the clock seam: the internal-request registry stamp and its TTL
	// read it. nil means time.Now.
	now func() time.Time
}

// Action is the policy decision for one capture.
type Action uint8

const (
	// ActionReplay replays the captured ClientHello.
	ActionReplay Action = iota
	// ActionPassthrough relays the buffered bytes unchanged and stays opaque.
	ActionPassthrough
	// ActionProfile uses the explicitly configured profile instead.
	ActionProfile
	// ActionFail fails the session with a classified error (502 inside MITM).
	ActionFail
)

// New returns the replay implementation, or the stub with -tags nomimicry.
// A disabled shim rejects work with ErrUnsupported: rotation only calls it
// when [rotate.mimicry].enabled is true.
//
//nolint:ireturn // New is the package contract: callers get the Shim seam.
func New(enabled bool) Shim {
	return newShim(Options{Enabled: enabled})
}

// NewWithOptions builds the shim from the configured options. The stub build
// still returns stub methods and names rotate.mimicry.enabled when enabled.
//
//nolint:ireturn // NewWithOptions is the package contract: callers get the Shim seam.
func NewWithOptions(opts Options) Shim {
	return newShim(opts)
}

// Decide maps one capture and the configured on_replay_failure policy to the
// action rotation must take. It re-validates the profile requirement instead
// of trusting the caller (§15.7).
func Decide(capture *Capture, onReplayFailure string, profileConfigured bool) (Action, error) {
	policy := onReplayFailure
	if policy == "" {
		policy = PolicyPassthrough
	}
	switch policy {
	case PolicyPassthrough, PolicyProfile, PolicyFail:
	default:
		return ActionFail, fmt.Errorf("mimicry: %s=%q is not supported", KeyOnReplayFailure, onReplayFailure)
	}
	if capture == nil {
		return ActionFail, classified("decide", ClassCapture, errors.New("no capture"))
	}
	if capture.Verdict == VerdictReplayable {
		return ActionReplay, nil
	}
	switch policy {
	case PolicyProfile:
		if !profileConfigured {
			return ActionFail, fmt.Errorf("mimicry: %s must be set when %s=%q",
				KeyProfile, KeyOnReplayFailure, PolicyProfile)
		}
		return ActionProfile, nil
	case PolicyFail:
		return ActionFail, nil
	default:
		return ActionPassthrough, nil
	}
}

// FailError is the classified policy failure for a capture the configured
// on_replay_failure refuses to replay: the caller answers 502 and logs the
// class instead of inventing a fallback.
func FailError(capture *Capture, policy string) error {
	verdict := "none"
	if capture != nil {
		verdict = capture.Verdict
	}
	if policy == "" {
		policy = PolicyPassthrough
	}
	return classified("decide", ClassPolicy,
		fmt.Errorf("%w: verdict=%s policy=%s", ErrNotReplayable, verdict, policy))
}

// DecideAfterHandshake applies the post-handshake policy: passthrough is only
// possible before the client handshake completes, so it degrades to fail with
// reason=late (§15.5 step 6).
func DecideAfterHandshake(capture *Capture, onReplayFailure string, profileConfigured bool) (Action, error) {
	action, err := Decide(capture, onReplayFailure, profileConfigured)
	if err != nil {
		return ActionFail, err
	}
	if action == ActionPassthrough {
		return ActionFail, classified("decide", ClassPolicy,
			fmt.Errorf("%w: reason=late", ErrPassthroughLate))
	}
	return action, nil
}

// CheckNegotiatedALPN is the R68 rule: capture replay never narrows the offered
// list, and an origin that selects a protocol other than h2 is accepted only
// when the client offered exactly that protocol (or offered no ALPN, which
// means HTTP/1.1). Anything else fails loudly instead of being treated as h1.1.
func CheckNegotiatedALPN(captured []string, negotiated string) error {
	if negotiated == "" && len(captured) == 0 {
		return nil
	}
	if negotiated == "h2" {
		return nil
	}
	if len(captured) == 1 && captured[0] == negotiated && negotiated != "" {
		return nil
	}
	return classified("replay", ClassALPN,
		fmt.Errorf("%w: captured=%v negotiated=%q", ErrALPNMismatch, captured, negotiated))
}

// UAFamily classifies a User-Agent claim. Edge and Chrome share the Chromium
// family; an absent or unrecognised UA returns "" and never selects anything.
func UAFamily(ua string) string {
	lowered := strings.ToLower(ua)
	switch {
	case lowered == "":
		return ""
	case strings.Contains(lowered, "edg/"), strings.Contains(lowered, "chrome/"):
		return FamilyChromium
	case strings.Contains(lowered, "firefox/"):
		return FamilyFirefox
	case strings.Contains(lowered, "safari/"):
		// Chrome/Edge also carry "Safari/"; they matched above.
		return FamilySafari
	}
	return ""
}

// UAMismatch reports whether a non-empty UA claims a different family than the
// capture. It changes nothing and never selects a profile (§15.6.2).
func UAMismatch(capture *Capture, ua string) (string, bool) {
	claimed := UAFamily(ua)
	if capture == nil || claimed == "" || capture.Family == "" || capture.Family == FamilyUnknown {
		return claimed, false
	}
	return claimed, claimed != capture.Family
}
