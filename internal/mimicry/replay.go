//go:build !nomimicry

package mimicry

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	utls "github.com/refraction-networking/utls"
)

// replayShim is the uTLS-backed Shim.
type replayShim struct {
	opts Options

	mu     sync.Mutex
	cache  *specCache
	logged map[string]struct{}
}

//nolint:ireturn // New is the package contract: callers get the Shim seam, not the uTLS-backed type.
func newShim(opts Options) Shim {
	return &replayShim{
		opts:   opts,
		cache:  newSpecCache(CacheSize),
		logged: make(map[string]struct{}),
	}
}

func (s *replayShim) logf(format string, args ...any) {
	if s == nil || s.opts.Logf == nil {
		return
	}
	s.opts.Logf(format, args...)
}

// logOncef emits one event per key for this process.
func (s *replayShim) logOncef(key, format string, args ...any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if _, seen := s.logged[key]; seen {
		s.mu.Unlock()
		return
	}
	s.logged[key] = struct{}{}
	s.mu.Unlock()
	s.logf(format, args...)
}

// ReplayDial performs the captured ClientHello handshake over the provided
// in-rot tunnel. Verification is always on, SNI is the CONNECT host and ALPN
// is exactly the captured list.
func (s *replayShim) ReplayDial(
	ctx context.Context,
	capture *Capture,
	target string,
	tunnel net.Conn,
) (net.Conn, error) {
	if !s.opts.Enabled {
		_ = tunnel.Close()
		return nil, ErrUnsupported
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		_ = tunnel.Close()
		return nil, classified("replay", ClassTLS, err)
	}
	spec, err := s.specFor(capture, host)
	if err != nil {
		_ = tunnel.Close()
		return nil, err
	}
	config := &utls.Config{
		ServerName:         host,
		RootCAs:            s.opts.SystemRoots,
		MinVersion:         utls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	conn := utls.UClient(tunnel, config, utls.HelloCustom)
	if err = conn.ApplyPreset(spec); err != nil {
		_ = tunnel.Close()
		return nil, classified("replay", ClassTLS, err)
	}
	if err = conn.HandshakeContext(ctx); err != nil {
		_ = tunnel.Close()
		return nil, classified("replay", ClassTLS, err)
	}
	return &alpnConn{UConn: conn, raw: tunnel}, nil
}

// alpnConn exposes the negotiated ALPN to rotation without leaking uTLS types
// into the rotate package, and forwards the deadline unwrapping seam.
type alpnConn struct {
	*utls.UConn

	raw net.Conn
}

// NegotiatedProtocol is the ALPN the origin selected.
func (c *alpnConn) NegotiatedProtocol() string {
	return c.UConn.ConnectionState().NegotiatedProtocol
}

// NetConn exposes the underlying tunnel for the deadline/meter seam.
func (c *alpnConn) NetConn() net.Conn { return c.raw }

// specFor builds a fresh, per-connection spec from the capture (or the
// explicitly configured profile fallback for a non-replayable capture).
func (s *replayShim) specFor(capture *Capture, host string) (*utls.ClientHelloSpec, error) {
	switch {
	case capture == nil:
		return s.internalSpec(host)
	case capture.replayable():
		return s.capturedSpec(capture, host)
	default:
		return s.policySpec(capture, host)
	}
}

// internalSpec shapes an internal request: the configured profile is the only
// shape, and it must exist. The fallback is deterministic and logged once per
// host (§15.7).
func (s *replayShim) internalSpec(host string) (*utls.ClientHelloSpec, error) {
	s.logOncef("internal|"+normalizeSNI(host),
		"event=mimicry_internal source=profile host=%s\n", normalizeSNI(host))
	profile, err := resolveProfile(s.opts.Profile)
	if err != nil {
		return nil, err
	}
	spec, err := cloneClientHelloSpec(profileSpec(profile))
	if err != nil {
		return nil, err
	}
	setSpecSNI(spec, host, net.ParseIP(host) == nil)
	return spec, nil
}

// capturedSpec replays the captured hello with the target host and the exact
// captured ALPN list.
func (s *replayShim) capturedSpec(capture *Capture, host string) (*utls.ClientHelloSpec, error) {
	if capture.SNI != "" && !sameHost(capture.SNI, host) {
		return nil, classified("replay", ClassCapture,
			fmt.Errorf("%w: captured %q target %q", ErrSNIMismatch, capture.SNI, host))
	}
	template, err := s.templateFor(capture)
	if err != nil {
		return nil, err
	}
	spec, err := cloneClientHelloSpec(template)
	if err != nil {
		return nil, err
	}
	setSpecSNI(spec, host, capture.SNI != "")
	setSpecALPN(spec, capture.ALPN)
	return spec, nil
}

// policySpec applies on_replay_failure for a non-replayable capture: only the
// profile policy proceeds, and it names the verdict it replaced.
func (s *replayShim) policySpec(capture *Capture, host string) (*utls.ClientHelloSpec, error) {
	policy := s.opts.OnReplayFailure
	if policy == "" {
		policy = PolicyPassthrough
	}
	if policy != PolicyProfile {
		return nil, classified("replay", ClassPolicy,
			fmt.Errorf("%w: verdict=%s", ErrNotReplayable, capture.Verdict))
	}
	profile, err := resolveProfile(s.opts.Profile)
	if err != nil {
		return nil, err
	}
	if capture.SNI != "" && !sameHost(capture.SNI, host) {
		return nil, classified("replay", ClassCapture,
			fmt.Errorf("%w: captured %q target %q", ErrSNIMismatch, capture.SNI, host))
	}
	spec, err := cloneClientHelloSpec(profileSpec(profile))
	if err != nil {
		return nil, err
	}
	setSpecSNI(spec, host, capture.SNI != "")
	setSpecALPN(spec, capture.ALPN)
	hostKey := normalizeSNI(host)
	switch capture.Verdict {
	case VerdictECH:
		s.logOncef("ech|"+hostKey, "event=mimicry_ech_dropped host=%s\n", hostKey)
	case VerdictPSK:
		s.logOncef("psk|"+hostKey, "event=mimicry_psk_dropped host=%s\n", hostKey)
	}
	s.logOncef("profile|"+hostKey,
		"event=mimicry_profile_fallback host=%s reason=%s\n", hostKey, capture.Verdict)
	return spec, nil
}

// templateFor returns the cached spec template for a capture, rebuilding it
// from the recorded hello when the capture was not made by this process.
func (s *replayShim) templateFor(capture *Capture) (*utls.ClientHelloSpec, error) {
	if capture.spec != nil {
		return capture.spec.(*utls.ClientHelloSpec), nil
	}
	key := captureKeyFor(capture.SNI, capture.Hello)
	if spec, ok := s.cache.get(key.String()); ok {
		return spec, nil
	}
	version := uint16(0x0301)
	if len(capture.Raw) >= 3 {
		version = uint16(capture.Raw[1])<<8 | uint16(capture.Raw[2])
	}
	record := wrapRecord(capture.Hello, version)
	if !s.opts.BluntMimicry {
		filtered, _, err := filterUnknownExtensions(capture.Hello)
		if err != nil {
			return nil, classified("replay", ClassCapture, err)
		}
		record = wrapRecord(filtered, version)
	}
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: s.opts.BluntMimicry}).RawClientHello(record)
	if err != nil {
		return nil, classified("replay", ClassCapture, err)
	}
	return s.cacheCapture(&key, spec), nil
}

// cacheCapture stores a template and returns the canonical instance for the
// key: the same captured hello always resolves to the same template.
func (s *replayShim) cacheCapture(key *captureKey, spec *utls.ClientHelloSpec) *utls.ClientHelloSpec {
	return s.cache.put(key.String(), spec)
}

func profileSpec(profile Profile) *utls.ClientHelloSpec {
	if profile.spec == nil {
		return nil
	}
	return profile.spec.(*utls.ClientHelloSpec)
}

// sameHost compares two host names case-insensitively, ignoring one trailing
// dot.
func sameHost(left, right string) bool {
	return normalizeSNI(left) == normalizeSNI(right)
}

// setSpecSNI normalizes the spec's server_name extension. When present is
// false (an IP target captured without SNI), the extension is removed rather
// than synthesized.
func setSpecSNI(spec *utls.ClientHelloSpec, host string, present bool) {
	if spec == nil {
		return
	}
	kept := spec.Extensions[:0]
	for _, extension := range spec.Extensions {
		if sni, ok := extension.(*utls.SNIExtension); ok {
			if !present {
				continue
			}
			sni.ServerName = host
		}
		kept = append(kept, extension)
	}
	spec.Extensions = kept
	if present {
		for _, extension := range spec.Extensions {
			if _, ok := extension.(*utls.SNIExtension); ok {
				return
			}
		}
		spec.Extensions = append([]utls.TLSExtension{&utls.SNIExtension{ServerName: host}}, spec.Extensions...)
	}
}

// setSpecALPN replays exactly the captured list in the captured order. An
// empty list removes ALPN instead of inventing one (never narrow, D21).
func setSpecALPN(spec *utls.ClientHelloSpec, protocols []string) {
	if spec == nil {
		return
	}
	kept := spec.Extensions[:0]
	var existing *utls.ALPNExtension
	for _, extension := range spec.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			if len(protocols) == 0 {
				continue
			}
			existing = alpn
		}
		kept = append(kept, extension)
	}
	spec.Extensions = kept
	if len(protocols) == 0 {
		return
	}
	if existing != nil {
		existing.AlpnProtocols = append([]string(nil), protocols...)
		return
	}
	// The capture offered ALPN but the template (a profile) did not carry the
	// extension: append it in wire order. This only happens on a declared
	// profile deviation, never on a replayable capture.
	extension := &utls.ALPNExtension{AlpnProtocols: append([]string(nil), protocols...)}
	spec.Extensions = append(spec.Extensions, extension)
}

// cloneClientHelloSpec returns a deep-enough copy for one connection. uTLS's
// ApplyPreset mutates GREASE values and key shares in place; sharing a
// template between concurrent connections would race and reuse GREASE.
func cloneClientHelloSpec(source *utls.ClientHelloSpec) (*utls.ClientHelloSpec, error) {
	if source == nil {
		return nil, classified("replay", ClassCapture, errors.New("nil ClientHelloSpec"))
	}
	cloned := &utls.ClientHelloSpec{
		TLSVersMin:         source.TLSVersMin,
		TLSVersMax:         source.TLSVersMax,
		CipherSuites:       append([]uint16(nil), source.CipherSuites...),
		CompressionMethods: append([]uint8(nil), source.CompressionMethods...),
		Extensions:         make([]utls.TLSExtension, 0, len(source.Extensions)),
	}
	for _, extension := range source.Extensions {
		copied, err := cloneExtension(extension)
		if err != nil {
			return nil, err
		}
		cloned.Extensions = append(cloned.Extensions, copied)
	}
	normalizeHybridKeyShares(cloned)
	return cloned, nil
}

// normalizeHybridKeyShares keeps a captured post-quantum hello replayable.
// uTLS keeps one classical ECDHE private key and derives the hybrid ECDHE
// from that slot; a hello such as Go's X25519MLKEM768 + P-384 share list
// therefore completes the hybrid exchange with the P-384 key and fails with
// "invalid server key share". When the hello carries a hybrid share and
// advertises X25519, the classical companion share is mapped to X25519, the
// curve the hybrid share already uses. supported_groups, cipher suites and
// the JA3/JA4-visible extension set stay exactly as captured.
func normalizeHybridKeyShares(spec *utls.ClientHelloSpec) {
	shares, curves := keyShareState(spec)
	if shares == nil || len(shares.KeyShares) == 0 {
		return
	}
	if !hasHybridShare(shares) || !slices.Contains(curves, utls.X25519) {
		return
	}
	for index := range shares.KeyShares {
		switch group := shares.KeyShares[index].Group; {
		case group == utls.X25519, group == utls.X25519MLKEM768,
			group == utls.X25519Kyber768Draft00, isGREASEID(uint16(group)):
		default:
			shares.KeyShares[index].Group = utls.X25519
		}
	}
}

// keyShareState returns the hello's key-share extension and its advertised
// supported groups (either may be absent).
func keyShareState(spec *utls.ClientHelloSpec) (*utls.KeyShareExtension, []utls.CurveID) {
	var (
		shares *utls.KeyShareExtension
		curves []utls.CurveID
	)
	for _, extension := range spec.Extensions {
		switch ext := extension.(type) {
		case *utls.KeyShareExtension:
			shares = ext
		case *utls.SupportedCurvesExtension:
			curves = ext.Curves
		}
	}
	return shares, curves
}

// hasHybridShare reports whether any key share uses a post-quantum hybrid
// group.
func hasHybridShare(shares *utls.KeyShareExtension) bool {
	for _, share := range shares.KeyShares {
		if share.Group == utls.X25519MLKEM768 || share.Group == utls.X25519Kyber768Draft00 {
			return true
		}
	}
	return false
}

// cloneExtension deep-copies one extension so ApplyPreset can mutate the copy.
// The type switch is a flat dispatch over uTLS's extension set: every branch is
// independent and one or three lines long, so splitting it would only scatter
// the mapping.
//
//nolint:cyclop,ireturn // flat one-branch-per-extension dispatch returning the uTLS extension seam.
func cloneExtension(extension utls.TLSExtension) (utls.TLSExtension, error) {
	switch ext := extension.(type) {
	case *utls.SNIExtension:
		return &utls.SNIExtension{ServerName: ext.ServerName}, nil
	case *utls.StatusRequestExtension:
		return &utls.StatusRequestExtension{}, nil
	case *utls.SupportedCurvesExtension:
		return &utls.SupportedCurvesExtension{Curves: append([]utls.CurveID(nil), ext.Curves...)}, nil
	case *utls.SupportedPointsExtension:
		return &utls.SupportedPointsExtension{
			SupportedPoints: append([]uint8(nil), ext.SupportedPoints...),
		}, nil
	case *utls.SignatureAlgorithmsExtension:
		return &utls.SignatureAlgorithmsExtension{
			SupportedSignatureAlgorithms: append([]utls.SignatureScheme(nil), ext.SupportedSignatureAlgorithms...),
		}, nil
	case *utls.ALPNExtension:
		return &utls.ALPNExtension{AlpnProtocols: append([]string(nil), ext.AlpnProtocols...)}, nil
	case *utls.StatusRequestV2Extension:
		return &utls.StatusRequestV2Extension{}, nil
	case *utls.SCTExtension:
		return &utls.SCTExtension{}, nil
	case *utls.UtlsPaddingExtension:
		return &utls.UtlsPaddingExtension{
			PaddingLen:    ext.PaddingLen,
			WillPad:       ext.WillPad,
			GetPaddingLen: ext.GetPaddingLen,
		}, nil
	case *utls.ExtendedMasterSecretExtension:
		return &utls.ExtendedMasterSecretExtension{}, nil
	case *utls.FakeTokenBindingExtension:
		return &utls.FakeTokenBindingExtension{
			MajorVersion:  ext.MajorVersion,
			MinorVersion:  ext.MinorVersion,
			KeyParameters: append([]uint8(nil), ext.KeyParameters...),
		}, nil
	case *utls.UtlsCompressCertExtension:
		return &utls.UtlsCompressCertExtension{
			Algorithms: append([]utls.CertCompressionAlgo(nil), ext.Algorithms...),
		}, nil
	case *utls.FakeRecordSizeLimitExtension:
		return &utls.FakeRecordSizeLimitExtension{Limit: ext.Limit}, nil
	case *utls.FakeDelegatedCredentialsExtension:
		return &utls.FakeDelegatedCredentialsExtension{
			SupportedSignatureAlgorithms: append([]utls.SignatureScheme(nil),
				ext.SupportedSignatureAlgorithms...),
		}, nil
	case *utls.SessionTicketExtension:
		ticket := append([]byte(nil), ext.Ticket...)
		return &utls.SessionTicketExtension{
			Session:     ext.Session,
			Ticket:      ticket,
			Initialized: ext.Initialized,
		}, nil
	case *utls.SupportedVersionsExtension:
		return &utls.SupportedVersionsExtension{
			Versions: append([]uint16(nil), ext.Versions...),
		}, nil
	case *utls.PSKKeyExchangeModesExtension:
		return &utls.PSKKeyExchangeModesExtension{Modes: append([]uint8(nil), ext.Modes...)}, nil
	case *utls.SignatureAlgorithmsCertExtension:
		return &utls.SignatureAlgorithmsCertExtension{
			SupportedSignatureAlgorithms: append([]utls.SignatureScheme(nil),
				ext.SupportedSignatureAlgorithms...),
		}, nil
	case *utls.KeyShareExtension:
		// Groups are replayed; real key exchanges are not. ApplyPreset
		// generates a fresh share whenever Data is empty, so every connection
		// carries its own keys instead of the captured ones (§15.5 step 3).
		// GREASE entries keep their opaque bytes: ApplyPreset only re-keys
		// them and an empty entry is a malformed hello.
		shares := make([]utls.KeyShare, len(ext.KeyShares))
		for index, share := range ext.KeyShares {
			entry := utls.KeyShare{Group: share.Group}
			if isGREASEID(uint16(share.Group)) {
				entry.Data = append([]byte(nil), share.Data...)
			}
			shares[index] = entry
		}
		return &utls.KeyShareExtension{KeyShares: shares}, nil
	case *utls.NPNExtension:
		return &utls.NPNExtension{NextProtos: append([]string(nil), ext.NextProtos...)}, nil
	case *utls.ApplicationSettingsExtension:
		return &utls.ApplicationSettingsExtension{
			SupportedProtocols: append([]string(nil), ext.SupportedProtocols...),
		}, nil
	case *utls.ApplicationSettingsExtensionNew:
		return &utls.ApplicationSettingsExtensionNew{
			SupportedProtocols: append([]string(nil), ext.SupportedProtocols...),
		}, nil
	case *utls.FakeChannelIDExtension:
		return &utls.FakeChannelIDExtension{OldExtensionID: ext.OldExtensionID}, nil
	case *utls.GREASEEncryptedClientHelloExtension:
		// initOnce must not be copied; a fresh instance is initialized by the
		// next handshake with a fresh greeting payload.
		return &utls.GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: ext.CandidateCipherSuites,
			CandidateConfigIds:    append([]uint8(nil), ext.CandidateConfigIds...),
			EncapsulatedKey:       append([]byte(nil), ext.EncapsulatedKey...),
			CandidatePayloadLens:  append([]uint16(nil), ext.CandidatePayloadLens...),
		}, nil
	case *utls.RenegotiationInfoExtension:
		return &utls.RenegotiationInfoExtension{
			Renegotiation:          ext.Renegotiation,
			RenegotiatedConnection: append([]byte(nil), ext.RenegotiatedConnection...),
		}, nil
	case *utls.GenericExtension:
		return &utls.GenericExtension{Id: ext.Id, Data: append([]byte(nil), ext.Data...)}, nil
	case *utls.UtlsGREASEExtension:
		return &utls.UtlsGREASEExtension{
			Value: utls.GREASE_PLACEHOLDER,
			Body:  append([]byte(nil), ext.Body...),
		}, nil
	default:
		return nil, classified("replay", ClassCapture,
			fmt.Errorf("cannot clone extension %T", extension))
	}
}

// specCache is the bounded LRU of ClientHelloSpec templates. Wire bytes are
// never cached.
type specCache struct {
	mu    sync.Mutex
	cap   int
	order *list.List
	items map[string]*list.Element
}

type cacheEntry struct {
	key  string
	spec *utls.ClientHelloSpec
}

func newSpecCache(capacity int) *specCache {
	if capacity <= 0 {
		capacity = CacheSize
	}
	return &specCache{
		cap:   capacity,
		order: list.New(),
		items: make(map[string]*list.Element, capacity),
	}
}

func (c *specCache) put(key string, spec *utls.ClientHelloSpec) *utls.ClientHelloSpec {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.items[key]; ok {
		c.order.MoveToFront(element)
		return element.Value.(*cacheEntry).spec
	}
	element := c.order.PushFront(&cacheEntry{key: key, spec: spec})
	c.items[key] = element
	for c.order.Len() > c.cap {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheEntry).key)
	}
	return spec
}

func (c *specCache) get(key string) (*utls.ClientHelloSpec, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(element)
	return element.Value.(*cacheEntry).spec, true
}

// compile-time surface checks.
var (
	_ Shim = (*replayShim)(nil)
)
