//go:build !nomimicry

package mimicry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// TLS wire constants used by the bounded capture reader.
const (
	recordTypeHandshake   = 22
	recordMaxPayload      = 1<<14 + 2048 // RFC 8446 allows 2^14 + 256; stay generous
	handshakeTypeHello    = 1
	extensionECH          = 0xfe0d
	extensionPreSharedKey = 0x0029
	extensionPadding      = 0x0015
	extensionRecordLimit  = 0x001c
	extensionDelegatedKey = 0x0023
	extensionAppSettings  = 0x4469
	extensionAppSettings2 = 0x44cd
	extensionCompressCert = 0x001b
)

var (
	errNotHandshake  = errors.New("mimicry: first record is not a handshake record")
	errMalformed     = errors.New("mimicry: malformed TLS record or ClientHello")
	errIncomplete    = errors.New("mimicry: ClientHello is truncated")
	errNoClientHello = errors.New("mimicry: handshake message is not a ClientHello")
)

// Capture implements Shim.Capture: it reads exactly the first ClientHello
// handshake message, never past it, and feeds the same bytes back to the
// caller for tls.Server via Capture.Raw.
func (s *replayShim) Capture(conn net.Conn) (*Capture, error) {
	capture, read, err := s.readCapture(conn)
	if err != nil {
		return nil, err
	}
	if !classifyCapture(capture, read) {
		return capture, nil
	}
	s.attachSpec(capture, read)
	return capture, nil
}

// captureRead is one bounded ClientHello read plus its parse outcome.
type captureRead struct {
	raw      []byte
	hello    []byte
	records  int
	version  uint16
	readErr  error
	facts    helloFacts
	parseErr error
}

// readCapture reads and parses the first ClientHello under the capture
// deadline, refusing an oversized record set before any unbounded read.
func (s *replayShim) readCapture(conn net.Conn) (*Capture, captureRead, error) {
	var read captureRead
	if !s.opts.Enabled {
		return nil, read, ErrUnsupported
	}
	if conn == nil {
		return nil, read, classified("capture", ClassCapture, errors.New("nil connection"))
	}
	if err := conn.SetReadDeadline(time.Now().Add(captureReadTimeout)); err != nil {
		return nil, read, classified("capture", ClassCapture, err)
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	capture := &Capture{Created: time.Now()}
	read.raw, read.hello, read.records, read.version, read.readErr = readClientHello(conn)
	capture.Raw = read.raw
	if errors.Is(read.readErr, ErrCaptureTooLarge) {
		return nil, read, classified("capture", ClassCapture, read.readErr)
	}
	if len(read.hello) >= 4 {
		capture.Hello = append([]byte(nil), read.hello...)
	}
	read.facts, read.parseErr = parseHello(capture.Hello)
	if read.parseErr == nil {
		capture.SNI = read.facts.sni
		capture.ALPN = append([]string(nil), read.facts.alpn...)
		capture.Family = classifyFamily(read.facts)
	}
	return capture, read, nil
}

// classifyCapture sets the verdict and reports whether replay can proceed.
func classifyCapture(capture *Capture, read captureRead) bool {
	switch {
	case read.readErr != nil, read.parseErr != nil:
		capture.Verdict = VerdictUnparseable
		return false
	case read.facts.hasECH:
		capture.Verdict = VerdictECH
		return false
	case read.facts.hasPSK:
		capture.Verdict = VerdictPSK
		return false
	case read.records > 1:
		// The replay layer re-emits one ClientHello record; a capture split
		// across records cannot be replayed byte-faithfully.
		capture.Verdict = VerdictSplit
		return false
	}
	capture.Verdict = VerdictReplayable
	return true
}

// attachSpec reconstructs and caches the replay spec. Unknown extensions are
// dropped and counted when blunt mimicry is off, because uTLS refuses them
// outright.
func (s *replayShim) attachSpec(capture *Capture, read captureRead) {
	wire := wrapRecord(capture.Hello, read.version)
	if !s.opts.BluntMimicry {
		filtered, dropped, filterErr := filterUnknownExtensions(capture.Hello)
		if filterErr != nil {
			capture.Verdict = VerdictUnparseable
			return
		}
		if s.opts.Counters != nil {
			for range dropped {
				s.opts.Counters.MimicryUnknownExtensionDropped()
			}
		}
		wire = wrapRecord(filtered, read.version)
	} else if read.facts.sni != "" {
		s.logOncef("blunt|"+read.facts.sni, "event=mimicry_blunt host=%s\n", read.facts.sni)
	}

	spec, specErr := (&utls.Fingerprinter{AllowBluntMimicry: s.opts.BluntMimicry}).
		RawClientHello(wire)
	if specErr != nil {
		capture.Verdict = VerdictUnparseable
		s.logf("event=mimicry_capture_unparseable host=%s err=%v\n", read.facts.sni, specErr)
		return
	}
	key := captureKeyFor(capture.SNI, capture.Hello)
	capture.spec = s.cacheCapture(&key, spec)
}

// readClientHello buffers TLS records until the first handshake message is
// complete. It reads only bytes the client already sent: every read asks for
// an exact record length, so application data is never consumed.
func readClientHello(conn net.Conn) ([]byte, []byte, int, uint16, error) {
	var (
		raw     []byte
		hello   []byte
		records int
		version uint16
	)
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return raw, hello, records, version, err
		}
		if len(raw)+5 > CaptureCap {
			return raw, hello, records, version, ErrCaptureTooLarge
		}
		length := int(binary.BigEndian.Uint16(header[3:5]))
		if length <= 0 || length > recordMaxPayload {
			return append(raw, header...), hello, records, version, errMalformed
		}
		if len(raw)+5+length > CaptureCap {
			return raw, hello, records, version, ErrCaptureTooLarge
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return raw, hello, records, version, err
		}
		recordVersion, headerErr := recordHeader(header, records)
		if headerErr != nil {
			return raw, hello, records, version, headerErr
		}
		if records == 0 {
			version = recordVersion
		}
		raw = append(raw, header...)
		raw = append(raw, payload...)
		records++
		hello = append(hello, payload...)
		total, complete, helloErr := helloComplete(hello)
		if helloErr != nil {
			return raw, hello, records, version, helloErr
		}
		if complete {
			return raw, hello[:total], records, version, nil
		}
	}
}

// recordHeader validates one record header and returns the record version of
// the first record.
func recordHeader(header []byte, records int) (uint16, error) {
	if records == 0 {
		if header[0] != recordTypeHandshake {
			return 0, errNotHandshake
		}
		return binary.BigEndian.Uint16(header[1:3]), nil
	}
	if header[0] != recordTypeHandshake {
		return 0, errMalformed
	}
	return 0, nil
}

// helloComplete reports whether the buffered bytes hold a complete ClientHello
// handshake message and where it ends.
func helloComplete(hello []byte) (int, bool, error) {
	if len(hello) < 4 {
		return 0, false, nil
	}
	messageLen := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if messageLen <= 0 || messageLen > CaptureCap-4 {
		return 0, false, errMalformed
	}
	if hello[0] != handshakeTypeHello {
		return 0, false, errNoClientHello
	}
	if len(hello) < 4+messageLen {
		return 0, false, nil
	}
	return 4 + messageLen, true, nil
}

// helloFacts are the capture-time facts used for classification and shaping.
type helloFacts struct {
	sni     string
	alpn    []string
	extIDs  []uint16
	hasECH  bool
	hasPSK  bool
	grease  bool
	version uint16
}

// parseHello validates the ClientHello and extracts the fields capture needs.
func parseHello(hello []byte) (helloFacts, error) {
	var facts helloFacts
	if len(hello) < 4+2+32 {
		return facts, errIncomplete
	}
	messageLen := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if messageLen <= 0 || len(hello) < 4+messageLen {
		return facts, errIncomplete
	}
	message := hello[:4+messageLen]
	pub := utls.UnmarshalClientHello(message)
	if pub == nil {
		return facts, errMalformed
	}
	extIDs, err := extensionIDs(message)
	if err != nil {
		return facts, err
	}
	facts.sni = normalizeSNI(pub.ServerName)
	facts.alpn = append([]string(nil), pub.AlpnProtocols...)
	facts.extIDs = extIDs
	facts.version = pub.Vers
	for _, id := range extIDs {
		if isGREASEID(id) {
			facts.grease = true
		}
		switch id {
		case extensionECH:
			facts.hasECH = true
		case extensionPreSharedKey:
			facts.hasPSK = true
		}
	}
	return facts, nil
}

// extensionIDs walks the ClientHello body and returns extension ids in wire
// order.
func extensionIDs(hello []byte) ([]uint16, error) {
	if len(hello) < 4+2+32+1 {
		return nil, errIncomplete
	}
	body := hello[4:]
	pos := 2 + 32
	sessionLen := int(body[pos])
	pos += 1 + sessionLen
	if pos+2 > len(body) {
		return nil, errMalformed
	}
	cipherLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + cipherLen
	if pos >= len(body) {
		return nil, errMalformed
	}
	compressionLen := int(body[pos])
	pos += 1 + compressionLen
	if pos+2 > len(body) {
		// Extensions are optional; an absent block has no ids.
		if pos == len(body) {
			return nil, nil
		}
		return nil, errMalformed
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	if pos+extensionsLen > len(body) {
		return nil, errMalformed
	}
	end := pos + extensionsLen
	ids := make([]uint16, 0, 16)
	for pos < end {
		if pos+4 > end {
			return nil, errMalformed
		}
		id := binary.BigEndian.Uint16(body[pos:])
		length := int(binary.BigEndian.Uint16(body[pos+2:]))
		pos += 4
		if pos+length > end {
			return nil, errMalformed
		}
		ids = append(ids, id)
		pos += length
	}
	return ids, nil
}

// filterUnknownExtensions removes extensions uTLS does not model, rebuilding
// the handshake and its length fields. A dropped extension is counted by the
// caller; it is a declared residual, not a silent success.
func filterUnknownExtensions(hello []byte) ([]byte, []uint16, error) {
	if len(hello) < 4+2+32+1 {
		return nil, nil, errIncomplete
	}
	body := hello[4:]
	pos := 2 + 32
	sessionLen := int(body[pos])
	pos += 1 + sessionLen
	if pos+2 > len(body) {
		return nil, nil, errMalformed
	}
	cipherLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + cipherLen
	if pos >= len(body) {
		return nil, nil, errMalformed
	}
	compressionLen := int(body[pos])
	pos += 1 + compressionLen
	if pos+2 > len(body) {
		return nil, nil, errMalformed
	}
	prefixEnd := pos
	extensionsLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	if pos+extensionsLen > len(body) {
		return nil, nil, errMalformed
	}
	end := pos + extensionsLen

	kept := make([]byte, 0, extensionsLen)
	var dropped []uint16
	for pos < end {
		if pos+4 > end {
			return nil, nil, errMalformed
		}
		id := binary.BigEndian.Uint16(body[pos:])
		length := int(binary.BigEndian.Uint16(body[pos+2:]))
		pos += 4
		if pos+length > end {
			return nil, nil, errMalformed
		}
		keep := isGREASEID(id) || extensionModeled(id)
		if keep {
			kept = append(kept, body[pos-4:pos+length]...)
		} else {
			dropped = append(dropped, id)
		}
		pos += length
	}
	if len(dropped) == 0 {
		return hello, nil, nil
	}

	newBody := make([]byte, 0, len(body)-(extensionsLen-len(kept)))
	newBody = append(newBody, body[:prefixEnd]...)
	//nolint:gosec // G115: kept holds a u16 length-prefixed block, so len(kept) <= 0xffff.
	newBody = append(newBody, byte(len(kept)>>8), byte(len(kept)))
	newBody = append(newBody, kept...)
	newHello := make([]byte, 4+len(newBody))
	newHello[0] = handshakeTypeHello
	newHello[1] = byte(len(newBody) >> 16) //nolint:gosec // G115: the hello fits CaptureCap (64 KiB).
	newHello[2] = byte(len(newBody) >> 8)  //nolint:gosec // G115: same bound, low byte below.
	newHello[3] = byte(len(newBody))       //nolint:gosec // G115: same bound.
	copy(newHello[4:], newBody)
	return newHello, dropped, nil
}

// extensionModeled reports whether uTLS can re-emit the extension.
func extensionModeled(id uint16) bool {
	ext := utls.ExtensionFromID(id)
	if ext == nil {
		return false
	}
	_, ok := ext.(utls.TLSExtensionWriter)
	return ok
}

// classifyFamily maps the captured extension set to the h2 shaping family.
// It is a capture-derived heuristic: a UA never participates.
func classifyFamily(facts helloFacts) string {
	has := make(map[uint16]bool, len(facts.extIDs))
	for _, id := range facts.extIDs {
		has[id] = true
	}
	switch {
	case !facts.grease && (has[extensionRecordLimit] || has[extensionDelegatedKey] || has[extensionECH]):
		return FamilyFirefox
	case has[extensionECH] || has[extensionAppSettings] || has[extensionAppSettings2] || has[extensionDelegatedKey]:
		return FamilyChromium
	case has[extensionPadding] && has[extensionCompressCert]:
		return FamilySafari
	}
	return FamilyUnknown
}

// normalizeSNI lowercases the name and drops a trailing dot, matching the
// certificate host comparison.
func normalizeSNI(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// wrapRecord builds one handshake record around a complete ClientHello.
func wrapRecord(hello []byte, version uint16) []byte {
	if version == 0 {
		version = 0x0301
	}
	record := make([]byte, 5+len(hello))
	record[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(record[1:3], version)
	//nolint:gosec // G115: a captured hello is capped at 64 KiB, below the u16 record length.
	binary.BigEndian.PutUint16(record[3:5], uint16(len(hello)))
	copy(record[5:], hello)
	return record
}

// isGREASEID matches the RFC 8701 GREASE pattern (0x?a?a).
func isGREASEID(id uint16) bool {
	return id&0x0f0f == 0x0a0a
}

// captureKeyFor is the cache key: (SNI, SHA-256(ClientHello)).
type captureKey struct {
	sni    string
	digest string
}

func (k captureKey) String() string { return k.sni + "|" + k.digest }

func captureKeyFor(sni string, hello []byte) captureKey {
	sum := sha256.Sum256(hello)
	return captureKey{sni: normalizeSNI(sni), digest: hex.EncodeToString(sum[:])}
}

// CaptureKey exposes the key for the package test that pins the binding.
func (c *Capture) CaptureKey() string {
	if c == nil {
		return ""
	}
	return captureKeyFor(c.SNI, c.Hello).String()
}
