package render

// The core-acceptance guards: link values xray itself rejects while it builds
// an outbound config. One such node used to fail its WHOLE temporary instance
// at boot (probe failure_kind "instance-boot"), and every other node of the
// batch died with it. The production renderer now refuses them per node, so
// the filter stage drops exactly the offending link with a named reason and the
// rest of the batch boots.
//
// These predicates are the core's own, not a guess: xray 26.11.9
// infra/conf/transport_security.go (REALITYConfig.Build, spiderX),
// infra/conf/shadowsocks.go (ShadowsocksClientConfig.Build, method) and
// proxy/shadowsocks_2022 password/key validation. Every entry below was then
// confirmed against the live binaries with `xray run -test` on a one-outbound
// config.

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// ssCipherMethods is the shadowsocks method set xray 26.11.9 accepts, matched
// case-insensitively like the core's own strings.ToLower. It is
// cipherFromString's four AEAD ciphers with their aead_* aliases plus the three
// shadowsocks-2022 methods shadowsocks_2022.GetCipherMethod knows (the
// binary's string table carries exactly those three). The 2022 family also
// needs base64 keys of the cipher's length; the core reports a bad one as
// "invalid key", not as an unknown method, so that rule is enforced separately
// by ss2022KeyAccepted below. Everything outside this table makes the core
// fail the whole config with "unknown cipher method: <raw bytes>".
var ssCipherMethods = map[string]struct{}{
	"aes-128-gcm":                   {},
	"aead_aes_128_gcm":              {},
	"aes-256-gcm":                   {},
	"aead_aes_256_gcm":              {},
	"chacha20-poly1305":             {},
	"aead_chacha20_poly1305":        {},
	"chacha20-ietf-poly1305":        {},
	"xchacha20-poly1305":            {},
	"aead_xchacha20_poly1305":       {},
	"xchacha20-ietf-poly1305":       {},
	"2022-blake3-aes-128-gcm":       {},
	"2022-blake3-aes-256-gcm":       {},
	"2022-blake3-chacha20-poly1305": {},
}

// ssCipherSupported reports whether the core will accept the link's cipher
// name. A false verdict is a link the added guard refuses before any batch.
func ssCipherSupported(method string) bool {
	_, ok := ssCipherMethods[strings.ToLower(method)]
	return ok
}

// ss2022KeySizes is the key length each shadowsocks-2022 cipher requires,
// looked up on the same lowercased method name ssCipherSupported matches.
var ss2022KeySizes = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}

// ss2022KeyAccepted mirrors the core's shadowsocks-2022 password validation:
// each ':'-separated part (a server PSK followed by optional client PSKs; the
// client config accepts any number of them) must decode with
// base64.StdEncoding — standard alphabet, padded, non-strict trailing bits and
// newlines ignored — to exactly the cipher's key size. chacha20-poly1305 takes
// a single key only and refuses a multi-key password ("multi-key is not
// supported for chacha20-poly1305"). Any other method (including every legacy
// cipher) is untouched: its password is arbitrary. A bad key fails the whole
// config with `proxy/shadowsocks_2022: invalid key: <password>` and exit 23.
// Measured on both shipped 26.11.9 binaries.
func ss2022KeyAccepted(method, password string) bool {
	lower := strings.ToLower(method)
	size, ok := ss2022KeySizes[lower]
	if !ok {
		return true
	}
	if lower == "2022-blake3-chacha20-poly1305" {
		key, err := base64.StdEncoding.DecodeString(password)
		return err == nil && len(key) == size
	}
	for part := range strings.SplitSeq(password, ":") {
		key, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(key) != size {
			return false
		}
	}
	return true
}

// spiderXDecodeRounds bounds the nested-percent-decoding of a spiderX. The
// corpus's deepest chain is 72 levels of leading "%25" around "2F"; every round
// strictly shortens the value, so the cap only stops a pathological link from
// costing more than a few hundred byte copies.
const spiderXDecodeRounds = 128

// spiderXAccepted mirrors REALITYConfig.Build exactly: an empty spiderX
// defaults to "/", any other value must start with '/' AND parse as a URL. The
// core DISCARDS url.Parse's error and then calls u.Query() on the nil URL, so an
// invalid percent-escape ("/%", "/a%zzb") does not merely fail the config — it
// PANICS the instance (nil pointer dereference in
// infra/conf/transport_security.go). Both halves are checked here.
func spiderXAccepted(v string) bool {
	if v == "" {
		return true
	}
	if v[0] != '/' {
		return false
	}
	_, err := url.Parse(v)
	return err == nil
}

// decodeSpiderX unwraps a spiderX that a publisher percent-encoded repeatedly.
// Path semantics, not query: '+' stays '+'. A bad escape or a round with no
// progress returns the value as it stands, so the caller's accept check refuses
// it instead of looping.
func decodeSpiderX(v string) string {
	for range spiderXDecodeRounds {
		if !strings.ContainsRune(v, '%') {
			return v
		}
		decoded, err := url.PathUnescape(v)
		if err != nil || decoded == v {
			return v
		}
		v = decoded
	}
	return v
}

// realityPublicKeyAccepted mirrors REALITYConfig.Build's publicKey check: the
// core decodes with base64.RawURLEncoding — the unpadded URL alphabet, so a
// padded value or a standard-alphabet '+'/'/' fails — and requires exactly 32
// decoded bytes. Any other value fails the whole config with
// `invalid "password": <value>` (the core spells the field "password"). The
// decoder is the core's own and is non-strict about the two trailing bits, so
// this predicate calls the same decoder instead of re-implementing it; all four
// trailing-bit variants boot. Measured on both shipped 26.11.9 binaries.
func realityPublicKeyAccepted(v string) bool {
	key, err := base64.RawURLEncoding.DecodeString(v)
	return err == nil && len(key) == 32
}

// realityShortIDAccepted mirrors the shortId check: empty is accepted (the core
// omits the field), otherwise at most 16 hex characters (8 bytes) that decode
// as hex — uppercase is fine. Longer values fail with `too long "shortId"`; an
// odd length or a non-hex character fails with `invalid "shortId"`. The length
// check comes first in the core, which is why a 17-character odd value is
// reported as too long. Measured on both shipped 26.11.9 binaries.
func realityShortIDAccepted(v string) bool {
	if v == "" {
		return true
	}
	if len(v) > 16 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// normalizeSpiderX returns the value to emit and whether the core will boot it.
// A value the core accepts TODAY is returned untouched, so no node that renders
// and boots now changes; otherwise the bounded decode is tried once and
// re-checked — that is exactly what the "%252525…2F" family means. ok=false is
// a link that can only ever kill its batch.
func normalizeSpiderX(v string) (string, bool) {
	if spiderXAccepted(v) {
		return v, true
	}
	if decoded := decodeSpiderX(v); spiderXAccepted(decoded) {
		return decoded, true
	}
	return "", false
}

// maxQuotedLen bounds an untrusted link value inside a refusal message: the
// corpus's cipher methods are raw binary (one is a base64-decoded UUID), and a
// journal line has to stay text.
const maxQuotedLen = 64

// quoteValue renders an untrusted link value for a refusal message: %q escapes
// invalid UTF-8 as \xNN, and an over-long value is truncated with the original
// length spelled out.
func quoteValue(v string) string {
	if len(v) > maxQuotedLen {
		return fmt.Sprintf("%q…(%d bytes)", v[:maxQuotedLen], len(v))
	}
	return fmt.Sprintf("%q", v)
}
