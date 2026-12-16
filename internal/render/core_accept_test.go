package render_test

// The core-acceptance guards (render/core_accept.go): the renderer must refuse
// exactly the link values the bundled xray core refuses — no more, no less —
// because one such node used to fail its whole temporary instance at boot
// ("instance-boot") and every node of that probe batch died with it.
//
// Every value below is a REAL corpus/journal value, and the verdicts were
// produced by booting the live binary (`xray run -test`); the last test in this
// file re-proves the batch-survival claim end to end against that binary.

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"assay/internal/model"
	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// anyMethodNode is a minimal shadowsocks link carrying one cipher name. The
// 2022 methods carry a core-valid key so the cipher table is tested in
// isolation; legacy methods keep the arbitrary password "pw".
func anyMethodNode(method string) *model.Node {
	password := "pw"
	switch strings.ToLower(method) {
	case "2022-blake3-aes-128-gcm":
		password = ssKey16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		password = ssKey32
	}
	return model.NewNode("fix", "ss", "cred-1", "n.example.com", 8388, map[string]string{
		"type": "tcp", "method": method, "password": password, "security": "tls", "sni": "donor.example",
	})
}

// TestShadowsocksCipherTableMatchesTheCore pins the ACCEPTED set against the
// core's cipherFromString + shadowsocks_2022.GetCipherMethod. Each name here
// booted `xray run -test` clean on xray 26.11.9; each name in the refused list
// answered "unknown cipher method".
func TestShadowsocksCipherTableMatchesTheCore(t *testing.T) {
	accepted := []string{
		"aes-128-gcm", "aead_aes_128_gcm",
		"aes-256-gcm", "aead_aes_256_gcm",
		"chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
		"xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		// The core lowercases the method before matching.
		"AES-256-GCM", "2022-BLAKE3-AES-128-GCM",
	}
	for _, method := range accepted {
		t.Run("accepted/"+method, func(t *testing.T) {
			out, _, err := render.BuildOutbound(anyMethodNode(method), "probe-out-0", transportKnobs())
			require.NoError(t, err, "the core boots %q — the guard must not drop it", method)
			assert.NoError(t, render.ValidateOutbound(anyMethodNode(method), transportKnobs()))
			servers, ok := out["settings"].(map[string]any)["servers"].([]any)
			require.True(t, ok)
			assert.Equal(t, method, servers[0].(map[string]any)["method"], "the method passes through 1:1 (L9)")
		})
	}

	refused := []string{
		// Real corpus binary methods (U+FFFD is how the store persists the
		// invalid UTF-8 a base64-decoded UUID fragment becomes).
		"\ufffd\ufffdt\ufffd\ufffd",
		"k]\ufffd\x7f\ufffd4\ufffdM\ufffds\ufffd",
		// Legacy stream ciphers the current core no longer carries.
		"aes-128-cfb", "aes-256-cfb", "rc4-md5", "chacha20", "chacha20-ietf",
		// Non-methods that older shadowsocks tooling accepted.
		"none", "plain",
		// Shadowsocks-2022 names the core does not know.
		"2022-blake3-chacha8-poly1305", "2022-blake3-xchacha20-poly1305",
	}
	for _, method := range refused {
		t.Run("refused/"+method, func(t *testing.T) {
			_, _, err := render.BuildOutbound(anyMethodNode(method), "probe-out-0", transportKnobs())
			require.Error(t, err, "the core refuses %q — it must never reach a batch", method)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, render.RefusalCipher, ref.Class)
			assert.Contains(t, err.Error(), "unknown cipher method", "grep-stable: the core's own phrase")
			assert.Contains(t, err.Error(), "n.example.com", "the message names the node")
			require.Error(t, render.ValidateOutbound(anyMethodNode(method), transportKnobs()),
				"validation mode refuses exactly what the builder refuses")
		})
	}
}

const (
	ssKey16 = "AAECAwQFBgcICQoLDA0ODw=="
	ssKey32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

// ss2022Node is a minimal shadowsocks-2022 link with an explicit password.
func ss2022Node(method, password string) *model.Node {
	return model.NewNode("fix", "ss", "cred-1", "n.example.com", 8388, map[string]string{
		"type": "tcp", "method": method, "password": password, "security": "tls", "sni": "donor.example",
	})
}

// rawSSOutbound is the one-outbound config shape buildSSDial renders, for
// probing a password the renderer refuses to emit.
func rawSSOutbound(method, password string) map[string]any {
	return map[string]any{
		"protocol": "shadowsocks",
		"settings": map[string]any{"servers": []any{map[string]any{
			"address": "127.0.0.1", "port": 8388, "method": method, "password": password,
		}}},
	}
}

// emittedSSDial reads the rendered method/password back out of a shadowsocks
// outbound.
func emittedSSDial(t *testing.T, out map[string]any) (string, string) {
	t.Helper()
	servers, ok := out["settings"].(map[string]any)["servers"].([]any)
	require.True(t, ok)
	require.Len(t, servers, 1)
	server, ok := servers[0].(map[string]any)
	require.True(t, ok)
	method, ok := server["method"].(string)
	require.True(t, ok)
	password, ok := server["password"].(string)
	require.True(t, ok)
	return method, password
}

// TestSS2022KeyTableMatchesBothCores pins the shadowsocks-2022 password rule:
// each ':'-separated key must be standard padded base64 decoding to the
// cipher's key size (16 bytes for aes-128-gcm, 32 for aes-256-gcm and
// chacha20-poly1305), and chacha20-poly1305 refuses the multi-key form.
// The production corpus currently carries no 2022-blake3 links, so these values
// are constructed representatives; every verdict is checked against the live
// binaries (`xray run -test` on both the system core and the managed core).
func TestSS2022KeyTableMatchesBothCores(t *testing.T) {
	const (
		mA128 = "2022-blake3-aes-128-gcm"
		mA256 = "2022-blake3-aes-256-gcm"
		mCha  = "2022-blake3-chacha20-poly1305"
	)
	type keyCase struct {
		name     string
		method   string
		password string
		accepted bool
		coreErr  string // expected core refusal phrase; empty on accepted rows
	}
	cases := []keyCase{
		{"aes-128-gcm single padded key", mA128, ssKey16, true, ""},
		{"aes-128-gcm standard base64 + alphabet", mA128, "+++++++++++++++++++++w==", true, ""},
		{"aes-128-gcm standard base64 / alphabet", mA128, "/////////////////////w==", true, ""},
		{"aes-128-gcm trailing bits are ignored", mA128, "AAECAwQFBgcICQoLDA0ODx==", true, ""},
		{"aes-128-gcm multi-key server and client", mA128, ssKey16 + ":" + ssKey16, true, ""},
		{"aes-128-gcm multi-key three keys", mA128, ssKey16 + ":" + ssKey16 + ":" + ssKey16, true, ""},
		{"aes-128-gcm newline ignored by the decoder", mA128, "AAECAwQF\nBgcICQoLDA0ODw==", true, ""},
		{"aes-256-gcm single padded key", mA256, ssKey32, true, ""},
		{"aes-256-gcm multi-key", mA256, ssKey32 + ":" + ssKey32, true, ""},
		{"aes-256-gcm multi-key three keys", mA256, ssKey32 + ":" + ssKey32 + ":" + ssKey32, true, ""},
		{"chacha20-poly1305 single key", mCha, ssKey32, true, ""},
		{"method case folds like the cipher table", "2022-BLAKE3-AES-128-GCM", ssKey16, true, ""},
		{"chacha method case folds", "2022-Blake3-Chacha20-Poly1305", ssKey32, true, ""},
		{"aes-128-gcm 32-byte key", mA128, ssKey32, false, "invalid key"},
		{"aes-256-gcm 16-byte key", mA256, ssKey16, false, "invalid key"},
		{"chacha20-poly1305 16-byte key", mCha, ssKey16, false, "invalid key"},
		{"aes-128-gcm unpadded key", mA128, "AAECAwQFBgcICQoLDA0ODw", false, "invalid key"},
		{"aes-256-gcm unpadded key", mA256, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", false, "invalid key"},
		{"aes-128-gcm URL-safe alphabet", mA128, "---------------------w==", false, "invalid key"},
		{"aes-128-gcm invalid characters", mA128, "!!!!", false, "invalid key"},
		{"aes-128-gcm space inside key", mA128, "AAECAwQF BgcICQoLDA0ODw==", false, "invalid key"},
		{"aes-128-gcm tab inside key", mA128, "AAECAwQF\tBgcICQoLDA0ODw==", false, "invalid key"},
		{"aes-128-gcm extra padding", mA128, ssKey16 + "=", false, "invalid key"},
		{"aes-128-gcm empty colon part", mA128, ssKey16 + "::" + ssKey16, false, "invalid key"},
		{"aes-128-gcm trailing colon", mA128, ssKey16 + ":", false, "invalid key"},
		{"aes-128-gcm leading colon", mA128, ":" + ssKey16, false, "invalid key"},
		{"aes-256-gcm mixed key sizes", mA256, ssKey32 + ":" + ssKey16, false, "invalid key"},
		{"aes-256-gcm invalid client key", mA256, ssKey32 + ":!!!!", false, "invalid key"},
		{"chacha20-poly1305 multi-key refused", mCha, ssKey32 + ":" + ssKey32, false, "multi-key is not supported for chacha20-poly1305"},
		{"chacha20-poly1305 three keys refused", mCha, ssKey32 + ":" + ssKey32 + ":" + ssKey32, false, "multi-key is not supported for chacha20-poly1305"},
	}
	bins := xrayBinaries(t)
	if len(bins) == 0 {
		t.Log("no xray binary on this host: running the renderer table only")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := ss2022Node(tc.method, tc.password)
			out, _, buildErr := render.BuildOutbound(n, "probe-out-0", transportKnobs())
			verdict := render.ValidateOutbound(n, transportKnobs())
			if tc.accepted {
				require.NoError(t, buildErr, "the core accepts this password — the guard must not drop it")
				assert.NoError(t, verdict, "validation mode accepts what the builder accepts")
				method, password := emittedSSDial(t, out)
				assert.Equal(t, tc.method, method, "the method passes through 1:1")
				assert.Equal(t, tc.password, password, "the password passes through 1:1")
			} else {
				require.Error(t, buildErr, "the core refuses this password — it must never reach a batch")
				var ref *render.RefusalError
				require.ErrorAs(t, buildErr, &ref)
				assert.Equal(t, render.RefusalSS2022Key, ref.Class)
				assert.Contains(t, buildErr.Error(), "invalid key", "grep-stable: the core's own phrase")
				require.Error(t, verdict, "validation mode refuses exactly what the builder refuses")
				var vref *render.RefusalError
				require.ErrorAs(t, verdict, &vref)
				assert.Equal(t, ref.Class, vref.Class)
			}
			for _, bin := range bins {
				rc, coreOut := runXrayTestConfig(t, bin, []any{rawSSOutbound(tc.method, tc.password)})
				if tc.accepted {
					assert.Zero(t, rc, "%s accepts %s\n%s", bin, tc.name, coreOut)
				} else {
					assert.Equal(t, 23, rc, "%s refuses %s with config-build exit 23\n%s", bin, tc.name, coreOut)
					assert.Contains(t, coreOut, tc.coreErr, "%s: the core's own refusal phrase", bin)
				}
			}
		})
	}
}

// TestSS2022KeyRefusalPrecedencePinsGuardOrder pins the order buildSSDial
// checks run in: plugin (transport-option) first, then missing auth material,
// then the cipher name, then the 2022 key. A link that violates several rules
// reports the first one, so existing class precedence is unchanged and the new
// key guard only runs after every prior check passes.
func TestSS2022KeyRefusalPrecedencePinsGuardOrder(t *testing.T) {
	node := func(params map[string]string) *model.Node {
		return model.NewNode("fix", "ss", "cred-1", "n.example.com", 8388, params)
	}
	cases := []struct {
		name   string
		params map[string]string
		class  render.RefusalClass
	}{
		{
			"plugin beats a malformed 2022 key",
			map[string]string{"type": "tcp", "method": "2022-blake3-aes-128-gcm", "password": "bad", "plugin": "obfs-local"},
			render.RefusalTransportOption,
		},
		{
			"empty password beats a malformed 2022 key",
			map[string]string{"type": "tcp", "method": "2022-blake3-aes-128-gcm", "password": ""},
			render.RefusalAuthMaterial,
		},
		{
			"unknown cipher beats a malformed 2022 password",
			map[string]string{"type": "tcp", "method": "2022-blake3-unknown", "password": "bad"},
			render.RefusalCipher,
		},
		{
			"malformed 2022 key is reported once method and cipher are valid",
			map[string]string{"type": "tcp", "method": "2022-blake3-aes-128-gcm", "password": ssKey32},
			render.RefusalSS2022Key,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := render.BuildOutbound(node(tc.params), "probe-out-0", transportKnobs())
			require.Error(t, err)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, tc.class, ref.Class)

			verdict := render.ValidateOutbound(node(tc.params), transportKnobs())
			var vref *render.RefusalError
			require.ErrorAs(t, verdict, &vref)
			assert.Equal(t, tc.class, vref.Class, "validation mode reports the same first refusal")
		})
	}
}

// TestSpiderXNormalization pins the REALITY spiderX rule: the core accepts any
// value that starts with '/' and parses as a URL (it ignores url.Parse's error
// and dereferences the nil URL, so an invalid escape PANICS). A value the core
// boots today must pass through unchanged; a repeatedly percent-encoded one is
// unwrapped (bounded) and then re-checked; anything else is refused.
func TestSpiderXNormalization(t *testing.T) {
	const pbk = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
	node := func(spx string) *model.Node {
		return model.NewNode("fix", "vless", "b831381d-6324-4d53-ad4f-8cda48b30811", "n.example.com", 443,
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": pbk, "sid": "0123abcd",
				"spx": spx,
			})
	}

	// A 72-level chain — the deepest the corpus holds — is "/" percent-encoded
	// 72 times over.
	deep := "/"
	for range 72 {
		deep = url.PathEscape(deep)
	}

	unchanged := []string{
		"/",      // the core's own default
		"/a?b",   // the core parses the query for spiderY
		"/a b",   // accepted verbatim
		"/a/b",   // plain path
		"/%2F",   // valid escape
		"/a%25b", // valid escape
	}
	for _, spx := range unchanged {
		t.Run("unchanged/"+spx, func(t *testing.T) {
			out, _, err := render.BuildOutbound(node(spx), "probe-out-0", transportKnobs())
			require.NoError(t, err)
			assert.Equal(t, spx, emittedSpiderX(t, out), "a value the core boots today is never rewritten")
		})
	}

	decoded := map[string]string{
		"%2F":                             "/",
		"%25252F":                         "/",
		"%2525252525252F":                 "/",
		"%25252525252525252525252525252F": "/",
		deep:                              "/",
	}
	for spx, want := range decoded {
		t.Run("decoded/"+spx, func(t *testing.T) {
			out, _, err := render.BuildOutbound(node(spx), "probe-out-0", transportKnobs())
			require.NoError(t, err, "a nested percent-encoding of a path is recoverable")
			assert.Equal(t, want, emittedSpiderX(t, out))
		})
	}

	refused := []string{
		"?TELEGRAM--B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub--TELEGRAM", // 91 journal refusals on 2026-12-16
		"?ed=2048HiByeVPNN--HiByeVPNN", // real corpus value
		"abc",                          // bare path, no leading '/'
		"/%",                           // invalid escape: PANICS the core
		"/a%zzb",                       // invalid escape: PANICS the core
		// Deeper than the bounded decode reaches: refused, never half-decoded.
		strings.Repeat("%25", 200) + "2F",
	}
	for _, spx := range refused {
		t.Run("refused/"+spx, func(t *testing.T) {
			_, _, err := render.BuildOutbound(node(spx), "probe-out-0", transportKnobs())
			require.Error(t, err)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, render.RefusalSpiderX, ref.Class)
			assert.Contains(t, err.Error(), "spiderX", "grep-stable reason")
			require.Error(t, render.ValidateOutbound(node(spx), transportKnobs()))
		})
	}
}

// emittedSpiderX reads the rendered spiderX back out of the outbound.
func emittedSpiderX(t *testing.T, out map[string]any) string {
	t.Helper()
	stream, ok := out["streamSettings"].(map[string]any)
	require.True(t, ok)
	reality, ok := stream["realitySettings"].(map[string]any)
	require.True(t, ok)
	got, ok := reality["spiderX"].(string)
	require.True(t, ok, "spiderX is rendered")
	return got
}

// realityNode is a minimal vless REALITY link; empty values are omitted from
// the params so the "no pbk" and "empty sid" cases stay distinct.
func realityNode(pbk, sid string) *model.Node {
	params := map[string]string{
		"type": "tcp", "security": "reality", "sni": "donor.example", "spx": "/",
	}
	if pbk != "" {
		params["pbk"] = pbk
	}
	if sid != "" {
		params["sid"] = sid
	}
	return model.NewNode("fix", "vless", "b831381d-6324-4d53-ad4f-8cda48b30811", "n.example.com", 443, params)
}

// emittedReality reads one rendered realitySettings value.
func emittedReality(t *testing.T, out map[string]any, key string) string {
	t.Helper()
	stream, ok := out["streamSettings"].(map[string]any)
	require.True(t, ok)
	reality, ok := stream["realitySettings"].(map[string]any)
	require.True(t, ok)
	got, ok := reality[key].(string)
	require.True(t, ok, "%s is rendered", key)
	return got
}

// TestRealityPublicKeyMatchesTheCore pins the publicKey rule: the core decodes
// with base64.RawURLEncoding (unpadded, URL alphabet) and requires exactly 32
// bytes. Every accepted value below booted `xray run -test` clean on 26.11.9
// and must pass through 1:1; every refused one answered
// `invalid "password": <value>` and must never reach a batch.
func TestRealityPublicKeyMatchesTheCore(t *testing.T) {
	accepted := []string{
		// A real 32-byte key: 43 chars, no padding, URL alphabet.
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
		// The core's decoder is non-strict about the two trailing bits, so all
		// four final characters decode to the same 32 bytes and boot.
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS1",
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS2",
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS3",
		// 32 zero bytes, still a decodable 32-byte key.
		strings.Repeat("A", 43),
	}
	for _, pbk := range accepted {
		t.Run("accepted/"+pbk, func(t *testing.T) {
			out, _, err := render.BuildOutbound(realityNode(pbk, "0123abcd"), "probe-out-0", transportKnobs())
			require.NoError(t, err, "the core boots %q — the guard must not drop it", pbk)
			assert.Equal(t, pbk, emittedReality(t, out, "publicKey"), "the key passes through 1:1")
			assert.NoError(t, render.ValidateOutbound(realityNode(pbk, "0123abcd"), transportKnobs()))
		})
	}

	refused := []string{
		// Real corpus values (15 nodes): truncated placeholders and invented keys.
		"cTm0TIKL9qK550XI...", "MrRk...", "5Hzjq…", "zKZeCfrOtFu…",
		"2v_hf53bV1wMVF6kTkxBM0i1We8LIXhHolb0T…", "hWYW0-N…",
		"h5kPnRZQNxqZfMfi0OEtXN8y3nCfoKl9y8b0D0…",
		"BIy6H-jndn24Ukyw83CL8WLBJ1Hf",
		"fgfdgdfgdfg5etyrtyujyhjtyjyyt", // nodes-only placeholder key
		"XYZ9876543210fedcba9876543210fed",
		"GHI1234567890abcdef1234567890abcdef",
		"ABC1234567890abcdef1234567890abcdef",
		"VWX1234567890abcdef1234567890abcdef",
		"JKL9876543210fedcba9876543210fed",
		"DEF9876543210fedcba9876543210fed",
		// Padding, standard alphabet, wrong lengths, invalid characters.
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0=",
		"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0A",
		"+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s",
		"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw",
		"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwAA",
		"zz",
	}
	for _, pbk := range refused {
		t.Run("refused/"+pbk, func(t *testing.T) {
			_, _, err := render.BuildOutbound(realityNode(pbk, "0123abcd"), "probe-out-0", transportKnobs())
			require.Error(t, err, "the core refuses %q — it must never reach a batch", pbk)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, render.RefusalRealityPublicKey, ref.Class)
			assert.Contains(t, err.Error(), `invalid "password"`, "grep-stable: the core's own phrase")
			require.Error(t, render.ValidateOutbound(realityNode(pbk, "0123abcd"), transportKnobs()),
				"validation mode refuses exactly what the builder refuses")
		})
	}
}

// TestRealityShortIDMatchesTheCore pins the shortId rule: empty or at most 16
// hex characters (8 bytes), uppercase included. Longer values answer
// `too long "shortId"`, an odd length or a non-hex character
// `invalid "shortId"`. Accepted values must pass through byte-identically.
func TestRealityShortIDMatchesTheCore(t *testing.T) {
	const pbk = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"

	accepted := []string{
		"", // the core omits an empty shortId
		"b1",
		"0123abcd",
		"0123456789abcdef",
		"0123456789ABCDEF", // hex.DecodeString accepts uppercase
	}
	for _, sid := range accepted {
		t.Run("accepted/"+sid, func(t *testing.T) {
			out, _, err := render.BuildOutbound(realityNode(pbk, sid), "probe-out-0", transportKnobs())
			require.NoError(t, err, "the core boots %q — the guard must not drop it", sid)
			if sid != "" {
				assert.Equal(t, sid, emittedReality(t, out, "shortId"), "the shortId passes through 1:1")
			}
			assert.NoError(t, render.ValidateOutbound(realityNode(pbk, sid), transportKnobs()))
		})
	}

	refused := []string{
		// Real corpus values (12 nodes): the remark was pasted into shortId.
		"aa9884f2982b7d3c@freenettir", "3536455aa22609b7@freenettir 🚇",
		"8051d89749e0d400@meliproxyy", "88f48f30271d@freenettir",
		"8bc68c5e04d795ec ", "a20d3ed244c76426 ", "4daa022e84f8edf2 ",
		"01 ", "8c01e365 ",
		"8f3c6e2a1b5d…", "8c994df3c4…", "9875366…",
		// 9, 16 and 17 bytes; odd lengths; non-hex and prefixed values.
		"0123456789abcdef01",
		"0123456789abcdef0123456789abcdef",
		"0123456789abcdef0123456789abcdef01",
		"0123456789abcde",
		"0123456789abcdef0",
		"zz",
		"0x1234",
	}
	for _, sid := range refused {
		t.Run("refused/"+sid, func(t *testing.T) {
			_, _, err := render.BuildOutbound(realityNode(pbk, sid), "probe-out-0", transportKnobs())
			require.Error(t, err, "the core refuses %q — it must never reach a batch", sid)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, render.RefusalRealityShortID, ref.Class)
			assert.Contains(t, err.Error(), `"shortId"`, "grep-stable: the core's own phrase")
			require.Error(t, render.ValidateOutbound(realityNode(pbk, sid), transportKnobs()),
				"validation mode refuses exactly what the builder refuses")
		})
	}
}

// TestRealityRefusalPrecedencePinsGuardOrder pins the order the reality
// guards run in: network first, then the public key (missing, then
// undecodable), then the shortId, then spiderX. A link that violates several
// rules reports the first one, so new guard classes take precedence over
// reality-spiderx; no corpus link hits that overlap, which is why the
// existing corpus classes are unchanged.
func TestRealityRefusalPrecedencePinsGuardOrder(t *testing.T) {
	const goodPBK = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
	node := func(params map[string]string) *model.Node {
		return model.NewNode("fix", "vless", "b831381d-6324-4d53-ad4f-8cda48b30811", "n.example.com", 443, params)
	}
	cases := []struct {
		name   string
		params map[string]string
		class  render.RefusalClass
	}{
		{
			"reality-network beats bad credentials and spiderX",
			map[string]string{
				"type": "ws", "security": "reality", "sni": "donor.example",
				"pbk": "PBK1", "sid": "zz", "spx": "/%",
			},
			render.RefusalRealityNetwork,
		},
		{
			"no-pbk beats bad shortId and spiderX",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example",
				"sid": "zz", "spx": "/%",
			},
			render.RefusalRealityKey,
		},
		{
			"bad pbk beats bad shortId and spiderX",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example",
				"pbk": "PBK1", "sid": "zz", "spx": "/%",
			},
			render.RefusalRealityPublicKey,
		},
		{
			"bad shortId beats bad spiderX",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example",
				"pbk": goodPBK, "sid": "zz", "spx": "/%",
			},
			render.RefusalRealityShortID,
		},
		{
			"bad spiderX is reported once credentials are good",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example",
				"pbk": goodPBK, "sid": "0123abcd", "spx": "/%",
			},
			render.RefusalSpiderX,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := render.BuildOutbound(node(tc.params), "probe-out-0", transportKnobs())
			require.Error(t, err)
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref)
			assert.Equal(t, tc.class, ref.Class)

			verdict := render.ValidateOutbound(node(tc.params), transportKnobs())
			var vref *render.RefusalError
			require.ErrorAs(t, verdict, &vref)
			assert.Equal(t, tc.class, vref.Class, "validation mode reports the same first refusal")
		})
	}
}

// e2eGoodRealityPBK is a real 32-byte base64url REALITY key: the fixture keys
// used elsewhere in this suite are not length-valid, and the core refuses those
// before it ever looks at spiderX.
const e2eGoodRealityPBK = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"

// xrayBinaries finds every real core binary on this machine: ASSAY_XRAY_BIN,
// the system path the boot smoke uses, and the managed core the daemon boots.
// The parity tables run against every one of them so both shipped binaries are
// proven to agree; a host with no core binary yields nil, and the renderer-only
// assertions still run.
func xrayBinaries(t *testing.T) []string {
	t.Helper()
	candidates := []string{os.Getenv("ASSAY_XRAY_BIN"), "/usr/bin/xray"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".local", "share", "assay", "bin", "xray"))
	}
	var found []string
	seen := make(map[string]bool, len(candidates))
	for _, path := range candidates {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			found = append(found, path)
		}
	}
	return found
}

// xrayBinary finds one real core for the single-binary tests.
func xrayBinary(t *testing.T) string {
	t.Helper()
	bins := xrayBinaries(t)
	if len(bins) == 0 {
		t.Skip("no xray binary: set ASSAY_XRAY_BIN, install /usr/bin/xray, or run `assay install`")
	}
	return bins[0]
}

// runXrayTestConfig boots the core in config-only mode on one batch config and
// returns its exit code and combined output.
func runXrayTestConfig(t *testing.T, bin string, outbounds []any) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  []any{map[string]any{"port": 1080, "protocol": "socks"}},
		"outbounds": outbounds,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, body, 0o600))

	code := 0
	cmd := exec.CommandContext(t.Context(), bin, "run", "-test", "-c", path)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		var exitErr *exec.ExitError
		require.ErrorAs(t, runErr, &exitErr, "the core must exit, not fail to start: %s", out)
		code = exitErr.ExitCode()
	}
	return code, string(out)
}

// TestBatchSurvivesThePoisonedNode is the end-to-end proof at the level that
// actually exercises the core: a temporary probe instance whose config carries
// several outbounds. With a poisoned node in it the instance dies (that is the
// production defect); with the guard the filter stage drops exactly that node
// and the same batch boots.
func TestBatchSurvivesThePoisonedNode(t *testing.T) {
	bin := xrayBinary(t)

	goodSS := anyMethodNode("aes-128-gcm")
	goodReality := model.NewNode("fix", "vless", "b831381d-6324-4d53-ad4f-8cda48b30811", "n.example.com", 443,
		map[string]string{
			"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": e2eGoodRealityPBK,
			"sid": "0123abcd", "spx": "/",
		})
	ssOut, _, err := render.BuildOutbound(goodSS, "good-ss", transportKnobs())
	require.NoError(t, err)
	realityOut, _, err := render.BuildOutbound(goodReality, "good-reality", transportKnobs())
	require.NoError(t, err)

	rc, out := runXrayTestConfig(t, bin, []any{ssOut, realityOut})
	require.Zero(t, rc, "baseline: the clean batch boots\n%s", out)

	// poison rebuilds a good outbound and overwrites one field with the value
	// the OLD renderer copied verbatim — this is exactly what the batch used to
	// receive.
	poison := func(base map[string]any, mutate func(map[string]any)) map[string]any {
		body, merr := json.Marshal(base)
		require.NoError(t, merr)
		var clone map[string]any
		require.NoError(t, json.Unmarshal(body, &clone))
		mutate(clone)
		return clone
	}
	ssServers := func(out map[string]any) map[string]any {
		return out["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	}

	t.Run("shadowsocks cipher", func(t *testing.T) {
		poisoned := poison(ssOut, func(out map[string]any) {
			// Real corpus value: 39 nodes carry this method.
			ssServers(out)["method"] = "\ufffd\ufffdt\ufffd\ufffd"
		})
		rc, out := runXrayTestConfig(t, bin, []any{poisoned, realityOut})
		assert.NotZero(t, rc, "the defect: one poisoned outbound kills the whole batch")
		assert.Contains(t, out, "unknown cipher method", "the core's own refusal text")

		poisonedNode := anyMethodNode("\ufffd\ufffdt\ufffd\ufffd")
		err := render.ValidateOutbound(poisonedNode, transportKnobs())
		require.Error(t, err, "the guard refuses the node the core cannot boot")
		rc, out = runXrayTestConfig(t, bin, []any{realityOut})
		assert.Zero(t, rc, "the batch without it boots: %s", out)
	})

	t.Run("shadowsocks 2022 key", func(t *testing.T) {
		// Constructed value: the production corpus carries no 2022-blake3
		// links; a 16-byte key is wrong for aes-256-gcm (32 bytes needed).
		poisoned := poison(ssOut, func(out map[string]any) {
			ssServers(out)["method"] = "2022-blake3-aes-256-gcm"
			ssServers(out)["password"] = ssKey16
		})
		rc, out := runXrayTestConfig(t, bin, []any{poisoned, realityOut})
		assert.NotZero(t, rc, "the defect: one malformed 2022 key kills the whole batch")
		assert.Contains(t, out, "invalid key", "the core's own refusal text")

		keyNode := ss2022Node("2022-blake3-aes-256-gcm", ssKey16)
		err := render.ValidateOutbound(keyNode, transportKnobs())
		require.Error(t, err, "the guard refuses the node the core cannot boot")
		var ref *render.RefusalError
		require.ErrorAs(t, err, &ref)
		assert.Equal(t, render.RefusalSS2022Key, ref.Class)
		valid2022, _, err := render.BuildOutbound(anyMethodNode("2022-blake3-aes-256-gcm"), "good-ss2022", transportKnobs())
		require.NoError(t, err, "a valid 2022 key renders")
		rc, out = runXrayTestConfig(t, bin, []any{valid2022, ssOut, realityOut})
		assert.Zero(t, rc, "the batch with the valid 2022 node and without the poisoned one boots: %s", out)
	})

	t.Run("reality spiderX", func(t *testing.T) {
		poisoned := poison(realityOut, func(out map[string]any) {
			out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["spiderX"] = "/%"
		})
		rc, out := runXrayTestConfig(t, bin, []any{poisoned, ssOut})
		assert.NotZero(t, rc, "an invalid %% escape does not even fail cleanly — it kills the instance")
		assert.Contains(t, out, "nil pointer dereference", "the core PANICS on the nil URL")

		spxNode := model.NewNode("fix", "vless", "b831381d-6324-4d53-ad4f-8cda48b30811", "n.example.com", 443,
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": e2eGoodRealityPBK,
				"sid": "0123abcd", "spx": "/%",
			})
		require.Error(t, render.ValidateOutbound(spxNode, transportKnobs()), "the guard refuses it")
		rc, out = runXrayTestConfig(t, bin, []any{ssOut})
		assert.Zero(t, rc, "the batch without it boots: %s", out)
	})

	t.Run("reality public key", func(t *testing.T) {
		// Real corpus value: a truncated placeholder pasted as the key.
		poisoned := poison(realityOut, func(out map[string]any) {
			out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["publicKey"] = "MrRk..."
		})
		rc, out := runXrayTestConfig(t, bin, []any{poisoned, ssOut})
		assert.NotZero(t, rc, "the defect: one malformed key kills the whole batch")
		assert.Contains(t, out, `invalid "password"`, "the core's own refusal text")

		require.Error(t, render.ValidateOutbound(realityNode("MrRk...", "0123abcd"), transportKnobs()),
			"the guard refuses the node the core cannot boot")
		rc, out = runXrayTestConfig(t, bin, []any{ssOut})
		assert.Zero(t, rc, "the batch without it boots: %s", out)
	})

	t.Run("reality shortId", func(t *testing.T) {
		// Real corpus value: the remark was pasted into shortId.
		poisoned := poison(realityOut, func(out map[string]any) {
			out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["shortId"] = "aa9884f2982b7d3c@freenettir"
		})
		rc, out := runXrayTestConfig(t, bin, []any{poisoned, ssOut})
		assert.NotZero(t, rc, "the defect: one malformed shortId kills the whole batch")
		assert.Contains(t, out, `"shortId"`, "the core's own refusal text")

		require.Error(t, render.ValidateOutbound(realityNode(e2eGoodRealityPBK, "aa9884f2982b7d3c@freenettir"), transportKnobs()),
			"the guard refuses the node the core cannot boot")
		rc, out = runXrayTestConfig(t, bin, []any{ssOut})
		assert.Zero(t, rc, "the batch without it boots: %s", out)
	})
}
