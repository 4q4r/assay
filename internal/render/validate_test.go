package render_test

// Pre-batch validation (owner ruling 2026-11-30, item 2): a link the
// production outbound renderer refuses must be dropped BEFORE batching, at
// the filter stage, counted with a per-reason breakdown, and never reach a
// batch. The renderer therefore names its link-content refusals with a
// typed class (render.RefusalError), and ValidateOutbound is the validation-mode
// entry point into the SAME builder — a second implementation would drift.

import (
	"testing"

	"assay/internal/model"
	"assay/internal/render"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validatePBK = "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M"

// refusalFixture is one link the production renderer refuses.
type refusalFixture struct {
	name   string
	scheme string
	host   string
	params map[string]string
	class  render.RefusalClass
}

func refusalFixtures() []refusalFixture {
	return []refusalFixture{
		{
			"reality on ws", "vless", "n.example.com",
			map[string]string{"type": "ws", "security": "reality", "sni": "donor.example", "pbk": validatePBK, "sid": "b1"},
			render.RefusalRealityNetwork,
		},
		{
			"reality on httpupgrade", "vless", "n.example.com",
			map[string]string{"type": "httpupgrade", "security": "reality", "sni": "donor.example", "pbk": validatePBK, "sid": "b1"},
			render.RefusalRealityNetwork,
		},
		{
			"reality without pbk", "vless", "n.example.com",
			map[string]string{"type": "tcp", "security": "reality", "sni": "donor.example", "sid": "b1"},
			render.RefusalRealityKey,
		},
		{
			// Real corpus value: a truncated placeholder pasted as the key.
			"reality public key the core cannot decode", "vless", "n.example.com",
			map[string]string{"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": "MrRk...", "sid": "b1"},
			render.RefusalRealityPublicKey,
		},
		{
			// Real corpus value: the remark was pasted into shortId.
			"reality shortId the core refuses", "vless", "n.example.com",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": validatePBK,
				"sid": "aa9884f2982b7d3c@freenettir",
			},
			render.RefusalRealityShortID,
		},
		{
			"removed transport type=http", "vless", "n.example.com",
			map[string]string{"type": "http", "path": "/p", "security": "tls"},
			render.RefusalTransportType,
		},
		{
			"unsupported transport type=quic", "vless", "n.example.com",
			map[string]string{"type": "quic", "security": "tls"},
			render.RefusalTransportType,
		},
		{
			"mKCP seed (removed feature)", "vless", "n.example.com",
			map[string]string{"type": "kcp", "security": "none", "seed": "s3cret"},
			render.RefusalMKCP,
		},
		{
			"mKCP headerType (removed feature)", "vless", "n.example.com",
			map[string]string{"type": "kcp", "security": "none", "headerType": "srtp"},
			render.RefusalMKCP,
		},
		{
			"material param: hysteria2 obfs", "hysteria2", "n.example.com",
			map[string]string{"sni": "hy.example", "obfs": "salamander"},
			render.RefusalMaterialParam,
		},
		{
			"material param: xhttp extra is not an object", "vless", "n.example.com",
			map[string]string{"type": "xhttp", "mode": "auto", "extra": "not-json", "security": "tls"},
			render.RefusalMaterialParam,
		},
		{
			"material param: ed on a tcp transport", "vless", "n.example.com",
			map[string]string{"type": "tcp", "security": "tls", "ed": "2048"},
			render.RefusalMaterialParam,
		},
		{
			"transport option: tcp headerType", "vless", "n.example.com",
			map[string]string{"type": "tcp", "security": "tls", "headerType": "stupid"},
			render.RefusalTransportOption,
		},
		{
			"transport option: ws earlyDataHeaderName", "trojan", "n.example.com",
			map[string]string{"type": "ws", "path": "/tj", "ehs": "X-Custom-Ed", "security": "tls"},
			render.RefusalTransportOption,
		},
		{
			"transport option: grpc mode", "vless", "n.example.com",
			map[string]string{"type": "grpc", "serviceName": "svc", "mode": "raw", "security": "tls"},
			render.RefusalTransportOption,
		},
		{
			"transport option: httpupgrade earlyDataHeaderName", "vless", "n.example.com",
			map[string]string{"type": "httpupgrade", "path": "/up", "ehs": "X-Custom", "security": "tls"},
			render.RefusalTransportOption,
		},
		{
			"auth material: shadowsocks method missing", "ss", "n.example.com",
			map[string]string{"type": "tcp", "password": "pw", "security": "tls"},
			render.RefusalAuthMaterial,
		},
		{
			// Real corpus value (39 nodes): the method is a base64-decoded
			// UUID fragment; the core answers "unknown cipher method".
			"cipher: binary method from a mislabelled link", "ss", "n.example.com",
			map[string]string{"type": "tcp", "method": "\ufffd\ufffdt\ufffd\ufffd", "password": "pw", "security": "tls"},
			render.RefusalCipher,
		},
		{
			// Legacy stream cipher: not in this core's cipherFromString.
			"cipher: removed legacy stream cipher", "ss", "n.example.com",
			map[string]string{"type": "tcp", "method": "aes-128-cfb", "password": "pw", "security": "tls"},
			render.RefusalCipher,
		},
		{
			"cipher: plaintext mode is not a method", "ss", "n.example.com",
			map[string]string{"type": "tcp", "method": "none", "password": "pw", "security": "tls"},
			render.RefusalCipher,
		},
		{
			// Constructed value: the corpus carries no 2022-blake3 links yet;
			// a 16-byte key is wrong for aes-256-gcm (32 bytes needed).
			"ss2022 key: 16-byte key for aes-256-gcm", "ss", "n.example.com",
			map[string]string{
				"type": "tcp", "method": "2022-blake3-aes-256-gcm", "password": ssKey16, "security": "tls",
			},
			render.RefusalSS2022Key,
		},
		{
			"ss2022 key: chacha20-poly1305 refuses a multi-key password", "ss", "n.example.com",
			map[string]string{
				"type": "tcp", "method": "2022-blake3-chacha20-poly1305",
				"password": ssKey32 + ":" + ssKey32, "security": "tls",
			},
			render.RefusalSS2022Key,
		},
		{
			// Real corpus value (91 journal refusals on 2026-12-16): a bare query string.
			"reality spiderX: not a path", "vless", "n.example.com",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": validatePBK, "sid": "b1",
				"spx": "?TELEGRAM--B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub-B2Hub--TELEGRAM",
			},
			render.RefusalSpiderX,
		},
		{
			// The core does not reject this one: url.Parse fails, the error is
			// discarded and the instance PANICS on the nil URL. Refusing it is
			// the only way to keep the batch alive.
			"reality spiderX: invalid percent-escape panics the core", "vless", "n.example.com",
			map[string]string{
				"type": "tcp", "security": "reality", "sni": "donor.example", "pbk": validatePBK, "sid": "b1",
				"spx": "/%",
			},
			render.RefusalSpiderX,
		},
		{
			"transport option: shadowsocks SIP003 plugin", "ss", "n.example.com",
			map[string]string{"type": "tcp", "method": "aes-128-gcm", "password": "pw", "plugin": "obfs-local", "security": "tls"},
			render.RefusalTransportOption,
		},
		{
			"auth material: vmess aid not a number", "vmess", "n.example.com",
			map[string]string{"type": "tcp", "aid": "x", "security": "tls"},
			render.RefusalAuthMaterial,
		},
		{
			"endpoint: hysteria2 empty host", "hysteria2", "",
			map[string]string{"sni": "hy.example"},
			render.RefusalEndpoint,
		},
		{
			"scheme: unsupported", "tuic", "n.example.com",
			map[string]string{"security": "tls"},
			render.RefusalScheme,
		},
	}
}

// TestRefusalIsTypedPerClass: every link-content refusal of the production
// builder is a *render.RefusalError carrying its class; the message is the same
// text the builder always produced (the existing error-text pins).
func TestRefusalIsTypedPerClass(t *testing.T) {
	for _, fx := range refusalFixtures() {
		t.Run(fx.name, func(t *testing.T) {
			n := model.NewNode("s", fx.scheme, "uuid-1", fx.host, 443, fx.params)
			_, _, err := render.BuildOutbound(n, "probe-out-0", transportKnobs())
			require.Error(t, err, "the builder must refuse this link")
			var ref *render.RefusalError
			require.ErrorAs(t, err, &ref, "the refusal is typed, not a bare error")
			assert.Equal(t, fx.class, ref.Class)
			assert.Equal(t, err.Error(), ref.Err.Error(), "Error() is the builder's own message, unchanged")
		})
	}
}

// TestValidateOutboundAgreesWithRenderer: validation mode IS the renderer —
// it refuses exactly what BuildOutbound refuses (same class, same message)
// and accepts everything the builder accepts, including links whose only
// issue is non-material warnings.
func TestValidateOutboundAgreesWithRenderer(t *testing.T) {
	for _, fx := range refusalFixtures() {
		n := model.NewNode("s", fx.scheme, "uuid-1", fx.host, 443, fx.params)
		// Validation renders under its own tag ("link"): the message is the
		// builder's, tag included.
		_, _, buildErr := render.BuildOutbound(n, "link", transportKnobs())
		verdict := render.ValidateOutbound(n, transportKnobs())
		require.Error(t, verdict, "%s: refused", fx.name)
		var ref *render.RefusalError
		require.ErrorAs(t, verdict, &ref)
		assert.Equal(t, fx.class, ref.Class)
		assert.Equal(t, buildErr.Error(), verdict.Error(), "%s: same message as the builder", fx.name)
	}

	// Every supported transport variant renders and validates clean.
	for _, v := range transportVariants() {
		n, _ := mkTransportNode("pool-nl-01", v.scheme, "n1.example.com", 443, v.params)
		_, _, buildErr := render.BuildOutbound(n, "pool-nl-01", transportKnobs())
		require.NoError(t, buildErr, "variant %s renders", v.name)
		assert.NoError(t, render.ValidateOutbound(n, transportKnobs()), "variant %s validates", v.name)
	}

	// Warnings only (non-material params the renderer cannot place) are NOT
	// a refusal: the link passes validation exactly as it passes the build.
	warningOnly := []map[string]string{
		{"type": "tcp", "security": "tls", "allowInsecure": "1"}, // removed capability: drop-report entry
		{"type": "tcp", "security": "none", "fp": "chrome"},      // fingerprint only applies to tls/reality streams
		{"type": "tcp", "security": "tls", "unknownParam": "x"},  // never placed: drop-report entry
	}
	for _, params := range warningOnly {
		n, _ := mkTransportNode("pool-nl-01", "vless", "n1.example.com", 443, params)
		_, dropped, buildErr := render.BuildOutbound(n, "pool-nl-01", transportKnobs())
		require.NoError(t, buildErr)
		require.NotEmpty(t, dropped, "fixture sanity: the link carries a warning")
		assert.NoError(t, render.ValidateOutbound(n, transportKnobs()),
			"a link with only non-material warnings is not dropped: %v", params)
	}
}
