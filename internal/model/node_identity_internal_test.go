package model

// P2-2 equivalence pin: identityKey now hashes the fields incrementally
// instead of concatenating them into one string first. The key must stay
// byte-identical to the legacy computation for every input, so the legacy
// implementation lives here verbatim and is compared against the production
// function on a representative sample.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func legacyIdentityKey(scheme, host string, port int, cred string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("\x00")
	b.WriteString(host)
	b.WriteString("\x00")
	b.WriteString(strconv.Itoa(port))
	b.WriteString("\x00")
	b.WriteString(cred)
	for _, k := range keys {
		b.WriteString("\x00")
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(params[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:16]
}

func TestIdentityKeyMatchesLegacyComputation(t *testing.T) {
	tests := []struct {
		name   string
		scheme string
		host   string
		port   int
		cred   string
		params map[string]string
	}{
		{
			name: "nil params",
		},
		{
			name:   "empty params map",
			scheme: "vless", host: "h.example.com", port: 443, cred: "uuid-1",
			params: map[string]string{},
		},
		{
			name:   "vless reality",
			scheme: "vless", host: "h.example.com", port: 443, cred: "uuid-2",
			params: map[string]string{"security": "reality", "type": "tcp", "sni": "a.example.com", "pbk": "QUFB", "sid": "0011"},
		},
		{
			name:   "trojan ws",
			scheme: "trojan", host: "t.example.com", port: 8443, cred: "password",
			params: map[string]string{"type": "ws", "path": "/ws", "host": "cdn.example.com"},
		},
		{
			name:   "ss empty map",
			scheme: "ss", host: "s.example.com", port: 1080, cred: "method:pass",
			params: map[string]string{},
		},
		{
			name:   "port zero and empty strings",
			scheme: "", host: "", port: 0, cred: "",
			params: map[string]string{"": ""},
		},
		{
			name:   "value carries separators",
			scheme: "vless", host: "sep.example.com", port: 443, cred: "u\x00v",
			params: map[string]string{"path": "/a=b\x00c", "=": "\x00="},
		},
		{
			name:   "unicode fields",
			scheme: "vless", host: "кириллица.example.com", port: 2053, cred: "ключ-🔑",
			params: map[string]string{"sni": "пример.example.com", "fp": "chrome"},
		},
		{
			name:   "long credential and value",
			scheme: "vmess", host: "long.example.com", port: 65535, cred: strings.Repeat("uuid", 128),
			params: map[string]string{"path": "/" + strings.Repeat("segment/", 64)},
		},
		{
			name:   "many params",
			scheme: "vless", host: "many.example.com", port: 2087, cred: "uuid-many",
			params: map[string]string{
				"a": "1", "b": "2", "c": "3", "d": "4", "e": "5",
				"f": "6", "g": "7", "h": "8", "i": "9", "j": "10",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := identityKey(tt.scheme, tt.host, tt.port, tt.cred, tt.params)
			want := legacyIdentityKey(tt.scheme, tt.host, tt.port, tt.cred, tt.params)
			require.Equal(t, want, got, "identityKey must be byte-identical to the legacy concatenation hash")
			assert.Len(t, got, 16)
		})
	}
}

// TestIdentityKeyLegacyEquivalenceSweep broadens the pin over a deterministic
// grid so map-ordering and separator boundaries are exercised beyond the
// hand-picked table above.
func TestIdentityKeyLegacyEquivalenceSweep(t *testing.T) {
	schemes := []string{"vless", "vmess", "trojan", "ss", ""}
	ports := []int{0, 1, 443, 8443, 65535}
	for si, scheme := range schemes {
		for pi, port := range ports {
			params := map[string]string{"type": "tcp", "security": "tls"}
			if pi%2 == 0 {
				params["sni"] = fmt.Sprintf("sni-%d.example.com", si)
			}
			if si%2 == 0 {
				params["path"] = fmt.Sprintf("/p=%d", pi)
			}
			host := fmt.Sprintf("h%d-%d.example.com", si, pi)
			cred := fmt.Sprintf("cred-%d-%d", si, pi)
			got := identityKey(scheme, host, port, cred, params)
			want := legacyIdentityKey(scheme, host, port, cred, params)
			require.Equal(t, want, got, "scheme=%q port=%d", scheme, port)
		}
	}
}

// TestNewNodeKeyMatchesLegacy pins the wiring: the node key produced by
// NewNode is the legacy hash of the normalized fields, not just an
// equal-shaped 16-hex string.
func TestNewNodeKeyMatchesLegacy(t *testing.T) {
	params := map[string]string{"security": "reality", "type": "tcp", "sni": "a.example.com", "pbk": "QUFB"}
	n := NewNode("src", "VLESS", "uuid-wire", "H.Example.COM", 443, params)
	want := legacyIdentityKey("vless", "h.example.com", 443, "uuid-wire", params)
	require.Equal(t, want, n.Key)
}

// TestIdentityKeyLegacyEquivalenceRandomized sweeps deterministic generated
// inputs, including embedded separators, NULs, unicode and empty fields, so
// the equivalence pin does not depend on hand-picked values alone.
func TestIdentityKeyLegacyEquivalenceRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(20261209))
	pieces := []string{"", "a", "Z", "0", "\x00", "=", " ", "\t", "\n", "ё", "é", "🙂", "k=v", "\u00a0"}
	randString := func(maxPieces int) string {
		var b strings.Builder
		for range rng.Intn(maxPieces + 1) {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		return b.String()
	}
	for i := range 1000 {
		params := make(map[string]string, 6)
		for j := range rng.Intn(7) {
			params[randString(4)+strconv.Itoa(j)] = randString(6)
		}
		scheme, host, cred := randString(4), randString(6), randString(4)
		port := rng.Intn(65536)
		got := identityKey(scheme, host, port, cred, params)
		want := legacyIdentityKey(scheme, host, port, cred, params)
		if got != want {
			t.Fatalf("generated case %d: identityKey = %q, legacy = %q (scheme=%q host=%q port=%d cred=%q params=%v)",
				i, got, want, scheme, host, port, cred, params)
		}
	}
}
