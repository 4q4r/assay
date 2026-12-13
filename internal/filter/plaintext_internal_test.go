package filter

import (
	"testing"

	"assay/internal/model"
	"assay/internal/parse"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ruleNode(t *testing.T, link string) *model.Node {
	t.Helper()
	n, err := parse.Link("s", link)
	require.NoError(t, err)
	return n
}

// TestPublicPlaintextRefusal pins the Xray-core ingest guard (v26.7.11+,
// PR #6303) as this package mirrors it: a VLESS/Trojan node that declares no
// transport security is refused only when its dial address is public.
func TestPublicPlaintextRefusal(t *testing.T) {
	tests := []struct {
		name string
		link string
		want bool
	}{
		{
			name: "public IP VLESS without transport security",
			link: "vless://u@45.82.251.80:443?type=tcp#p",
			want: true,
		},
		{
			name: "public domain VLESS without transport security",
			link: "vless://u@vpn.example.org:443?type=tcp#p",
			want: true,
		},
		{
			name: "public IP Trojan declaring security=none",
			link: "trojan://p@45.82.251.80:443?security=none&type=tcp#p",
			want: true,
		},
		{
			name: "public IP VLESS with encryption=none",
			link: "vless://u@45.82.251.80:443?encryption=none&type=tcp#p",
			want: true,
		},
		{
			name: "public IP VLESS with real encryption is exempt",
			link: "vless://u@45.82.251.80:443?encryption=aes-128-gcm&type=tcp#p",
			want: false,
		},
		{
			name: "public IP VLESS with TLS",
			link: "vless://u@45.82.251.80:443?security=tls&type=tcp#p",
			want: false,
		},
		{
			name: "public IP VLESS with REALITY",
			link: "vless://u@45.82.251.80:443?security=reality&pbk=PK&type=tcp#p",
			want: false,
		},
		{
			name: "RFC1918 address is exempt",
			link: "vless://u@192.168.1.10:443?type=tcp#p",
			want: false,
		},
		{
			name: "RFC1918 address is exempt for Trojan too",
			link: "trojan://p@10.0.0.1:443?security=none&type=tcp#p",
			want: false,
		},
		{
			name: "loopback address is exempt",
			link: "vless://u@127.0.0.1:443?type=tcp#p",
			want: false,
		},
		{
			name: "IPv6 loopback address is exempt",
			link: "vless://u@[::1]:443?type=tcp#p",
			want: false,
		},
		{
			name: "link-local address is exempt",
			link: "vless://u@169.254.10.20:443?type=tcp#p",
			want: false,
		},
		{
			name: "CGNAT is public for the Xray predicate (stdlib IsPrivate)",
			link: "vless://u@100.64.0.1:443?type=tcp#p",
			want: true,
		},
		{
			name: "private domain lan is exempt",
			link: "vless://u@router.lan:443?type=tcp#p",
			want: false,
		},
		{
			name: "private domain internal is exempt",
			link: "vless://u@vault.internal:443?type=tcp#p",
			want: false,
		},
		{
			name: "private domain home.arpa is exempt",
			link: "vless://u@nas.home.arpa:443?type=tcp#p",
			want: false,
		},
		{
			name: "dotless domain is exempt",
			link: "vless://u@myserver:443?type=tcp#p",
			want: false,
		},
		{
			name: "domain with a private suffix but no label boundary (notexample.com)",
			link: "vless://u@notexample.com:443?type=tcp#p",
			want: true,
		},
		{
			name: "domain carrying a private suffix in a longer label (foo.localdomainx)",
			link: "vless://u@foo.localdomainx:443?type=tcp#p",
			want: true,
		},
		{
			name: "domain ending with a private suffix as a bare string (foo.plan)",
			link: "vless://u@foo.plan:443?type=tcp#p",
			want: true,
		},
		{
			name: "public provider domain is not exempt",
			link: "vless://u@api.vpnprovider.net:443?type=tcp#p",
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := publicPlaintextRefusal(ruleNode(t, tt.link))
			if tt.want {
				assert.Contains(t, got, "xray v26.7.11+",
					"the refusal must name the core rule that rejects the batch")
			} else {
				assert.Empty(t, got)
			}
		})
	}

	// Xray refuses a nil dial address outright; schemes outside the VLESS and
	// Trojan outbound configs are not governed by this rule.
	assert.NotEmpty(t, publicPlaintextRefusal(&model.Node{Scheme: "vless", Port: 443}))
	assert.Empty(t, publicPlaintextRefusal(&model.Node{Scheme: "vmess", Host: "45.82.251.80", Port: 443}))
}

// TestRunAttributesPublicPlaintext pins the composition: the public case is
// dropped with its own class (loud in the filter report), the private case
// still falls to the existing no-reality/tls rule, and a TLS node survives.
func TestRunAttributesPublicPlaintext(t *testing.T) {
	publicVLESS := ruleNode(t, "vless://u@45.82.251.80:443?security=none&type=tcp#pub")
	privateVLESS := ruleNode(t, "vless://u@192.168.1.10:443?type=tcp#priv")
	publicTrojan := ruleNode(t, "trojan://p@45.82.251.80:443?security=none&type=tcp#pubtj")
	publicTLS := ruleNode(t, "vless://u@45.82.251.80:443?security=tls&type=tcp#tls")

	kept, dropped := Run([]*model.Node{publicVLESS, privateVLESS, publicTrojan, publicTLS})
	require.Len(t, kept, 1)
	assert.Equal(t, publicTLS.Key, kept[0].Key)
	require.Len(t, dropped, 3)

	byKey := make(map[string]Dropped, len(dropped))
	for _, d := range dropped {
		byKey[d.Key] = d
	}

	for _, n := range []*model.Node{publicVLESS, publicTrojan} {
		d, ok := byKey[n.Key]
		require.True(t, ok, "node %q must be dropped", n.Host)
		assert.Equal(t, ClassPublicPlaintext, d.Class,
			"the public-plaintext refusal must be attributable in the filter report")
		assert.Contains(t, d.Reason, "xray v26.7.11+")
	}

	priv, ok := byKey[privateVLESS.Key]
	require.True(t, ok)
	assert.Empty(t, priv.Class, "the private address is dropped by the pre-existing rule")
	assert.Contains(t, priv.Reason, "no reality/tls security")
}
