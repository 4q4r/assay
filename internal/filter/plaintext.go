package filter

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"assay/internal/model"
)

// ClassPublicPlaintext is the drop class of the Xray-parity refusal: a
// VLESS/Trojan node that declares no transport security while dialing a
// public address. It carries a class (unlike the older policy reasons) so the
// filter report names the refusal instead of folding it into the generic
// no-tls-security bucket.
const ClassPublicPlaintext = "public-plaintext"

// privateDomains is the Xray privateDomainMatcher list, verbatim
// (common/geodata/consts.go, v26.11.9): a domain matches an entry when it IS
// the entry or ends with ".<entry>" — Xray's domain rules also match
// subdomains.
var privateDomains = []string{
	"lan", "localdomain", "example", "invalid", "localhost", "test", "local",
	"home.arpa", "internal",
}

// dotlessDomain is Xray's dotless-domain rule: a single-label name is a
// private (LAN) name.
var dotlessDomain = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// publicPlaintextRefusal mirrors Xray-core's ingest guard added in v26.7.11+
// (PR #6303) — infra/conf/xray.go requiresTransportSecurity and
// validateOutboundTransportSecurity: a VLESS outbound with no stream
// transport security is refused unless the VLESS config carries real
// encryption, a Trojan one likewise, and both are exempt only when the dial
// address is private/loopback/link-local or a private-domain name. A single
// offender makes the core exit 23 and takes its whole probe batch down. The
// pre-existing security rule already dropped these nodes; this refusal is
// classification-only — it names the core rule and gives the existing drop
// its own class, and it keeps that refusal explicit on any future path that
// feeds nodes straight to filter.Run.
//
// Two deliberate semantics of this port: the rule reads the node's declared
// security (the datum the ingest security rule already keys on) and is
// therefore resolved for the Trojan arm too, even though render.securityOf
// coerces every Trojan outbound to TLS — refusing an explicitly plaintext
// Trojan link is strictly safe and keeps the refusal attributed. And the
// host is classified exactly as Xray classifies it: the stdlib private
// predicates for IPs (so CGNAT 100.64.0.0/10 is PUBLIC here, unlike the
// geodata matcher freedom uses), and the private-domain list for domains.
func publicPlaintextRefusal(n *model.Node) string {
	if n.Scheme != "vless" && n.Scheme != "trojan" {
		return ""
	}
	if n.Security == "tls" || n.Security == "reality" {
		return ""
	}
	if n.Scheme == "vless" {
		// Xray: Encryption != "" && != "none" is real encryption and the
		// outbound is exempt from the transport-security requirement.
		if enc := n.Params["encryption"]; enc != "" && enc != "none" {
			return ""
		}
	}
	if !requiresTransportSecurity(n.Host) {
		return ""
	}
	return fmt.Sprintf("no reality/tls security (security=%q) at public dial address %q — "+
		"xray v26.7.11+ refuses a %s outbound without transport security to a public address",
		n.Security, n.Host, strings.ToUpper(n.Scheme))
}

// requiresTransportSecurity is Xray's predicate verbatim: a nil dial address
// requires security; an IP requires it unless it is private (RFC 1918 or RFC
// 4193), loopback or link-local unicast; a domain requires it unless it is a
// private-domain name.
func requiresTransportSecurity(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return true
	}
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		addr = addr.Unmap()
		return !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
	}
	domain := strings.TrimSuffix(h, ".")
	if dotlessDomain.MatchString(domain) {
		return false
	}
	for _, suffix := range privateDomains {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return false
		}
	}
	return true
}
