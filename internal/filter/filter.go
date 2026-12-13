// Package filter applies the ingest security filter (DESIGN.md §4 step 3):
// keep security=reality|tls only, drop allowInsecure/insecure variants, drop
// private/loopback hosts, refuse public plaintext VLESS/Trojan outright
// (Xray-core v26.7.11+ ingest parity — see plaintext.go), dedupe by identity
// key, and cap per-source output.
package filter

import (
	"errors"
	"fmt"
	"strings"

	"assay/internal/model"
	"assay/internal/parse"
)

// Drop classes for drops that are not a filter policy rule. A policy rule
// carries no class: the pipeline classifies its Reason text, as it always
// did.
const (
	// ClassUnrenderable: the production outbound renderer refuses the link,
	// so it could never become a probe batch (owner ruling 2026-11-30,
	// item 2 — the unrenderable pre-drop).
	ClassUnrenderable = "unrenderable"
)

// Dropped records why a node was excluded, so the pipeline report can count
// rejection classes.
type Dropped struct {
	Key    string
	Host   string
	Reason string
	// Class is the machine-readable drop class ("" = a policy rule without
	// one). Today: ClassUnrenderable and ClassPublicPlaintext.
	Class string
	// Detail is the check's own reason class: for ClassUnrenderable, the
	// renderer's refusal class (the per-reason breakdown).
	Detail string
}

// refuser is the consumer-defined seam through which a check's typed error
// hands over its reason class (interfaces defined at the consumer: this
// package never imports the renderer).
type refuser interface {
	RefusalClass() string
}

// refusalDetail reads the reason class off a typed error; a plain error is
// reported as "unclassified" so a missing class is visible, never silent.
func refusalDetail(err error) string {
	var r refuser
	if errors.As(err, &r) {
		return r.RefusalClass()
	}
	return "unclassified"
}

// Options configures Run.
type Options struct {
	// SourceCap limits how many nodes a single source may contribute
	// (DESIGN.md §4 step 3 "per-source caps"). 0 = unlimited.
	SourceCap int
	// AllowedProtocols is the scheme acceptance allowlist (the [filter]
	// .protocols policy). A scheme outside it is dropped. nil/empty = built-in
	// default vless,vmess,trojan.
	AllowedProtocols map[string]bool
	// AllowInsecure admits links carrying allowInsecure/insecure=1|true
	// (the [filter].allow_insecure policy). Default false: denial in filter.
	AllowInsecure bool
	// RenderCheck, when set, is asked about every node the filter would
	// otherwise KEEP (after the policy rules, the dedup and the source cap,
	// so only survivors pay for it). A nil error means the production
	// outbound renderer accepts the link; a non-nil error drops it with
	// Class ClassUnrenderable and the error's reason class as Detail, so it
	// never reaches a probe batch. Consumer-defined on purpose: this
	// package does not import the renderer.
	RenderCheck func(*model.Node) error
}

// Option mutates Options.
type Option func(*Options)

// WithSourceCap sets the per-source cap.
func WithSourceCap(n int) Option {
	return func(o *Options) { o.SourceCap = n }
}

// WithProtocols sets the scheme allowlist (nil = default vless,vmess,trojan).
func WithProtocols(schemes []string) Option {
	return func(o *Options) {
		if len(schemes) == 0 {
			o.AllowedProtocols = nil
			return
		}
		o.AllowedProtocols = make(map[string]bool, len(schemes))
		for _, s := range schemes {
			o.AllowedProtocols[s] = true
		}
	}
}

// WithAllowInsecure admits allowInsecure links (default: dropped).
func WithAllowInsecure(v bool) Option {
	return func(o *Options) { o.AllowInsecure = v }
}

// WithRenderCheck installs the pre-batch render validation: every node the
// filter would otherwise keep is handed to check; a non-nil error drops it
// as unrenderable.
func WithRenderCheck(check func(*model.Node) error) Option {
	return func(o *Options) { o.RenderCheck = check }
}

// defaultProtocols mirrors [filter].protocols' documented default.
var defaultProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true}

// Run filters nodes in input order and returns (kept, dropped). The function
// is deterministic: identical input yields identical output order.
func Run(nodes []*model.Node, opts ...Option) ([]*model.Node, []Dropped) {
	var o Options
	for _, opt := range opts {
		opt(&o)
	}
	var kept []*model.Node
	var dropped []Dropped
	seen := make(map[string]bool, len(nodes))
	perSource := make(map[string]int)
	for _, n := range nodes {
		if reason, class := reject(n, o); reason != "" {
			dropped = append(dropped, Dropped{Key: n.Key, Host: n.Host, Reason: reason, Class: class})
			continue
		}
		if seen[n.Key] {
			dropped = append(dropped, Dropped{
				Key: n.Key, Host: n.Host,
				Reason: "duplicate of an earlier node (same host/port/credential/params)",
			})
			continue
		}
		if o.SourceCap > 0 && perSource[n.Source] >= o.SourceCap {
			dropped = append(dropped, Dropped{
				Key: n.Key, Host: n.Host,
				Reason: fmt.Sprintf("source %q cap %d reached", n.Source, o.SourceCap),
			})
			continue
		}
		// The identity is admitted to evaluation from here: a later copy of
		// it is a duplicate whatever this copy's render verdict says, so the
		// dedup accounting does not shift when an unrenderable link repeats.
		seen[n.Key] = true
		if o.RenderCheck != nil {
			// The last gate before a node is kept: a link the outbound
			// renderer refuses can never become a working batch. A refused
			// node does not consume its source's cap.
			if err := o.RenderCheck(n); err != nil {
				dropped = append(dropped, Dropped{
					Key: n.Key, Host: n.Host, Reason: err.Error(),
					Class: ClassUnrenderable, Detail: refusalDetail(err),
				})
				continue
			}
		}
		perSource[n.Source]++
		kept = append(kept, n)
	}
	return kept, dropped
}

func reject(n *model.Node, o Options) (string, string) {
	allowed := o.AllowedProtocols
	if allowed == nil {
		allowed = defaultProtocols
	}
	if !allowed[n.Scheme] {
		return fmt.Sprintf("scheme %q not in the [filter].protocols allowlist", n.Scheme), ""
	}
	if n.Host == "" {
		return "empty host", ""
	}
	if n.Port <= 0 || n.Port > 65535 {
		return fmt.Sprintf("invalid port %d", n.Port), ""
	}
	switch n.Security {
	case "reality", "tls":
	default:
		if reason := publicPlaintextRefusal(n); reason != "" {
			return reason, ClassPublicPlaintext
		}
		return fmt.Sprintf("no reality/tls security (security=%q)", n.Security), ""
	}
	if !o.AllowInsecure && insecure(n.Params) {
		return "insecure TLS allowed (allowInsecure/insecure=1|true) — " +
			"rejected by ingest hygiene ([filter].allow_insecure=false)", ""
	}
	if parse.IsPrivateHost(n.Host) {
		return fmt.Sprintf("private/loopback host %q", n.Host), ""
	}
	return "", ""
}

func insecure(params map[string]string) bool {
	for _, k := range []string{"allowinsecure", "insecure"} {
		switch strings.ToLower(params[k]) {
		case "1", "true":
			return true
		}
	}
	return false
}
