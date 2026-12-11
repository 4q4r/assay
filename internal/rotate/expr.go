package rotate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"assay/internal/config"
)

// Facts is the immutable set of observations a trigger expression can read.
// The zero value is valid: a missing fact simply does not satisfy a predicate
// that needs it. Slices point into the caller's buffers and are never copied.
type Facts struct {
	Status       int
	Headers      http.Header
	Cookies      []*http.Cookie
	BodyPrefix   []byte
	TTFB         time.Duration
	Total        time.Duration
	SessionAge   time.Duration
	Requests     int
	TransportErr error
}

// Expression limits of the §8.2 grammar.
const (
	exprMaxNodes       = 64
	exprMaxDepth       = 8
	exprMaxChildren    = 16
	exprMaxRegexBytes  = 1024
	exprMaxBodyLiteral = 4 << 10
	exprStatusMin      = 100
	exprStatusMax      = 599
)

// Expr is one compiled trigger expression. It is immutable after Compile and
// safe for concurrent evaluation.
type Expr struct {
	root exprNode
}

// Eval reports whether the expression matches f. It walks the tree with
// short-circuit semantics and allocates nothing on the hot path.
func (e *Expr) Eval(f Facts) bool {
	return e.root.eval(&f)
}

type exprKind uint8

const (
	exprAll exprKind = iota
	exprAny
	exprNot
	exprStatusIn
	exprHeader
	exprCookie
	exprBodyContains
	exprBodyMatches
	exprTTFBMSGT
	exprTotalMSGT
	exprSessionAgeGT
	exprRequestsGT
	exprTransportErrorIn
)

type exprPredicateMode uint8

const (
	exprValueEquals exprPredicateMode = iota
	exprValueMatches
	exprPresent
	exprAbsent
)

// exprNode is one compiled node. Only the fields relevant to kind are set.
type exprNode struct {
	kind     exprKind
	children []exprNode

	name    string
	value   string
	pattern *regexp.Regexp
	mode    exprPredicateMode

	status map[int]struct{}

	body []byte

	duration time.Duration
	count    int
	classes  uint8
}

func (n *exprNode) eval(f *Facts) bool {
	switch n.kind {
	case exprAll:
		for i := range n.children {
			if !n.children[i].eval(f) {
				return false
			}
		}
		return true
	case exprAny:
		for i := range n.children {
			if n.children[i].eval(f) {
				return true
			}
		}
		return false
	case exprNot:
		return !n.children[0].eval(f)
	case exprStatusIn:
		_, ok := n.status[f.Status]
		return ok
	case exprHeader:
		return n.evalHeader(f)
	case exprCookie:
		return n.evalCookie(f)
	case exprBodyContains:
		return bytes.Contains(f.BodyPrefix, n.body)
	case exprBodyMatches:
		return n.pattern.Match(f.BodyPrefix)
	case exprTTFBMSGT:
		return f.TTFB > n.duration
	case exprTotalMSGT:
		return f.Total > n.duration
	case exprSessionAgeGT:
		return f.SessionAge > n.duration
	case exprRequestsGT:
		return f.Requests > n.count
	case exprTransportErrorIn:
		return n.classes&(1<<classifyTransportError(f.TransportErr)) != 0
	}
	return false
}

// evalHeader looks the canonical header name up directly and falls back to an
// equal-fold scan for non-canonical keys. Any value of a repeated header may
// satisfy value_equals or value_matches.
func (n *exprNode) evalHeader(f *Facts) bool {
	values, ok := f.Headers[n.name]
	if !ok {
		for key, candidate := range f.Headers {
			if strings.EqualFold(key, n.name) {
				values, ok = candidate, true
				break
			}
		}
	}
	switch n.mode {
	case exprPresent:
		return ok
	case exprAbsent:
		return !ok
	case exprValueEquals:
		if !ok {
			return false
		}
		if len(values) == 0 {
			return n.value == ""
		}
		for _, value := range values {
			if value == n.value {
				return true
			}
		}
		return false
	case exprValueMatches:
		if !ok {
			return false
		}
		if len(values) == 0 {
			return n.pattern.MatchString("")
		}
		for _, value := range values {
			if n.pattern.MatchString(value) {
				return true
			}
		}
		return false
	}
	return false
}

// evalCookie applies the predicate to every cookie with the exact,
// case-sensitive name; any one of them may satisfy it.
func (n *exprNode) evalCookie(f *Facts) bool {
	found := false
	for _, cookie := range f.Cookies {
		if cookie == nil || cookie.Name != n.name {
			continue
		}
		found = true
		switch n.mode {
		case exprPresent:
			return true
		case exprAbsent:
			return false
		case exprValueEquals:
			if cookie.Value == n.value {
				return true
			}
		case exprValueMatches:
			if n.pattern.MatchString(cookie.Value) {
				return true
			}
		}
	}
	switch n.mode {
	case exprPresent:
		return false
	case exprAbsent:
		return !found
	}
	return false
}

// exprTransportClass is one member of the closed §8.2 classifier set. Zero
// means "not a classified transport error" and matches nothing.
type exprTransportClass uint8

const (
	exprTransportTimeout exprTransportClass = iota + 1
	exprTransportReset
	exprTransportTLS
	exprTransportDNS
	exprTransportRefused
	exprTransportEOF
)

// classifyTransportError maps a transport failure onto the closed classifier
// set. A deadline (explicit or net.Error.Timeout), reset, TLS, DNS, refused
// and EOF failure are recognized; anything else matches no class.
func classifyTransportError(err error) exprTransportClass {
	if err == nil {
		return 0
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) {
		return exprTransportTimeout
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return exprTransportReset
	}
	var recordErr tls.RecordHeaderError
	var alertErr tls.AlertError
	var certErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &recordErr) || errors.As(err, &alertErr) ||
		errors.As(err, &certErr) || errors.As(err, &unknownAuthority) {
		return exprTransportTLS
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return exprTransportDNS
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return exprTransportRefused
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return exprTransportEOF
	}
	message := err.Error()
	if strings.HasPrefix(message, "tls:") || strings.HasPrefix(message, "x509:") {
		return exprTransportTLS
	}
	return 0
}

// Compile turns a decoded config.RawExpr into an immutable evaluator. It
// independently re-validates every §8.2 rule, so a tree that bypassed config
// validation (tests, future callers) still cannot produce a malformed
// evaluator. Errors name the offending node path.
func Compile(raw config.RawExpr) (*Expr, error) {
	compiler := &exprCompiler{}
	root, err := compiler.compile("when", &raw, 1)
	if err != nil {
		return nil, err
	}
	return &Expr{root: root}, nil
}

type exprCompiler struct {
	nodes int
}

func (c *exprCompiler) compile(path string, raw *config.RawExpr, depth int) (exprNode, error) {
	c.nodes++
	if c.nodes > exprMaxNodes {
		return exprNode{}, fmt.Errorf("%s: expression exceeds %d nodes", path, exprMaxNodes)
	}
	if depth > exprMaxDepth {
		return exprNode{}, fmt.Errorf("%s: expression depth exceeds %d", path, exprMaxDepth)
	}
	if operators := exprOperatorCount(raw); operators != 1 {
		return exprNode{}, fmt.Errorf("%s: node must carry exactly one operator or predicate, got %d", path, operators)
	}
	switch {
	case raw.All != nil:
		children, err := c.compileChildren(path+".all", raw.All, depth)
		if err != nil {
			return exprNode{}, err
		}
		return exprNode{kind: exprAll, children: children}, nil
	case raw.Any != nil:
		children, err := c.compileChildren(path+".any", raw.Any, depth)
		if err != nil {
			return exprNode{}, err
		}
		return exprNode{kind: exprAny, children: children}, nil
	case raw.Not != nil:
		child, err := c.compile(path+".not", raw.Not, depth+1)
		if err != nil {
			return exprNode{}, err
		}
		return exprNode{kind: exprNot, children: []exprNode{child}}, nil
	}
	return c.compilePredicate(path, raw)
}

func (c *exprCompiler) compileChildren(path string, raw []config.RawExpr, depth int) ([]exprNode, error) {
	if len(raw) < 1 || len(raw) > exprMaxChildren {
		return nil, fmt.Errorf("%s must have 1..%d children, got %d", path, exprMaxChildren, len(raw))
	}
	children := make([]exprNode, len(raw))
	for i := range raw {
		child, err := c.compile(fmt.Sprintf("%s[%d]", path, i), &raw[i], depth+1)
		if err != nil {
			return nil, err
		}
		children[i] = child
	}
	return children, nil
}

func (c *exprCompiler) compilePredicate(path string, raw *config.RawExpr) (exprNode, error) {
	switch {
	case raw.StatusIn != nil:
		return compileStatusIn(path+".status_in", raw.StatusIn)
	case raw.Header != nil:
		return compileHTTPPredicate(exprHeader, path+".header", raw.Header, true)
	case raw.Cookie != nil:
		return compileHTTPPredicate(exprCookie, path+".cookie", raw.Cookie, false)
	case raw.BodyContains != nil:
		return compileBodyContains(path+".body_contains", *raw.BodyContains)
	case raw.BodyMatches != nil:
		return compileBodyMatches(path+".body_matches", *raw.BodyMatches)
	case raw.TTFBMSGT != nil:
		return compileMilliseconds(exprTTFBMSGT, path+".ttfb_ms_gt", *raw.TTFBMSGT)
	case raw.TotalMSGT != nil:
		return compileMilliseconds(exprTotalMSGT, path+".total_ms_gt", *raw.TotalMSGT)
	case raw.SessionAgeGT != nil:
		if raw.SessionAgeGT.Duration < 0 {
			return exprNode{}, fmt.Errorf("%s.session_age_gt must be >= 0", path)
		}
		return exprNode{kind: exprSessionAgeGT, duration: raw.SessionAgeGT.Duration}, nil
	case raw.RequestsGT != nil:
		if *raw.RequestsGT < 0 {
			return exprNode{}, fmt.Errorf("%s.requests_gt must be >= 0", path)
		}
		return exprNode{kind: exprRequestsGT, count: *raw.RequestsGT}, nil
	case raw.TransportErrorIn != nil:
		return compileTransportErrors(path+".transport_error_in", raw.TransportErrorIn)
	}
	return exprNode{}, fmt.Errorf("%s: node must carry exactly one operator or predicate, got 0", path)
}

func compileStatusIn(path string, values []int) (exprNode, error) {
	if len(values) == 0 {
		return exprNode{}, fmt.Errorf("%s must not be empty", path)
	}
	statuses := make(map[int]struct{}, len(values))
	for _, value := range values {
		if value < exprStatusMin || value > exprStatusMax {
			return exprNode{}, fmt.Errorf("%s entries must be within %d..%d", path, exprStatusMin, exprStatusMax)
		}
		statuses[value] = struct{}{}
	}
	return exprNode{kind: exprStatusIn, status: statuses}, nil
}

func compileHTTPPredicate(kind exprKind, path string, predicate *config.PredicateConfig, header bool) (exprNode, error) {
	if predicate.Name == "" {
		return exprNode{}, fmt.Errorf("%s.name must be non-empty", path)
	}
	node := exprNode{kind: kind, name: predicate.Name}
	if header {
		if canonical := textproto.CanonicalMIMEHeaderKey(predicate.Name); canonical != "" {
			node.name = canonical
		}
	}
	modes := 0
	if predicate.ValueEquals != nil {
		modes++
	}
	if predicate.ValueMatches != nil {
		modes++
	}
	if predicate.Present != nil {
		modes++
	}
	if modes != 1 {
		return exprNode{}, fmt.Errorf("%s must carry exactly one of value_equals, value_matches, present", path)
	}
	switch {
	case predicate.ValueEquals != nil:
		node.mode = exprValueEquals
		node.value = *predicate.ValueEquals
	case predicate.ValueMatches != nil:
		pattern, err := compileExprPattern(path+".value_matches", *predicate.ValueMatches)
		if err != nil {
			return exprNode{}, err
		}
		node.mode = exprValueMatches
		node.pattern = pattern
	case predicate.Present != nil:
		if *predicate.Present {
			node.mode = exprPresent
		} else {
			node.mode = exprAbsent
		}
	}
	return node, nil
}

func compileExprPattern(path, pattern string) (*regexp.Regexp, error) {
	if len(pattern) > exprMaxRegexBytes {
		return nil, fmt.Errorf("%s must be <= %d bytes", path, exprMaxRegexBytes)
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid RE2 pattern: %w", path, err)
	}
	return compiled, nil
}

func compileBodyContains(path, literal string) (exprNode, error) {
	if len(literal) > exprMaxBodyLiteral {
		return exprNode{}, fmt.Errorf("%s must be <= %d bytes", path, exprMaxBodyLiteral)
	}
	return exprNode{kind: exprBodyContains, body: []byte(literal)}, nil
}

func compileBodyMatches(path, pattern string) (exprNode, error) {
	compiled, err := compileExprPattern(path, pattern)
	if err != nil {
		return exprNode{}, err
	}
	return exprNode{kind: exprBodyMatches, pattern: compiled}, nil
}

func compileMilliseconds(kind exprKind, path string, value int) (exprNode, error) {
	if value <= 0 {
		return exprNode{}, fmt.Errorf("%s must be > 0", path)
	}
	return exprNode{kind: kind, duration: time.Duration(value) * time.Millisecond}, nil
}

func compileTransportErrors(path string, values []string) (exprNode, error) {
	if len(values) == 0 {
		return exprNode{}, fmt.Errorf("%s must not be empty", path)
	}
	var classes uint8
	for _, value := range values {
		class, ok := exprTransportClassOf(value)
		if !ok {
			return exprNode{}, fmt.Errorf("%s entries must be timeout, reset, tls, dns, refused or eof", path)
		}
		classes |= 1 << class
	}
	return exprNode{kind: exprTransportErrorIn, classes: classes}, nil
}

func exprTransportClassOf(name string) (exprTransportClass, bool) {
	switch name {
	case "timeout":
		return exprTransportTimeout, true
	case "reset":
		return exprTransportReset, true
	case "tls":
		return exprTransportTLS, true
	case "dns":
		return exprTransportDNS, true
	case "refused":
		return exprTransportRefused, true
	case "eof":
		return exprTransportEOF, true
	}
	return 0, false
}

// exprOperatorCount mirrors the config validator: exactly one operator or
// predicate key must be set, where presence is nil versus non-nil.
func exprOperatorCount(e *config.RawExpr) int {
	count := 0
	if e.All != nil {
		count++
	}
	if e.Any != nil {
		count++
	}
	if e.Not != nil {
		count++
	}
	if e.StatusIn != nil {
		count++
	}
	if e.Header != nil {
		count++
	}
	if e.Cookie != nil {
		count++
	}
	if e.BodyContains != nil {
		count++
	}
	if e.BodyMatches != nil {
		count++
	}
	if e.TTFBMSGT != nil {
		count++
	}
	if e.TotalMSGT != nil {
		count++
	}
	if e.SessionAgeGT != nil {
		count++
	}
	if e.RequestsGT != nil {
		count++
	}
	if e.TransportErrorIn != nil {
		count++
	}
	return count
}
