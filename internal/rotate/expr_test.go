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
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"assay/internal/config"
)

// exprDuration makes a session_age_gt duration value; the RawExpr grammar
// distinguishes an absent key (nil) from an explicit zero value.
func exprDuration(value time.Duration) *config.Duration {
	return &config.Duration{Duration: value}
}

func exprStatus(status int) config.RawExpr {
	return config.RawExpr{StatusIn: []int{status}}
}

func exprHeaderEquals(name, value string) config.RawExpr {
	return config.RawExpr{Header: &config.PredicateConfig{Name: name, ValueEquals: new(value)}}
}

func exprMustCompile(t *testing.T, raw config.RawExpr) *Expr {
	t.Helper()
	expr, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	return expr
}

func TestExprPrecedence(t *testing.T) {
	raw := config.RawExpr{Any: []config.RawExpr{
		{StatusIn: []int{429, 503}},
		{All: []config.RawExpr{
			exprHeaderEquals("X-Rate-Limited", "1"),
			{Any: []config.RawExpr{
				{TTFBMSGT: new(3000)},
				{TotalMSGT: new(10000)},
			}},
		}},
		{Not: &config.RawExpr{BodyContains: new("captcha")}},
	}}
	expr := exprMustCompile(t, raw)

	cases := []struct {
		name  string
		facts Facts
		want  bool
	}{
		{
			name:  "status matches the first branch",
			facts: Facts{Status: 503},
			want:  true,
		},
		{
			name: "nested all matches through any on ttfb",
			facts: Facts{
				Status:  200,
				Headers: http.Header{"X-Rate-Limited": {"1"}},
				TTFB:    4 * time.Second,
			},
			want: true,
		},
		{
			name: "nested all matches through any on total",
			facts: Facts{
				Status:  200,
				Headers: http.Header{"X-Rate-Limited": {"1"}},
				Total:   11 * time.Second,
			},
			want: true,
		},
		{
			name:  "negated body predicate matches an absent literal",
			facts: Facts{Status: 200, BodyPrefix: []byte("hello")},
			want:  true,
		},
		{
			name:  "negated body predicate rejects a present literal",
			facts: Facts{Status: 200, BodyPrefix: []byte("the captcha page")},
			want:  false,
		},
		{
			name: "nested all rejects when its header child is false",
			facts: Facts{
				Status:     200,
				Headers:    http.Header{"X-Rate-Limited": {"0"}},
				TTFB:       4 * time.Second,
				Total:      11 * time.Second,
				BodyPrefix: []byte("captcha"),
			},
			want: false,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := expr.Eval(testCase.facts); got != testCase.want {
				t.Fatalf("Eval() = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestExprShortCircuitAny(t *testing.T) {
	// The second child is a conjunction that is only true for a 500 response.
	// A 200 response therefore pins that the disjunction decides on the first
	// true child instead of requiring the remaining children to be false.
	expr := exprMustCompile(t, config.RawExpr{Any: []config.RawExpr{
		exprStatus(200),
		{All: []config.RawExpr{
			exprStatus(500),
			exprHeaderEquals("X-Probe", "1"),
		}},
	}})

	cases := []struct {
		name  string
		facts Facts
		want  bool
	}{
		{name: "first child true", facts: Facts{Status: 200}, want: true},
		{
			name:  "first child true and later child false",
			facts: Facts{Status: 200, Headers: http.Header{"X-Probe": {"1"}}},
			want:  true,
		},
		{name: "no child true", facts: Facts{Status: 500}, want: false},
		{
			name:  "later child true",
			facts: Facts{Status: 500, Headers: http.Header{"X-Probe": {"1"}}},
			want:  true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := expr.Eval(testCase.facts); got != testCase.want {
				t.Fatalf("Eval() = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestExprShortCircuitAll(t *testing.T) {
	// The second child is a disjunction that is false only when the response
	// is not 500 and there were no prior requests, so a 200 response pins the
	// conjunction's stop-on-first-false semantics.
	expr := exprMustCompile(t, config.RawExpr{All: []config.RawExpr{
		exprStatus(200),
		{Any: []config.RawExpr{
			exprStatus(500),
			{RequestsGT: new(0)},
		}},
	}})

	cases := []struct {
		name  string
		facts Facts
		want  bool
	}{
		{name: "second child false", facts: Facts{Status: 200}, want: false},
		{name: "all children true", facts: Facts{Status: 200, Requests: 1}, want: true},
		{name: "first child false", facts: Facts{Status: 500, Requests: 1}, want: false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := expr.Eval(testCase.facts); got != testCase.want {
				t.Fatalf("Eval() = %v, want %v", got, testCase.want)
			}
		})
	}
}

func TestExprNot(t *testing.T) {
	single := exprMustCompile(t, config.RawExpr{Not: &config.RawExpr{StatusIn: []int{200}}})
	if single.Eval(Facts{Status: 200}) {
		t.Fatal("not(status 200) matched a 200 response")
	}
	if !single.Eval(Facts{Status: 500}) {
		t.Fatal("not(status 200) did not match a 500 response")
	}

	double := exprMustCompile(t, config.RawExpr{Not: &config.RawExpr{
		Not: &config.RawExpr{StatusIn: []int{200}},
	}})
	if !double.Eval(Facts{Status: 200}) {
		t.Fatal("not(not(status 200)) did not match a 200 response")
	}
	if double.Eval(Facts{Status: 500}) {
		t.Fatal("not(not(status 200)) matched a 500 response")
	}
}

func TestExprDepthAndSizeLimits(t *testing.T) {
	t.Run("seventeen children rejected", func(t *testing.T) {
		children := make([]config.RawExpr, exprMaxChildren+1)
		for i := range children {
			children[i] = exprStatus(200)
		}
		_, err := Compile(config.RawExpr{All: children})
		if err == nil || !strings.Contains(err.Error(), "must have 1..16 children, got 17") {
			t.Fatalf("Compile() error = %v, want a 1..16 children rejection", err)
		}
	})

	t.Run("sixteen children accepted", func(t *testing.T) {
		children := make([]config.RawExpr, exprMaxChildren)
		for i := range children {
			children[i] = exprStatus(200)
		}
		if _, err := Compile(config.RawExpr{All: children}); err != nil {
			t.Fatalf("Compile() error = %v, want 16 children accepted", err)
		}
	})

	t.Run("sixty five nodes rejected", func(t *testing.T) {
		// 1 root + 16 mid-level all nodes + 48 leaves = 65 nodes.
		children := make([]config.RawExpr, exprMaxChildren)
		for i := range children {
			children[i] = config.RawExpr{All: []config.RawExpr{
				exprStatus(200),
				exprStatus(201),
				exprStatus(202),
			}}
		}
		_, err := Compile(config.RawExpr{All: children})
		if err == nil || !strings.Contains(err.Error(), "expression exceeds 64 nodes") {
			t.Fatalf("Compile() error = %v, want a 64-node rejection", err)
		}
	})

	t.Run("depth eight accepted", func(t *testing.T) {
		raw := exprStatus(200)
		for range exprMaxDepth - 1 {
			inner := raw
			raw = config.RawExpr{Not: &inner}
		}
		if _, err := Compile(raw); err != nil {
			t.Fatalf("Compile() error = %v, want depth 8 accepted", err)
		}
	})

	t.Run("depth nine rejected", func(t *testing.T) {
		raw := exprStatus(200)
		for range exprMaxDepth {
			inner := raw
			raw = config.RawExpr{Not: &inner}
		}
		_, err := Compile(raw)
		if err == nil || !strings.Contains(err.Error(), "expression depth exceeds 8") {
			t.Fatalf("Compile() error = %v, want a depth rejection", err)
		}
	})
}

func TestExprInvalidShapeRejected(t *testing.T) {
	cases := []struct {
		name string
		raw  config.RawExpr
		want string
	}{
		{
			name: "zero operators",
			raw:  config.RawExpr{},
			want: "node must carry exactly one operator or predicate, got 0",
		},
		{
			name: "two operators",
			raw:  config.RawExpr{StatusIn: []int{200}, RequestsGT: new(1)},
			want: "node must carry exactly one operator or predicate, got 2",
		},
		{
			name: "header without a mode",
			raw:  config.RawExpr{Header: &config.PredicateConfig{Name: "X-Test"}},
			want: "must carry exactly one of value_equals, value_matches, present",
		},
		{
			name: "header with two modes",
			raw: config.RawExpr{Header: &config.PredicateConfig{
				Name:        "X-Test",
				ValueEquals: new("1"),
				Present:     new(true),
			}},
			want: "must carry exactly one of value_equals, value_matches, present",
		},
		{
			name: "header with an empty name",
			raw:  config.RawExpr{Header: &config.PredicateConfig{ValueEquals: new("1")}},
			want: "header.name must be non-empty",
		},
		{
			name: "cookie with an empty name",
			raw:  config.RawExpr{Cookie: &config.PredicateConfig{Present: new(true)}},
			want: "cookie.name must be non-empty",
		},
		{
			name: "empty status_in",
			raw:  config.RawExpr{StatusIn: []int{}},
			want: "status_in must not be empty",
		},
		{
			name: "status below 100",
			raw:  config.RawExpr{StatusIn: []int{99}},
			want: "status_in entries must be within 100..599",
		},
		{
			name: "status above 599",
			raw:  config.RawExpr{StatusIn: []int{600}},
			want: "status_in entries must be within 100..599",
		},
		{
			name: "ttfb not positive",
			raw:  config.RawExpr{TTFBMSGT: new(0)},
			want: "ttfb_ms_gt must be > 0",
		},
		{
			name: "total not positive",
			raw:  config.RawExpr{TotalMSGT: new(-1)},
			want: "total_ms_gt must be > 0",
		},
		{
			name: "negative session age",
			raw:  config.RawExpr{SessionAgeGT: exprDuration(-time.Nanosecond)},
			want: "session_age_gt must be >= 0",
		},
		{
			name: "negative requests",
			raw:  config.RawExpr{RequestsGT: new(-1)},
			want: "requests_gt must be >= 0",
		},
		{
			name: "empty transport_error_in",
			raw:  config.RawExpr{TransportErrorIn: []string{}},
			want: "transport_error_in must not be empty",
		},
		{
			name: "unknown transport error",
			raw:  config.RawExpr{TransportErrorIn: []string{"bogus"}},
			want: "transport_error_in entries must be timeout, reset, tls, dns, refused or eof",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := Compile(testCase.raw)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("Compile() error = %v, want substring %q", err, testCase.want)
			}
		})
	}

	t.Run("error names the node path", func(t *testing.T) {
		raw := config.RawExpr{Any: []config.RawExpr{
			{Header: &config.PredicateConfig{Name: "X-Test"}},
			exprStatus(200),
		}}
		_, err := Compile(raw)
		if err == nil || !strings.Contains(err.Error(), "when.any[0].header") {
			t.Fatalf("Compile() error = %v, want a when.any[0].header path", err)
		}
	})
}

func TestExprBadRE2Rejected(t *testing.T) {
	cases := []struct {
		name string
		raw  config.RawExpr
		want string
	}{
		{
			name: "invalid header value_matches",
			raw: config.RawExpr{Header: &config.PredicateConfig{
				Name:         "X-Test",
				ValueMatches: new("("),
			}},
			want: "when.header.value_matches: invalid RE2 pattern",
		},
		{
			name: "invalid body_matches",
			raw:  config.RawExpr{BodyMatches: new("[")},
			want: "when.body_matches: invalid RE2 pattern",
		},
		{
			name: "oversized header value_matches",
			raw: config.RawExpr{Header: &config.PredicateConfig{
				Name:         "X-Test",
				ValueMatches: new(strings.Repeat("a", exprMaxRegexBytes+1)),
			}},
			want: "value_matches must be <= 1024 bytes",
		},
		{
			name: "oversized body_matches",
			raw:  config.RawExpr{BodyMatches: new(strings.Repeat("a", exprMaxRegexBytes+1))},
			want: "body_matches must be <= 1024 bytes",
		},
		{
			name: "oversized body_contains",
			raw:  config.RawExpr{BodyContains: new(strings.Repeat("a", exprMaxBodyLiteral+1))},
			want: "body_contains must be <= 4096 bytes",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := Compile(testCase.raw)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("Compile() error = %v, want substring %q", err, testCase.want)
			}
		})
	}
}

func TestExprHeaderCaseInsensitive(t *testing.T) {
	equal := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:        "x-rate-limited",
		ValueEquals: new("1"),
	}})
	cases := []struct {
		name    string
		headers http.Header
		want    bool
	}{
		{
			name:    "canonical key",
			headers: http.Header{"X-Rate-Limited": {"1"}},
			want:    true,
		},
		{
			name:    "lower case key",
			headers: http.Header{"x-rate-limited": {"1"}},
			want:    true,
		},
		{
			name:    "upper case key",
			headers: http.Header{"X-RATE-LIMITED": {"1"}},
			want:    true,
		},
		{
			name:    "repeated values",
			headers: http.Header{"X-Rate-Limited": {"0", "1"}},
			want:    true,
		},
		{
			name:    "different value",
			headers: http.Header{"X-Rate-Limited": {"0"}},
			want:    false,
		},
		{
			name:    "missing header",
			headers: nil,
			want:    false,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := equal.Eval(Facts{Headers: testCase.headers}); got != testCase.want {
				t.Fatalf("Eval() = %v, want %v", got, testCase.want)
			}
		})
	}

	matches := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:         "X-Rate-Limited",
		ValueMatches: new("^lim"),
	}})
	if !matches.Eval(Facts{Headers: http.Header{"x-rate-limited": {"limited-by-upstream"}}}) {
		t.Fatal("value_matches did not match a non-canonical header key")
	}

	present := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:    "X-Rate-Limited",
		Present: new(true),
	}})
	if !present.Eval(Facts{Headers: http.Header{"x-rate-limited": {"anything"}}}) {
		t.Fatal("present did not find a non-canonical header key")
	}
	if present.Eval(Facts{}) {
		t.Fatal("present matched a missing header")
	}

	absent := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:    "X-Rate-Limited",
		Present: new(false),
	}})
	if absent.Eval(Facts{Headers: http.Header{"x-rate-limited": {"anything"}}}) {
		t.Fatal("present = false matched an existing header")
	}
	if !absent.Eval(Facts{}) {
		t.Fatal("present = false did not match a missing header")
	}
}

// TestExprHeaderCaseVariantDeterminism is the regression for the review
// finding: evaluation used to stop at the first map-iterated equal-fold key,
// so the same header set could match or not match depending on Go's
// randomized map order.
func TestExprHeaderCaseVariantDeterminism(t *testing.T) {
	scenarios := []struct {
		name    string
		headers http.Header
	}{
		{
			name: "two non-canonical variants",
			headers: http.Header{
				"x-test": {"0"},
				"X-TEST": {"1"},
			},
		},
		{
			name: "canonical key loses to a variant",
			headers: http.Header{
				"X-Test": {"0"},
				"x-test": {"1"},
			},
		},
	}
	equalsOne := exprMustCompile(t, exprHeaderEquals("X-Test", "1"))
	equalsMissing := exprMustCompile(t, exprHeaderEquals("X-Test", "2"))
	matches := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:         "X-Test",
		ValueMatches: new("^1$"),
	}})
	present := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:    "X-Test",
		Present: new(true),
	}})
	absent := exprMustCompile(t, config.RawExpr{Header: &config.PredicateConfig{
		Name:    "X-Test",
		Present: new(false),
	}})
	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			for range 20 {
				facts := Facts{Headers: scenario.headers}
				if !equalsOne.Eval(facts) {
					t.Fatal("value_equals depended on map iteration order")
				}
				if !matches.Eval(facts) {
					t.Fatal("value_matches depended on map iteration order")
				}
				if !present.Eval(facts) {
					t.Fatal("present depended on map iteration order")
				}
				if absent.Eval(facts) {
					t.Fatal("present = false matched an existing equal-fold header")
				}
				if equalsMissing.Eval(facts) {
					t.Fatal("value_equals matched a value no equal-fold variant carries")
				}
			}
		})
	}
}

func TestExprMultipleSetCookie(t *testing.T) {
	response := &http.Response{Header: http.Header{"Set-Cookie": {
		"sid=first; Path=/",
		"sid=second; Path=/",
		"theme=dark",
	}}}
	cookies := response.Cookies()
	if len(cookies) != 3 {
		t.Fatalf("parsed %d cookies, want 3", len(cookies))
	}
	facts := Facts{Cookies: cookies}

	equals := exprMustCompile(t, config.RawExpr{Cookie: &config.PredicateConfig{
		Name:        "sid",
		ValueEquals: new("second"),
	}})
	if !equals.Eval(facts) {
		t.Fatal("cookie value_equals did not match the second Set-Cookie with the same name")
	}

	matches := exprMustCompile(t, config.RawExpr{Cookie: &config.PredicateConfig{
		Name:         "sid",
		ValueMatches: new("^sec"),
	}})
	if !matches.Eval(facts) {
		t.Fatal("cookie value_matches did not match the second Set-Cookie with the same name")
	}

	caseSensitive := exprMustCompile(t, config.RawExpr{Cookie: &config.PredicateConfig{
		Name:        "SID",
		ValueEquals: new("second"),
	}})
	if caseSensitive.Eval(facts) {
		t.Fatal("cookie names must be case-sensitive")
	}

	present := exprMustCompile(t, config.RawExpr{Cookie: &config.PredicateConfig{
		Name:    "theme",
		Present: new(true),
	}})
	if !present.Eval(facts) {
		t.Fatal("cookie present did not find theme")
	}

	absent := exprMustCompile(t, config.RawExpr{Cookie: &config.PredicateConfig{
		Name:    "theme",
		Present: new(false),
	}})
	if absent.Eval(facts) {
		t.Fatal("cookie present = false matched an existing cookie")
	}

	facts.Cookies = append(facts.Cookies, nil)
	if !present.Eval(facts) {
		t.Fatal("a nil cookie entry must not break evaluation")
	}
}

func TestExprBodyPrefixBoundary(t *testing.T) {
	contains := exprMustCompile(t, config.RawExpr{BodyContains: new("world")})
	if !contains.Eval(Facts{BodyPrefix: []byte("hello world")}) {
		t.Fatal("body_contains did not match inside the prefix")
	}
	if contains.Eval(Facts{BodyPrefix: []byte("hello wor")}) {
		t.Fatal("body_contains matched beyond the truncated prefix")
	}
	if contains.Eval(Facts{}) {
		t.Fatal("body_contains matched an empty prefix")
	}

	matches := exprMustCompile(t, config.RawExpr{BodyMatches: new("world$")})
	if !matches.Eval(Facts{BodyPrefix: []byte("hello world")}) {
		t.Fatal("body_matches did not match the prefix end")
	}
	if matches.Eval(Facts{BodyPrefix: []byte("hello wor")}) {
		t.Fatal("body_matches matched beyond the truncated prefix")
	}

	anchored := exprMustCompile(t, config.RawExpr{BodyMatches: new("^hello")})
	if !anchored.Eval(Facts{BodyPrefix: []byte("hello wor")}) {
		t.Fatal("body_matches did not match the prefix start")
	}

	straddle := exprMustCompile(t, config.RawExpr{BodyContains: new("lo wor")})
	if !straddle.Eval(Facts{BodyPrefix: []byte("hello wor")}) {
		t.Fatal("body_contains did not match a literal that fits the prefix")
	}

	empty := exprMustCompile(t, config.RawExpr{BodyContains: new("")})
	if !empty.Eval(Facts{}) {
		t.Fatal("an empty body_contains literal must match an empty prefix")
	}
}

func TestExprZeroAllocs(t *testing.T) {
	// Design §8.4 pins 0 allocs/op for status/cookie/header expressions.
	// Regex-backed shapes (value_matches, body_matches) are deliberately not
	// gated here: the RE2 engine may allocate internal state on some paths,
	// and the design's zero-allocation contract names only these three shapes.
	cases := []struct {
		name  string
		raw   config.RawExpr
		facts Facts
	}{
		{
			name:  "status_in",
			raw:   config.RawExpr{StatusIn: []int{200, 503}},
			facts: Facts{Status: 503},
		},
		{
			name: "header value_equals",
			raw: config.RawExpr{Header: &config.PredicateConfig{
				Name:        "X-Rate-Limited",
				ValueEquals: new("1"),
			}},
			facts: Facts{Headers: http.Header{"X-Rate-Limited": {"1"}}},
		},
		{
			name: "cookie value_equals",
			raw: config.RawExpr{Cookie: &config.PredicateConfig{
				Name:        "sid",
				ValueEquals: new("abc"),
			}},
			facts: Facts{Cookies: []*http.Cookie{{Name: "sid", Value: "abc"}}},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			expr := exprMustCompile(t, testCase.raw)
			facts := testCase.facts
			if !expr.Eval(facts) {
				t.Fatal("Eval() = false, want true before the allocation measurement")
			}
			allocs := testing.AllocsPerRun(100, func() {
				expr.Eval(facts)
			})
			if allocs != 0 {
				t.Fatalf("Eval() allocated %.0f times per run, want 0", allocs)
			}
		})
	}
}

func TestExprRuntimePredicates(t *testing.T) {
	ttfb := exprMustCompile(t, config.RawExpr{TTFBMSGT: new(100)})
	if ttfb.Eval(Facts{TTFB: 100 * time.Millisecond}) {
		t.Fatal("ttfb_ms_gt matched an equal duration")
	}
	if !ttfb.Eval(Facts{TTFB: 101 * time.Millisecond}) {
		t.Fatal("ttfb_ms_gt did not match a greater duration")
	}

	total := exprMustCompile(t, config.RawExpr{TotalMSGT: new(50)})
	if total.Eval(Facts{Total: 50 * time.Millisecond}) {
		t.Fatal("total_ms_gt matched an equal duration")
	}
	if !total.Eval(Facts{Total: 51 * time.Millisecond}) {
		t.Fatal("total_ms_gt did not match a greater duration")
	}

	sessionAge := exprMustCompile(t, config.RawExpr{SessionAgeGT: exprDuration(100 * time.Millisecond)})
	if sessionAge.Eval(Facts{SessionAge: 100 * time.Millisecond}) {
		t.Fatal("session_age_gt matched an equal age")
	}
	if !sessionAge.Eval(Facts{SessionAge: 101 * time.Millisecond}) {
		t.Fatal("session_age_gt did not match a greater age")
	}

	zeroAge := exprMustCompile(t, config.RawExpr{SessionAgeGT: exprDuration(0)})
	if zeroAge.Eval(Facts{}) {
		t.Fatal("session_age_gt = 0 matched a zero age")
	}
	if !zeroAge.Eval(Facts{SessionAge: time.Nanosecond}) {
		t.Fatal("session_age_gt = 0 did not match a positive age")
	}

	requests := exprMustCompile(t, config.RawExpr{RequestsGT: new(3)})
	if requests.Eval(Facts{Requests: 3}) {
		t.Fatal("requests_gt matched an equal count")
	}
	if !requests.Eval(Facts{Requests: 4}) {
		t.Fatal("requests_gt did not match a greater count")
	}
}

// TestExprMillisecondsBoundary pins the cap shared with the config validator:
// the largest value whose millisecond conversion fits time.Duration compiles,
// and one millisecond above it is rejected loudly.
func TestExprMillisecondsBoundary(t *testing.T) {
	// The cap exceeds math.MaxInt32 and the TOML layer cannot deliver it into
	// an int on 32-bit hosts, so the boundary only exists on 64-bit builds.
	if strconv.IntSize == 32 {
		t.Skip("the millisecond cap exceeds the 32-bit int range")
	}
	atCap := exprMaxMilliseconds
	aboveCap := int(atCap + 1)
	shapes := []struct {
		name  string
		build func(value int) config.RawExpr
	}{
		{
			name:  "ttfb_ms_gt",
			build: func(value int) config.RawExpr { return config.RawExpr{TTFBMSGT: &value} },
		},
		{
			name:  "total_ms_gt",
			build: func(value int) config.RawExpr { return config.RawExpr{TotalMSGT: &value} },
		},
	}
	for _, shape := range shapes {
		t.Run(shape.name+" cap accepted", func(t *testing.T) {
			if _, err := Compile(shape.build(int(atCap))); err != nil {
				t.Fatalf("Compile() error = %v, want the cap accepted", err)
			}
		})
		t.Run(shape.name+" cap plus one rejected", func(t *testing.T) {
			_, err := Compile(shape.build(aboveCap))
			if err == nil || !strings.Contains(err.Error(), "must be <= 9223372036854") {
				t.Fatalf("Compile() error = %v, want the cap rejection", err)
			}
		})
	}
}

func exprTransportClassName(class exprTransportClass) string {
	switch class {
	case exprTransportTimeout:
		return "timeout"
	case exprTransportReset:
		return "reset"
	case exprTransportTLS:
		return "tls"
	case exprTransportDNS:
		return "dns"
	case exprTransportRefused:
		return "refused"
	case exprTransportEOF:
		return "eof"
	}
	return ""
}

func TestExprTransportErrorClasses(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "nil", err: nil, want: ""},
		{name: "context deadline", err: context.DeadlineExceeded, want: "timeout"},
		{name: "os deadline", err: os.ErrDeadlineExceeded, want: "timeout"},
		{name: "wrapped deadline", err: fmt.Errorf("dial: %w", context.DeadlineExceeded), want: "timeout"},
		{
			name: "net timeout",
			err:  &net.DNSError{Err: "i/o timeout", Name: "example.com", IsTimeout: true},
			want: "timeout",
		},
		{
			name: "dns lookup failure",
			err:  &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true},
			want: "dns",
		},
		{name: "connection reset", err: syscall.ECONNRESET, want: "reset"},
		{name: "wrapped reset", err: fmt.Errorf("read: %w", syscall.ECONNRESET), want: "reset"},
		{name: "broken pipe", err: syscall.EPIPE, want: "reset"},
		{
			name: "tls record header",
			err:  tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			want: "tls",
		},
		{name: "tls alert", err: tls.AlertError(40), want: "tls"},
		{
			name: "tls certificate verification",
			err:  &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
			want: "tls",
		},
		{name: "x509 unknown authority", err: x509.UnknownAuthorityError{}, want: "tls"},
		{name: "x509 hostname", err: x509.HostnameError{Host: "example.com"}, want: "tls"},
		{name: "x509 certificate invalid", err: x509.CertificateInvalidError{Reason: x509.Expired}, want: "tls"},
		{name: "x509 insecure algorithm", err: x509.InsecureAlgorithmError(x509.MD5WithRSA), want: "tls"},
		{name: "x509 system roots", err: x509.SystemRootsError{}, want: "tls"},
		{
			name: "wrapped x509 hostname",
			err:  fmt.Errorf("verify certificate: %w", x509.HostnameError{Host: "example.com"}),
			want: "tls",
		},
		{name: "connection refused", err: syscall.ECONNREFUSED, want: "refused"},
		{
			name: "wrapped connection refused",
			err:  &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
			want: "refused",
		},
		{name: "eof", err: io.EOF, want: "eof"},
		{name: "unexpected eof", err: io.ErrUnexpectedEOF, want: "eof"},
		{name: "wrapped eof", err: fmt.Errorf("read body: %w", io.EOF), want: "eof"},
		{name: "tls text only", err: errors.New("tls: boom"), want: ""},
		{name: "x509 text only", err: errors.New("x509: boom"), want: ""},
		{name: "unknown", err: errors.New("boom"), want: ""},
	}

	allClasses := exprMustCompile(t, config.RawExpr{TransportErrorIn: []string{
		"timeout", "reset", "tls", "dns", "refused", "eof",
	}})
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := exprTransportClassName(classifyTransportError(testCase.err)); got != testCase.want {
				t.Fatalf("classifyTransportError() = %q, want %q", got, testCase.want)
			}
			if got := allClasses.Eval(Facts{TransportErr: testCase.err}); got != (testCase.want != "") {
				t.Fatalf("Eval() = %v, want %v", got, testCase.want != "")
			}
			if testCase.want == "" {
				return
			}
			single := exprMustCompile(t, config.RawExpr{TransportErrorIn: []string{testCase.want}})
			if !single.Eval(Facts{TransportErr: testCase.err}) {
				t.Fatalf("%q expression did not match %q", testCase.want, testCase.name)
			}
		})
	}
}

// TestExprTransportClassPrecedence pins the classifier order
// timeout > reset > tls > dns > refused > eof as ruling R24 states it.
// errors.Join keeps both failures in one tree, so only precedence decides.
func TestExprTransportClassPrecedence(t *testing.T) {
	dnsFailure := &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "timeout outranks reset",
			err:  errors.Join(context.DeadlineExceeded, syscall.ECONNRESET),
			want: "timeout",
		},
		{
			name: "reset outranks tls",
			err:  errors.Join(syscall.ECONNRESET, tls.AlertError(40)),
			want: "reset",
		},
		{
			name: "tls outranks dns",
			err:  errors.Join(tls.AlertError(40), dnsFailure),
			want: "tls",
		},
		{
			name: "dns outranks refused",
			err:  errors.Join(dnsFailure, syscall.ECONNREFUSED),
			want: "dns",
		},
		{
			name: "refused outranks eof",
			err:  errors.Join(syscall.ECONNREFUSED, io.EOF),
			want: "refused",
		},
		{
			name: "unknown does not outrank eof",
			err:  errors.Join(errors.New("boom"), io.EOF),
			want: "eof",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := exprTransportClassName(classifyTransportError(testCase.err)); got != testCase.want {
				t.Fatalf("classifyTransportError() = %q, want %q", got, testCase.want)
			}
			expr := exprMustCompile(t, config.RawExpr{TransportErrorIn: []string{testCase.want}})
			if !expr.Eval(Facts{TransportErr: testCase.err}) {
				t.Fatalf("%q expression did not match a joined error", testCase.want)
			}
		})
	}
}

func TestExprFuzzNeverPanics(t *testing.T) {
	raws := []config.RawExpr{
		exprStatus(200),
		exprHeaderEquals("X-Test", "1"),
		{Header: &config.PredicateConfig{Name: "X-Test", ValueMatches: new("^1$")}},
		{Cookie: &config.PredicateConfig{Name: "sid", ValueEquals: new("v")}},
		{Cookie: &config.PredicateConfig{Name: "sid", Present: new(false)}},
		{BodyContains: new("needle")},
		{BodyMatches: new("(?i)needle")},
		{TTFBMSGT: new(1)},
		{TotalMSGT: new(1)},
		{SessionAgeGT: exprDuration(time.Nanosecond)},
		{RequestsGT: new(0)},
		{TransportErrorIn: []string{"timeout", "reset", "tls", "dns", "refused", "eof"}},
		{All: []config.RawExpr{exprStatus(200), exprHeaderEquals("X-Test", "1")}},
		{Any: []config.RawExpr{exprStatus(200), exprHeaderEquals("X-Test", "1")}},
		{Not: &config.RawExpr{BodyContains: new("needle")}},
	}
	hostileFacts := []Facts{
		{},
		{
			Status:     -1,
			Headers:    http.Header{"x-test": nil},
			Cookies:    []*http.Cookie{nil, {}},
			BodyPrefix: bytes.Repeat([]byte("a"), 1<<16),
		},
		{
			Status:       999,
			Headers:      http.Header{"": {""}},
			Cookies:      []*http.Cookie{{Name: "", Value: ""}},
			BodyPrefix:   []byte("needle"),
			TTFB:         -time.Second,
			Total:        -time.Second,
			SessionAge:   time.Duration(1<<62) * time.Nanosecond,
			Requests:     -1,
			TransportErr: errors.New("boom"),
		},
	}
	for _, raw := range raws {
		expr, err := Compile(raw)
		if err != nil {
			t.Fatalf("Compile() error = %v", err)
		}
		for _, facts := range hostileFacts {
			expr.Eval(facts)
		}
	}
}

func FuzzExpr(f *testing.F) {
	f.Add(uint8(0), "X-Test", "1", "body", 200, 1, 1, 0, uint8(0))
	f.Add(uint8(1), "X-Test", "1", "body", 503, 4000, 10000, 2, uint8(1))
	f.Add(uint8(6), "X-Test", "(", "(", 200, -1, -1, -1, uint8(5))
	f.Add(uint8(11), "", "", "", 0, 0, 0, 0, uint8(7))
	f.Add(uint8(12), "X-Test", "1", "needle", 200, 100, 200, 3, uint8(6))

	f.Fuzz(func(_ *testing.T, shape uint8, name, value, body string, status, milliseconds, ageMilliseconds, requests int, classSelector uint8) {
		expr, err := Compile(exprFuzzRaw(shape, name, value, body, status, milliseconds, ageMilliseconds, requests))
		if err != nil {
			return
		}
		expr.Eval(exprFuzzFacts(name, value, body, status, milliseconds, ageMilliseconds, requests, classSelector))
	})
}

func exprFuzzRaw(shape uint8, name, value, body string, status, milliseconds, ageMilliseconds, requests int) config.RawExpr {
	switch shape % 13 {
	case 0:
		return config.RawExpr{StatusIn: []int{status}}
	case 1:
		return config.RawExpr{Header: &config.PredicateConfig{Name: name, ValueEquals: new(value)}}
	case 2:
		return config.RawExpr{Header: &config.PredicateConfig{Name: name, ValueMatches: new(value)}}
	case 3:
		return config.RawExpr{Cookie: &config.PredicateConfig{Name: name, ValueEquals: new(value)}}
	case 4:
		return config.RawExpr{Cookie: &config.PredicateConfig{Name: name, Present: new(true)}}
	case 5:
		return config.RawExpr{BodyContains: new(body)}
	case 6:
		return config.RawExpr{BodyMatches: new(body)}
	case 7:
		return config.RawExpr{TTFBMSGT: new(milliseconds)}
	case 8:
		return config.RawExpr{TotalMSGT: new(milliseconds)}
	case 9:
		return config.RawExpr{SessionAgeGT: exprDuration(time.Duration(ageMilliseconds) * time.Millisecond)}
	case 10:
		return config.RawExpr{RequestsGT: new(requests)}
	case 11:
		return config.RawExpr{Any: []config.RawExpr{
			exprFuzzRaw(shape/2, name, value, body, status, milliseconds, ageMilliseconds, requests),
			exprFuzzRaw(shape/3, name, value, body, status, milliseconds, ageMilliseconds, requests),
		}}
	default:
		child := exprFuzzRaw(shape/2, name, value, body, status, milliseconds, ageMilliseconds, requests)
		return config.RawExpr{Not: &child}
	}
}

func exprFuzzFacts(name, value, body string, status, milliseconds, ageMilliseconds, requests int, classSelector uint8) Facts {
	headers := http.Header{name: {value}}
	if folded := strings.ToLower(name); folded != name {
		headers[folded] = []string{value}
	}
	return Facts{
		Status:       status,
		Headers:      headers,
		Cookies:      []*http.Cookie{nil, {Name: name, Value: value}},
		BodyPrefix:   []byte(body),
		TTFB:         time.Duration(milliseconds) * time.Millisecond,
		Total:        time.Duration(milliseconds) * time.Millisecond,
		SessionAge:   time.Duration(ageMilliseconds) * time.Millisecond,
		Requests:     requests,
		TransportErr: exprFuzzError(classSelector),
	}
}

func exprFuzzError(selector uint8) error {
	switch selector % 8 {
	case 0:
		return nil
	case 1:
		return context.DeadlineExceeded
	case 2:
		return syscall.ECONNRESET
	case 3:
		return syscall.ECONNREFUSED
	case 4:
		return io.EOF
	case 5:
		return &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
	case 6:
		return tls.AlertError(40)
	default:
		return errors.New("unknown transport failure")
	}
}
