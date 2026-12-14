package parse

import (
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// hostileQueries is the differential corpus for the F8a single-pass query
// parser: every net/url.ParseQuery rule the parser must reproduce, plus the
// folding rules linkTarget adds on top. The expectations are never written by
// hand — TestLinkQueryParamsMatchesStdlib derives them from
// net/url.ParseQuery's own output for each entry.
func hostileQueries() []string {
	long := strings.Repeat("v", 1<<16)
	return []string{
		// duplicates: the first occurrence owns the value, never the minimum
		"a=1&a=2&a=3",
		"a=3&a=1",
		"a=1&a=0",
		"a=1&a=",
		"type=ws&type=grpc",
		// case variants: the lexicographically smaller first value wins
		"a=1&A=2",
		"A=2&a=1",
		"A=1&a=1",
		"A=z&a=y&a=x",
		"A=2&a=1&B=1&b=9",
		"security=tls&Security=none",
		"security=tls&Type=tcp&type=ws",
		// '+' decodes to a space, %2B stays a plus
		"foo=bar+baz",
		"foo=bar%2Bbaz",
		"foo=a+b%2Bc+d",
		// invalid escapes drop the whole segment, the rest still parses
		"foo=%zz",
		"%zz=1&ok=2",
		"a=%&b=2",
		"a=1&%&b=2",
		"a=1&b=%zz&c=3",
		// ';' anywhere in a segment drops that segment only
		"a=1;b=2",
		"a=1&b=2;c=3&d=4",
		"a=x;y",
		"a=1&b=%3B&c=3",
		// bare keys, empty values, empty segments
		"foo",
		"foo=",
		"=1",
		"=",
		"",
		"&",
		"&&&",
		"&a=1&",
		"a=1&&b=2&",
		// split at the FIRST '=' only
		"a=b=c",
		"a==b",
		"a=b&c=d=e",
		// long values are never truncated
		"a=" + long,
		"a=1&long=" + long + "&b=2",
		// non-ASCII keys and values, including percent-encoded spellings
		"sni=%E2%9C%93&%D0%BA%D0%BB%D1%8E%D1%87=%D0%B7%D0%BD%D0%B0%D1%87",
		"%41=1&a=2",
		"a%20b=1",
		// '+' and percent-escapes can make two different raw spellings collapse
		// into the same exact key after unescaping — still "first occurrence wins"
		"a+b=1&a%20b=2",
		"a%41=1&aA=2",
		"%2B=1&+=2",
		"Ä=1&ä=2",
		"K=1&%E2%84%AA=2",
		// mixed-case key that folds onto a later duplicate spelling
		"SNI=a&sni=b&SNI=z",
		"Host=h.example&host=H.example&HOST=z.example",
		// more distinct keys than any fixed-size side table could hold
		"a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10&k=11&l=12&m=13&n=14&o=15&p=16&q=17",
	}
}

// derivedFold folds stdlib-parsed values the way linkTarget documents: first
// value per exact spelling, then the smallest first value across case
// variants, keyed by the lowercased spelling. It is the independent
// expectation for the differential test.
func derivedFold(values url.Values) map[string]string {
	want := make(map[string]string, len(values))
	for k, vs := range values {
		if len(vs) == 0 {
			continue
		}
		lower := strings.ToLower(k)
		best, ok := want[lower]
		if !ok || vs[0] < best {
			want[lower] = vs[0]
		}
	}
	return want
}

// TestLinkQueryParamsMatchesStdlib is the differential gate: for every hostile
// query the single-pass parser must return exactly the map derived from
// net/url.ParseQuery's output.
func TestLinkQueryParamsMatchesStdlib(t *testing.T) {
	for _, raw := range hostileQueries() {
		values, _ := url.ParseQuery(raw) // URL.Query() drops the error; so do we
		want := derivedFold(values)
		got := linkQueryParams(raw)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("linkQueryParams(%q) = %#v, want %#v (stdlib values %#v)", raw, got, want, values)
		}
	}
}

// TestLinkQueryParamsCombinatorial crosses a small key/value alphabet so
// duplicate, case-variant and escape interactions are covered by construction
// rather than by hand-picked lines.
func TestLinkQueryParamsCombinatorial(t *testing.T) {
	keys := []string{"a", "A", "a%41", "b"}
	values := []string{"1", "2", "", "%zz", "a+b"}
	pairs := make([]string, 0, len(keys)*len(values))
	for _, k := range keys {
		for _, v := range values {
			pairs = append(pairs, k+"="+v)
		}
	}
	queries := append([]string{}, pairs...)
	for _, p1 := range pairs {
		for _, p2 := range pairs {
			queries = append(queries, p1+"&"+p2)
		}
	}
	for _, p1 := range pairs {
		for _, p2 := range pairs {
			for _, p3 := range pairs {
				queries = append(queries, p1+"&"+p2+"&"+p3)
			}
		}
	}
	for _, raw := range queries {
		values, _ := url.ParseQuery(raw)
		want := derivedFold(values)
		got := linkQueryParams(raw)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("linkQueryParams(%q) = %#v, want %#v (stdlib values %#v)", raw, got, want, values)
		}
	}
	t.Logf("compared %d generated queries", len(queries))
}

// TestHostileCorpusIsAdversarial guards the differential test from going
// vacuous: the corpus must actually exercise the stdlib error path, the
// semicolon drop, exact duplicates and case-variant folding.
func TestHostileCorpusIsAdversarial(t *testing.T) {
	var escapedErrors, semicolons, duplicates, variants int
	for _, raw := range hostileQueries() {
		if _, err := url.ParseQuery(raw); err != nil {
			escapedErrors++
		}
		if strings.Contains(raw, ";") {
			semicolons++
		}
		values, _ := url.ParseQuery(raw)
		for k, vs := range values {
			if len(vs) > 1 {
				duplicates++
			}
			for other := range values {
				if k < other && strings.EqualFold(other, k) {
					variants++
				}
			}
		}
	}
	if escapedErrors == 0 || semicolons == 0 || duplicates == 0 || variants == 0 {
		t.Fatalf("corpus is not adversarial: errors=%d semicolons=%d duplicates=%d caseVariants=%d",
			escapedErrors, semicolons, duplicates, variants)
	}
}

// distinctQuery builds a query of n distinct keys whose values never repeat
// the same spelling, so no duplicate can restart the single pass before the
// segment cap is reached.
func distinctQuery(n int) string {
	var b strings.Builder
	b.Grow(n * 12)
	var buf [20]byte
	for i := range n {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteByte('k')
		b.Write(strconv.AppendInt(buf[:0], int64(i), 10))
		b.WriteByte('=')
		b.Write(strconv.AppendInt(buf[:0], int64(i%10), 10))
	}
	return b.String()
}

// TestLinkQueryParamsSegmentLimit pins the net/url param-count cap: at the
// limit a query parses, one segment past it the stdlib refuses and URL.Query()
// yields an empty map — the single pass must match that, not "fix" it.
//
// The keys are DISTINCT on purpose: with a repeated key the single pass
// restarts on the duplicate before the cap can be observed, which let the
// ">" -> "> maxQueryParams+1" boundary mutation survive the suite.
func TestLinkQueryParamsSegmentLimit(t *testing.T) {
	atLimit := distinctQuery(maxQueryParams)
	if got := strings.Count(atLimit, "&") + 1; got != maxQueryParams {
		t.Fatalf("corpus bug: %d segments, want %d", got, maxQueryParams)
	}
	want := derivedFold(stdlibQueryValues(atLimit))
	if len(want) != maxQueryParams {
		t.Fatalf("stdlib accepted %d params at the limit, want %d; test premise is wrong", len(want), maxQueryParams)
	}
	got := linkQueryParams(atLimit)
	if len(got) != len(want) {
		t.Fatalf("linkQueryParams(at limit) returned %d params, want %d", len(got), len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("linkQueryParams(at limit)[%q] = %q, want %q", k, got[k], v)
		}
	}

	// The boundary is INCLUSIVE, so a query at exactly the cap must still take
	// the single pass. Behaviour cannot tell the two paths apart (the fallback
	// IS the reference implementation), but the stdlib path pays one
	// allocation per value, so the allocation count is the observable that
	// pins it: flipping ">" to ">=" turns a legitimate at-limit query into
	// 10k+ allocations.
	var sink map[string]string
	allocs := testing.AllocsPerRun(1, func() { sink = linkQueryParams(atLimit) })
	t.Logf("linkQueryParams(at limit): %.0f allocs (bound %d)", allocs, atLimitMaxAllocs)
	if allocs > atLimitMaxAllocs {
		t.Errorf("linkQueryParams(at limit) costs %.0f allocs, want <= %d: the cap excludes its own boundary",
			allocs, atLimitMaxAllocs)
	}
	_ = sink

	pastLimit := atLimit + "&z=1"
	if got := strings.Count(pastLimit, "&") + 1; got != maxQueryParams+1 {
		t.Fatalf("corpus bug: %d segments, want %d", got, maxQueryParams+1)
	}
	wantPast := derivedFold(stdlibQueryValues(pastLimit))
	if len(wantPast) != 0 {
		t.Fatalf("stdlib accepted %d params past the limit; test premise is wrong", len(wantPast))
	}
	gotPast := linkQueryParams(pastLimit)
	if gotPast == nil {
		t.Fatalf("linkQueryParams(past limit) = nil, want a non-nil empty map")
	}
	if len(gotPast) != 0 {
		t.Fatalf("linkQueryParams(past limit) kept %d params, want 0: the cap is not enforced", len(gotPast))
	}
}

// Bounds for the padded-query gates. They are deliberately loose: the gates
// exist to make a map hint that follows an attacker-controlled segment count
// impossible to reintroduce, not to pin allocator internals.
const (
	paddedQueryMaxBytes  = 4096
	paddedQueryMaxAllocs = 8
	paddedLinesMaxBytes  = 64 << 10
)

// atLimitMaxAllocs is the observable that pins the cap's inclusive boundary:
// the single pass needs a handful of allocations to grow a 10k-key map, while
// the stdlib fallback pays one slice per value (10k+). The bound sits two
// orders of magnitude below the fallback and well above the single pass.
const atLimitMaxAllocs = 500

// benchmarkAllocs runs fn through the benchmark harness and returns the
// measured per-operation bytes and allocations.
func benchmarkAllocs(t *testing.T, fn func()) (int64, int64) {
	t.Helper()
	res := testing.Benchmark(func(b *testing.B) {
		b.Helper()
		for range b.N {
			fn()
		}
	})
	return res.AllocedBytesPerOp(), res.AllocsPerOp()
}

// TestPaddedQueryDoesNotRetainLargeMap pins the F8a fix-round defect: the
// retained map was sized from the raw segment count, so a link padded with
// thousands of EMPTY segments made the node retain a multi-hundred-kilobyte
// map that model.Node then carries and serializes with the wave. The segment
// count is attacker-controlled (public subscription content), so the map's
// footprint must follow the distinct keys actually stored, never the query's
// byte shape.
func TestPaddedQueryDoesNotRetainLargeMap(t *testing.T) {
	padded := strings.Repeat("&", 9999) + "a=1"
	var sink map[string]string
	bytesPerOp, allocsPerOp := benchmarkAllocs(t, func() { sink = linkQueryParams(padded) })
	_ = sink
	t.Logf("linkQueryParams(9999 empty segments + a=1): %d B/op, %d allocs/op", bytesPerOp, allocsPerOp)

	if got := linkQueryParams(padded); len(got) != 1 || got["a"] != "1" {
		t.Fatalf("padded query parsed as %#v, want map[a:1]", got)
	}
	if bytesPerOp > paddedQueryMaxBytes {
		t.Errorf("padded query retains %d B/op, want <= %d: the map hint follows the segment count",
			bytesPerOp, paddedQueryMaxBytes)
	}
	if allocsPerOp > paddedQueryMaxAllocs {
		t.Errorf("padded query costs %d allocs/op, want <= %d", allocsPerOp, paddedQueryMaxAllocs)
	}
}

// TestPaddedLinkLinesStaysBounded closes the end-to-end class: a VALID link
// carrying 9,998 empty query segments must parse to one node with two params
// without making parse.Lines retain the padded map.
func TestPaddedLinkLinesStaysBounded(t *testing.T) {
	line := "vless://u@h.example.com:443?security=tls&sni=x" + strings.Repeat("&", 9998)
	body := []byte(line + "\n")
	var sink *Result
	bytesPerOp, allocsPerOp := benchmarkAllocs(t, func() { sink = Lines("s", body, nil) })
	_ = sink
	t.Logf("Lines(padded link): %d B/op, %d allocs/op", bytesPerOp, allocsPerOp)

	res := Lines("s", body, nil)
	if len(res.Nodes) != 1 {
		t.Fatalf("padded link produced %d nodes, want 1", len(res.Nodes))
	}
	if got := len(res.Nodes[0].Params); got != 2 {
		t.Fatalf("padded link kept %d params, want 2", got)
	}
	if bytesPerOp > paddedLinesMaxBytes {
		t.Errorf("Lines(padded link) retains %d B/op, want <= %d: the node kept a padded map",
			bytesPerOp, paddedLinesMaxBytes)
	}
}
