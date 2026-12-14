package parse

import (
	"net/url"
	"reflect"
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

// TestLinkQueryParamsSegmentLimit pins the net/url param-count cap: at the
// limit a query parses, one segment past it the stdlib refuses and URL.Query()
// yields an empty map — the single pass must match that, not "fix" it.
func TestLinkQueryParamsSegmentLimit(t *testing.T) {
	atLimit := strings.Repeat("a=1&", maxQueryParams-1) + "a=1"
	if got := strings.Count(atLimit, "&") + 1; got != maxQueryParams {
		t.Fatalf("corpus bug: %d segments, want %d", got, maxQueryParams)
	}
	got := linkQueryParams(atLimit)
	if len(got) != 1 || got["a"] != "1" {
		t.Fatalf("linkQueryParams(at limit) = %#v, want map[a:1]", got)
	}

	pastLimit := atLimit + "&a=1"
	want := derivedFold(stdlibQueryValues(pastLimit))
	if len(want) != 0 {
		t.Fatalf("stdlib accepted %d params past the limit; test premise is wrong", len(want))
	}
	if got := linkQueryParams(pastLimit); !reflect.DeepEqual(got, want) {
		t.Fatalf("linkQueryParams(past limit) = %#v, want %#v", got, want)
	}
}
