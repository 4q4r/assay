// Query parsing seam for the link targets (allocation audit F8a). The
// reference behavior is net/url.URL.Query() — a map[string][]string — folded
// into the single retained map[string]string that model.Node keeps for the
// lifetime of the wave. For every real link the intermediate value-slice map
// is discarded immediately, so it is pure garbage: ~8 allocations and ~470 B
// per link on the 50k corpus. This file parses the raw query once, directly
// into the retained map, and re-derives the exact same values.

package parse

import (
	"net/url"
	"strings"
)

// maxQueryParams mirrors net/url's defaultMaxParams (Go 1.27): parseQuery
// refuses a query with more "&"-separated segments, and URL.Query() then
// returns an EMPTY map because it drops the error. Queries past this limit
// take the stdlib path below instead of replicating the cap, which also keeps
// the GODEBUG urlmaxqueryparams override exact.
const maxQueryParams = 10000

// linkQueryParams parses a share link's raw query into the folded param map
// linkTarget returns. It reproduces net/url.URL.Query() plus linkTarget's
// folding in ONE pass, so the map[string][]string never materializes.
//
// Preserved exactly, segment by segment:
//   - the query is split on "&";
//   - a segment containing ";" anywhere is skipped (the pre-Go-1.17
//     separator policy net/url still applies);
//   - an empty segment is skipped;
//   - the segment is cut at the FIRST "=", so a bare key carries "";
//   - key and value are QueryUnescaped, "+" decodes to a space, and a segment
//     whose key OR value fails to unescape is skipped while the remaining
//     segments still parse (Query() ignores the error and keeps what parsed);
//   - per EXACT key spelling the first occurrence wins (url.Values order);
//   - case-variant spellings fold into the lowercased key keeping the
//     lexicographically smaller first value (linkTarget's determinism rule,
//     review finding 13);
//   - the result is never nil, even for an empty query.
//
// The one case the single pass cannot decide on its own is a second spelling
// of a key already in the map: whether it repeats the same exact spelling
// (first occurrence wins) or a case variant (minimum wins) depends on the
// spelling that produced the stored value, which the retained map no longer
// carries. Real links have no duplicate keys, so the pass restarts on the
// reference path in that rare case instead of paying per-key tracking on
// every line.
func linkQueryParams(rawQuery string) map[string]string {
	segments := strings.Count(rawQuery, "&") + 1
	if segments > maxQueryParams {
		return foldQueryValues(stdlibQueryValues(rawQuery))
	}
	var params map[string]string
	rest := rawQuery
	for len(rest) > 0 {
		var pair string
		if i := strings.IndexByte(rest, '&'); i >= 0 {
			pair, rest = rest[:i], rest[i+1:]
		} else {
			pair, rest = rest, ""
		}
		if pair == "" || strings.IndexByte(pair, ';') >= 0 {
			continue
		}
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			continue
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			continue
		}
		lower := strings.ToLower(key)
		if _, seen := params[lower]; seen {
			return foldQueryValues(stdlibQueryValues(rawQuery))
		}
		if params == nil {
			params = make(map[string]string, segments)
		}
		params[lower] = value
	}
	if params == nil {
		return map[string]string{}
	}
	return params
}

// stdlibQueryValues is URL.Query() on a raw query: ParseQuery's values with
// its error discarded — the reference input of linkTarget's folding.
func stdlibQueryValues(rawQuery string) url.Values {
	return (&url.URL{RawQuery: rawQuery}).Query()
}

// foldQueryValues applies linkTarget's folding to stdlib-parsed values: the
// first value per exact key spelling, then the lexicographically smallest
// first value across case variants, keyed by the lowercased spelling. It is
// the reference semantics for the paths the single pass declines, and it is
// a verbatim extraction of the pre-F8a linkTarget body.
func foldQueryValues(values url.Values) map[string]string {
	params := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) == 0 {
			continue
		}
		key := strings.ToLower(k)
		if existing, seen := params[key]; seen {
			if existing <= v[0] {
				continue
			}
		}
		params[key] = v[0]
	}
	return params
}
