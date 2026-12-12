package rotate

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseJSONPathIndices pins the dotted `[n]` grammar: member names with
// repeated indices, and a loud error for every malformed shape.
func TestParseJSONPathIndices(t *testing.T) {
	path, err := parseJSONPath("limits[0].reset[2]")
	require.NoError(t, err)
	require.Len(t, path, 2)
	assert.Equal(t, "limits", path[0].name)
	assert.Equal(t, []int{0}, path[0].indices)
	assert.Equal(t, "reset", path[1].name)
	assert.Equal(t, []int{2}, path[1].indices)

	multi, err := parseJSONPath("a[0][1]")
	require.NoError(t, err)
	require.Len(t, multi, 1)
	assert.Equal(t, []int{0, 1}, multi[0].indices)

	for _, raw := range []string{"", "a..b", "[0]", "a[", "a[x]", "a[0]b", "a[-1]"} {
		_, err := parseJSONPath(raw)
		assert.Error(t, err, "%q must be rejected", raw)
	}
}

// TestExtractJSONPathValues pins body{json_path}: indices, textual numbers,
// missing paths, non-scalar values and undecodable bodies.
func TestExtractJSONPathValues(t *testing.T) {
	path, err := parseJSONPath("data.items[1].retry_after")
	require.NoError(t, err)
	value, _, ok := extractJSONPathValue(
		[]byte(`{"data":{"items":[{"retry_after":1},{"retry_after":"45"}]}}`), path)
	require.True(t, ok)
	assert.Equal(t, "45", value)

	numberPath, err := parseJSONPath("resets[0]")
	require.NoError(t, err)
	value, _, ok = extractJSONPathValue([]byte(`{"resets":[1893456000]}`), numberPath)
	require.True(t, ok)
	assert.Equal(t, "1893456000", value, "numbers keep their textual form")

	missing, err := parseJSONPath("data.items[5]")
	require.NoError(t, err)
	_, reason, ok := extractJSONPathValue([]byte(`{"data":{"items":[1]}}`), missing)
	assert.False(t, ok)
	assert.Equal(t, extractReasonMissingPath, reason)

	objectPath, err := parseJSONPath("data")
	require.NoError(t, err)
	_, reason, ok = extractJSONPathValue([]byte(`{"data":{"x":1}}`), objectPath)
	assert.False(t, ok)
	assert.Equal(t, extractReasonMissingValue, reason, "an object is not an extractable scalar")

	_, reason, ok = extractJSONPathValue([]byte(`not json`), path)
	assert.False(t, ok)
	assert.Equal(t, extractReasonMissingPath, reason)
}

// TestExtractRegexSingleCapture pins the one-group RE2 contract: exactly one
// capture group compiles, zero or multiple groups are rejected, and a body
// without a match reports missing_regex.
func TestExtractRegexSingleCapture(t *testing.T) {
	compiled, err := compileExtractRegex(`retry_after=(\d+)`)
	require.NoError(t, err)
	match := compiled.FindSubmatch([]byte("x retry_after=120 y"))
	require.Len(t, match, 2)
	assert.Equal(t, "120", string(match[1]))

	for _, pattern := range []string{`retry_after=\d+`, `(a)(b)`, `(`} {
		_, err := compileExtractRegex(pattern)
		require.Error(t, err, "%q must be rejected", pattern)
	}

	spec := &extractSpec{source: extractSourceBody, regex: compiled, format: extractFormatDuration}
	value, _, ok := extractValue(&Facts{BodyPrefix: []byte("retry_after=33")}, spec)
	require.True(t, ok)
	assert.Equal(t, "33", value)

	_, reason, ok := extractValue(&Facts{BodyPrefix: []byte("nothing here")}, spec)
	assert.False(t, ok)
	assert.Equal(t, extractReasonMissingRegex, reason)
}

// TestExtractHeaderCaseInsensitive pins the case-insensitive header selector,
// including a non-canonical map key copied from a provider.
func TestExtractHeaderCaseInsensitive(t *testing.T) {
	lower := http.Header{"retry-after": {"90"}}
	assert.Equal(t, "90", headerValue(lower, "Retry-After"))
	assert.Equal(t, "90", headerValue(lower, "retry-after"))
	assert.Empty(t, headerValue(lower, "X-Other"))

	canonical := http.Header{"Retry-After": {"30"}}
	assert.Equal(t, "30", headerValue(canonical, "retry-after"))
}

// TestExtractFormatErrors pins malformed values per format: they are
// unparsable, not silently replaced.
func TestExtractFormatErrors(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	spec := func(format string) *extractSpec {
		return &extractSpec{format: format, clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour}
	}
	cases := []struct {
		format string
		raw    string
	}{
		{extractFormatDuration, "soon"},
		{extractFormatDuration, ""},
		{extractFormatRetryAfter, "-5"},
		{extractFormatRetryAfter, "soon"},
		{extractFormatUnix, "soon"},
		{extractFormatRFC3339, "soon"},
		{extractFormatHTTPDate, "soon"},
		{"bogus", "10"},
	}
	for _, testCase := range cases {
		_, err := parseInstant(testCase.raw, spec(testCase.format), now)
		assert.Error(t, err, "format %s with %q must fail", testCase.format, testCase.raw)
	}
}

// TestExtractDueSkewAndClamps pins the §6.5.5 application rules: the absolute
// skew band, past→now, min/max clamps and the missing-value reason.
func TestExtractDueSkewAndClamps(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	spec := &extractSpec{
		source: extractSourceHeader, name: "Retry-After", format: extractFormatHTTPDate,
		scope: "node", clockSkew: 5 * time.Second, maxClockSkew: 24 * time.Hour,
	}
	facts := func(value string) *Facts {
		return &Facts{Headers: http.Header{"Retry-After": {value}}}
	}

	due, _, ok := spec.extractDue(facts(now.Add(2*time.Hour).Format(http.TimeFormat)), now)
	require.True(t, ok)
	assert.Equal(t, now.Add(2*time.Hour), due)

	_, reason, ok := spec.extractDue(facts(now.Add(25*time.Hour).Format(http.TimeFormat)), now)
	assert.False(t, ok)
	assert.Equal(t, extractReasonClockSkew, reason, "beyond max_clock_skew is malformed")

	due, _, ok = spec.extractDue(facts(now.Add(-time.Hour).Format(http.TimeFormat)), now)
	require.True(t, ok)
	assert.Equal(t, now, due, "a past instant clamps to now")

	headerless := &extractSpec{
		source: extractSourceHeader, name: "Retry-After", format: extractFormatRetryAfter,
	}
	_, reason, ok = headerless.extractDue(&Facts{}, now)
	assert.False(t, ok)
	assert.Equal(t, extractReasonMissingHeader, reason)

	minMax := &extractSpec{
		source: extractSourceHeader, name: "Retry-After", format: extractFormatRetryAfter,
		min: 30 * time.Second, max: time.Minute, maxClockSkew: 24 * time.Hour,
	}
	due, _, ok = minMax.extractDue(facts("5"), now)
	require.True(t, ok)
	assert.Equal(t, now.Add(30*time.Second), due, "min raises a short delay")
	due, _, ok = minMax.extractDue(facts("600"), now)
	require.True(t, ok)
	assert.Equal(t, now.Add(time.Minute), due, "max lowers a long delay")

	unparsable := headerless
	_, reason, ok = unparsable.extractDue(facts("not-a-date"), now)
	assert.False(t, ok)
	assert.Equal(t, extractReasonUnparsable, reason)
}

// TestExtractGatePlanFields pins when a plan carries gate fields: node scope
// never gates, pool/global scopes produce the (scope, gate) pair.
func TestExtractGatePlanFields(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	facts := &Facts{Headers: http.Header{"Retry-After": {"30"}}}
	policy := func(scope string) *Policy {
		return &Policy{
			Name: "provider", Kind: PolicyExtract, From: "trigger", OnMissing: "evict",
			Extract: &extractSpec{
				source: extractSourceHeader, name: "Retry-After",
				format: extractFormatRetryAfter, scope: scope, gate: "provider-a",
				maxClockSkew: 24 * time.Hour,
			},
		}
	}

	node := policy("node").Plan(PlanContext{Now: now, TriggerFacts: facts})
	assert.Empty(t, node.GateScope)
	assert.Empty(t, node.GateName)

	for _, scope := range []string{"pool", "global"} {
		plan := policy(scope).Plan(PlanContext{Now: now, TriggerFacts: facts})
		assert.Equal(t, scope, plan.GateScope)
		assert.Equal(t, "provider-a", plan.GateName)
	}
}

// TestExtractClockSkewBand pins the absolute-format clock_skew band: an
// instant within |parsed-now| <= clock_skew clamps to now before the min/max
// clamp, while a zero band keeps the parsed instant.
func TestExtractClockSkewBand(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	facts := func(instant time.Time) *Facts {
		return &Facts{Headers: http.Header{
			"X-Reset": {strconv.FormatInt(instant.Unix(), 10)},
		}}
	}

	// A zero band must not absorb the parsed instant.
	zeroBand := &extractSpec{
		source: extractSourceHeader, name: "X-Reset", format: extractFormatUnix,
		maxClockSkew: 24 * time.Hour,
	}
	due, _, ok := zeroBand.extractDue(facts(now.Add(3*time.Second)), now)
	require.True(t, ok)
	assert.True(t, due.Equal(now.Add(3*time.Second)), "a zero band keeps the parsed instant")

	// The compiled config path must carry the configured band, not a default.
	built, err := buildExtractSpec(&config.ExtractPolicyConfig{
		Source: "header", Name: "X-Reset", Format: "unix",
		ClockSkew: dur(10 * time.Second),
	})
	require.NoError(t, err)
	policy := &Policy{Kind: PolicyExtract, Extract: built}
	policy.applyExtractDefaults()
	require.Equal(t, 10*time.Second, policy.Extract.clockSkew)

	due, _, ok = policy.Extract.extractDue(facts(now.Add(8*time.Second)), now)
	require.True(t, ok)
	assert.Equal(t, now, due, "an instant inside the configured band clamps to now")

	due, _, ok = policy.Extract.extractDue(facts(now.Add(20*time.Second)), now)
	require.True(t, ok)
	assert.True(t, due.Equal(now.Add(20*time.Second)), "an instant outside the band keeps its value")
}
