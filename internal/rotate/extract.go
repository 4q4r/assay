package rotate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Extract sources and formats (§6.5.5). The config validator owns the closed
// sets; these constants name the runtime branches.
const (
	extractSourceHeader = "header"
	extractSourceBody   = "body"

	extractFormatDuration   = "duration"
	extractFormatRetryAfter = "retry_after"
	extractFormatUnix       = "unix"
	extractFormatRFC3339    = "rfc3339"
	extractFormatHTTPDate   = "http_date"

	extractReasonMissingHeader = "missing_header"
	extractReasonMissingPath   = "missing_path"
	extractReasonMissingRegex  = "missing_regex"
	extractReasonUnparsable    = "unparsable"
	extractReasonClockSkew     = "clock_skew"
	extractReasonMissingValue  = "missing_value"
	extractReasonRequestError  = "request_error"
	extractReasonAwaiting      = "awaiting_response"

	extractUnixMillisecondCutoff = int64(1_000_000_000_000)
)

// pathSegment is one dotted json_path step: a member name plus any [n]
// indices applied to it (`limits[0].reset` is two segments).
type pathSegment struct {
	name    string
	indices []int
}

// regexpWrapper is the compiled extract pattern. It is an alias so the test
// API can name the compiled type without exposing regexp internals.
type regexpWrapper = regexp.Regexp

// extractSpec is the compiled selector/parser pair. Exactly one selector is
// set: a header name, a json path, or a single-group RE2 regex over the body
// prefix.
type extractSpec struct {
	source       string
	name         string
	jsonPath     []pathSegment
	regex        *regexpWrapper
	format       string
	scope        string
	gate         string
	min          time.Duration
	max          time.Duration
	clockSkew    time.Duration
	maxClockSkew time.Duration
}

// compileExtractRegex compiles the one-capture-group RE2 pattern and enforces
// the single-group contract loudly (the config validator already does; a
// bypassing caller must not get a different evaluator).
func compileExtractRegex(pattern string) (*regexpWrapper, error) {
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("rotate: compile extract regex %q: %w", pattern, err)
	}
	if compiled.NumSubexp() != 1 {
		return nil, fmt.Errorf(
			"rotate: extract regex %q must have exactly one capture group, got %d",
			pattern, compiled.NumSubexp())
	}
	return compiled, nil
}

// parseJSONPath parses the dotted `[n]` grammar of §6.5.5 into segments. An
// empty segment, an unclosed bracket, or a non-numeric index is an error.
func parseJSONPath(raw string) ([]pathSegment, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("rotate: extract json_path must not be empty")
	}
	tokens := strings.Split(raw, ".")
	segments := make([]pathSegment, 0, len(tokens))
	for _, token := range tokens {
		segment, err := parseJSONPathToken(token)
		if err != nil {
			return nil, err
		}
		segments = append(segments, segment)
	}
	return segments, nil
}

func parseJSONPathToken(token string) (pathSegment, error) {
	if token == "" {
		return pathSegment{}, fmt.Errorf("rotate: extract json_path %q has an empty segment", token)
	}
	nameEnd := strings.IndexByte(token, '[')
	if nameEnd < 0 {
		return pathSegment{name: token}, nil
	}
	if nameEnd == 0 {
		return pathSegment{}, fmt.Errorf("rotate: extract json_path segment %q has no member name", token)
	}
	segment := pathSegment{name: token[:nameEnd]}
	rest := token[nameEnd:]
	for rest != "" {
		if rest[0] != '[' {
			return pathSegment{}, fmt.Errorf("rotate: extract json_path segment %q has trailing data", token)
		}
		closeAt := strings.IndexByte(rest, ']')
		if closeAt < 0 {
			return pathSegment{}, fmt.Errorf("rotate: extract json_path segment %q has an unclosed index", token)
		}
		index, err := strconv.Atoi(rest[1:closeAt])
		if err != nil || index < 0 {
			return pathSegment{}, fmt.Errorf("rotate: extract json_path segment %q has an invalid index", token)
		}
		segment.indices = append(segment.indices, index)
		rest = rest[closeAt+1:]
	}
	return segment, nil
}

// extractValue reads the raw selector value from the observed response. The
// second result is the documented on_missing reason when no value exists.
func extractValue(facts *Facts, spec *extractSpec) (string, string, bool) {
	if facts == nil {
		return "", extractReasonMissingValue, false
	}
	switch spec.source {
	case extractSourceHeader:
		value := headerValue(facts.Headers, spec.name)
		if value == "" {
			return "", extractReasonMissingHeader, false
		}
		return value, "", true
	case extractSourceBody:
		if spec.regex != nil {
			match := spec.regex.FindSubmatch(facts.BodyPrefix)
			if len(match) != 2 {
				return "", extractReasonMissingRegex, false
			}
			return string(match[1]), "", true
		}
		return extractJSONPathValue(facts.BodyPrefix, spec.jsonPath)
	default:
		return "", extractReasonMissingValue, false
	}
}

// headerValue reads a header case-insensitively. Header.Get is canonical, so
// a Header value built by hand with a non-canonical key (common in tests and
// in code that copies a provider map) still resolves.
func headerValue(headers http.Header, name string) string {
	if value := headers.Get(name); value != "" {
		return value
	}
	for key, values := range headers {
		if len(values) == 0 || !strings.EqualFold(key, name) {
			continue
		}
		return values[0]
	}
	return ""
}

// extractJSONPathValue walks the decoded body. Numbers stay textual so a unix
// timestamp never loses precision through float64.
func extractJSONPathValue(body []byte, path []pathSegment) (string, string, bool) {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return "", extractReasonMissingPath, false
	}
	current := root
	for _, segment := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return "", extractReasonMissingPath, false
		}
		current, ok = object[segment.name]
		if !ok {
			return "", extractReasonMissingPath, false
		}
		for _, index := range segment.indices {
			array, ok := current.([]any)
			if !ok || index >= len(array) {
				return "", extractReasonMissingPath, false
			}
			current = array[index]
		}
	}
	value, ok := scalarText(current)
	if !ok {
		return "", extractReasonMissingValue, false
	}
	return value, "", true
}

// scalarText renders a JSON scalar. Objects and arrays are not extractable
// values (their textual form would parse as nonsense downstream).
func scalarText(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case json.Number:
		return typed.String(), true
	case bool:
		return strconv.FormatBool(typed), true
	case nil:
		return "", false
	default:
		return "", false
	}
}

// parseInstant parses one raw value per §6.5.5. The returned instant is
// absolute for unix/rfc3339/http_date and for an HTTP-date retry_after;
// duration and numeric retry_after are relative to now.
func parseInstant(raw string, spec *extractSpec, now time.Time) (time.Time, error) {
	instant, _, err := parseInstantTyped(raw, spec, now)
	return instant, err
}

func parseInstantTyped(raw string, spec *extractSpec, now time.Time) (time.Time, bool, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return time.Time{}, false, fmt.Errorf("rotate: extract %s value is empty", spec.format)
	}
	switch spec.format {
	case extractFormatDuration:
		instant, err := parseDurationValue(value, now)
		return instant, false, err
	case extractFormatRetryAfter:
		return parseRetryAfterValue(value, now)
	case extractFormatUnix:
		instant, err := parseUnixValue(value)
		return instant, true, err
	case extractFormatRFC3339:
		instant, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return time.Time{}, true, fmt.Errorf("rotate: parse rfc3339 %q: %w", value, err)
		}
		return instant, true, nil
	case extractFormatHTTPDate:
		instant, err := http.ParseTime(value)
		if err != nil {
			return time.Time{}, true, fmt.Errorf("rotate: parse http_date %q: %w", value, err)
		}
		return instant, true, nil
	default:
		return time.Time{}, false, fmt.Errorf("rotate: unsupported extract format %q", spec.format)
	}
}

func parseDurationValue(value string, now time.Time) (time.Time, error) {
	if duration, err := time.ParseDuration(value); err == nil {
		return now.Add(duration), nil
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("rotate: parse duration %q: %w", value, err)
	}
	return now.Add(time.Duration(seconds) * time.Second), nil
}

func parseRetryAfterValue(value string, now time.Time) (time.Time, bool, error) {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return time.Time{}, false, fmt.Errorf("rotate: retry_after %q is negative", value)
		}
		return now.Add(time.Duration(seconds) * time.Second), false, nil
	}
	instant, err := http.ParseTime(value)
	if err != nil {
		return time.Time{}, true, fmt.Errorf("rotate: parse retry_after %q: %w", value, err)
	}
	return instant, true, nil
}

func parseUnixValue(value string) (time.Time, error) {
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("rotate: parse unix %q: %w", value, err)
	}
	if number >= extractUnixMillisecondCutoff {
		return time.UnixMilli(number), nil
	}
	return time.Unix(number, 0), nil
}

// isExtractFailureReason reports whether a plan reason names an extraction
// failure (§6.5.5). Every such plan is counted and logged regardless of the
// resulting action, including the fallback and trigger release paths.
// extractReasonAwaiting is deliberately excluded (R54): it marks the normal
// from=request extract plan issued on a clean release, not a failure.
func isExtractFailureReason(reason string) bool {
	switch reason {
	case extractReasonMissingHeader,
		extractReasonMissingPath,
		extractReasonMissingRegex,
		extractReasonMissingValue,
		extractReasonUnparsable,
		extractReasonClockSkew,
		extractReasonRequestError:
		return true
	default:
		return false
	}
}

// extractDue applies the parsed value with the documented skew and clamp
// rules. It returns the on_missing reason when the value is unusable.
func (spec *extractSpec) extractDue(facts *Facts, now time.Time) (time.Time, string, bool) {
	raw, reason, ok := extractValue(facts, spec)
	if !ok {
		return time.Time{}, reason, false
	}
	instant, absolute, err := parseInstantTyped(raw, spec, now)
	if err != nil {
		return time.Time{}, extractReasonUnparsable, false
	}
	if absolute {
		if spec.clockSkew > 0 && withinClockSkew(instant, now, spec.clockSkew) {
			instant = now
		}
		if spec.maxClockSkew > 0 {
			skew := instant.Sub(now)
			if skew < 0 {
				skew = -skew
			}
			if skew > spec.maxClockSkew {
				return time.Time{}, extractReasonClockSkew, false
			}
		}
	}
	return spec.clampDue(instant, now), "", true
}

// withinClockSkew reports |instant - now| <= band.
func withinClockSkew(instant, now time.Time, band time.Duration) bool {
	skew := instant.Sub(now)
	if skew < 0 {
		skew = -skew
	}
	return skew <= band
}

// clampDue implements due = clamp(parsed, now+min, now+max); a past instant
// clamps to now and max = 0 means no upper clamp.
func (spec *extractSpec) clampDue(instant, now time.Time) time.Time {
	due := instant
	if due.Before(now) {
		due = now
	}
	if spec.min > 0 {
		lower := now.Add(spec.min)
		if due.Before(lower) {
			due = lower
		}
	}
	if spec.max > 0 {
		upper := now.Add(spec.max)
		if due.After(upper) {
			due = upper
		}
	}
	return due
}
