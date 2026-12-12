package mimicry

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chromeUA and firefoxUA are realistic full User-Agent strings; only their
// product tokens matter to the consistency check.
const (
	chromeUA  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	edgeUA    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
	firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	safariUA  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"
)

// TestUAMismatchLogsButDoesNotChangeProfile pins §15.6.2: the consistency
// event is observational. The capture's family and every policy decision stay
// exactly as they were, and an absent/unknown UA is neutral.
func TestUAMismatchLogsButDoesNotChangeProfile(t *testing.T) {
	capture := &Capture{
		Verdict: VerdictReplayable,
		Family:  FamilyFirefox,
		SNI:     "example.com",
		ALPN:    []string{"h2", "http/1.1"},
	}
	before := *capture
	before.ALPN = slices.Clone(capture.ALPN)

	cases := []struct {
		name     string
		ua       string
		claimed  string
		mismatch bool
	}{
		{name: "absent", ua: "", claimed: "", mismatch: false},
		{name: "unknown", ua: "curl/8.9.0", claimed: "", mismatch: false},
		{name: "same-family", ua: firefoxUA, claimed: FamilyFirefox, mismatch: false},
		{name: "chrome-on-firefox", ua: chromeUA, claimed: FamilyChromium, mismatch: true},
		{name: "edge-is-chromium", ua: edgeUA, claimed: FamilyChromium, mismatch: true},
		{name: "safari-on-firefox", ua: safariUA, claimed: FamilySafari, mismatch: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claimed, mismatch := UAMismatch(capture, tc.ua)
			assert.Equal(t, tc.claimed, claimed)
			assert.Equal(t, tc.mismatch, mismatch)

			// Nothing about the capture changes, and the decision is stable.
			assert.Equal(t, before.Family, capture.Family)
			assert.Equal(t, before.SNI, capture.SNI)
			assert.Equal(t, before.ALPN, capture.ALPN)
			assert.Equal(t, before.Verdict, capture.Verdict)
			action, err := Decide(capture, "", false)
			require.NoError(t, err)
			assert.Equal(t, ActionReplay, action)
		})
	}

	// Chrome and Edge share Chromium: no mismatch against a Chromium capture.
	chromium := &Capture{Verdict: VerdictReplayable, Family: FamilyChromium}
	claimed, mismatch := UAMismatch(chromium, chromeUA)
	assert.Equal(t, FamilyChromium, claimed)
	assert.False(t, mismatch)
	claimed, mismatch = UAMismatch(chromium, edgeUA)
	assert.Equal(t, FamilyChromium, claimed)
	assert.False(t, mismatch)

	// An unknown capture family cannot produce a mismatch: there is nothing to
	// compare against and nothing is inferred.
	claimed, mismatch = UAMismatch(&Capture{Family: FamilyUnknown}, chromeUA)
	assert.Equal(t, FamilyChromium, claimed)
	assert.False(t, mismatch)
	assert.Empty(t, UAFamily(""))
	assert.Empty(t, UAFamily("some-random-client/1.0"))
}

// TestCheckNegotiatedALPNRule pins the unit half of R68: a non-h2 origin
// selection is accepted only when the client offered exactly that protocol.
func TestCheckNegotiatedALPNRule(t *testing.T) {
	require.NoError(t, CheckNegotiatedALPN([]string{"h2", "http/1.1"}, "h2"))
	require.NoError(t, CheckNegotiatedALPN([]string{"http/1.1"}, "http/1.1"))
	require.NoError(t, CheckNegotiatedALPN(nil, ""))

	cases := []struct {
		name       string
		captured   []string
		negotiated string
	}{
		{name: "h1-selected-from-mixed-list", captured: []string{"h2", "http/1.1"}, negotiated: "http/1.1"},
		{name: "unoffered-protocol", captured: []string{"h2"}, negotiated: "h3"},
		{name: "empty-selection-from-alpn", captured: []string{"h2", "http/1.1"}, negotiated: ""},
		{name: "selection-from-no-offer", captured: nil, negotiated: "http/1.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckNegotiatedALPN(tc.captured, tc.negotiated)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrALPNMismatch))
			assert.Equal(t, ClassALPN, ClassOf(err))
		})
	}
}

// TestReplayLateDegradesToFail pins §15.5 step 6: passthrough is only possible
// before the client handshake; afterwards it is a classified failure.
func TestReplayLateDegradesToFail(t *testing.T) {
	capture := &Capture{Verdict: VerdictPSK}

	action, err := DecideAfterHandshake(capture, "", false)
	require.Error(t, err)
	assert.Equal(t, ActionFail, action)
	assert.True(t, errors.Is(err, ErrPassthroughLate))
	assert.Equal(t, ClassPolicy, ClassOf(err))
	assert.Contains(t, err.Error(), "reason=late")

	// A replayable capture is unaffected by the late rule.
	action, err = DecideAfterHandshake(&Capture{Verdict: VerdictReplayable}, "", false)
	require.NoError(t, err)
	assert.Equal(t, ActionReplay, action)

	// The explicit fail policy is a classified policy error naming verdict and
	// policy, which rotation maps to 502.
	err = FailError(capture, PolicyFail)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotReplayable))
	assert.Equal(t, ClassPolicy, ClassOf(err))
	assert.Contains(t, err.Error(), "verdict=psk policy=fail")
}

// TestReplayRejectsUnsupportedHello covers the decision surface for hellos the
// replay layer refuses: there is no Go-TLS fallback and no silent profile.
func TestReplayRejectsUnsupportedHello(t *testing.T) {
	for _, verdict := range []string{VerdictECH, VerdictPSK, VerdictSplit, VerdictUnparseable} {
		t.Run(verdict, func(t *testing.T) {
			capture := &Capture{Verdict: verdict, SNI: "localhost"}
			action, err := Decide(capture, PolicyFail, false)
			require.NoError(t, err)
			assert.Equal(t, ActionFail, action)

			action, err = Decide(capture, PolicyPassthrough, false)
			require.NoError(t, err)
			assert.Equal(t, ActionPassthrough, action)

			action, err = Decide(capture, PolicyProfile, false)
			require.Error(t, err)
			assert.Equal(t, ActionFail, action)
			assert.Contains(t, err.Error(), KeyProfile)
		})
	}

	// An unknown policy is rejected instead of guessed.
	_, err := Decide(&Capture{Verdict: VerdictReplayable}, "downgrade", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), KeyOnReplayFailure)
}

// TestNomimicryGate is the runtime half of the two-layer build gate. In the
// default build the shim resolves profiles; in the `nomimicry` build every
// method reports ErrUnsupported and an enabled configuration names the key to
// turn off. It runs in both builds.
func TestNomimicryGate(t *testing.T) {
	profile, err := New(true).ResolveProfile("chrome")
	if errors.Is(err, ErrUnsupported) {
		// -tags nomimicry: the stub build must explain itself.
		assert.Contains(t, err.Error(), KeyEnabled)
		assert.Contains(t, err.Error(), "-tags nomimicry")
		assert.Empty(t, profile.Name)

		_, captureErr := New(true).Capture(nil)
		assert.True(t, errors.Is(captureErr, ErrUnsupported))

		_, replayErr := New(true).ReplayDial(context.Background(), nil, "localhost:443", nil)
		assert.True(t, errors.Is(replayErr, ErrUnsupported))

		_, h2Err := New(true).H2Client(nil)
		assert.True(t, errors.Is(h2Err, ErrUnsupported))
		return
	}

	require.NoError(t, err)
	assert.Equal(t, "chrome", profile.Name)
	assert.Equal(t, FamilyChromium, profile.Family)

	// A disabled shim refuses work in every build: rotation only calls it when
	// mimicry is enabled.
	_, err = New(false).ResolveProfile("chrome")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrUnsupported))
}
