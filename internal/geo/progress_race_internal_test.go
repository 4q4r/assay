package geo

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"assay/internal/model"
)

// TestProgressWritesSerializeUnderConcurrency pins the per-Write serialization
// of one classifier's ClassifyInput.Progress wrapper. Each goroutine drives
// the production per-node writers — logNode's geo line and both logUnlock
// lines (the status line and the evidence tail) — plus a direct sink write
// using the budget path's format, so a plain bytes.Buffer sink would trip the
// race detector and lose bytes without the wrapper. Assertions cover per-line
// integrity and exact totals; the test does not claim per-call atomicity
// (logUnlock emits two separate lines) and does not serialize other
// subsystems that share the same sink.
//
// The budget line here is synthesized: the real ClassifyNode watchdog write is
// covered end-to-end by TestClassifyNodeReturnsBoundedUnderBlackholedBatteryChannel
// (classify_budget_internal_test.go), including the wedged-battery harness.
func TestProgressWritesSerializeUnderConcurrency(t *testing.T) {
	var buf bytes.Buffer
	clf := NewClassifier(ClassifyInput{Progress: &buf})

	const (
		workers = 8
		rounds  = 25
	)

	status := &model.MediaUnlockStatus{
		ChatGPT: "yes", Netflix: "no", YouTubeRegion: "DE", Disney: "blocked", TikTok: "yes",
		BatteryVersion: UnlockBatteryVersion,
	}
	// A non-nil evidence drives logUnlock's second write; with ev == nil that
	// function returns after the status line and the evidence tail would never
	// be exercised.
	ev := &ExitEvidence{TunnelAlive: true, Consensus: 1}

	perWorker := make([][]string, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			mine := make([]string, 0, rounds*4)
			for i := range rounds {
				// These production write paths all share c.in.Progress: the
				// budget watchdog's direct Fprintf, the per-node geo line and
				// the two unlock lines.
				direct := fmt.Sprintf("classify: direct-%d-%d (host-%d): battery exceeded the budget — skipping\n", w, i, w)
				_, _ = fmt.Fprintf(clf.in.Progress, "classify: direct-%d-%d (host-%d): battery exceeded the budget — skipping\n", w, i, w)

				key, host := fmt.Sprintf("node-%d-%d", w, i), fmt.Sprintf("host-%d-%d", w, i)
				detail := fmt.Sprintf("ladder exhausted %d-%d", w, i)
				clf.logNode(&model.Node{Key: key, Host: host}, NodeReport{Class: ClassUnknown, Detail: detail})
				geoLine := fmt.Sprintf("geo: %s (%s): UNKNOWN geo — %s (node stays usable; geo fields preserved)\n", key, host, detail)

				exitIP := fmt.Sprintf("198.51.100.%d", w+1)
				logUnlock(clf.in.Progress, exitIP, status, nil, ev, time.Second)
				unlockLine := fmt.Sprintf("unlock: %s chatgpt=yes netflix=no youtube=DE disney=blocked tiktok=yes risk=-1 type=unchecked\n", exitIP)
				evidenceLine := fmt.Sprintf("unlock: %s evidence battery=v%d alive=true consensus=1 tmo=1s\n", exitIP, UnlockBatteryVersion)

				mine = append(mine, direct, geoLine, unlockLine, evidenceLine)
			}
			perWorker[w] = mine
		}(w)
	}
	close(start)
	wg.Wait()

	expected := make([]string, 0, workers*rounds*4)
	wantBytes := 0
	for _, lines := range perWorker {
		for _, line := range lines {
			expected = append(expected, line)
			wantBytes += len(line)
		}
	}

	got := buf.String()
	if len(got) != wantBytes {
		t.Fatalf("progress byte count = %d, want %d (a concurrent write was split, dropped or interleaved)", len(got), wantBytes)
	}
	if !strings.HasSuffix(got, "\n") {
		tail := got
		if len(tail) > 80 {
			tail = tail[len(tail)-80:]
		}
		t.Fatalf("progress output is not newline-terminated (tail %q)", tail)
	}
	lines := strings.Split(got, "\n")
	lines = lines[:len(lines)-1]
	if len(lines) != len(expected) {
		t.Fatalf("progress line count = %d, want %d", len(lines), len(expected))
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "classify: ") && !strings.HasPrefix(line, "geo: ") && !strings.HasPrefix(line, "unlock: ") {
			t.Fatalf("progress line lost its shape: %q", line)
		}
	}
	sort.Strings(lines)
	sort.Strings(expected)
	for i := range lines {
		if lines[i]+"\n" != expected[i] {
			t.Fatalf("progress line %d = %q, want %q", i, lines[i]+"\n", expected[i])
		}
	}
}
