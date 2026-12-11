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

// TestProgressWritesSerializeUnderConcurrency pins the classifier's Progress
// writer contract. One wave classifies nodes on concurrent goroutines (the
// per-node logUnlock and logNode lines are written from the battery
// goroutine) while the node-budget watchdog writes straight from
// ClassifyNode's own goroutine, so a caller-supplied io.Writer is written
// concurrently. With a plain bytes.Buffer this test trips the race detector
// on main; NewClassifier's serializing wrapper must keep every write whole,
// so the exact multiset of emitted lines has to survive intact.
func TestProgressWritesSerializeUnderConcurrency(t *testing.T) {
	var buf bytes.Buffer
	clf := NewClassifier(ClassifyInput{Progress: &buf})

	const (
		workers = 8
		rounds  = 25
	)

	status := &model.MediaUnlockStatus{
		ChatGPT: "yes", Netflix: "no", YouTubeRegion: "DE", Disney: "blocked", TikTok: "yes",
	}

	perWorker := make([][]string, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			mine := make([]string, 0, rounds*3)
			for i := range rounds {
				// The three production write paths all share c.in.Progress:
				// the budget watchdog's direct Fprintf, the per-node geo line
				// and the unlock evidence line.
				direct := fmt.Sprintf("classify: direct-%d-%d (host-%d): battery exceeded the budget — skipping\n", w, i, w)
				_, _ = fmt.Fprintf(clf.in.Progress, "classify: direct-%d-%d (host-%d): battery exceeded the budget — skipping\n", w, i, w)

				key, host := fmt.Sprintf("node-%d-%d", w, i), fmt.Sprintf("host-%d-%d", w, i)
				detail := fmt.Sprintf("ladder exhausted %d-%d", w, i)
				clf.logNode(&model.Node{Key: key, Host: host}, NodeReport{Class: ClassUnknown, Detail: detail})
				geoLine := fmt.Sprintf("geo: %s (%s): UNKNOWN geo — %s (node stays usable; geo fields preserved)\n", key, host, detail)

				exitIP := fmt.Sprintf("198.51.100.%d", w+1)
				logUnlock(clf.in.Progress, exitIP, status, nil, nil, time.Second)
				unlockLine := fmt.Sprintf("unlock: %s chatgpt=yes netflix=no youtube=DE disney=blocked tiktok=yes risk=-1 type=unchecked\n", exitIP)

				mine = append(mine, direct, geoLine, unlockLine)
			}
			perWorker[w] = mine
		}(w)
	}
	close(start)
	wg.Wait()

	expected := make([]string, 0, workers*rounds*3)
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
