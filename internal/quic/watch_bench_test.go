package quic

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkFlowWatcherActivity measures one watch() invocation absorbing a
// fixed number of activity events, the way the datagram pumps drive it in
// production. The events=1 and events=64 sub-benchmarks are the slope probe:
// a timer allocated per loop iteration grows linearly with the event count,
// a reused timer does not.
func BenchmarkFlowWatcherActivity(b *testing.B) {
	for _, events := range []int{1, 64} {
		b.Run(fmt.Sprintf("events=%d", events), func(b *testing.B) {
			harness := newWatcherHarness(time.Hour, 0)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				harness.watch(events)
			}
			b.StopTimer()
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*events), "ns/event")
		})
	}
}
