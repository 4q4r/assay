package checker

import (
	"context"
	"testing"
)

// Disjoint 500-port benchmark band (production 18500-18999, cli 21800-21999,
// core 22900-22999, checker tests 28500-28799, probe tests 29500-29799).
const (
	benchBandMin = 27500
	benchBandMax = 27999
)

// BenchmarkPortAllocatorReserveRelease measures a single 20-port batch
// reservation and release on a 500-port band (the production defaults:
// band 500, threads 20, effective chunk 20).
func BenchmarkPortAllocatorReserveRelease(b *testing.B) {
	a := newPortAllocator(benchBandMin, benchBandMax)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ports, _, err := a.reserve(ctx, 20)
		if err != nil {
			b.Fatal(err)
		}
		a.release(ports)
	}
}

// BenchmarkPortAllocatorParallel20x20 measures the production concurrency
// shape: 20 concurrent workers reserving and releasing 20-port chunks out of
// a 500-port band (400 ports peak demand, 100 ports headroom).
func BenchmarkPortAllocatorParallel20x20(b *testing.B) {
	a := newPortAllocator(benchBandMin, benchBandMax)
	ctx := context.Background()
	b.SetParallelism(20)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ports, _, err := a.reserve(ctx, 20)
			if err != nil {
				b.Error(err)
				return
			}
			a.release(ports)
		}
	})
}
