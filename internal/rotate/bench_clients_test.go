package rotate

// Client-path benchmarks (plan Task 7, design §8): the per-ip client hit path
// and the rotation moves, over the shared fake core. Nothing here touches the
// network outside the process: the numbers measure the engine's own work, and
// the override metrics pin that the steady-state paths never touch the core.

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"assay/internal/model"
	"assay/internal/pool"
)

// benchModeEngine builds a fully pinned engine in the given mode over the
// shared fakeCore. The engine gets `slots` slots and `nodes` published nodes
// (one node per slot when the counts are equal).
func benchModeEngine(b *testing.B, mode Mode, slots, nodes int) (*Engine, *fakeCore) {
	b.Helper()
	core := &fakeCore{}
	engine, err := New(EngineConfig{
		Slots:            slots,
		Mode:             mode,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       filepath.Join(b.TempDir(), "slot-secret"),
		FirstByteTimeout: DefaultFirstByteTimeout,
		RepinInterval:    DefaultRepinInterval,
	}, EngineDeps{Core: core, Clock: realClock{}, LogOut: io.Discard})
	if err != nil {
		b.Fatalf("engine: %v", err)
	}
	nodesList := make([]model.SelectedNode, 0, nodes)
	tags := make([]string, 0, nodes)
	for i := range nodes {
		tag := fmt.Sprintf("pool-bench-%02d", i+1)
		nodesList = append(nodesList, model.SelectedNode{Tag: tag, Key: tag + "-key", RTTMs: float64(10 * (i + 1))})
		tags = append(tags, tag)
	}
	engine.Update(&model.Selection{Nodes: nodesList}, nil, tags)
	if err := engine.ReapplyPins(context.Background()); err != nil {
		b.Fatalf("reapply pins: %v", err)
	}
	return engine, core
}

// startBenchClient drives one full client hit (assign, deliver, end) and
// returns the slot the client now owns.
func startBenchClient(engine *Engine, key ClientKey) *Slot {
	hit := engine.StartClientHit(context.Background(), key)
	slot, err := hit.NextSlot()
	if err != nil {
		return nil
	}
	hit.Report(slot, AttemptDelivered)
	hit.End()
	return slot
}

// BenchmarkClientSlotLookup measures the per-ip client hit path: one
// StartClientHit, its first slot, one delivered-byte Report and End per
// iteration, cycling over clients distinct client identities. The overrides
// metric must stay zero for every client count: a client that already owns
// its slot never pins (call 20), so the core's call count must not grow with
// the iterations — the benchmark fails when it does.
func BenchmarkClientSlotLookup(b *testing.B) {
	for _, clients := range []int{1, 16, 63} {
		b.Run(fmt.Sprintf("clients=%d", clients), func(b *testing.B) {
			engine, core := benchModeEngine(b, ModePerIP, 64, 64)
			keys := make([]ClientKey, clients)
			for i := range keys {
				keys[i] = ClientKey(fmt.Sprintf("192.0.2.%d", i+1))
			}
			ctx := context.Background()
			before := len(core.Calls())
			i := 0
			for b.Loop() {
				hit := engine.StartClientHit(ctx, keys[i%clients])
				slot, err := hit.NextSlot()
				if err != nil {
					b.Fatalf("next slot: %v", err)
				}
				hit.Report(slot, AttemptDelivered)
				hit.End()
				i++
			}
			reportBenchOverrides(b, core, before)
		})
	}
}

// BenchmarkRotate measures the engine's rotation moves over the fake core,
// one rotation per iteration, in the two shapes the ring produces (design
// §4.3): a move to a free slot already pinned to the candidate — no core
// call — and a move that must pin first — exactly one core call per rotation.
func BenchmarkRotate(b *testing.B) {
	// no_pin: per-ip with eight slots and eight nodes. The client owns slot
	// 0; every other node sits on a free pinned slot, so every rotation
	// moves to a free slot already pinned to the candidate and must never
	// touch the core.
	b.Run("no_pin", func(b *testing.B) {
		engine, core := benchModeEngine(b, ModePerIP, 8, 8)
		const client = ClientKey("192.0.2.1")
		if startBenchClient(engine, client) == nil {
			b.Fatalf("client assignment failed")
		}
		ctx := context.Background()
		before := len(core.Calls())
		for b.Loop() {
			out, err := engine.RotateClient(ctx, client, nil)
			if err != nil {
				b.Fatalf("rotate: %v", err)
			}
			if out.Shared {
				b.Fatalf("rotation shared the exit; the ring has free nodes")
			}
		}
		reportBenchOverrides(b, core, before)
	})

	// pin: common mode with one slot and eight nodes. The shared exit owns
	// the only slot, so every rotation re-pins the owned slot in place
	// (design §4.1, call 14): exactly one core call per rotation, forever.
	b.Run("pin", func(b *testing.B) {
		engine, core := benchModeEngine(b, ModeCommon, 1, 8)
		ctx := context.Background()
		before := len(core.Calls())
		for b.Loop() {
			out, err := engine.RotateClient(ctx, "", nil)
			if err != nil {
				b.Fatalf("rotate: %v", err)
			}
			if out.Shared {
				b.Fatalf("in-place rotation must not report sharing: %+v", out)
			}
		}
		rotations := len(core.Calls()) - before
		if rotations != b.N {
			b.Fatalf("expected exactly one pin per rotation: got %d core calls for %d rotations", rotations, b.N)
		}
	})
}
