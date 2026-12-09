package render_test

// Profiling harness added by the 2026-12-09 whole-project profiling pass.
// Test-only: quantifies the emission encode shape. RenderOwnConfig currently
// ends with json.MarshalIndent (marshal + a full reformat pass); a streaming
// json.Encoder with SetIndent produces the same document in one pass.
// No production logic is touched.

import (
	"bytes"
	"encoding/json"
	"testing"

	"assay/internal/render"
)

func benchEmissionValue(b *testing.B, n int) any {
	b.Helper()
	sel, byKey := benchSelection(n)
	out, _, err := render.RenderOwnConfig(sel, ownCore(), nil, byKey, nil, render.Config{})
	if err != nil {
		b.Fatalf("render: %v", err)
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		b.Fatalf("decode rendered config: %v", err)
	}
	return v
}

func BenchmarkEmissionEncode3000(b *testing.B) {
	v := benchEmissionValue(b, 3000)

	b.Run("MarshalIndent", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			out, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				b.Fatal(err)
			}
			if len(out) == 0 {
				b.Fatal("empty")
			}
		}
	})
	b.Run("EncoderSetIndent", func(b *testing.B) {
		b.ReportAllocs()
		var buf bytes.Buffer
		for range b.N {
			buf.Reset()
			enc := json.NewEncoder(&buf)
			enc.SetIndent("", "  ")
			if err := enc.Encode(v); err != nil {
				b.Fatal(err)
			}
			if buf.Len() == 0 {
				b.Fatal("empty")
			}
		}
	})
}
