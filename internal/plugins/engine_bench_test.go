package plugins

// Profiling harness added by the 2026-12-09 whole-project profiling pass.
// Test-only: exercises the gopher-lua sandbox on production-shaped plugin
// work (constructing assay.node records from a URI list, plus base64 decode).
// No production logic is touched.

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const benchPluginNodes = 2000

//nolint:unparam // body size is spelled at every benchmark call site; all current sizes are benchPluginNodes
func benchURIBody(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "vless://uuid-%05d@h%05d.example.com:443?security=reality&type=tcp&pbk=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE&sid=AA#node-%d\n", i, i, i)
	}
	return b.String()
}

// BenchmarkEngineCollectList measures the plugin sandbox end-to-end on the
// documented ingest shape: a URI list body, trimmed and converted into
// assay.node{raw=...} records.
func BenchmarkEngineCollectList(b *testing.B) {
	body := benchURIBody(benchPluginNodes)
	//nolint:dupword // Lua `end` keywords close nested blocks — consecutive identical words inside the raw string are Lua syntax
	src := `
local BODY = ` + fmt.Sprintf("%q", body) + `
local function collect()
  local nodes = {}
  local src = BODY:gsub("^%s+", ""):gsub("%s+$", "")
  for line in src:gmatch("([^\r\n]+)") do
    line = line:gsub("^%s+", ""):gsub("%s+$", "")
    if line:match("^(%w+)://") ~= nil then
      nodes[#nodes + 1] = assay.node{ raw = line }
    end
  end
  return nodes
end
return collect`
	eng := newEngine(engineOptions{Log: io.Discard})
	pl := &Plugin{ID: "bench", Path: "bench.lua", Code: []byte(src)}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		nodes, err := eng.Run(context.Background(), pl)
		if err != nil {
			b.Fatal(err)
		}
		if len(nodes) != benchPluginNodes {
			b.Fatalf("nodes=%d want %d", len(nodes), benchPluginNodes)
		}
	}
}

// BenchmarkEngineCollectListSchemeMatch is the template-variant probe: one
// anchored scheme match per line instead of two gsub trims plus a match. The
// raw line (untrimmed) is handed to Go, whose parser TrimSpaces it.
func BenchmarkEngineCollectListSchemeMatch(b *testing.B) {
	body := benchURIBody(benchPluginNodes)
	//nolint:dupword // Lua `end` keywords close nested blocks — consecutive identical words inside the raw string are Lua syntax
	src := `
local BODY = ` + fmt.Sprintf("%q", body) + `
return function()
  local nodes = {}
  for line in BODY:gmatch("([^\r\n]+)") do
    if line:match("^%s*(%w+)://") ~= nil then
      nodes[#nodes + 1] = assay.node{ raw = line }
    end
  end
  return nodes
end`
	eng := newEngine(engineOptions{Log: io.Discard})
	pl := &Plugin{ID: "benchmatch", Path: "benchmatch.lua", Code: []byte(src)}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		nodes, err := eng.Run(context.Background(), pl)
		if err != nil {
			b.Fatal(err)
		}
		if len(nodes) != benchPluginNodes {
			b.Fatalf("nodes=%d want %d", len(nodes), benchPluginNodes)
		}
	}
}

// BenchmarkEngineSampleTemplate measures the TRACKED production template
// (internal/plugins/defaults/sample.lua) end-to-end on the same 2000-link
// body as the inline shapes above, against a hermetic stub fetch surface.
// This is the P1-2 before/after baseline for the harvest path itself.
func BenchmarkEngineSampleTemplate(b *testing.B) {
	code, ok := defaultSources()["sample.lua"]
	if !ok {
		b.Fatal("tracked sample.lua missing from the embedded defaults")
	}
	body := benchURIBody(benchPluginNodes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	b.Cleanup(srv.Close)
	code = []byte(strings.ReplaceAll(string(code), "https://example.invalid/assay-sample-subscription.txt", srv.URL))

	eng := newEngine(engineOptions{Log: io.Discard})
	pl := &Plugin{ID: "sample", Path: "sample.lua", Code: code}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		nodes, err := eng.Run(context.Background(), pl)
		if err != nil {
			b.Fatal(err)
		}
		if len(nodes) != benchPluginNodes {
			b.Fatalf("nodes=%d want %d", len(nodes), benchPluginNodes)
		}
	}
}

// BenchmarkEngineBase64Decode measures the host base64 bridge on a
// subscription body (the other documented ingest shape).
func BenchmarkEngineBase64Decode(b *testing.B) {
	raw := benchURIBody(benchPluginNodes)
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	src := `
return function()
  local decoded = assay.base64.decode(` + fmt.Sprintf("%q", enc) + `)
  local nodes = {}
  for line in decoded:gmatch("([^\r\n]+)") do
    nodes[#nodes + 1] = assay.node{ raw = line }
  end
  return nodes
end`
	eng := newEngine(engineOptions{Log: io.Discard})
	pl := &Plugin{ID: "bench64", Path: "bench64.lua", Code: []byte(src)}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		nodes, err := eng.Run(context.Background(), pl)
		if err != nil {
			b.Fatal(err)
		}
		if len(nodes) != benchPluginNodes {
			b.Fatalf("nodes=%d want %d", len(nodes), benchPluginNodes)
		}
	}
}
