package store

// Profiling pass 2026-12-09 (finding P2-2): switching the JSONL readers from
// sc.Text()+strings.TrimSpace+[]byte to bytes.TrimSpace(sc.Bytes()) must be
// behavior-identical. The legacy* helpers below are verbatim copies of the
// pre-change decode loops and serve as the oracle; fixtures cover blank and
// whitespace-only lines, CRLF, padded records, a missing trailing newline and
// the malformed-line error path.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"assay/internal/model"
)

func legacyReadNodes(path string) ([]*model.Node, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	hint, err := countLines(f)
	if err != nil {
		return nil, err
	}
	if err := rewind(f); err != nil {
		return nil, err
	}
	nodes := make([]*model.Node, 0, hint)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var n model.Node
		if err := json.Unmarshal([]byte(line), &n); err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		nn := n
		nodes = append(nodes, &nn)
	}
	return nodes, sc.Err()
}

func legacyReadGeo(path string) ([]*model.GeoRecord, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	hint, err := countLines(f)
	if err != nil {
		return nil, err
	}
	if err := rewind(f); err != nil {
		return nil, err
	}
	recs := make([]*model.GeoRecord, 0, hint)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var g model.GeoRecord
		if err := json.Unmarshal([]byte(line), &g); err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		recs = append(recs, &g)
	}
	return recs, sc.Err()
}

func legacyReadProbeResults(path string) ([]ProbeResult, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	hint, err := countLines(f)
	if err != nil {
		return nil, err
	}
	if err := rewind(f); err != nil {
		return nil, err
	}
	out := make([]ProbeResult, 0, hint)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r ProbeResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("decode %s: %w", path, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

func fixtureJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	return string(raw)
}

func assertReaderEquivalence[T any](t *testing.T, fixtures map[string]string, read, legacy func(string) ([]T, error)) {
	t.Helper()
	for name, content := range fixtures {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixture.jsonl")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			got, gotErr := read(path)
			want, wantErr := legacy(path)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("decoded records differ:\n got: %+v\nwant: %+v", got, want)
			}
			if errorString(gotErr) != errorString(wantErr) {
				t.Fatalf("errors differ: got %v, want %v", gotErr, wantErr)
			}
		})
	}
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestReadNodesMatchesLegacyDecode(t *testing.T) {
	rec1 := fixtureJSON(t, &model.Node{Scheme: "vless", Host: "h1.example.com", Port: 443, UUID: "u1"})
	rec2 := fixtureJSON(t, &model.Node{Scheme: "trojan", Host: "h2.example.com", Port: 8443, UUID: "u2"})
	assertReaderEquivalence(t, map[string]string{
		"padded whitespace and CRLF": "\n \t\r\n\u00a0  " + rec1 + " \t\r\n\n" + rec2 + "\r\n",
		"no trailing newline":        rec1 + "\n" + rec2,
		"empty file":                 "",
		"whitespace only":            "\n\t \r\n\u00a0\n",
		"malformed middle":           rec1 + "\n{\"scheme\":\n" + rec2,
	}, ReadNodes, legacyReadNodes)
}

func TestReadGeoMatchesLegacyDecode(t *testing.T) {
	rec1 := fixtureJSON(t, &model.GeoRecord{Tag: "pool-nl-01", Scheme: "vless", Host: "h1.example.com", Port: 443})
	rec2 := fixtureJSON(t, &model.GeoRecord{Tag: "pool-de-02", Scheme: "trojan", Host: "h2.example.com", Port: 8443})
	assertReaderEquivalence(t, map[string]string{
		"padded whitespace and CRLF": "\n \t\r\n\u00a0  " + rec1 + " \t\r\n\n" + rec2 + "\r\n",
		"no trailing newline":        rec1 + "\n" + rec2,
		"empty file":                 "",
		"whitespace only":            "\n\t \r\n\u00a0\n",
		"malformed middle":           rec1 + "\n{\"scheme\":\n" + rec2,
	}, ReadGeo, legacyReadGeo)
}

func TestReadProbeResultsMatchesLegacyDecode(t *testing.T) {
	rec1 := fixtureJSON(t, ProbeResult{Key: "k1", Host: "h1.example.com", Alive: true, CheckedAt: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)})
	rec2 := fixtureJSON(t, ProbeResult{Key: "k2", Host: "h2.example.com", Alive: false, CheckedAt: time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)})
	assertReaderEquivalence(t, map[string]string{
		"padded whitespace and CRLF": "\n \t\r\n\u00a0  " + rec1 + " \t\r\n\n" + rec2 + "\r\n",
		"no trailing newline":        rec1 + "\n" + rec2,
		"empty file":                 "",
		"whitespace only":            "\n\t \r\n\u00a0\n",
		"malformed middle":           rec1 + "\n{\"key\":\n" + rec2,
	}, ReadProbeResults, legacyReadProbeResults)
}
