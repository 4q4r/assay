package hotapply

// Streaming-activation outbound verbs (design §4.1): `lso` is the running
// core's presence truth, `ado` adds one payload file of outbounds, `rmo`
// removes tags, and the payload writer keeps streaming scratch inside the
// caller's approved work dir. Every pin is hermetic through recordedRunner.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListOutboundsArgvAndParse(t *testing.T) {
	// Proto-JSON sample from the pinned core's ListOutboundsResponse
	// (command.proto: outbounds[].tag; proto3 zero values may be omitted).
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		return []byte(`{"outbounds":[{"tag":"direct"},{"tag":"pool_de"},{"tag":"pool_all"},{"tag":"block"}]}`), nil
	}}
	client := newTestClient(rec)

	entries, err := client.ListOutbounds(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []OutboundEntry{
		{Tag: "direct"}, {Tag: "pool_de"}, {Tag: "pool_all"}, {Tag: "block"},
	}, entries)
	require.Len(t, rec.calls, 1)
	assert.Equal(t,
		[]string{"/resolved/core/xray", "api", "lso", "--server", "127.0.0.1:15491"},
		rec.calls[0], "the presence read is a plain lso round trip through the RESOLVED binary")
}

func TestListOutboundsEmptyResponse(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) { return []byte(`{}`), nil }}
	entries, err := newTestClient(rec).ListOutbounds(context.Background())
	require.NoError(t, err)
	assert.Empty(t, entries, "an empty core parses as no outbounds, not as an error")
}

func TestListOutboundsSurfacesExecAndParseErrors(t *testing.T) {
	t.Run("exec error", func(t *testing.T) {
		rec := &recordedRunner{resp: func([]string) ([]byte, error) {
			return nil, errors.New("failed to dial 127.0.0.1:15491")
		}}
		_, err := newTestClient(rec).ListOutbounds(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to dial", "the child stderr tail reaches the operator")
	})

	t.Run("parse error", func(t *testing.T) {
		rec := &recordedRunner{resp: func([]string) ([]byte, error) {
			return []byte("not json"), nil
		}}
		_, err := newTestClient(rec).ListOutbounds(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "parse lso output")
	})
}

func TestAddOutboundsArgvAndPayload(t *testing.T) {
	dir := t.TempDir()
	path, cleanup, err := WriteOutboundPayloadAt(dir, []map[string]any{
		{"tag": "pool_de-01", "protocol": "vless", "settings": map[string]any{}},
		{"tag": "pool_nl-01", "protocol": "trojan", "settings": map[string]any{}},
	})
	t.Cleanup(cleanup)
	require.NoError(t, err)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"outbounds":[{"tag":"pool_de-01","protocol":"vless","settings":{}},`+
		`{"tag":"pool_nl-01","protocol":"trojan","settings":{}}]}`, string(raw),
		"the ado payload is exactly the outbounds array")

	rec := &recordedRunner{resp: func([]string) ([]byte, error) { return nil, nil }}
	client := newTestClient(rec)
	require.NoError(t, client.AddOutbounds(context.Background(), path))
	require.Len(t, rec.calls, 1)
	assert.Equal(t,
		[]string{"/resolved/core/xray", "api", "ado", "--server", "127.0.0.1:15491", path},
		rec.calls[0], "one payload file: AddOutbound is not idempotent, the coordinator guarantees presence first")
}

func TestAddOutboundsSurfacesError(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		return nil, errors.New("AddOutbound failed: tag already exists")
	}}
	err := newTestClient(rec).AddOutbounds(context.Background(), "/scratch/outbounds.json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tag already exists", "a duplicate tag is a hard error, never a silent skip")
}

func TestRemoveOutboundsArgv(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) { return nil, nil }}
	client := newTestClient(rec)

	require.NoError(t, client.RemoveOutbounds(context.Background(), []string{"pool_de-01", "pool_nl-02"}))
	require.Len(t, rec.calls, 1)
	assert.Equal(t,
		[]string{"/resolved/core/xray", "api", "rmo", "--server", "127.0.0.1:15491", "pool_de-01", "pool_nl-02"},
		rec.calls[0], "every removed tag rides one rmo exec")
}

func TestRemoveOutboundsEmptyIsNoop(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		t.Fatal("an empty tag list must never exec the core CLI")
		return nil, nil
	}}
	require.NoError(t, newTestClient(rec).RemoveOutbounds(context.Background(), nil))
	require.NoError(t, newTestClient(rec).RemoveOutbounds(context.Background(), []string{}))
	assert.Empty(t, rec.calls)
}

func TestRemoveOutboundsSurfacesError(t *testing.T) {
	rec := &recordedRunner{resp: func([]string) ([]byte, error) {
		return nil, errors.New("failed to remove outbound: transport is closing")
	}}
	err := newTestClient(rec).RemoveOutbounds(context.Background(), []string{"pool_de-01"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "transport is closing")
}

func TestWriteOutboundPayloadAt(t *testing.T) {
	dir := t.TempDir()
	path, cleanup, err := WriteOutboundPayloadAt(dir, []map[string]any{{"tag": "pool_de-01"}})
	require.NoError(t, err)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"outbounds":[{"tag":"pool_de-01"}]}`, string(raw))
	assert.Equal(t, dir, filepath.Dir(path), "the payload lives under the caller's approved work dir")
	assert.Contains(t, filepath.Base(path), "assay-outbounds-", "recognizable scratch name")

	if runtime.GOOS != "windows" { // windows has no POSIX mode bits — ACLs own permissions there
		st, statErr := os.Stat(path)
		require.NoError(t, statErr)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "payload file is 0600")
	}

	cleanup()
	cleanup() // idempotent: Close/apply cycles may race a deferred cleanup
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err), "cleanup removes the payload file")
}

func TestWriteOutboundPayloadAtFailsLoud(t *testing.T) {
	t.Run("marshal error", func(t *testing.T) {
		_, _, err := WriteOutboundPayloadAt(t.TempDir(), []map[string]any{{"bad": func() {}}})
		require.Error(t, err, "an unmarshalable outbound is a programming error — fail loud")
		assert.Contains(t, err.Error(), "marshal outbound payload")
	})

	t.Run("missing dir", func(t *testing.T) {
		_, _, err := WriteOutboundPayloadAt(filepath.Join(t.TempDir(), "absent"), nil)
		require.Error(t, err, "a missing work dir must fail, not silently fall back elsewhere")
		assert.Contains(t, err.Error(), "create payload temp file")
	})
}

func TestWritePayloadFileAtHonorsDir(t *testing.T) {
	dir := t.TempDir()
	candidate := map[string]any{
		"routing": map[string]any{"rules": []any{map[string]any{"outboundTag": "api"}}},
	}
	path, cleanup, err := WritePayloadFileAt(dir, candidate)
	t.Cleanup(cleanup)
	require.NoError(t, err)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"routing":{"rules":[{"outboundTag":"api"}]}}`, string(raw),
		"the routing payload stays verbatim, only its location changes")
	assert.Equal(t, dir, filepath.Dir(path), "the directory-aware variant honors the caller's work dir")
	assert.Contains(t, filepath.Base(path), "assay-apply-payload-")

	_, _, err = WritePayloadFileAt(dir, map[string]any{"outbounds": []any{}})
	require.Error(t, err, "a candidate without routing still fails loud")
	assert.Contains(t, err.Error(), "routing")
}
