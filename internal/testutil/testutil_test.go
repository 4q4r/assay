package testutil

import (
	"context"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testutilImportPath is the import the package doc forbids outside _test.go
// files: the daemon must never depend on a test fixture.
const testutilImportPath = "assay/internal/testutil"

// loopbackPort reports the port the listener is bound to.
func loopbackPort(t *testing.T, ln net.Listener) int {
	t.Helper()
	_, portText, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)
	return port
}

// listenLoopback binds an ephemeral loopback address through a ListenConfig so
// the test path obeys the same listener rule as production code.
func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return ln
}

// closedLoopbackPort hands out a port whose listener has just been closed:
// nothing owns it, so a dial must be refused on every platform this repository
// gates (the portability fact behind the closed-band arm).
func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln := listenLoopback(t)
	port := loopbackPort(t, ln)
	require.NoError(t, ln.Close())
	return port
}

// acquireRefusedEndpoint obtains one endpoint and registers its release, so no
// test leaks a held bind. The arm name is part of every failure message: when an
// arm breaks on one platform, the message must say WHICH mechanism failed.
func acquireRefusedEndpoint(t *testing.T) (int, bool) {
	t.Helper()
	port, exclusive, release, err := AcquireRefusedEndpoint()
	require.NoErrorf(t, err, "%q arm: obtain a refused loopback endpoint", RefusedArm)
	require.NotZerof(t, port, "%q arm: the acquired port must be non-zero", RefusedArm)
	if release != nil {
		t.Cleanup(release)
	}
	return port, exclusive
}

func TestDialRefused(t *testing.T) {
	t.Run("closed port refuses", func(t *testing.T) {
		port := closedLoopbackPort(t)
		refused, reason := DialRefused("127.0.0.1", port)
		assert.Truef(t, refused, "closed port %d must refuse a connect (reason %q)", port, reason)
		assert.Empty(t, reason)
	})

	t.Run("listening port is not a refusal", func(t *testing.T) {
		ln := listenLoopback(t)
		t.Cleanup(func() { _ = ln.Close() })
		refused, reason := DialRefused("127.0.0.1", loopbackPort(t, ln))
		assert.False(t, refused, "a listener owns the port, so the endpoint is not refused")
		assert.Contains(t, reason, "a listener owns the port")
	})
}

func TestAcquireRefusedEndpointRefusesAndIsDistinct(t *testing.T) {
	first, _ := acquireRefusedEndpoint(t)
	second, _ := acquireRefusedEndpoint(t)

	for _, port := range []int{first, second} {
		refused, reason := DialRefused("127.0.0.1", port)
		assert.Truef(t, refused, "%q arm: port %d did not refuse a connect (reason %q)", RefusedArm, port, reason)
	}
	assert.NotEqualf(t, first, second,
		"%q arm handed out the same port twice; journal identities are scheme|host|port and would collapse",
		RefusedArm)
}

// TestAcquireRefusedEndpointArmContract pins what every arm owes its callers and
// keeps the arm that is not compiled here visible. The closed-band allocation
// properties live in refused_port_other_test.go, which only the !linux &&
// !windows builds compile, so on a held arm this test records their absence as a
// skip instead of passing silently.
func TestAcquireRefusedEndpointArmContract(t *testing.T) {
	port, exclusive, release, err := AcquireRefusedEndpoint()
	require.NoErrorf(t, err, "%q arm: obtain a refused loopback endpoint", RefusedArm)
	if release != nil {
		t.Cleanup(release)
	}
	refused, reason := DialRefused("127.0.0.1", port)
	require.Truef(t, refused, "%q arm: port %d did not refuse a connect (reason %q)", RefusedArm, port, reason)

	if exclusive {
		require.NotNilf(t, release, "%q arm: an exclusive hold must expose release", RefusedArm)
		t.Skipf("%q arm holds an exclusive bind; the closed-band assertions (band bounds, consecutive "+
			"distinctness, full-band exhaustion, single-port recovery) are compiled only for the "+
			"!linux && !windows builds and did not run here", RefusedArm)
	}

	assert.Nilf(t, release, "%q arm holds nothing, so it must not return a release", RefusedArm)
	assert.GreaterOrEqualf(t, port, RefusedBandLow, "%q arm: the closed port is in the documented band", RefusedArm)
	assert.LessOrEqualf(t, port, RefusedBandHigh, "%q arm: the closed port is in the documented band", RefusedArm)
}

// TestProductionPackagesDoNotImportTestutil enforces the package doc's rule:
// only _test.go files may import this package.
func TestProductionPackagesDoNotImportTestutil(t *testing.T) {
	root := moduleRoot(t)
	offenders := make([]string, 0)
	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == root {
				return nil
			}
			name := entry.Name()
			if strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if fileImportsTestutil(t, path) {
			relative, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			offenders = append(offenders, filepath.ToSlash(relative))
		}
		return nil
	})
	require.NoError(t, walkErr)
	require.Emptyf(t, offenders,
		"production files import %s; it is test-only infrastructure (see the package doc) — keep the use "+
			"inside a _test.go file", testutilImportPath)
}

// fileImportsTestutil parses one production file's import block. A file the
// scanner cannot parse fails the test instead of being assumed clean.
func fileImportsTestutil(t *testing.T, path string) bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
	require.NoErrorf(t, err, "parse %s: the no-production-import rule cannot be checked", path)
	for _, spec := range file.Imports {
		imported, unquoteErr := strconv.Unquote(spec.Path.Value)
		if unquoteErr != nil {
			t.Fatalf("unquote import %s in %s: %v", spec.Path.Value, path, unquoteErr)
		}
		if imported == testutilImportPath {
			return true
		}
	}
	return false
}

// moduleRoot walks up from the package directory to the directory holding
// go.mod and fails loudly when there is none: without the module root the rule
// cannot be checked at all.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for range 32 {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("no go.mod above the package directory: the no-production-import rule cannot be checked")
	return ""
}
