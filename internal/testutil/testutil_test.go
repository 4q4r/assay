package testutil

import (
	"bytes"
	"context"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
// only _test.go files may import this package. Two independent checks are
// required, because each is blind to a shape the other sees:
//
//   - the build-dependency check asks the go tool which packages it actually
//     builds here and which of them depend on this package. A package reached
//     only through a testdata directory, a dot-directory, or a directory
//     symlink still appears in its importer's dependency list, which a
//     directory walk alone cannot prove.
//   - the source check parses every listed non-test Go file, so an importer
//     this GOOS never builds (a windows-tagged file) still fails.
//
// The source check lists files with git ls-files -cot --exclude-standard instead
// of walking the tree: -co adds untracked files that are not ignored, so a
// production package that was never git-added still fails, while the -t status
// tag lets an untracked go-build<digits> work tree stay out wherever it sits
// (GOTMPDIR or TMPDIR inside the module, for example
// buildtmp/go-build<digits>/b001/_testmain.go, which imports the package under
// test). A tracked file is never dropped by name. When git is unavailable the
// fallback walk skips .git, vendor and go-build<digits> work trees.
func TestProductionPackagesDoNotImportTestutil(t *testing.T) {
	root := moduleRoot(t)
	paths, tracked := trackedGoFiles(t.Context(), root)
	if !tracked {
		paths = walkedGoFiles(t, root)
	}
	offenders := append(buildDependencyOffenders(t, root, paths), sourceImportOffenders(t, root, paths)...)
	slices.Sort(offenders)
	require.Emptyf(t, offenders,
		"%s is test-only infrastructure (see the package doc): only _test.go files may import it; offenders: %v",
		testutilImportPath, offenders)
}

// TestTrackedGoFilesAsksForUntrackedUnignoredFiles pins the git invocation the
// source check depends on: without -co an untracked production importer is
// invisible to the guard, and without --exclude-standard a generated build tree
// inside the module (GOTMPDIR or TMPDIR in the checkout) would fail it falsely.
// The -t status tag keeps an untracked work tree out without dropping a tracked
// file, an untracked package whose name merely starts with go-build, or a
// root-level file named like the work tree. The stub git records its argv as
// NUL-separated records instead of reading a repository, so the exact argument
// boundaries are asserted and whitespace can never merge two arguments.
func TestTrackedGoFilesAsksForUntrackedUnignoredFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the git stub is a POSIX shell script")
	}
	stubDir := t.TempDir()
	argsFile := filepath.Join(stubDir, "args")
	listFile := filepath.Join(stubDir, "files")
	require.NoError(t, os.WriteFile(listFile, []byte(
		"H tracked.go\x00? untracked.go\x00H go-build236/tracked.go\x00"+
			"? buildtmp/go-build123/b001/_testmain.go\x00"+
			"? internal/go-buildtools/fixture.go\x00? go-build123.go\x00"+
			"? internal/Go-Build123/fixture.go\x00"), 0o600))
	script := "#!/bin/sh\nprintf '%s\\0' \"$@\" > '" + argsFile + "'\ncat '" + listFile + "'\n"
	require.NoError(t, os.WriteFile(filepath.Join(stubDir, "git"), []byte(script), 0o700))
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	paths, tracked := trackedGoFiles(t.Context(), "/repo")
	require.True(t, tracked, "a stub git that exits 0 must be treated as available")
	assert.Equal(t,
		[]string{
			"tracked.go", "untracked.go", "go-build236/tracked.go",
			"internal/go-buildtools/fixture.go", "go-build123.go",
			"internal/Go-Build123/fixture.go",
		},
		paths,
		"an untracked work tree is dropped; a tracked file keeps its name")

	recorded, readErr := os.ReadFile(argsFile)
	require.NoError(t, readErr)
	assert.Equal(t,
		[]string{"-C", "/repo", "ls-files", "-cot", "--exclude-standard", "-z", "--", "*.go"},
		strings.Split(strings.TrimSuffix(string(recorded), "\x00"), "\x00"),
		"the source check must enumerate untracked files that are not ignored, tagged so a work tree can be told from tracked source")
}

// TestWalkedGoFilesSkipsBuildWorkTrees pins the git-unavailable fallback: when
// the go command's work directory is inside the module (GOTMPDIR or TMPDIR
// pointing into the checkout), it is named go-build followed by decimal digits
// and its generated _testmain.go imports the package under test, so the walk
// must skip it wherever it sits, tmp/go-build123 and a top-level go-build236
// alike. testdata, dot-directories and packages whose names merely start with
// go-build (a real package is not build output) stay scanned.
func TestWalkedGoFilesSkipsBuildWorkTrees(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{
		"main.go",
		"pkg/import_test.go",
		"testdata/fixture.go",
		".hidden/dot.go",
		"vendor/github.com/x/y.go",
		"go-build/fixture.go",
		"go-buildtools/fixture.go",
		"go-build236/fixture.go",
		"tmp/go-build123/b001/_testmain.go",
	} {
		absolute := filepath.Join(root, filepath.FromSlash(path))
		require.NoError(t, os.MkdirAll(filepath.Dir(absolute), 0o700))
		require.NoError(t, os.WriteFile(absolute, []byte("package p\n"), 0o600))
	}

	assert.ElementsMatch(t,
		[]string{
			"main.go", "pkg/import_test.go", "testdata/fixture.go", ".hidden/dot.go",
			"go-build/fixture.go", "go-buildtools/fixture.go",
		},
		walkedGoFiles(t, root))
}

// buildDependencyOffenders lists packages the go tool builds whose dependency
// closure contains this package. The skip of this package itself is deliberate:
// its own Deps list contains it.
//
// The package list is derived from the same file list the source check uses,
// not from ./..., because a generated build tree inside the module (TMPDIR
// pointing into the checkout) is not a package of this module and must not be
// mistaken for one: ./... walks it and fails to load it.
func buildDependencyOffenders(t *testing.T, root string, paths []string) []string {
	t.Helper()
	dirs := packageDirs(paths)
	args := append([]string{"list", "-e", "-f", `{{.ImportPath}}|{{join .Deps " "}}`}, dirs...)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoErrorf(t, err,
		"build-dependency check: go list failed; the import rule cannot be checked: %v\n%s",
		err, stderr.String())

	offenders := make([]string, 0)
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			continue
		}
		importPath, deps, ok := strings.Cut(line, "|")
		require.Truef(t, ok, "build-dependency check: unexpected go list line %q", line)
		if importPath == testutilImportPath {
			continue
		}
		for dep := range strings.FieldsSeq(deps) {
			if dep == testutilImportPath {
				offenders = append(offenders, "build-deps: "+importPath)
				break
			}
		}
	}
	return offenders
}

// packageDirs maps the repository's Go files to the directories the go tool is
// asked about. vendor is skipped because its packages do not belong to this
// module; every other tracked directory is asked about, testdata and
// dot-directories included, because an explicit import reaches them even though
// ./... does not.
func packageDirs(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	dirs := make([]string, 0, len(paths))
	for _, path := range paths {
		if strings.HasPrefix(path, "vendor/") {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		if dir != "." {
			dir = "./" + dir
		}
		if seen[dir] {
			continue
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	slices.Sort(dirs)
	return dirs
}

// sourceImportOffenders parses every non-test Go file in the list. Parsing
// (rather than a text match) cannot be fooled by the path appearing in a
// comment or a string, and still catches an aliased import.
func sourceImportOffenders(t *testing.T, root string, paths []string) []string {
	t.Helper()
	offenders := make([]string, 0)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") || strings.HasPrefix(path, "vendor/") {
			continue
		}
		absolute := filepath.Join(root, filepath.FromSlash(path))
		info, statErr := os.Stat(absolute)
		require.NoErrorf(t, statErr, "source check: tracked file %s is missing", path)
		require.Falsef(t, info.IsDir(), "source check: tracked path %s is a directory", path)
		if fileImportsTestutil(t, absolute) {
			offenders = append(offenders, "source: "+path)
		}
	}
	return offenders
}

// trackedGoFiles lists the repository's Go files: tracked ones and untracked
// ones that are not ignored, so a production package that was never git-added is
// still checked. An untracked go-build<digits> work tree is dropped wherever it
// sits inside the module (GOTMPDIR or TMPDIR pointing into the checkout): the -t
// status tag tells it apart from a tracked file, which is never dropped by name.
// The second result is false when git is unavailable, which sends the caller to
// the tree walk.
func trackedGoFiles(ctx context.Context, root string) ([]string, bool) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "-cot", "--exclude-standard", "-z", "--", "*.go")
	out, err := cmd.Output()
	if err != nil {
		return nil, false
	}
	paths := make([]string, 0)
	for record := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		path, untracked, ok := splitLsFilesRecord(record)
		if !ok {
			continue
		}
		if untracked && inGoBuildWorkTree(path) {
			continue
		}
		paths = append(paths, path)
	}
	return paths, true
}

// splitLsFilesRecord splits a git ls-files -t -z record into its status tag and
// path: -t writes one tag byte, a space, and the name. '?' marks an untracked
// file; every other documented tag (H, S, M, R, C, K, U) names an index entry or
// a conflicted path, so only '?' is ever dropped as build output. A record
// without the tagged shape is treated as a path, so unexpected git output is
// scanned rather than silently skipped.
func splitLsFilesRecord(record string) (string, bool, bool) {
	if record == "" {
		return "", false, false
	}
	if len(record) >= 3 && record[1] == ' ' {
		return record[2:], record[0] == '?', true
	}
	return record, false, true
}

// inGoBuildWorkTree reports whether any directory component of an untracked path
// is a go command work tree. The final component is the file itself.
func inGoBuildWorkTree(path string) bool {
	components := strings.Split(filepath.ToSlash(path), "/")
	return slices.ContainsFunc(components[:len(components)-1], isGoBuildWorkTree)
}

// walkedGoFiles is the git-unavailable fallback. It skips .git, vendor and
// go-build<digits> work trees: every other directory, including testdata,
// dot-directories and packages whose names merely start with go-build, holds
// source that must still be checked for an import. The skipped directory is where
// the go command writes its work tree when GOTMPDIR or TMPDIR points inside the
// module; the generated _testmain.go there imports the package under test and is
// not production source.
func walkedGoFiles(t *testing.T, root string) []string {
	t.Helper()
	paths := make([]string, 0)
	walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (name == ".git" || name == "vendor" || isGoBuildWorkTree(name)) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		relative, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		paths = append(paths, filepath.ToSlash(relative))
		return nil
	})
	require.NoError(t, walkErr)
	return paths
}

// isGoBuildWorkTree reports whether name is a go command work tree directory:
// "go-build" followed by the non-empty decimal suffix that os.MkdirTemp appends
// (cmd/go/internal/work creates the directory with os.MkdirTemp(..., "go-build"),
// and os.nextRandom formats a uint32 in base 10). A package whose name merely
// starts with go-build, such as go-buildtools, is real source and stays scanned.
// A real package named exactly go-build<digits> is indistinguishable by name, so
// the fallback walk skips it; an untracked one cannot reach main, and a
// committed one keeps its cached status, so the git path still checks it.
func isGoBuildWorkTree(name string) bool {
	suffix, ok := strings.CutPrefix(name, "go-build")
	if !ok || suffix == "" {
		return false
	}
	for _, digit := range suffix {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// fileImportsTestutil parses one production file's import block. A file whose
// imports cannot be parsed fails the test instead of being assumed clean
// (parser.ImportsOnly stops at the end of the import block, so a syntax error
// after the imports does not stop this check).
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
