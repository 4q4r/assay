package rank

// The read-only evidence pre-check (geoEvidenceMutates) is a hand-maintained
// mirror of what applyGeoEvidence stamps: the clone-on-write optimization is
// only sound while every field the applier can write is also compared by the
// predicate. A stamp added on one side alone would make the predicate claim a
// no-op for a record the applier changes, and the candidate would share the
// store record with evidence silently dropped. This test parses rank.go and
// fails on exactly that divergence, which a behavioral table cannot catch
// (the table cannot contain a field that does not exist yet).
//
// Accepted fail-open set: the guard is a source-shape check, not a semantic
// proof. It sees only selector chains rooted at the applier's first parameter
// inside its own body, and reports only the leaf of each chain. A stamp
// written through a local alias (gg := g; gg.Field = …), through a helper
// function, through a pointer dereference of a selected field ((*g).Field =
// …), or under an index expression (g.Fields[i].Field = … records only
// "Fields", so any mention of Fields in the predicate satisfies it) is
// invisible and passes vacuously. A wholesale parent assignment
// (g.Parent = …) is reported and caught on its own, but when the same body
// also mentions a child, the parent is dropped as a prefix — the parent write
// then survives a child read. Finally, a matched field NAME only proves
// mention: a predicate that mentions a field without comparing it correctly
// still passes. These limits are accepted because the divergence this test
// exists to catch is a field added on one side alone; a semantic change to
// the mirror still needs review, not this test.
//
// A whole-record assignment through the parameter itself (*g = … or
// *g = *other) is the opposite shape: it contains no selector at all, so a
// selector-only scan would report nothing and the subset check would pass
// vacuously. The scan rejects it loudly instead (wholeRecordAssignments): a
// wholesale write stamps every field at once and needs a semantic proof, not
// a field list.
//
// The guard also over-reports, loudly. Every selector rooted at the parameter
// counts as a stamp whether or not it writes: a method call on the record
// (g.ApplyProbe(…)) is treated as a stamped field, a plain field read inside
// the applier (if g.Country != "") is treated the same, and a promoted field
// written unqualified in the applier but reached through its embedded struct
// in the predicate (g.Hijack vs g.Media.Hijack) fails even though both spell
// the same location. Those false positives cost a comment or a test update,
// never correctness, so they stay: guessing which selectors are assignment
// targets would reopen the fail-open shapes above.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeoEvidenceMutatesCoversEveryApplyStamp(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "rank.go", nil, 0)
	require.NoError(t, err, "the mirror test reads rank.go from the package directory")
	findFn := func(name string) *ast.FuncDecl {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name {
				return fn
			}
		}
		return nil
	}

	applier := findFn("applyGeoEvidence")
	predicate := findFn("geoEvidenceMutates")
	require.NotNil(t, applier)
	require.NotNil(t, predicate)

	stamps := recordFieldPaths(t, applier)
	checks := recordFieldPaths(t, predicate)
	require.NotEmpty(t, stamps, "the scan must see the applier's record writes")
	require.NotEmpty(t, checks, "the scan must see the predicate's record reads")

	if n := wholeRecordAssignments(t, applier); n > 0 {
		assert.Failf(t, "whole-record assignment hides every stamped field",
			"applyGeoEvidence assigns the whole record through *%s (%d assignment(s)): a wholesale write stamps every field at once, the selector mirror records none of them, and no field list can prove the diff — this shape needs a semantic proof instead",
			recordParamName(t, applier), n)
	}

	for _, field := range stamps {
		assert.Contains(t, checks, field,
			"applyGeoEvidence stamps %s but geoEvidenceMutates never reads it: a record changed only in %s would be shared instead of cloned", field, field)
	}
}

// recordParamName returns the name of the function's first parameter, the
// *model.GeoRecord both the applier and the predicate take.
func recordParamName(t *testing.T, fn *ast.FuncDecl) string {
	t.Helper()
	require.NotEmpty(t, fn.Type.Params.List, "%s has no parameters", fn.Name.Name)
	require.NotEmpty(t, fn.Type.Params.List[0].Names, "%s's record parameter is unnamed", fn.Name.Name)
	return fn.Type.Params.List[0].Names[0].Name
}

// recordFieldPaths returns the dotted field paths selected off the function's
// first parameter (the *model.GeoRecord) anywhere in its body.
func recordFieldPaths(t *testing.T, fn *ast.FuncDecl) []string {
	t.Helper()
	root := recordParamName(t, fn)

	seen := map[string]bool{}
	var paths []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		path, ok := rootedFieldPath(sel, root)
		if !ok || path == "" || seen[path] {
			return true
		}
		seen[path] = true
		paths = append(paths, path)
		return true
	})
	return leafPaths(paths)
}

// wholeRecordAssignments counts assignment statements whose left-hand side
// overwrites the whole record through the parameter — *g = … or (*g) = ….
// Such a statement holds no selector rooted at the parameter, so
// recordFieldPaths reports nothing for it and the subset check would pass
// vacuously. The count is asserted separately with a failure message: a
// wholesale write cannot be proven field by field.
func wholeRecordAssignments(t *testing.T, fn *ast.FuncDecl) int {
	t.Helper()
	root := recordParamName(t, fn)
	count := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range assign.Lhs {
			if derefsWholeRecord(lhs, root) {
				count++
			}
		}
		return true
	})
	return count
}

// derefsWholeRecord reports whether expr is the parameter dereferenced as a
// whole value: *g, or a parenthesized form such as (*g).
func derefsWholeRecord(expr ast.Expr, root string) bool {
	star, ok := ast.Unparen(expr).(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := ast.Unparen(star.X).(*ast.Ident)
	return ok && id.Name == root
}

// leafPaths drops prefixes of longer paths: the walk sees both g.MediaUnlocks
// and g.MediaUnlocks.Hijack, but only the full field path is an assignable
// location — reporting the parent would blame a field nothing writes.
func leafPaths(paths []string) []string {
	leaves := make([]string, 0, len(paths))
	for _, p := range paths {
		prefix := false
		for _, other := range paths {
			if len(other) > len(p) && other[:len(p)] == p && other[len(p)] == '.' {
				prefix = true
				break
			}
		}
		if !prefix {
			leaves = append(leaves, p)
		}
	}
	return leaves
}

func rootedFieldPath(expr ast.Expr, root string) (string, bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		return "", e.Name == root
	case *ast.SelectorExpr:
		base, ok := rootedFieldPath(e.X, root)
		if !ok {
			return "", false
		}
		if base == "" {
			return e.Sel.Name, true
		}
		return base + "." + e.Sel.Name, true
	}
	return "", false
}
