package txgraph

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGooseSubset enforces the package rules of doc.go on the core's
// non-test source: no imports at all (so no runtime, I/O, time or
// randomness), and none of the constructs outside the Goose subset. A
// violation fails go test, and so the build in CI, before it reaches the
// Goose translation.
//
//nolint:cyclop,gocognit,gocyclo // One case per excluded construct.
func TestGooseSubset(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	fset := token.NewFileSet()

	var problems []string

	report := func(n ast.Node, msg string) {
		problems = append(problems, fset.Position(n.Pos()).String()+": "+
			msg)
	}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)

		for _, imp := range f.Imports {
			report(imp, "import "+imp.Path.Value)
		}

		// declTypes holds the signature of every function declaration,
		// the one place a function type may appear.
		var declTypes []*ast.FuncType

		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					report(d, "package-level var")
				}

			case *ast.FuncDecl:
				declTypes = append(declTypes, d.Type)

				if d.Name.Name == "init" && d.Recv == nil {
					report(d, "init function")
				}

				if d.Type.TypeParams != nil {
					report(d, "type parameters")
				}
			}
		}

		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GoStmt:
				report(n, "go statement")

			case *ast.DeferStmt:
				report(n, "defer")

			case *ast.SelectStmt:
				report(n, "select")

			case *ast.SendStmt:
				report(n, "channel send")

			case *ast.ChanType:
				report(n, "channel type")

			case *ast.MapType:
				report(n, "map type")

			case *ast.InterfaceType:
				report(n, "interface type")

			case *ast.FuncLit:
				report(n, "function literal")

				return false

			case *ast.FuncType:
				if !containsFuncType(declTypes, n) {
					report(n, "function-typed value")
				}

			case *ast.Ident:
				if n.Name == "error" || n.Name == "any" {
					report(n, "the "+n.Name+" interface")
				}

			case *ast.TypeSwitchStmt:
				report(n, "type switch")

			case *ast.TypeAssertExpr:
				report(n, "type assertion")

			case *ast.TypeSpec:
				if n.TypeParams != nil {
					report(n, "generic type")
				}

			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok &&
					(id.Name == "panic" || id.Name == "recover") {

					report(n, id.Name)
				}

			case *ast.UnaryExpr:
				if n.Op == token.ARROW {
					report(n, "channel receive")
				}
			}

			return true
		})
	}

	require.Empty(t, problems)
}

// containsFuncType reports whether ft is one of the declared signatures.
func containsFuncType(decls []*ast.FuncType, ft *ast.FuncType) bool {
	for _, d := range decls {
		if d == ft {
			return true
		}
	}

	return false
}
