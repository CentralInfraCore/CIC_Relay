// objinventory lists the top-level functions and methods of Go source files with
// their exact source spans, as JSON. It is the Go side of the object inventory of
// scripts/object_model.py (object-id/1): the Python side decides what an object is
// called and how coverage blocks are attributed, this tool only reports what the
// syntax tree says.
//
// Usage: objinventory [-regions] [-decls] <file.go> [<file.go> ...]
//
// -regions adds, per function, the regions INSIDE it, for a report finer than the object (the object stays the unit
// of identity): every case clause (switch, type switch, select), and every statement directly in the function body or
// in the body of a loop. A region is a span and a short label; regions nest, and a position belongs to the smallest
// region containing it. Without -regions the output is unchanged.
//
// -decls adds, per file, the spans of its top-level declarations that are not functions (import, const, var, type):
// the diff mode of the object queue tells by them whether a change outside every function reaches the whole
// package (a const, a var, a type) or nothing measurable (an import). Without -decls the output is unchanged.
//
// Only the standard library is used and nothing is type checked. A function literal
// is not an object of its own: it belongs to the top-level declaration whose span
// contains it (the documented attribution rule), so only FuncDecl spans are listed.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"os"
	"sort"
	"strings"
)

// Pos is a source position. Line and column are 1-based, as in a Go cover profile.
type Pos struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

// Func is one top-level function or method.
type Func struct {
	Name string `json:"name"`
	Recv string `json:"recv,omitempty"` // receiver base type, without * or type parameters
	Kind string `json:"kind"`           // func | method | init
	// Ord is the 1-based ordinal among the `init` functions of the file (0 otherwise).
	Ord   int `json:"ord,omitempty"`
	Start Pos `json:"start"`
	End   Pos `json:"end"`
	// Regions are the regions inside the function (with -regions only).
	Regions []Region `json:"regions,omitempty"`
	// Refs are the identifiers the body names, sorted and unique (with -decls only): by name, so a superset of
	// what it calls, for the diff mode to find the tests that reach a changed test helper.
	Refs []string `json:"refs,omitempty"`
}

// Region is a part of a function body: a case clause, or a statement of the function body or of a loop body.
type Region struct {
	Kind  string `json:"kind"` // case | stmt
	Label string `json:"label"`
	Start Pos    `json:"start"`
	End   Pos    `json:"end"`
}

// File is the result for one input file.
type File struct {
	File    string `json:"file"`
	Package string `json:"package"`
	// Build is the //go:build constraint of the file, "" if it has none.
	Build string `json:"build,omitempty"`
	Funcs []Func `json:"funcs"`
	// Decls are the top-level declarations that are not functions (with -decls only).
	Decls []Decl `json:"decls,omitempty"`
	Error string `json:"error,omitempty"`
}

// Decl is a top-level import, const, var or type declaration and its span (the parenthesised group as one).
type Decl struct {
	Kind  string `json:"kind"`
	Start Pos    `json:"start"`
	End   Pos    `json:"end"`
	// Refs are the identifiers the declaration names, sorted and unique.
	Refs []string `json:"refs,omitempty"`
}

// refsOf lists the identifiers under n, sorted and unique (a selector's field or method name included).
func refsOf(n ast.Node) []string {
	seen := map[string]bool{}
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok && id.Name != "_" {
			seen[id.Name] = true
		}
		return true
	})
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Dump is the whole output.
type Dump struct {
	Schema string `json:"schema"`
	Files  []File `json:"files"`
}

// recvName returns the base type name of a receiver expression: T, *T, T[K], *T[K].
func recvName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return recvName(x.X)
	case *ast.ParenExpr:
		return recvName(x.X)
	case *ast.IndexExpr:
		return recvName(x.X)
	case *ast.IndexListExpr:
		return recvName(x.X)
	case *ast.Ident:
		return x.Name
	}
	return ""
}

// buildConstraint returns the //go:build line that precedes the package clause.
func buildConstraint(f *ast.File) string {
	for _, g := range f.Comments {
		if g.Pos() >= f.Package {
			break
		}
		for _, c := range g.List {
			if rest, ok := strings.CutPrefix(c.Text, "//go:build "); ok {
				return strings.TrimSpace(rest)
			}
		}
	}
	return ""
}

// dumpFile parses one Go file and lists its function and method declarations with their spans; init functions
// are numbered in source order. A file that does not parse is reported with its error and no functions.
func dumpFile(path string, regions, decls bool) File {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return File{File: path, Funcs: []Func{}, Error: err.Error()}
	}
	out := File{File: path, Package: f.Name.Name, Build: buildConstraint(f), Funcs: []Func{}}
	inits := 0
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok {
			if gd, isGen := d.(*ast.GenDecl); isGen && decls {
				s, e := fset.Position(gd.Pos()), fset.Position(gd.End())
				out.Decls = append(out.Decls, Decl{Kind: gd.Tok.String(), Start: Pos{s.Line, s.Column}, End: Pos{e.Line, e.Column}, Refs: refsOf(gd)})
			}
			continue
		}
		s, e := fset.Position(fd.Pos()), fset.Position(fd.End())
		fn := Func{
			Name:  fd.Name.Name,
			Kind:  "func",
			Start: Pos{s.Line, s.Column},
			End:   Pos{e.Line, e.Column},
		}
		if fd.Recv != nil && len(fd.Recv.List) == 1 {
			fn.Kind, fn.Recv = "method", recvName(fd.Recv.List[0].Type)
		} else if fd.Name.Name == "init" && fd.Recv == nil {
			inits++
			fn.Kind, fn.Ord = "init", inits
		}
		if decls && fd.Body != nil {
			fn.Refs = refsOf(fd.Body)
		}
		if regions && fd.Body != nil {
			fn.Regions = regionsOf(fset, fd.Body)
		}
		out.Funcs = append(out.Funcs, fn)
	}
	return out
}

// short renders a node as one line of at most 70 characters.
func short(fset *token.FileSet, n ast.Node) string {
	var b strings.Builder
	if err := printer.Fprint(&b, fset, n); err != nil {
		return ""
	}
	t := strings.Join(strings.Fields(b.String()), " ")
	if len(t) > 70 {
		t = t[:67] + "..."
	}
	return t
}

// stmtLabel names a statement by its kind and, for a branch, its head.
func stmtLabel(fset *token.FileSet, st ast.Stmt) string {
	switch x := st.(type) {
	case *ast.IfStmt:
		return "if " + short(fset, x.Cond)
	case *ast.ForStmt:
		if x.Cond != nil {
			return "for " + short(fset, x.Cond)
		}
		return "for"
	case *ast.RangeStmt:
		return "for range " + short(fset, x.X)
	case *ast.SwitchStmt:
		if x.Tag != nil {
			return "switch " + short(fset, x.Tag)
		}
		return "switch"
	case *ast.TypeSwitchStmt:
		return "type switch"
	case *ast.SelectStmt:
		return "select"
	case *ast.ReturnStmt:
		return "return"
	}
	return short(fset, st)
}

// regionsOf lists the regions of a function body in source order: the statements of the body and of every loop
// body, and every case clause.
func regionsOf(fset *token.FileSet, body *ast.BlockStmt) []Region {
	var out []Region
	add := func(kind, label string, n ast.Node) {
		s, e := fset.Position(n.Pos()), fset.Position(n.End())
		out = append(out, Region{Kind: kind, Label: label, Start: Pos{s.Line, s.Column}, End: Pos{e.Line, e.Column}})
	}
	stmts := func(b *ast.BlockStmt) {
		for _, st := range b.List {
			add("stmt", stmtLabel(fset, st), st)
		}
	}
	stmts(body)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return true
		case *ast.ForStmt:
			stmts(x.Body)
		case *ast.RangeStmt:
			stmts(x.Body)
		case *ast.CaseClause:
			label := "default"
			if len(x.List) > 0 {
				parts := make([]string, len(x.List))
				for i, e := range x.List {
					parts[i] = short(fset, e)
				}
				label = "case " + strings.Join(parts, ", ")
			}
			add("case", label, x)
		case *ast.CommClause:
			label := "default"
			if x.Comm != nil {
				label = "case " + short(fset, x.Comm)
			}
			add("case", label, x)
		}
		return true
	})
	sortRegions(out)
	return out
}

// sortRegions orders regions by start, the larger first at the same start.
func sortRegions(rs []Region) {
	less := func(a, b Region) bool {
		if a.Start != b.Start {
			return a.Start.Line < b.Start.Line || a.Start.Line == b.Start.Line && a.Start.Col < b.Start.Col
		}
		return a.End.Line > b.End.Line || a.End.Line == b.End.Line && a.End.Col > b.End.Col
	}
	for i := 1; i < len(rs); i++ {
		for j := i; j > 0 && less(rs[j], rs[j-1]); j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

// run is main without the process: it returns the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	regions, decls := false, false
	for len(args) > 0 && (args[0] == "-regions" || args[0] == "-decls") {
		regions = regions || args[0] == "-regions"
		decls = decls || args[0] == "-decls"
		args = args[1:]
	}
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: objinventory [-regions] [-decls] <file.go> [<file.go> ...]")
		return 2
	}
	d := Dump{Schema: "objinventory/1", Files: []File{}}
	failed := false
	for _, p := range args {
		f := dumpFile(p, regions, decls)
		failed = failed || f.Error != ""
		d.Files = append(d.Files, f)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(d); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if failed { // a file that cannot be parsed is reported in the output AND fails the run
		return 1
	}
	return 0
}

// main runs the tool on the command-line arguments and exits with run's status.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
