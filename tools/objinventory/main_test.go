package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `//go:build linux && !nocgo

package demo

type T struct{}
type G[K comparable] struct{}

var hook = func() int { return 1 } // outside any FuncDecl

func Top(a int) int {
	f := func() int { return a } // a literal belongs to Top
	return f()
}

func (t *T) Ptr() {}
func (t T) Val()  {}
func (g *G[K]) Gen() {}

func init() {}
func init() {}
`

func write(t *testing.T, name, src string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDumpFile(t *testing.T) {
	f := dumpFile(write(t, "a.go", sample), false, false)
	if f.Error != "" || f.Package != "demo" || f.Build != "linux && !nocgo" {
		t.Fatalf("file header wrong: %+v", f)
	}
	type want struct {
		name, recv, kind string
		ord              int
	}
	exp := []want{
		{"Top", "", "func", 0},
		{"Ptr", "T", "method", 0},
		{"Val", "T", "method", 0},
		{"Gen", "G", "method", 0},
		{"init", "", "init", 1},
		{"init", "", "init", 2},
	}
	if len(f.Funcs) != len(exp) {
		t.Fatalf("got %d funcs, want %d: %+v", len(f.Funcs), len(exp), f.Funcs)
	}
	for i, w := range exp {
		g := f.Funcs[i]
		if g.Name != w.name || g.Recv != w.recv || g.Kind != w.kind || g.Ord != w.ord {
			t.Errorf("func %d = %+v, want %+v", i, g, w)
		}
	}
}

func TestSpansAreExact(t *testing.T) {
	f := dumpFile(write(t, "a.go", sample), false, false)
	top := f.Funcs[0]
	// `func Top` is on line 10 of the sample and closes on line 13
	if top.Start != (Pos{10, 1}) || top.End != (Pos{13, 2}) {
		t.Errorf("Top span = %+v..%+v", top.Start, top.End)
	}
}

func TestNoBuildConstraint(t *testing.T) {
	f := dumpFile(write(t, "b.go", "package b\n\nfunc F() {}\n"), false, false)
	if f.Build != "" || len(f.Funcs) != 1 {
		t.Errorf("unexpected: %+v", f)
	}
}

func TestParseErrorIsReported(t *testing.T) {
	f := dumpFile(write(t, "c.go", "package c\n\nfunc (\n"), false, false)
	if f.Error == "" || f.Funcs == nil || len(f.Funcs) != 0 {
		t.Errorf("a parse error must be reported with an empty (non-nil) list: %+v", f)
	}
}

func TestMissingFileIsReported(t *testing.T) {
	if f := dumpFile(filepath.Join(t.TempDir(), "none.go"), false, false); f.Error == "" {
		t.Error("a missing file must be an error")
	}
}

func TestRecvName(t *testing.T) {
	f := dumpFile(write(t, "d.go", "package d\n\ntype T[K any] struct{}\n\nfunc (t *T[K]) A() {}\nfunc (T[K]) B() {}\n"), false, false)
	for _, fn := range f.Funcs {
		if fn.Recv != "T" {
			t.Errorf("%s: recv = %q, want T", fn.Name, fn.Recv)
		}
	}
}

func TestRunExitStatusAndOutput(t *testing.T) {
	good := write(t, "g.go", "package g\n\nfunc F() {}\n")
	bad := write(t, "b.go", "package b\n\nfunc (\n")

	var out, errw bytes.Buffer
	if rc := run(nil, &out, &errw); rc != 2 || errw.Len() == 0 || out.Len() != 0 {
		t.Errorf("no arguments: rc=%d out=%q err=%q", rc, out.String(), errw.String())
	}

	out.Reset()
	errw.Reset()
	if rc := run([]string{good}, &out, &errw); rc != 0 {
		t.Fatalf("a good file must succeed, rc=%d err=%q", rc, errw.String())
	}
	var d Dump
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || d.Schema != "objinventory/1" || len(d.Files) != 1 {
		t.Errorf("unexpected output %q (%v)", out.String(), err)
	}

	out.Reset()
	if rc := run([]string{good, bad}, &out, &errw); rc != 1 {
		t.Errorf("a file that cannot be parsed must fail the run, rc=%d", rc)
	}
	if err := json.Unmarshal(out.Bytes(), &d); err != nil || len(d.Files) != 2 || d.Files[1].Error == "" {
		t.Errorf("the failing file must still be reported in the output: %q", out.String())
	}
}

func TestRegionsAreCaseClausesAndTheStatementsOfBodiesAndLoops(t *testing.T) {
	src := "package r\n\nfunc F(xs []int) int {\n\tn := 0\n\tfor _, x := range xs {\n\t\tif x < 0 {\n\t\t\treturn -1\n\t\t}\n\t\tswitch x {\n\t\tcase 1, 2:\n\t\t\tn++\n\t\tdefault:\n\t\t\tn--\n\t\t}\n\t}\n\treturn n\n}\n"
	f := dumpFile(write(t, "r.go", src), true, false)
	if f.Error != "" || len(f.Funcs) != 1 {
		t.Fatalf("%+v", f)
	}
	var got []string
	for _, r := range f.Funcs[0].Regions {
		got = append(got, fmt.Sprintf("%s:%s@%d-%d", r.Kind, r.Label, r.Start.Line, r.End.Line))
	}
	want := []string{
		"stmt:n := 0@4-4",
		"stmt:for range xs@5-15",
		"stmt:if x < 0@6-8",
		"stmt:switch x@9-14",
		"case:case 1, 2@10-11",
		"case:default@12-13",
		"stmt:return@16-16",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("regions\n got %v\nwant %v", got, want)
	}
	if plain := dumpFile(write(t, "r2.go", src), false, false); plain.Funcs[0].Regions != nil {
		t.Fatal("regions without -regions")
	}
}

func TestRunTakesTheRegionsFlag(t *testing.T) {
	p := write(t, "s.go", "package s\n\nfunc F() {\n\treturn\n}\n")
	var out, errb strings.Builder
	if rc := run([]string{"-regions", p}, &out, &errb); rc != 0 || !strings.Contains(out.String(), `"regions"`) {
		t.Fatalf("rc %d out %s err %s", rc, out.String(), errb.String())
	}
	out.Reset()
	if rc := run([]string{p}, &out, &errb); rc != 0 || strings.Contains(out.String(), `"regions"`) {
		t.Fatalf("rc %d out %s", rc, out.String())
	}
}

func TestDeclsAreTheTopLevelDeclarationsThatAreNotFunctions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "d.go")
	src := "package d\n\nimport (\n\t\"fmt\"\n)\n\nconst A = 1\n\nvar b = fmt.Sprint(A)\n\ntype T struct {\n\tX int\n}\n\nfunc F() string { return b }\n"
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := dumpFile(p, false, true)
	got := []string{}
	for _, d := range f.Decls {
		got = append(got, fmt.Sprintf("%s %d-%d", d.Kind, d.Start.Line, d.End.Line))
	}
	want := []string{"import 3-5", "const 7-7", "var 9-9", "type 11-13"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("decls %v, want %v", got, want)
	}
	if len(f.Funcs) != 1 || f.Funcs[0].Name != "F" || fmt.Sprint(f.Funcs[0].Refs) != "[b]" {
		t.Fatalf("funcs %+v", f.Funcs)
	}
	if fmt.Sprint(f.Decls[2].Refs) != "[A Sprint b fmt]" {
		t.Fatalf("var refs %v", f.Decls[2].Refs)
	}
	if len(dumpFile(p, false, false).Decls) != 0 {
		t.Fatal("without -decls there are none")
	}
	var out, errb bytes.Buffer
	if code := run([]string{"-decls", "-regions", p}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"decls"`) {
		t.Fatalf("run: %d %s %s", code, out.String(), errb.String())
	}
}
