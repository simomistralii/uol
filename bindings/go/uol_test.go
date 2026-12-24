package uol

import (
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func root(t *testing.T) string {
	_, here, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(here), "..", ".."))
}

func example(t *testing.T) *Module {
	t.Helper()
	m, err := Load(filepath.Join(root(t), "examples", "bindings.uol"))
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == "UOL-BIND-000" {
			t.Skip("build first: cargo build")
		}
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// interpreted runs the module with `uol run`, printing each expression, so the
// package is checked against the language rather than against itself.
func interpreted(t *testing.T, exprs []string) []string {
	t.Helper()
	bin := ""
	for _, p := range []string{"debug", "release"} {
		candidate := filepath.Join(root(t), "target", p, "uol")
		if _, err := os.Stat(candidate); err == nil {
			bin = candidate
			break
		}
	}
	if bin == "" {
		t.Skip("build first: cargo build")
	}
	src, err := os.ReadFile(filepath.Join(root(t), "examples", "bindings.uol"))
	if err != nil {
		t.Fatal(err)
	}
	var program strings.Builder
	program.Write(src)
	for _, e := range exprs {
		fmt.Fprintf(&program, "\nprint(%s)", e)
	}
	path := filepath.Join(t.TempDir(), "program.uol")
	if err := os.WriteFile(path, []byte(program.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "run", path).CombinedOutput()
	if err != nil {
		t.Fatalf("uol run: %v\n%s", err, out)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

func TestACallReturnsWhatTheInterpreterPrints(t *testing.T) {
	m := example(t)
	calls := []struct {
		expr string
		name string
		args []any
	}{
		{"add(2, 3)", "add", []any{2, 3}},
		{"greet(\"world\")", "greet", []any{"world"}},
		{"total([1, 2, 3, 4])", "total", []any{[]int{1, 2, 3, 4}}},
		{"count([\"a\", \"b\"])", "count", []any{[]string{"a", "b"}}},
		{"classify(-4)", "classify", []any{-4}},
		{"classify(0)", "classify", []any{int8(0)}},
		{"classify(9)", "classify", []any{uint(9)}},
	}
	exprs := make([]string, len(calls))
	for i, c := range calls {
		exprs[i] = c.expr
	}
	want := interpreted(t, exprs)
	for i, c := range calls {
		got, err := m.Call(c.name, c.args...)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		if fmt.Sprint(got) != want[i] {
			t.Errorf("%s: Go got %v (%T), the interpreter printed %q", c.expr, got, got, want[i])
		}
	}
	// integers come back as int64, so they compare without a conversion
	if v, _ := m.Call("add", 40, 2); v != int64(42) {
		t.Errorf("add(40, 2) = %#v, want int64(42)", v)
	}
}

func TestTheModuleReportsItsSignaturesAndMode(t *testing.T) {
	m := example(t)
	if m.Mode() != "audit" {
		t.Errorf("mode %q", m.Mode())
	}
	names := []string{}
	for _, f := range m.Functions() {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "add,classify,count,greet,total" {
		t.Errorf("functions %v", names)
	}
	add := m.Functions()[0]
	if len(add.Params) != 2 || add.Params[0].Name != "a" || add.Params[0].Type == nil || *add.Params[0].Type != "int" {
		t.Errorf("add's parameters %+v", add.Params)
	}
}

func TestTheInterpretersCodesCrossTheBoundary(t *testing.T) {
	m := example(t)
	if _, err := m.Call("add", 1); code(err) != "UOL-ARITY-001" {
		t.Errorf("wrong arity: %v", err)
	}
	if _, err := m.Call("missing"); code(err) != "UOL-NAME-004" {
		t.Errorf("unknown function: %v", err)
	}
}

func TestAGoValueWithNoUOLTypeIsRefusedBeforeTheCall(t *testing.T) {
	m := example(t)
	for _, arg := range []any{
		[]byte("hi"),
		math.NaN(),
		math.Inf(1),
		map[int]string{1: "a"},
		struct{ A int }{1},
		[]any{1, []byte("x")},
		uint64(math.MaxUint64),
	} {
		if _, err := m.Call("count", arg); code(err) != "UOL-BIND-001" {
			t.Errorf("%#v: %v", arg, err)
		}
	}
}

func TestAModuleThatWouldDoSomethingOnImportIsRefusedAtLoad(t *testing.T) {
	if _, err := LoadSource("mode audit\nprint(1)\n"); code(err) != "UOL-BIND-003" {
		if code(err) == "UOL-BIND-000" {
			t.Skip("build first: cargo build")
		}
		t.Errorf("print at the top level: %v", err)
	}
	node := "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nfn f() -> int\n  return 1\nend\n"
	if _, err := LoadSource(node); code(err) != "UOL-BIND-004" {
		t.Errorf("a node: %v", err)
	}
	if _, err := LoadSource("mode audit\nfn f() -> int\n  return missing(1)\nend\n"); code(err) != "UOL-NAME-004" {
		t.Errorf("a compile error: %v", err)
	}
}

func TestAFunctionThatNeedsTheSidecarSaysSo(t *testing.T) {
	m, err := LoadSource("mode audit\nfn probe() -> str\n  return str(audit(\"secp256k1\"))\nend\n")
	if err != nil {
		if code(err) == "UOL-BIND-000" {
			t.Skip("build first: cargo build")
		}
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Call("probe"); code(err) != "UOL-BIND-005" {
		t.Errorf("probe: %v", err)
	}
}

func TestAClosedModuleRefusesFurtherCalls(t *testing.T) {
	m := example(t)
	m.Close()
	m.Close() // twice is harmless
	if _, err := m.Call("add", 1, 2); code(err) != "UOL-BIND-002" {
		t.Errorf("after close: %v", err)
	}
}

func TestOneModuleServesSeveralGoroutines(t *testing.T) {
	m := example(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				v, err := m.Call("add", g, i)
				if err != nil {
					errs <- err
					return
				}
				if v != int64(g+i) {
					errs <- fmt.Errorf("add(%d, %d) = %v", g, i, v)
					return
				}
				// an error read on one goroutine is that call's error
				if _, err := m.Call("add", g); code(err) != "UOL-ARITY-001" {
					errs <- fmt.Errorf("wrong arity gave %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestMapsAndListsCrossTheBoundaryBothWays(t *testing.T) {
	m, err := LoadSource("mode audit\nfn echo(x) \n  return x\nend\nfn keys_of(m: map) -> list\n  return keys(m)\nend\n")
	if err != nil {
		if code(err) == "UOL-BIND-000" {
			t.Skip("build first: cargo build")
		}
		t.Fatal(err)
	}
	defer m.Close()
	v, err := m.Call("echo", map[string]any{"a": []any{1, 2.5, "x", true, nil}})
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%#v", v)
	want := `map[string]interface {}{"a":[]interface {}{1, 2.5, "x", true, interface {}(nil)}}`
	if got != want {
		t.Errorf("echo: %s", got)
	}
	k, err := m.Call("keys_of", map[string]int{"b": 1, "a": 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(k.([]any)) != 2 {
		t.Errorf("keys: %v", k)
	}
}
