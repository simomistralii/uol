// Package uol calls a UOL module from Go, in process.
//
//	module, err := uol.Load("examples/bindings.uol")
//	if err != nil { ... }
//	defer module.Close()
//	sum, err := module.Call("add", 2, 3) // int64(5)
//
// The module is compiled and checked by UOL itself: this package does not
// reimplement the language. It loads the shared library built from
// crates/uol-abi and calls the same interpreter `uol run` uses, so an error
// carries the code the compiler or the interpreter produced (UOL-ARITY-001 for
// a wrong number of arguments, UOL-NAME-004 for an unknown function).
//
// A module is a set of functions with no chain, no key and no network. A module
// that declares a node, holds a secure zone, or prints at the top level is
// refused when it loads (UOL-BIND-004, UOL-BIND-003); a function that reaches
// for the sidecar is refused when it runs (UOL-BIND-005).
//
// The shared library is found through the UOL_ABI environment variable if it
// is set, otherwise in target/debug or target/release of the UOL checkout this
// package sits in. Build it with `cargo build`.
//
// A Module is safe for use by several goroutines: calls into one module are
// serialised, because one module is one interpreter and the ABI does not lock
// it. Give each goroutine its own module for calls that run in parallel.
package uol

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>

typedef void *(*uol_new_fn)(const char *, size_t);
typedef void (*uol_free_fn)(void *);
typedef char *(*uol_json_fn)(void *);
typedef char *(*uol_call_fn)(void *, const char *, const char *);
typedef char *(*uol_err_fn)(void);
typedef void (*uol_sfree_fn)(char *);

static void *uol_open(const char *path) { return dlopen(path, RTLD_NOW | RTLD_LOCAL); }
static void *uol_sym(void *lib, const char *name) { return dlsym(lib, name); }
static void *uol_call_new(void *f, const char *s, size_t n) { return ((uol_new_fn)f)(s, n); }
static void uol_call_free(void *f, void *m) { ((uol_free_fn)f)(m); }
static char *uol_call_json(void *f, void *m) { return ((uol_json_fn)f)(m); }
static char *uol_call_call(void *f, void *m, const char *name, const char *args) { return ((uol_call_fn)f)(m, name, args); }
static char *uol_call_err(void *f) { return ((uol_err_fn)f)(); }
static void uol_call_sfree(void *f, char *s) { ((uol_sfree_fn)f)(s); }
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unsafe"
)

// Error is a refusal from UOL: a compiler code, an interpreter code, or a
// boundary code (UOL-BIND-*).
type Error struct {
	Code    string
	Message string
	Line    int
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s at line %d: %s", e.Code, e.Line, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func refuse(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Param is one parameter of a module function, with its declared type if it
// has one.
type Param struct {
	Name string  `json:"name"`
	Type *string `json:"type"`
}

// Function is a module function's signature.
type Function struct {
	Name    string  `json:"name"`
	Params  []Param `json:"params"`
	Returns *string `json:"returns"`
}

type library struct {
	handle    unsafe.Pointer
	new       unsafe.Pointer
	free      unsafe.Pointer
	functions unsafe.Pointer
	mode      unsafe.Pointer
	call      unsafe.Pointer
	lastError unsafe.Pointer
	strFree   unsafe.Pointer
}

var (
	libOnce sync.Once
	lib     *library
	libErr  error
)

func libraryNames() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"libuol_abi.dylib"}
	case "windows":
		return []string{"uol_abi.dll"}
	default:
		return []string{"libuol_abi.so"}
	}
}

func candidates() []string {
	var found []string
	if env := os.Getenv("UOL_ABI"); env != "" {
		found = append(found, env)
	}
	_, here, _, ok := runtime.Caller(0)
	if ok {
		// bindings/go -> the checkout that holds target/
		root := filepath.Clean(filepath.Join(filepath.Dir(here), "..", ".."))
		for _, profile := range []string{"debug", "release"} {
			for _, name := range libraryNames() {
				found = append(found, filepath.Join(root, "target", profile, name))
			}
		}
	}
	return found
}

func loadLibrary() (*library, error) {
	libOnce.Do(func() {
		tried := candidates()
		for _, path := range tried {
			if _, err := os.Stat(path); err != nil {
				continue
			}
			cpath := C.CString(path)
			handle := C.uol_open(cpath)
			C.free(unsafe.Pointer(cpath))
			if handle == nil {
				continue
			}
			l := &library{handle: handle}
			for name, slot := range map[string]*unsafe.Pointer{
				"uol_module_new":       &l.new,
				"uol_module_free":      &l.free,
				"uol_module_functions": &l.functions,
				"uol_module_mode":      &l.mode,
				"uol_module_call":      &l.call,
				"uol_last_error":       &l.lastError,
				"uol_string_free":      &l.strFree,
			} {
				cname := C.CString(name)
				*slot = C.uol_sym(handle, cname)
				C.free(unsafe.Pointer(cname))
				if *slot == nil {
					libErr = refuse("UOL-BIND-000", "%s has no symbol %s; rebuild it with `cargo build`", path, name)
					return
				}
			}
			lib = l
			return
		}
		libErr = refuse("UOL-BIND-000",
			"the UOL shared library is not built; run `cargo build` in the UOL checkout or set UOL_ABI to its path (looked in: %s)",
			strings.Join(tried, ", "))
	})
	return lib, libErr
}

// take reads a JSON string the library returned, frees it, and decodes it
// with integral numbers as int64 and the rest as float64.
func (l *library) take(p *C.char) (map[string]any, error) {
	if p == nil {
		return nil, nil
	}
	raw := C.GoString(p)
	C.uol_call_sfree(l.strFree, p)
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, refuse("UOL-BIND-000", "the library returned something that is not JSON: %v", err)
	}
	return fromJSON(out).(map[string]any), nil
}

func fromJSON(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = fromJSON(x[i])
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = fromJSON(x[k])
		}
		return x
	default:
		return v
	}
}

func errorFrom(payload map[string]any) *Error {
	if payload == nil {
		return refuse("UOL-BIND-000", "the library returned nothing")
	}
	e, _ := payload["error"].(map[string]any)
	out := &Error{Code: "UOL-BIND-000"}
	if code, ok := e["code"].(string); ok {
		out.Code = code
	}
	if msg, ok := e["message"].(string); ok {
		out.Message = msg
	}
	if line, ok := e["line"].(int64); ok {
		out.Line = int(line)
	}
	return out
}

// Module is a loaded UOL module.
type Module struct {
	mu        sync.Mutex
	handle    unsafe.Pointer
	lib       *library
	mode      string
	functions map[string]Function
}

// Load loads a module from a .uol file.
func Load(path string) (*Module, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, refuse("UOL-BIND-000", "%v", err)
	}
	return LoadSource(string(text))
}

// LoadSource loads a module from UOL source text.
func LoadSource(source string) (*Module, error) {
	l, err := loadLibrary()
	if err != nil {
		return nil, err
	}
	// the library keeps its last error per thread, so a call and the read of
	// its error stay on one OS thread
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	csrc := C.CString(source)
	defer C.free(unsafe.Pointer(csrc))
	handle := C.uol_call_new(l.new, csrc, C.size_t(len(source)))
	if handle == nil {
		payload, err := l.take(C.uol_call_err(l.lastError))
		if err != nil {
			return nil, err
		}
		return nil, errorFrom(payload)
	}
	m := &Module{handle: handle, lib: l, functions: map[string]Function{}}
	fns, err := l.take(C.uol_call_json(l.functions, handle))
	if err != nil {
		m.Close()
		return nil, err
	}
	if ok, _ := fns["ok"].(bool); !ok {
		m.Close()
		return nil, errorFrom(fns)
	}
	var list []Function
	if encoded, err := json.Marshal(fns["functions"]); err == nil {
		_ = json.Unmarshal(encoded, &list)
	}
	for _, f := range list {
		m.functions[f.Name] = f
	}
	if mode, err := l.take(C.uol_call_json(l.mode, handle)); err == nil && mode != nil {
		m.mode, _ = mode["mode"].(string)
	}
	runtime.SetFinalizer(m, (*Module).Close)
	return m, nil
}

// Mode is the module's declared mode, such as "audit".
func (m *Module) Mode() string { return m.mode }

// Functions lists the module's functions, sorted by name.
func (m *Module) Functions() []Function {
	out := make([]Function, 0, len(m.functions))
	for _, f := range m.functions {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Call calls the module function name with positional arguments. A Go value
// with no UOL counterpart (bytes, a struct, a map without string keys, a float
// that is not finite) is refused with UOL-BIND-001 before the call. Integers
// come back as int64, other numbers as float64, lists as []any and maps as
// map[string]any.
func (m *Module) Call(name string, args ...any) (any, error) {
	carried := make([]any, len(args))
	for i, a := range args {
		v, err := toUOL(reflect.ValueOf(a), fmt.Sprintf("argument %d", i+1))
		if err != nil {
			return nil, err
		}
		carried[i] = v
	}
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(carried); err != nil {
		return nil, refuse("UOL-BIND-001", "the arguments cannot be carried: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handle == nil {
		return nil, refuse("UOL-BIND-002", "this module has been closed")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cname := C.CString(name)
	defer C.free(unsafe.Pointer(cname))
	cargs := C.CString(strings.TrimSpace(payload.String()))
	defer C.free(unsafe.Pointer(cargs))
	result, err := m.lib.take(C.uol_call_call(m.lib.call, m.handle, cname, cargs))
	if err != nil {
		return nil, err
	}
	if ok, _ := result["ok"].(bool); !ok {
		return nil, errorFrom(result)
	}
	return result["value"], nil
}

// Close frees the module. A call after Close is refused with UOL-BIND-002.
func (m *Module) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handle != nil {
		C.uol_call_free(m.lib.free, m.handle)
		m.handle = nil
	}
}

// toUOL checks that a Go value has a UOL counterpart and returns it in a form
// encoding/json writes the way the ABI reads: nil, bools, numbers, strings,
// slices and arrays (not bytes), and maps with string keys.
func toUOL(v reflect.Value, where string) (any, error) {
	if !v.IsValid() {
		return nil, nil
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return nil, nil
		}
		return toUOL(v.Elem(), where)
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		u := v.Uint()
		if u > math.MaxInt64 {
			return nil, refuse("UOL-BIND-001", "%s is %d, which does not fit a UOL int", where, u)
		}
		return int64(u), nil
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, refuse("UOL-BIND-001", "%s is %v, and a float that is not finite has no UOL value", where, f)
		}
		return f, nil
	case reflect.String:
		return v.String(), nil
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil, refuse("UOL-BIND-001", "%s is bytes, which are not a UOL string", where)
		}
		if v.Kind() == reflect.Slice && v.IsNil() {
			return []any{}, nil
		}
		out := make([]any, v.Len())
		for i := 0; i < v.Len(); i++ {
			item, err := toUOL(v.Index(i), fmt.Sprintf("%s[%d]", where, i))
			if err != nil {
				return nil, err
			}
			out[i] = item
		}
		return out, nil
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return nil, refuse("UOL-BIND-001", "%s has %s keys, and a UOL map has string keys", where, v.Type().Key())
		}
		out := make(map[string]any, v.Len())
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key().String()
			item, err := toUOL(iter.Value(), fmt.Sprintf("%s[%q]", where, key))
			if err != nil {
				return nil, err
			}
			out[key] = item
		}
		return out, nil
	default:
		return nil, refuse("UOL-BIND-001", "%s is a %s, which has no UOL type", where, v.Type())
	}
}
