//! C backend: the subset that needs no chain, no key and no allocation.
//!
//! C has no dynamic typing, so this backend infers a type for every expression
//! from the program itself: an integer literal is `long long`, a string literal
//! is `const char *`, a comparison is `bool`. Anything it cannot type, and
//! anything that would need a memory model (lists, maps, string concatenation,
//! float formatting), is refused by code rather than guessed at.
//!
//! Every UOL name is mangled on the way out. A UOL function called `main` and a
//! C function called `main` are different things, and a variable that shadows
//! another one in an inner scope has to be a different C variable, so the
//! emitter keeps a scope stack mapping source names to C identifiers.

use std::collections::HashMap;

use crate::ast::*;
use crate::diag::{Diagnostic, Result};

fn refuse(code: &'static str, message: String, line: usize) -> Diagnostic {
    Diagnostic::new(code, message, line.max(1), 1)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ty {
    Int,
    Float,
    Str,
    Bool,
    /// a list of one element type. The element type is part of the type because C
    /// has no room for a surprise: `xs[0]` has to have a type before it runs.
    ListInt,
    ListFloat,
    ListStr,
    ListBool,
}

impl Ty {
    fn c(self) -> &'static str {
        match self {
            Ty::Int => "long long",
            Ty::Float => "double",
            Ty::Str => "const char *",
            Ty::Bool => "bool",
            Ty::ListInt | Ty::ListFloat | Ty::ListStr | Ty::ListBool => "__uol_list *",
        }
    }

    /// The element type of a list, or `None` for a scalar.
    fn element(self) -> Option<Ty> {
        match self {
            Ty::ListInt => Some(Ty::Int),
            Ty::ListFloat => Some(Ty::Float),
            Ty::ListStr => Some(Ty::Str),
            Ty::ListBool => Some(Ty::Bool),
            _ => None,
        }
    }

    fn list_of(element: Ty) -> Option<Ty> {
        match element {
            Ty::Int => Some(Ty::ListInt),
            Ty::Float => Some(Ty::ListFloat),
            Ty::Str => Some(Ty::ListStr),
            Ty::Bool => Some(Ty::ListBool),
            _ => None,
        }
    }

    fn named(name: &str) -> Option<Ty> {
        match name {
            "int" => Some(Ty::Int),
            "float" => Some(Ty::Float),
            "str" => Some(Ty::Str),
            "bool" => Some(Ty::Bool),
            _ => None,
        }
    }
}

/// A C string literal for `s`, with only C escapes. Non-ASCII bytes go out as
/// three-digit octal escapes, which cannot swallow the character after them the
/// way `\x` can.
fn c_string(s: &str) -> String {
    let mut out = String::from("\"");
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{:03o}", b)),
        }
    }
    out.push('"');
    out
}


/// The C formatter for a float, which reproduces the interpreter's rule (spec 7b)
/// rather than C's `%g`: shortest round-trip digits, positional notation with no
/// exponent, and an integral float printed without a fractional part.
///
/// C has no shortest-round-trip printer in the standard library, so this searches
/// for the smallest number of digits whose `strtod` gives back the same bits, then
/// lays those digits out positionally. The buffer is static and the caller copies
/// nothing, so a print is not reentrant; a program is single-threaded.
const FLOAT_FORMATTER: &str = r#"static inline const char *__uol_fmt_double(double x) {
    static char buf[1100];
    if (x != x) return "NaN";
    if (x == 1.0 / 0.0) return "inf";
    if (x == -1.0 / 0.0) return "-inf";
    int neg = (x < 0.0) || (x == 0.0 && 1.0 / x < 0.0);
    double a = neg ? -x : x;
    char sci[64];
    int p = 1;
    for (; p <= 17; p++) {
        snprintf(sci, sizeof sci, "%.*e", p - 1, a);
        if (strtod(sci, NULL) == a) break;
    }
    char digits[32];
    int nd = 0;
    int i = 0;
    while (sci[i] && sci[i] != 'e' && sci[i] != 'E') {
        if (sci[i] >= '0' && sci[i] <= '9') digits[nd++] = sci[i];
        i++;
    }
    while (nd > 1 && digits[nd - 1] == '0') nd--;
    digits[nd] = 0;
    int exp10 = atoi(sci + i + 1);
    int point = exp10 + 1;
    char *o = buf;
    if (neg) *o++ = '-';
    if (point <= 0) {
        *o++ = '0';
        *o++ = '.';
        for (int k = 0; k < -point; k++) *o++ = '0';
        for (int k = 0; k < nd; k++) *o++ = digits[k];
    } else if (point >= nd) {
        for (int k = 0; k < nd; k++) *o++ = digits[k];
        for (int k = 0; k < point - nd; k++) *o++ = '0';
    } else {
        for (int k = 0; k < point; k++) *o++ = digits[k];
        *o++ = '.';
        for (int k = point; k < nd; k++) *o++ = digits[k];
    }
    *o = 0;
    return buf;
}

"#;

/// Division and remainder with the interpreter's zero check: C's `/` by zero is
/// undefined, and the interpreter raises `UOL-RUN-013`. A compiled program has no
/// line table, so the message carries the code without a line.
const DIV_HELPER: &str = r#"static long long __uol_div(long long a, long long b) {
    if (b == 0) { fprintf(stderr, "UOL-RUN-013: division by zero\n"); exit(1); }
    if (a == LLONG_MIN && b == -1) {
        fprintf(stderr, "UOL-RUN-015: integer overflow: the result does not fit in a 64-bit Int\n");
        exit(1);
    }
    return a / b;
}

"#;

const MOD_HELPER: &str = r#"static long long __uol_mod(long long a, long long b) {
    if (b == 0) { fprintf(stderr, "UOL-RUN-013: modulo by zero\n"); exit(1); }
    if (b == -1) return 0; /* LLONG_MIN % -1 is undefined in C; the remainder is 0 */
    return a % b;
}

"#;

/// Integer arithmetic with the interpreter's overflow check: signed overflow is
/// undefined behaviour in C, and the interpreter refuses it (`UOL-RUN-015`)
/// rather than wrapping. The checks are written without compiler builtins, so
/// any C11 compiler takes them.
const OVERFLOW_HELPER: &str = r#"static void __uol_overflow(void) {
    fprintf(stderr, "UOL-RUN-015: integer overflow: the result does not fit in a 64-bit Int\n");
    exit(1);
}

"#;

const INT_CHECK_HELPERS: [&str; 4] = [r#"static long long __uol_add(long long a, long long b) {
    if ((b > 0 && a > LLONG_MAX - b) || (b < 0 && a < LLONG_MIN - b)) __uol_overflow();
    return a + b;
}

"#, r#"static long long __uol_sub(long long a, long long b) {
    if ((b < 0 && a > LLONG_MAX + b) || (b > 0 && a < LLONG_MIN + b)) __uol_overflow();
    return a - b;
}

"#, r#"static long long __uol_mul(long long a, long long b) {
    if (a > 0) {
        if (b > 0) { if (a > LLONG_MAX / b) __uol_overflow(); }
        else if (b < LLONG_MIN / a) __uol_overflow();
    } else if (b > 0) {
        if (a < LLONG_MIN / b) __uol_overflow();
    } else if (a != 0 && b < LLONG_MAX / a) {
        __uol_overflow();
    }
    return a * b;
}

"#, r#"static long long __uol_neg(long long a) {
    if (a == LLONG_MIN) __uol_overflow();
    return -a;
}

"#];

/// Strings that are built at run time live in a fixed arena. The interpreter has
/// no such limit; a compiled program has to have one, so it is stated, sized, and
/// loud when it runs out (`UOL-RUN-020`) rather than corrupting memory.
///
/// Every helper here is `static inline`, so the block can be emitted whenever any
/// of it is used without -Wunused-function complaining about the rest.
const STRING_ARENA: &str = r#"#define __UOL_ARENA_SIZE (1024 * 1024)
static char __uol_arena[__UOL_ARENA_SIZE];
static size_t __uol_arena_used = 0;

static inline char *__uol_alloc(size_t n) {
    if (__uol_arena_used + n > __UOL_ARENA_SIZE) {
        fprintf(stderr, "UOL-RUN-020: the string arena is full (%d bytes); a compiled program cannot grow it\n", __UOL_ARENA_SIZE);
        exit(1);
    }
    char *p = __uol_arena + __uol_arena_used;
    __uol_arena_used += n;
    return p;
}

static inline const char *__uol_concat(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    char *p = __uol_alloc(la + lb + 1);
    memcpy(p, a, la);
    memcpy(p + la, b, lb + 1);
    return p;
}

static inline const char *__uol_str_int(long long v) {
    char *p = __uol_alloc(24);
    snprintf(p, 24, "%lld", v);
    return p;
}

static inline const char *__uol_str_bool(bool v) {
    return v ? "true" : "false";
}

static inline const char *__uol_str_double(double v) {
    const char *text = __uol_fmt_double(v);
    size_t n = strlen(text) + 1;
    char *p = __uol_alloc(n);
    memcpy(p, text, n);
    return p;
}

static inline long long __uol_len_str(const char *s) {
    long long n = 0;
    for (; *s; s++) {
        if (((unsigned char)*s & 0xC0) != 0x80) n++;
    }
    return n;
}

"#;

/// Lists, in the arena, with the element type carried in the type.
///
/// A `__uol_list` is a length and a pointer into the arena. There is no growth
/// and no reallocation: a list literal is built once, at the size it was written.
/// Indexing is checked, because the interpreter checks it (`UOL-RUN-004`), and a
/// list prints the way the interpreter prints one.
const LIST_HELPERS: &str = r#"typedef struct {
    long long len;
    void *items;
} __uol_list;

static inline __uol_list *__uol_list_new(long long n, size_t size) {
    __uol_list *l = (__uol_list *)__uol_alloc(sizeof(__uol_list));
    l->len = n;
    l->items = __uol_alloc((size_t)n * size);
    return l;
}

static inline long long __uol_index_at(__uol_list *l, long long i) {
    if (i < 0 || i >= l->len) {
        fprintf(stderr, "UOL-RUN-004: index %lld out of range for a list of %lld\n", i, l->len);
        exit(1);
    }
    return i;
}

static inline __uol_list *__uol_list_from_int(const long long *src, long long n) {
    __uol_list *l = __uol_list_new(n, sizeof(long long));
    memcpy(l->items, src, (size_t)n * sizeof(long long));
    return l;
}

static inline __uol_list *__uol_list_from_float(const double *src, long long n) {
    __uol_list *l = __uol_list_new(n, sizeof(double));
    memcpy(l->items, src, (size_t)n * sizeof(double));
    return l;
}

static inline __uol_list *__uol_list_from_str(const char *const *src, long long n) {
    __uol_list *l = __uol_list_new(n, sizeof(const char *));
    memcpy(l->items, src, (size_t)n * sizeof(const char *));
    return l;
}

static inline __uol_list *__uol_list_from_bool(const bool *src, long long n) {
    __uol_list *l = __uol_list_new(n, sizeof(bool));
    memcpy(l->items, src, (size_t)n * sizeof(bool));
    return l;
}

static inline long long __uol_index_int(__uol_list *l, long long i) {
    return ((long long *)l->items)[__uol_index_at(l, i)];
}

static inline double __uol_index_float(__uol_list *l, long long i) {
    return ((double *)l->items)[__uol_index_at(l, i)];
}

static inline const char *__uol_index_str(__uol_list *l, long long i) {
    return ((const char **)l->items)[__uol_index_at(l, i)];
}

static inline bool __uol_index_bool(__uol_list *l, long long i) {
    return ((bool *)l->items)[__uol_index_at(l, i)];
}

/// "[" + every element rendered + ", " between them + "]"
static inline char *__uol_join(__uol_list *l, const char *(*text)(const void *, long long)) {
    size_t total = 3;
    for (long long k = 0; k < l->len; k++) {
        total += strlen(text(l->items, k)) + 2;
    }
    char *out = __uol_alloc(total);
    size_t at = 0;
    out[at++] = '[';
    for (long long k = 0; k < l->len; k++) {
        if (k > 0) {
            out[at++] = ',';
            out[at++] = ' ';
        }
        const char *t = text(l->items, k);
        size_t n = strlen(t);
        memcpy(out + at, t, n);
        at += n;
    }
    out[at++] = ']';
    out[at] = 0;
    return out;
}

static inline const char *__uol_elem_int(const void *items, long long k) {
    return __uol_str_int(((const long long *)items)[k]);
}

static inline const char *__uol_elem_float(const void *items, long long k) {
    return __uol_fmt_double(((const double *)items)[k]);
}

static inline const char *__uol_elem_str(const void *items, long long k) {
    return ((const char *const *)items)[k];
}

static inline const char *__uol_elem_bool(const void *items, long long k) {
    return ((const bool *)items)[k] ? "true" : "false";
}

static inline const char *__uol_display_list_int(__uol_list *l) { return __uol_join(l, __uol_elem_int); }
static inline const char *__uol_display_list_float(__uol_list *l) { return __uol_join(l, __uol_elem_float); }
static inline const char *__uol_display_list_str(__uol_list *l) { return __uol_join(l, __uol_elem_str); }
static inline const char *__uol_display_list_bool(__uol_list *l) { return __uol_join(l, __uol_elem_bool); }

"#;

/// `int(2.9)`: truncation toward zero, saturating where the interpreter saturates,
/// and NaN to zero. Its own block because it needs neither the arena nor the
/// formatter, and a program that only converts a float must not have to pull the
/// arena in to get it.
const INT_OF_DOUBLE: &str = r#"static inline long long __uol_int_of_double(double v) {
    if (v != v) return 0;
    if (v >= 9223372036854775807.0) return 9223372036854775807LL;
    if (v <= -9223372036854775808.0) return (-9223372036854775807LL - 1);
    return (long long)v;
}

"#;

/// `int("42")`, with the interpreter's rule: trim, parse the whole thing, and
/// refuse what is not a number (`UOL-RUN-010`). Rust's `trim` also trims Unicode
/// whitespace; this trims ASCII whitespace, so a string padded with anything else
/// refuses rather than parsing to a different number.
const INT_OF_STR: &str = r#"static inline int __uol_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static inline long long __uol_int_of_str(const char *s) {
    const char *p = s;
    while (__uol_space(*p)) p++;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    const char *tail = end;
    while (tail && __uol_space(*tail)) tail++;
    if (end == p || errno == ERANGE || tail == NULL || *tail != 0) {
        fprintf(stderr, "UOL-RUN-010: \"%s\" is not an integer\n", s);
        exit(1);
    }
    return v;
}

"#;

/// Remainder of two floats, computed without libm so the generated file needs no
/// `-lm`. Subtracting powers of two from an exact value is exact, which is what
/// makes this agree with the interpreter's `%`.
const FMOD_HELPER: &str = r#"static double __uol_fmod(double a, double b) {
    if (b == 0.0 || a != a || b != b) return (0.0 / 0.0);
    double x = a < 0.0 ? -a : a;
    double y = b < 0.0 ? -b : b;
    while (x >= y) {
        double s = y;
        while (s * 2.0 <= x && s * 2.0 > s) s *= 2.0;
        x -= s;
    }
    return a < 0.0 ? -x : x;
}

"#;

/// A C `double` literal that means exactly this number.
///
/// Rust's `{:?}` for `f64` is shortest-round-trip, and C's `strtod` reads it
/// back to the same bits. A literal without a `.` or an exponent is widened to
/// `1.0`-style so the compiler does not read it as an integer.
fn c_double(v: f64) -> String {
    if v.is_nan() {
        return "(0.0/0.0)".to_string();
    }
    if v.is_infinite() {
        return if v > 0.0 { "(1.0/0.0)".to_string() } else { "(-1.0/0.0)".to_string() };
    }
    let text = format!("{:?}", v);
    if text.contains('.') || text.contains('e') || text.contains('E') {
        text
    } else {
        format!("{}.0", text)
    }
}

/// An expression widened to `double` when it is an integer, so a mixed
/// expression compiles without C's implicit conversions doing the talking.
fn widen(text: String, ty: Ty) -> String {
    match ty {
        Ty::Int => format!("((double)({}))", text),
        _ => text,
    }
}

/// A C identifier fragment for a UOL name.
fn sanitize(name: &str) -> String {
    let mut out = String::new();
    for (i, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

#[derive(Clone)]
struct FnSig {
    ret: Ty,
    params: Vec<Ty>,
}

/// How the body of one loop is emitted, so `break` and `continue` land where the
/// interpreter would have put them.
struct LoopCtx {
    /// `continue` is emitted as `break` out of the `do { ... } while (0)` wrapper
    continue_breaks_wrapper: bool,
    /// `break` is emitted as `goto` to the label after the loop
    break_label: Option<String>,
}

struct Emitter {
    out: String,
    indent: usize,
    /// source name -> (C identifier, type), innermost scope last
    scopes: Vec<HashMap<String, (String, Ty)>>,
    next: usize,
    fns: HashMap<String, FnSig>,
    /// one entry per enclosing loop; a loop that carries a check wraps its body,
    /// so `continue` and `break` inside it have to be rewritten to reach the
    /// checks the interpreter runs after every iteration
    loops: Vec<LoopCtx>,
    in_main: bool,
    /// the function being emitted, and its result type
    current: Option<(String, Ty)>,
    /// helpers are emitted only when the program uses them, so the output
    /// compiles under -Wall -Wextra -Werror without unused-function warnings
    uses_float: bool,
    uses_div: bool,
    uses_mod: bool,
    /// which of the checked helpers are called, so none is emitted unused
    uses_int_check: [bool; 4],
    uses_fmod: bool,
    /// any built string: concatenation, `str()`, a float built as text
    uses_arena: bool,
    uses_len_str: bool,
    uses_int_of_double: bool,
    uses_lists: bool,
    uses_int_of_str: bool,
}

/// Compile a whole program to one C translation unit.
pub fn compile(program: &Program, mode: &str) -> Result<String> {
    // a secure-zone function's body is a secure zone (deviations section 134)
    if let Some((name, line)) = crate::capability::secure_zone_fn(program) {
        return Err(refuse(
            "UOL-CODEGEN-004",
            format!("a secure zone holds key material, which this backend never sees: fn {:?} is @zone(secure)", name),
            line,
        ));
    }
    if mode == "sign" {
        return Err(refuse(
            "UOL-CODEGEN-005",
            "mode sign programs sign and broadcast, and this backend has no key and no chain; \
             compile a mode read or mode audit program instead"
                .to_string(),
            1,
        ));
    }
    let mut emitter = Emitter {
        out: String::new(),
        indent: 0,
        scopes: vec![HashMap::new()],
        next: 0,
        fns: HashMap::new(),
        loops: Vec::new(),
        in_main: false,
        current: None,
        uses_float: false,
        uses_div: false,
        uses_mod: false,
        uses_int_check: [false; 4],
        uses_fmod: false,
        uses_arena: false,
        uses_len_str: false,
        uses_int_of_double: false,
        uses_lists: false,
        uses_int_of_str: false,
    };

    // A pre-pass, so a call can be typed from its declaration and a bad
    // signature is reported before any C is written.
    for stmt in &program.body {
        if let Stmt::Fn { name, params, ret, line, .. } = stmt {
            let ret_ty = match ret.as_deref() {
                None => Ty::Int,
                Some(declared) => Ty::named(declared).ok_or_else(|| {
                    refuse(
                        "UOL-CODEGEN-021",
                        format!("fn {:?} returns {:?}, which has no C type here", name, declared),
                        *line,
                    )
                })?,
            };
            let mut types = Vec::new();
            for (param, ty) in params {
                let ty = ty.as_deref().and_then(Ty::named).ok_or_else(|| {
                    refuse(
                        "UOL-CODEGEN-021",
                        format!("fn {:?} parameter {:?} has no C type; C needs one declared", name, param),
                        *line,
                    )
                })?;
                types.push(ty);
            }
            if emitter.fns.insert(name.clone(), FnSig { ret: ret_ty, params: types }).is_some() {
                return Err(refuse(
                    "UOL-CODEGEN-024",
                    format!("fn {:?} is declared twice, and C has one definition per name", name),
                    *line,
                ));
            }
        }
    }



    // functions first, so a call can appear before the definition
    if !emitter.fns.is_empty() {
        emitter.out.push_str("static int __uol_calls = 0;\n\n");
        // a prototype for each function, so that a body may call any of them,
        // itself included, before its definition
        let mut names: Vec<&String> = emitter.fns.keys().collect();
        names.sort();
        for name in names {
            let sig = &emitter.fns[name];
            let params: Vec<&str> = sig.params.iter().map(|ty| ty.c()).collect();
            emitter.out.push_str(&format!(
                "{} uol_fn_{}({});\n",
                sig.ret.c(),
                sanitize(name),
                if params.is_empty() { "void".to_string() } else { params.join(", ") }
            ));
        }
        emitter.out.push('\n');
    }
    for stmt in &program.body {
        if let Stmt::Fn { .. } = stmt {
            emitter.function(stmt)?;
        }
    }
    emitter.out.push_str("int main(void) {\n");
    emitter.indent = 1;
    emitter.in_main = true;
    for stmt in &program.body {
        if !matches!(stmt, Stmt::Fn { .. }) {
            emitter.stmt(stmt)?;
        }
    }
    emitter.line("return 0;");
    emitter.out.push_str("}\n");

    let mut out = String::new();
    out.push_str("/* Generated by `uol build --target c`. Do not edit. */\n");
    out.push_str("#include <limits.h>\n#include <stdbool.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n");
    if emitter.uses_int_of_str {
        out.push_str("#include <errno.h>\n");
    }
    out.push_str("\n");
    // the arena's str_double needs the formatter, and a float needs it for print,
    // so it goes out when either does
    if emitter.uses_float || emitter.uses_arena {
        out.push_str(FLOAT_FORMATTER);
    }
    if emitter.uses_arena {
        out.push_str(STRING_ARENA);
    }
    if emitter.uses_lists {
        out.push_str(LIST_HELPERS);
    }
    if emitter.uses_int_of_str {
        out.push_str(INT_OF_STR);
    }
    if emitter.uses_int_of_double {
        out.push_str(INT_OF_DOUBLE);
    }
    if emitter.uses_int_check.iter().any(|used| *used) {
        out.push_str(OVERFLOW_HELPER);
    }
    for (used, helper) in emitter.uses_int_check.iter().zip(INT_CHECK_HELPERS.iter()) {
        if *used {
            out.push_str(helper);
        }
    }
    if emitter.uses_div {
        out.push_str(DIV_HELPER);
    }
    if emitter.uses_mod {
        out.push_str(MOD_HELPER);
    }
    if emitter.uses_fmod {
        out.push_str(FMOD_HELPER);
    }
    out.push_str(&emitter.out);
    Ok(out)
}

/// Does this loop body contain a `break` that belongs to this loop? A `break`
/// inside a nested loop belongs to that one, so nested bodies are not searched.
fn has_break(body: &[Stmt]) -> bool {
    body.iter().any(|stmt| match stmt {
        Stmt::Break(_) => true,
        Stmt::If { then_body, else_body, .. } => has_break(then_body) || has_break(else_body),
        _ => false,
    })
}

/// The same question for `continue`.
fn has_continue(body: &[Stmt]) -> bool {
    body.iter().any(|stmt| match stmt {
        Stmt::Continue(_) => true,
        Stmt::If { then_body, else_body, .. } => has_continue(then_body) || has_continue(else_body),
        _ => false,
    })
}

impl Emitter {
    /// A check the interpreter makes and this target has to make too: if the
    /// condition is false the program stops with the code and message, exactly
    /// as `uol run` would have stopped it.
    fn loop_failure(&mut self, code: &str, message: &str, check: &str, line: usize) {
        self.line(&format!(
            "if (!({})) {{ fprintf(stderr, \"{}: {} (line {})\\n\"); exit(1); }}",
            check, code, message, line
        ));
    }

    fn line(&mut self, text: &str) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
        self.out.push_str(text);
        self.out.push('\n');
    }

    /// Bind a source name in the current scope and return its C identifier.
    fn declare(&mut self, name: &str, ty: Ty) -> String {
        self.next += 1;
        let c = format!("{}_{}", sanitize(name), self.next);
        self.scopes
            .last_mut()
            .expect("a scope")
            .insert(name.to_string(), (c.clone(), ty));
        c
    }

    /// Bind a source name to a fixed C identifier (function parameters, whose
    /// C names are already unique inside their own function).
    fn bind(&mut self, name: &str, c: String, ty: Ty) {
        self.scopes
            .last_mut()
            .expect("a scope")
            .insert(name.to_string(), (c, ty));
    }

    fn lookup(&self, name: &str) -> Option<&(String, Ty)> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn function(&mut self, stmt: &Stmt) -> Result<()> {
        let Stmt::Fn { name, params, body, ret, .. } = stmt else { unreachable!() };
        let sig = self.fns.get(name).expect("pre-pass").clone();
        // the body is its own function, and `uol_fn_<name>` wraps it with the
        // call count the interpreter keeps (UOL-RUN-016)
        let mut signature = format!("static {} uol_fn_{}__body(", sig.ret.c(), sanitize(name));
        self.scopes.push(HashMap::new());
        let mut args: Vec<String> = Vec::new();
        for (index, ((param, _), ty)) in params.iter().zip(sig.params.iter()).enumerate() {
            let c = format!("p_{}_{}", sanitize(param), index);
            self.bind(param, c.clone(), *ty);
            args.push(format!("{} {}", ty.c(), c));
        }
        signature.push_str(&args.join(", "));
        signature.push_str(") {");
        self.line(&signature);
        self.indent += 1;
        // a parameter the body never reads is still a parameter: -Werror would
        // reject the C for it, as for an unread let
        for (index, (param, _)) in params.iter().enumerate() {
            self.line(&format!("(void)p_{}_{};", sanitize(param), index));
        }
        self.loops.clear();
        self.in_main = false;
        self.current = Some((name.clone(), sig.ret));
        for inner in body {
            self.stmt(inner)?;
        }
        // a function that falls off its end still has to return its type; one
        // whose result type is declared stops there, as the interpreter refuses
        // it (UOL-TYPE-003)
        if !matches!(body.last(), Some(Stmt::Return(..))) {
            if let Some(t) = ret {
                self.line(&format!(
                    "fprintf(stderr, \"UOL-TYPE-003: {} is declared to return {} and ends without a return\\n\"); exit(1);",
                    name.replace(['"', '\\'], ""),
                    t.replace(['"', '\\'], "")
                ));
            }
            match sig.ret {
                Ty::Int => self.line("return 0;"),
                Ty::Float => self.line("return 0.0;"),
                Ty::Str => self.line("return \"\";"),
                Ty::Bool => self.line("return false;"),
                _ => self.line("return (__uol_list *)0;"),
            }
        }
        self.indent -= 1;
        self.line("}");
        self.scopes.pop();
        let names: Vec<String> = params
            .iter()
            .enumerate()
            .map(|(index, (param, _))| format!("p_{}_{}", sanitize(param), index))
            .collect();
        self.line(&format!("{} uol_fn_{}({}) {{", sig.ret.c(), sanitize(name), args.join(", ")));
        self.line(&format!(
            "    if (__uol_calls >= {}) {{ fprintf(stderr, \"UOL-RUN-016: {} is called more than {} calls deep\\n\"); exit(1); }}",
            crate::interp::MAX_CALL_DEPTH,
            name.replace('\\', "").replace('"', ""),
            crate::interp::MAX_CALL_DEPTH
        ));
        self.line("    __uol_calls += 1;");
        self.line(&format!(
            "    {} result = uol_fn_{}__body({});",
            sig.ret.c(),
            sanitize(name),
            names.join(", ")
        ));
        self.line("    __uol_calls -= 1;");
        self.line("    return result;");
        self.line("}");
        self.line("");
        Ok(())
    }

    fn stmt(&mut self, stmt: &Stmt) -> Result<()> {
        match stmt {
            Stmt::Mode(_, _) => Ok(()),
            Stmt::Model { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-001",
                format!("model {:?} is asked over the network: this backend compiles programs with no network", name),
                *line,
            )),
            Stmt::Let { name, ty, value, line, .. } => {
                let (text, inferred) = self.expr(value)?;
                let ty = match ty.as_deref() {
                    None => inferred,
                    Some(declared) => {
                        let declared_ty = Ty::named(declared).ok_or_else(|| {
                            refuse(
                                "UOL-CODEGEN-021",
                                format!("let {:?} has type {:?}, which has no C type here", name, declared),
                                *line,
                            )
                        })?;
                        if declared_ty == Ty::Float && inferred == Ty::Int {
                            // an Int given to a Float widens, as the interpreter
                            // widens it (UOL-TYPE-003 names the other cases)
                            let c = self.declare(name, Ty::Float);
                            self.line(&format!("double {} = (double)({});", c, text));
                            self.line(&format!("(void){};", c));
                            return Ok(());
                        }
                        if declared_ty != inferred {
                            return Err(refuse(
                                "UOL-CODEGEN-025",
                                format!(
                                    "let {:?} is declared {:?} but its value is {:?}; C cannot widen that silently",
                                    name,
                                    declared_ty.c(),
                                    inferred.c()
                                ),
                                *line,
                            ));
                        }
                        declared_ty
                    }
                };
                let c = self.declare(name, ty);
                self.line(&format!("{} {} = {};", ty.c(), c, text));
                // A UOL program may bind a value it never reads, and -Werror
                // rejects the C that would come out of that; the cast says the
                // variable is deliberate, which it is.
                self.line(&format!("(void){};", c));
                Ok(())
            }
            Stmt::Assign { name, value, line } => {
                let (text, ty) = self.expr(value)?;
                let (c, declared) = self
                    .lookup(name)
                    .ok_or_else(|| {
                        refuse("UOL-CODEGEN-013", format!("{} is assigned but never declared here", name), *line)
                    })?
                    .clone();
                if declared == Ty::Float && ty == Ty::Int {
                    self.line(&format!("{} = (double)({});", c, text));
                    return Ok(());
                }
                if declared != ty {
                    return Err(refuse(
                        "UOL-CODEGEN-025",
                        format!("{} holds {} and cannot be assigned a {}", name, declared.c(), ty.c()),
                        *line,
                    ));
                }
                self.line(&format!("{} = {};", c, text));
                Ok(())
            }
            Stmt::Print(expr, _) => {
                let (text, ty) = self.expr(expr)?;
                match ty {
                    Ty::Int => self.line(&format!("printf(\"%lld\\n\", (long long)({}));", text)),
                    Ty::Float => {
                        self.line(&format!("printf(\"%s\\n\", __uol_fmt_double({}));", text))
                    }
                    Ty::Str => self.line(&format!("printf(\"%s\\n\", {});", text)),
                    Ty::Bool => {
                        self.line(&format!("printf(\"%s\\n\", ({}) ? \"true\" : \"false\");", text))
                    }
                    other => {
                        let helper = match other {
                            Ty::ListInt => "__uol_display_list_int",
                            Ty::ListFloat => "__uol_display_list_float",
                            Ty::ListStr => "__uol_display_list_str",
                            _ => "__uol_display_list_bool",
                        };
                        self.line(&format!("printf(\"%s\\n\", {}({}));", helper, text))
                    }
                }
                Ok(())
            }
            Stmt::ExprStmt(expr, _) => {
                let (text, _) = self.expr(expr)?;
                self.line(&format!("(void)({});", text));
                Ok(())
            }
            Stmt::Assert(expr, line) => {
                let (text, _) = self.expr(expr)?;
                self.line(&format!(
                    "if (!({})) {{ fprintf(stderr, \"UOL-RUN-001: assertion failed at line {}\\n\"); exit(1); }}",
                    text, line
                ));
                Ok(())
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                let (text, _) = self.expr(cond)?;
                self.line(&format!("if ({}) {{", text));
                self.block(then_body)?;
                if else_body.is_empty() {
                    self.line("}");
                } else {
                    self.line("} else {");
                    self.block(else_body)?;
                    self.line("}");
                }
                Ok(())
            }
            Stmt::While { cond, body, invariant, variant, line } => {
                // The interpreter checks an invariant on entry and after every
                // iteration, and checks that a variant strictly decreases. A
                // target that skipped those checks would run a program the
                // interpreter refuses, so the checks are emitted here too.
                let (text, _) = self.expr(cond)?;
                self.next += 1;
                let id = self.next;
                if let Some(inv) = invariant {
                    let (check, _) = self.expr(inv)?;
                    self.loop_failure("UOL-LOOP-001", "the loop invariant does not hold on entry", &check, *line);
                }
                let variant_var = match variant {
                    Some(v) => {
                        let (value, ty) = self.expr(v)?;
                        if ty != Ty::Int {
                            return Err(refuse(
                                "UOL-LOOP-002",
                                format!("a loop variant must be an Int, got a {}", ty.c()),
                                *line,
                            ));
                        }
                        let name = format!("__variant{}", id);
                        self.line(&format!("long long {} = (long long)({});", name, value));
                        Some(name)
                    }
                    None => None,
                };
                let wrapper = !matches!(variant, None) || invariant.is_some();
                let wrapped = wrapper && has_continue(body);
                let label = if wrapper && has_break(body) {
                    Some(format!("__break{}", id))
                } else {
                    None
                };
                self.line(&format!("while ({}) {{", text));
                self.loops.push(LoopCtx { continue_breaks_wrapper: wrapped, break_label: label.clone() });
                self.indent += 1;
                if wrapped {
                    self.line("do {");
                    self.indent += 1;
                }
                self.block(body)?;
                if wrapped {
                    self.indent -= 1;
                    self.line("} while (0);");
                }
                if let Some(inv) = invariant {
                    let (check, _) = self.expr(inv)?;
                    self.loop_failure("UOL-LOOP-001", "the loop invariant does not hold after an iteration", &check, *line);
                }
                if let Some(name) = &variant_var {
                    let now = format!("{}_now", name);
                    let (value, _) = self.expr(variant.as_ref().expect("variant"))?;
                    self.line(&format!("long long {} = (long long)({});", now, value));
                    self.line(&format!(
                        "if (!({} < {} && {} >= 0)) {{ fprintf(stderr, \"UOL-LOOP-003: the loop variant did not decrease (%lld then %lld) (line {})\\n\", {}, {}); exit(1); }}",
                        now, name, now, line, name, now
                    ));
                    self.line(&format!("{} = {};", name, now));
                }
                self.loops.pop();
                self.indent -= 1;
                self.line("}");
                if let Some(label) = label {
                    self.line(&format!("{}: ;", label));
                }
                Ok(())
            }
            Stmt::Break(line) => {
                if self.loops.is_empty() {
                    return Err(refuse(
                        "UOL-CODEGEN-023",
                        "break outside a loop has no C form".to_string(),
                        *line,
                    ));
                }
                match self.loops.last().and_then(|ctx| ctx.break_label.clone()) {
                    Some(label) => self.line(&format!("goto {};", label)),
                    None => self.line("break;"),
                }
                Ok(())
            }
            Stmt::Continue(line) => {
                if self.loops.is_empty() {
                    return Err(refuse(
                        "UOL-CODEGEN-023",
                        "continue outside a loop has no C form".to_string(),
                        *line,
                    ));
                }
                if self.loops.last().map(|ctx| ctx.continue_breaks_wrapper).unwrap_or(false) {
                    self.line("break;");
                } else {
                    self.line("continue;");
                }
                Ok(())
            }
            Stmt::Fn { .. } => Ok(()), // emitted before main
            Stmt::Return(expr, line) => {
                match expr {
                    Some(expr) => {
                        let (text, ty) = self.expr(expr)?;
                        if self.in_main && ty != Ty::Int {
                            return Err(refuse(
                                "UOL-CODEGEN-025",
                                format!("main returns an int, and this returns a {}", ty.c()),
                                *line,
                            ));
                        }
                        let mut text = text;
                        if let (false, Some((f, want))) = (self.in_main, self.current.clone()) {
                            if want == Ty::Float && ty == Ty::Int {
                                text = format!("(double)({})", text);
                            } else if want != ty {
                                // a C compiler would reject the function; the
                                // interpreter refuses it with UOL-TYPE-003
                                return Err(refuse(
                                    "UOL-CODEGEN-025",
                                    format!("{} returns {} and this returns a {}", f, want.c(), ty.c()),
                                    *line,
                                ));
                            }
                        }
                        self.line(&format!("return {};", text));
                    }
                    None => self.line("return 0;"),
                }
                Ok(())
            }
            Stmt::Node(node) => Err(refuse(
                "UOL-CODEGEN-001",
                format!("node {:?} needs a chain: this backend compiles programs with no network", node.name),
                node.line,
            )),
            Stmt::Try { line, .. } => Err(refuse(
                "UOL-CODEGEN-033",
                "try runs in the interpreter only: the compiled targets do not catch refusals yet".to_string(),
                *line,
            )),
            Stmt::Secure(_, line) => Err(refuse(
                "UOL-CODEGEN-004",
                "a secure zone holds key material, which this backend never sees".to_string(),
                *line,
            )),
            Stmt::Entropy { line, .. } => Err(refuse(
                "UOL-CODEGEN-004",
                "entropy produces key material, which this backend never sees".to_string(),
                *line,
            )),
            Stmt::Budget { line, .. } => Err(refuse(
                "UOL-CODEGEN-004",
                "a budget limits signatures, which this backend never makes".to_string(),
                *line,
            )),
            Stmt::Agent { name, line, .. } => Err(refuse(
                "UOL-CODEGEN-003",
                format!("agent {:?} runs in a sandbox this backend does not emit", name),
                *line,
            )),
            Stmt::For { var, iter, body, line } => {
                let (list, list_ty) = self.expr(iter)?;
                let Some(element) = list_ty.element() else {
                    return Err(refuse(
                        "UOL-CODEGEN-022",
                        "this backend can loop over a list; a string or a map would need a different model"
                            .to_string(),
                        *line,
                    ));
                };
                self.uses_lists = true;
                self.next += 1;
                let index = format!("__i{}", self.next);
                self.line(&format!("for (long long {} = 0; {} < ({})->len; {}++) {{", index, index, list, index));
                self.indent += 1;
                self.scopes.push(HashMap::new());
                let item = self.declare(var, element);
                let getter = match element {
                    Ty::Int => "__uol_index_int",
                    Ty::Float => "__uol_index_float",
                    Ty::Str => "__uol_index_str",
                    _ => "__uol_index_bool",
                };
                self.line(&format!("{} {} = {}({}, {});", element.c(), item, getter, list, index));
                self.loops.push(LoopCtx { continue_breaks_wrapper: false, break_label: None });
                for stmt in body {
                    self.stmt(stmt)?;
                }
                self.loops.pop();
                self.scopes.pop();
                self.indent -= 1;
                self.line("}");
                Ok(())
            }
        }
    }

    fn block(&mut self, body: &[Stmt]) -> Result<()> {
        self.indent += 1;
        self.scopes.push(HashMap::new());
        for stmt in body {
            self.stmt(stmt)?;
        }
        self.scopes.pop();
        self.indent -= 1;
        Ok(())
    }

    /// An expression as a C string, which is what the interpreter's display
    /// concatenation does: `"a" + 1` is `"a1"`.
    fn as_text(&mut self, text: String, ty: Ty) -> String {
        match ty {
            Ty::Str => text,
            // the three built-string helpers live in the arena, so asking for one
            // has to ask for the arena as well - a program that printed
            // `str(3 % 2)` used to emit a call to a helper it never emitted
            Ty::Int => {
                self.uses_arena = true;
                format!("__uol_str_int({})", text)
            }
            Ty::Bool => {
                self.uses_arena = true;
                format!("__uol_str_bool({})", text)
            }
            Ty::Float => {
                self.uses_float = true;
                self.uses_arena = true;
                format!("__uol_str_double({})", text)
            }
            other => {
                // the interpreter's display of a list, which is how `"xs: " + xs`
                // reads there too
                let helper = match other {
                    Ty::ListInt => "__uol_display_list_int",
                    Ty::ListFloat => "__uol_display_list_float",
                    Ty::ListStr => "__uol_display_list_str",
                    _ => "__uol_display_list_bool",
                };
                format!("{}({})", helper, text)
            }
        }
    }

    fn expr(&mut self, expr: &Expr) -> Result<(String, Ty)> {
        Ok(match expr {
            Expr::Int(v) => (format!("{}LL", v), Ty::Int),
            Expr::Bool(v) => (v.to_string(), Ty::Bool),
            Expr::Str(s) => (c_string(s), Ty::Str),
            Expr::Float(v) => {
                self.uses_float = true;
                (c_double(*v), Ty::Float)
            }
            Expr::Var(name) => {
                let (c, ty) = self
                    .lookup(name)
                    .ok_or_else(|| {
                        refuse("UOL-CODEGEN-013", format!("{} has no declared type here", name), 1)
                    })?
                    .clone();
                (c, ty)
            }
            Expr::Unary(UnOp::Neg, inner) => {
                let (text, ty) = self.expr(inner)?;
                match ty {
                    Ty::Int => {
                        self.uses_int_check[3] = true;
                        (format!("__uol_neg({})", text), ty)
                    }
                    Ty::Float => (format!("(-({}))", text), ty),
                    _ => {
                        return Err(refuse(
                            "UOL-CODEGEN-022",
                            "only a number can be negated here".to_string(),
                            1,
                        ))
                    }
                }
            }
            Expr::Unary(UnOp::Not, inner) => {
                let (text, _) = self.expr(inner)?;
                (format!("(!({}))", text), Ty::Bool)
            }
            Expr::Binary(op, left, right) => {
                let (l, lt) = self.expr(left)?;
                let (r, rt) = self.expr(right)?;
                // Spec section 5, the same rule every target follows: two ints
                // stay integer arithmetic, anything else numeric widens to
                // float, and comparisons across the two compare numerically.
                let numeric = |t: Ty| t == Ty::Int || t == Ty::Float;
                let mixed = lt != rt && numeric(lt) && numeric(rt);
                let float_side = lt == Ty::Float || rt == Ty::Float;
                let names = (lt.c(), rt.c());
                match op {
                    BinOp::And => (format!("({} && {})", l, r), Ty::Bool),
                    BinOp::Or => (format!("({} || {})", l, r), Ty::Bool),
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if (lt == Ty::Str || rt == Ty::Str) && *op == BinOp::Add {
                            // the interpreter's `Add` with a string is display
                            // concatenation: "a" + 1 is "a1"
                            self.uses_arena = true;
                            let left = self.as_text(l, lt);
                            let right = self.as_text(r, rt);
                            return Ok((format!("__uol_concat({}, {})", left, right), Ty::Str));
                        }
                        if !numeric(lt) || !numeric(rt) {
                            return Err(refuse(
                                "UOL-RUN-014",
                                format!(
                                    "operator {:?} does not apply to {} and {}",
                                    op, names.0, names.1
                                ),
                                1,
                            ));
                        }
                        let c = match op {
                            BinOp::Add => "+",
                            BinOp::Sub => "-",
                            BinOp::Mul => "*",
                            BinOp::Div => "/",
                            _ => "%",
                        };
                        if !float_side {
                            if *op == BinOp::Div || *op == BinOp::Mod {
                                let helper = if *op == BinOp::Div {
                                    self.uses_div = true;
                                    "__uol_div"
                                } else {
                                    self.uses_mod = true;
                                    "__uol_mod"
                                };
                                return Ok((format!("{}({}, {})", helper, l, r), Ty::Int));
                            }
                            let _ = c;
                            let (slot, helper) = match op {
                                BinOp::Add => (0, "__uol_add"),
                                BinOp::Sub => (1, "__uol_sub"),
                                _ => (2, "__uol_mul"),
                            };
                            self.uses_int_check[slot] = true;
                            return Ok((format!("{}({}, {})", helper, l, r), Ty::Int));
                        }
                        self.uses_float = true;
                        let (l, r) = (widen(l, lt), widen(r, rt));
                        if *op == BinOp::Mod {
                            self.uses_fmod = true;
                            return Ok((format!("__uol_fmod({}, {})", l, r), Ty::Float));
                        }
                        (format!("({} {} {})", l, c, r), Ty::Float)
                    }
                    BinOp::Eq | BinOp::Ne => {
                        let negate = *op == BinOp::Ne;
                        let test = if lt == rt {
                            if lt == Ty::Str {
                                Some(format!("strcmp({}, {}) == 0", l, r))
                            } else {
                                Some(format!("{} == {}", l, r))
                            }
                        } else if mixed {
                            self.uses_float = true;
                            Some(format!("{} == {}", widen(l, lt), widen(r, rt)))
                        } else {
                            // values of two different types are never equal
                            None
                        };
                        let text = match (test, negate) {
                            (Some(t), false) => format!("({})", t),
                            (Some(t), true) => format!("(!({}))", t),
                            (None, false) => "false".to_string(),
                            (None, true) => "true".to_string(),
                        };
                        (text, Ty::Bool)
                    }
                    BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => {
                        let c = match op {
                            BinOp::Lt => "<",
                            BinOp::Gt => ">",
                            BinOp::Le => "<=",
                            _ => ">=",
                        };
                        if lt == Ty::Str && rt == Ty::Str {
                            return Ok((format!("(strcmp({}, {}) {} 0)", l, r, c), Ty::Bool));
                        }
                        if !numeric(lt) || !numeric(rt) {
                            return Err(refuse(
                                "UOL-RUN-014",
                                format!(
                                    "operator {:?} does not apply to {} and {}",
                                    op, names.0, names.1
                                ),
                                1,
                            ));
                        }
                        if float_side {
                            self.uses_float = true;
                            return Ok((
                                format!("({} {} {})", widen(l, lt), c, widen(r, rt)),
                                Ty::Bool,
                            ));
                        }
                        (format!("({} {} {})", l, c, r), Ty::Bool)
                    }
                }
            }
            Expr::Call(Callee::Fn(name), args) => {
                let sig = self
                    .fns
                    .get(name)
                    .ok_or_else(|| {
                        refuse("UOL-CODEGEN-026", format!("{} is called but never declared", name), 1)
                    })?
                    .clone();
                if sig.params.len() != args.len() {
                    return Err(refuse(
                        "UOL-CODEGEN-026",
                        format!(
                            "{} takes {} argument(s) and is called with {}",
                            name,
                            sig.params.len(),
                            args.len()
                        ),
                        1,
                    ));
                }
                let ret = sig.ret;
                let mut parts: Vec<String> = Vec::new();
                for (arg, want) in args.iter().zip(sig.params.iter()) {
                    let (mut text, got) = self.expr(arg)?;
                    if *want == Ty::Float && got == Ty::Int {
                        text = format!("(double)({})", text);
                    } else if got != *want {
                        return Err(refuse(
                            "UOL-CODEGEN-026",
                            format!("{} wants a {} here and got a {}", name, want.c(), got.c()),
                            1,
                        ));
                    }
                    parts.push(text);
                }
                (format!("uol_fn_{}({})", sanitize(name), parts.join(", ")), ret)
            }
            Expr::Call(Callee::Builtin(name @ ("PLAN" | "ACT" | "SEND" | "RECEIVE" | "SCHEDULE")), _) => {
                return Err(refuse(
                    "UOL-CODEGEN-003",
                    format!("{} belongs to the agent sandbox (plans, messages, schedules), which this backend does not emit", name.to_lowercase()),
                    1,
                ));
            }
            Expr::Call(Callee::Builtin(name), args) => {
                // the pure builtins the JavaScript target also implements; the
                // rest need the sidecar, a node or a key
                let pure = matches!(*name, "LEN" | "STR" | "INT" | "TYPE");
                if !pure {
                    return Err(refuse(
                        "UOL-CODEGEN-002",
                        format!("{} needs the sidecar, a node or a key, so it has no C form", name.to_lowercase()),
                        1,
                    ));
                }
                if args.len() != 1 {
                    return Err(refuse(
                        "UOL-ARITY-001",
                        format!("{} takes 1 argument(s), got {}", name, args.len()),
                        1,
                    ));
                }
                let (text, ty) = self.expr(&args[0])?;
                match *name {
                    "LEN" => {
                        if ty == Ty::Str {
                            self.uses_len_str = true;
                            return Ok((format!("__uol_len_str({})", text), Ty::Int));
                        }
                        if ty.element().is_some() {
                            self.uses_lists = true;
                            return Ok((format!("({})->len", text), Ty::Int));
                        }
                        return Err(refuse(
                            "UOL-CODEGEN-022",
                            "len() applies to a string or a list here".to_string(),
                            1,
                        ));
                    }
                    "STR" => {
                        let text = self.as_text(text, ty);
                        (text, Ty::Str)
                    }
                    "INT" => match ty {
                        Ty::Int => (text, Ty::Int),
                        Ty::Float => {
                            self.uses_int_of_double = true;
                            (format!("__uol_int_of_double({})", text), Ty::Int)
                        }
                        Ty::Str => {
                            self.uses_int_of_str = true;
                            (format!("__uol_int_of_str({})", text), Ty::Int)
                        }
                        other => {
                            return Err(refuse(
                                "UOL-CODEGEN-022",
                                format!("int() of a {} has no C form here", other.c()),
                                1,
                            ))
                        }
                    },
                    _ => {
                        let name = match ty {
                            Ty::Int => "Int",
                            Ty::Float => "Float",
                            Ty::Str => "Str",
                            Ty::Bool => "Bool",
                            _ => "List",
                        };
                        // the argument is still evaluated, as the interpreter
                        // evaluates it: type(1 / 0) is a division by zero
                        (format!("((void)({}), {})", text, c_string(name)), Ty::Str)
                    }
                }
            }
            Expr::List(items) => {
                if items.is_empty() {
                    return Err(refuse(
                        "UOL-CODEGEN-029",
                        "an empty list has no element type, and C needs one before the list exists; \
                         write at least one element or annotate the binding"
                            .to_string(),
                        1,
                    ));
                }
                let mut element: Option<Ty> = None;
                let mut parts: Vec<String> = Vec::new();
                for item in items {
                    let (text, ty) = self.expr(item)?;
                    if ty.element().is_some() {
                        return Err(refuse(
                            "UOL-CODEGEN-029",
                            "a list of lists needs a tagged element, which this backend does not emit yet"
                                .to_string(),
                            1,
                        ));
                    }
                    match element {
                        None => element = Some(ty),
                        Some(seen) if seen == ty => {}
                        Some(seen) => {
                            return Err(refuse(
                                "UOL-CODEGEN-029",
                                format!(
                                    "a list of {} and {} has no single element type in C; write one type per list",
                                    seen.c(),
                                    ty.c()
                                ),
                                1,
                            ))
                        }
                    }
                    parts.push(text);
                }
                let element = element.expect("a non-empty list");
                let ty = Ty::list_of(element).expect("a scalar element");
                self.uses_lists = true;
                self.uses_arena = true;
                let c_type = match element {
                    Ty::Int => "long long",
                    Ty::Float => "double",
                    Ty::Str => "const char *",
                    Ty::Bool => "bool",
                    _ => unreachable!("element is a scalar"),
                };
                let ctor = match element {
                    Ty::Int => "__uol_list_from_int",
                    Ty::Float => "__uol_list_from_float",
                    Ty::Str => "__uol_list_from_str",
                    _ => "__uol_list_from_bool",
                };
                (
                    format!(
                        "{}(({}[]){{{}}}, {})",
                        ctor,
                        c_type,
                        parts.join(", "),
                        parts.len()
                    ),
                    ty,
                )
            }
            Expr::Map(_) => {
                // not a memory-model problem: `m["missing"]` is Null in the
                // interpreter, and C has no value that is either an int or null
                // without a tagged value model this backend does not emit.
                return Err(refuse(
                    "UOL-CODEGEN-022",
                    "a map lookup answers Null for a missing key, and this backend has no value that \
                     is either a value or null; a tagged value model is what would unlock maps"
                        .to_string(),
                    1,
                ))
            }
            Expr::Index(base, index) => {
                let (list, list_ty) = self.expr(base)?;
                let (at, at_ty) = self.expr(index)?;
                let Some(element) = list_ty.element() else {
                    return Err(refuse(
                        "UOL-CODEGEN-022",
                        "only a list can be indexed by this backend".to_string(),
                        1,
                    ));
                };
                if at_ty != Ty::Int {
                    return Err(refuse(
                        "UOL-CODEGEN-022",
                        "a list index must be an int".to_string(),
                        1,
                    ));
                }
                let helper = match element {
                    Ty::Int => "__uol_index_int",
                    Ty::Float => "__uol_index_float",
                    Ty::Str => "__uol_index_str",
                    _ => "__uol_index_bool",
                };
                (format!("{}({}, {})", helper, list, at), element)
            }
            Expr::Field(..) => {
                return Err(refuse(
                    "UOL-CODEGEN-022",
                    "field access needs a map, which this backend does not have".to_string(),
                    1,
                ))
            }
            Expr::Spawn { name, line, .. } => {
                return Err(refuse(
                    "UOL-CODEGEN-003",
                    format!("spawn {:?} runs an agent, and this backend emits no sandbox", name),
                    *line,
                ))
            }
        })
    }
}
