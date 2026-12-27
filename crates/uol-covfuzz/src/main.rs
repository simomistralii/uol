//! `uol-covfuzz`: a coverage-guided fuzzer with no fuzzing library.
//!
//! The targets (src/lib.rs, uol-core, uol-signer, uol-abi) are compiled with
//! LLVM's SanitizerCoverage on stable rustc: an 8-bit counter on every edge
//! (`-sanitizer-coverage-level=3 -sanitizer-coverage-inline-8bit-counters`) and
//! a call on every integer comparison (`-sanitizer-coverage-trace-compares`).
//! This file is compiled without them, and it defines the callbacks the
//! instrumented code calls, so no libFuzzer runtime is linked:
//!
//! * `__sanitizer_cov_8bit_counters_init(start, end)`: each instrumented module
//!   hands over its counter array when the program starts;
//! * `__sanitizer_cov_trace_const_cmp{1,2,4,8}` and `__sanitizer_cov_trace_switch`:
//!   the constants the targets compare their input with go into a small table
//!   the mutator draws from (a light form of libFuzzer's "table of recent
//!   compares"); `__sanitizer_cov_trace_cmp{1,2,4,8}` are no-ops.
//!
//! The loop is AFL's and libFuzzer's: a corpus, a havoc mutator (bit flips,
//! bytes, insertions, deletions, copies, splices, tokens of the grammar and the
//! compared constants), one run per input in this process, and an input is
//! kept when it sets a counter, or a counter's hit-count bucket, never seen
//! before. A panic (caught with `catch_unwind`), an abort, a stack overflow, an
//! allocation over the limit, a resident size over the limit and an input that
//! runs past the time limit are findings. To survive the ones that kill a
//! process, the loop runs in a forked child and this process watches it: the
//! input being run and the coverage seen so far are in memory both share.
//!
//!     uol-covfuzz --target parse --seconds 120 --seed 1 [--blind]
//!     uol-covfuzz --target parse --replay fuzz/crashes/parse/*
//!     uol-covfuzz --list
//!
//! `--blind` is the baseline: the same mutator, dictionary, seeds and time, but
//! the corpus never grows and the compared constants are not used, which is
//! what fuzz/parsers.py does. Coverage is still counted, so the two compare.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use uol_covfuzz::{targets, Target};

// ------------------------------------------------------------------ the callbacks

const MAX_REGIONS: usize = 8192;
static REGION_START: [AtomicUsize; MAX_REGIONS] = [const { AtomicUsize::new(0) }; MAX_REGIONS];
static REGION_LEN: [AtomicUsize; MAX_REGIONS] = [const { AtomicUsize::new(0) }; MAX_REGIONS];
static REGIONS: AtomicUsize = AtomicUsize::new(0);

/// Called by every instrumented module before `main`, with its counters.
#[no_mangle]
pub extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, end: *mut u8) {
    let (s, e) = (start as usize, end as usize);
    if e <= s {
        return;
    }
    let n = REGIONS.load(Relaxed);
    if (0..n).any(|i| REGION_START[i].load(Relaxed) == s) || n == MAX_REGIONS {
        return;
    }
    REGION_START[n].store(s, Relaxed);
    REGION_LEN[n].store(e - s, Relaxed);
    REGIONS.store(n + 1, Relaxed);
}

/// Emitted with `-sanitizer-coverage-pc-table`, which tools/covfuzz.py does not
/// pass; defined so a build with it still links.
#[no_mangle]
pub extern "C" fn __sanitizer_cov_pcs_init(_beg: *const usize, _end: *const usize) {}

const CMP_SLOTS: usize = 1024;
static CMP_VALUE: [AtomicU64; CMP_SLOTS] = [const { AtomicU64::new(0) }; CMP_SLOTS];
static CMP_WIDTH: [AtomicU8; CMP_SLOTS] = [const { AtomicU8::new(0) }; CMP_SLOTS];

#[inline(always)]
fn note_constant(value: u64, width: u8) {
    // 0 and 1 are compared everywhere and say nothing about the input's grammar
    if value <= 1 {
        return;
    }
    let slot = (value.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) as usize % CMP_SLOTS;
    CMP_VALUE[slot].store(value, Relaxed);
    CMP_WIDTH[slot].store(width, Relaxed);
}

#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_const_cmp1(a: u8, _b: u8) {
    note_constant(a as u64, 1)
}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_const_cmp2(a: u16, _b: u16) {
    note_constant(a as u64, 2)
}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_const_cmp4(a: u32, _b: u32) {
    note_constant(a as u64, 4)
}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_const_cmp8(a: u64, _b: u64) {
    note_constant(a, 8)
}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_cmp1(_a: u8, _b: u8) {}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_cmp2(_a: u16, _b: u16) {}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_cmp4(_a: u32, _b: u32) {}
#[no_mangle]
pub extern "C" fn __sanitizer_cov_trace_cmp8(_a: u64, _b: u64) {}

/// `cases[0]` is the number of cases, `cases[1]` the width in bits, then the
/// cases: one of them, picked by the value switched on, is noted.
///
/// # Safety
/// Called by instrumented code with the table LLVM emitted.
#[no_mangle]
pub unsafe extern "C" fn __sanitizer_cov_trace_switch(val: u64, cases: *const u64) {
    let n = *cases as usize;
    if n == 0 {
        return;
    }
    let bits = *cases.add(1);
    let pick = *cases.add(2 + (val as usize % n));
    note_constant(pick, (bits / 8).clamp(1, 8) as u8);
}

// ------------------------------------------------------------------ the process

#[allow(non_camel_case_types)]
type c_int = i32;
extern "C" {
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
    fn mmap(addr: *mut u8, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) -> *mut u8;
    fn dup2(old: c_int, new: c_int) -> c_int;
    fn setrlimit(resource: c_int, rlim: *const [u64; 2]) -> c_int;
}
/// RLIMIT_CORE on Linux: a child that aborts must not spend seconds writing a core
const RLIMIT_CORE: c_int = 4;
const PROT_RW: c_int = 1 | 2;
const MAP_SHARED_ANON: c_int = 0x01 | 0x20;
const WNOHANG: c_int = 1;
const SIGKILL: c_int = 9;
/// a child that caught a panic not seen before exits with this
const EXIT_PANIC: c_int = 77;

fn shared_bytes(len: usize) -> &'static mut [u8] {
    unsafe {
        let p = mmap(std::ptr::null_mut(), len.max(1), PROT_RW, MAP_SHARED_ANON, -1, 0);
        assert!(!p.is_null() && p as isize != -1, "mmap of {} shared bytes failed", len);
        std::slice::from_raw_parts_mut(p, len.max(1))
    }
}

/// The largest input the shared page can hold (the beacon target's are biggest).
const MAX_INPUT: usize = 1 << 19;

/// Memory the watching process and the fuzzing child both see.
#[repr(C)]
struct Shared {
    execs: AtomicU64,
    /// milliseconds since the start, plus one, while an input runs; 0 between
    exec_start: AtomicU64,
    edges: AtomicU64,
    /// the edges the seeds reach, before any mutation
    seed_edges: AtomicU64,
    corpus: AtomicU64,
    /// set just before the child dies of something it can name
    kind: AtomicU32,
    alloc_size: AtomicU64,
    cur_len: AtomicUsize,
    sig_len: AtomicUsize,
    sig: [u8; 1024],
    detail_len: AtomicUsize,
    detail: [u8; 1024],
    cur: [u8; MAX_INPUT],
}
const KIND_ALLOC: u32 = 2;

static SHARED: AtomicUsize = AtomicUsize::new(0);
fn shared() -> &'static Shared {
    let p = SHARED.load(Relaxed);
    assert!(p != 0);
    unsafe { &*(p as *const Shared) }
}
fn shared_mut() -> &'static mut Shared {
    unsafe { &mut *(SHARED.load(Relaxed) as *mut Shared) }
}

// ------------------------------------------------------------------ memory limit

/// One allocation over this many bytes is a finding: a length read from the
/// input and trusted. libFuzzer's `-malloc_limit_mb` is the same idea.
static ALLOC_LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

struct Limited;

fn over_limit(size: usize) -> ! {
    let p = SHARED.load(Relaxed);
    if p != 0 {
        let s = unsafe { &*(p as *const Shared) };
        s.alloc_size.store(size as u64, Relaxed);
        s.kind.store(KIND_ALLOC, Relaxed);
    }
    std::process::abort()
}

unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > ALLOC_LIMIT.load(Relaxed) {
            over_limit(layout.size())
        }
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() > ALLOC_LIMIT.load(Relaxed) {
            over_limit(layout.size())
        }
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > ALLOC_LIMIT.load(Relaxed) {
            over_limit(new_size)
        }
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOC: Limited = Limited;

// ------------------------------------------------------------------ small tools

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn fnv(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn counters() -> Vec<(usize, usize)> {
    (0..REGIONS.load(Relaxed)).map(|i| (REGION_START[i].load(Relaxed), REGION_LEN[i].load(Relaxed))).collect()
}

/// AFL's hit-count buckets: 1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+.
fn bucket(v: u8) -> u8 {
    match v {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

/// A panic's location, without the machine's home directory: a crate from the
/// registry is named by its directory (`serde_json-1.0.x/src/de.rs`).
fn tidy_path(file: &str) -> String {
    if let Some(pos) = file.find("/registry/src/") {
        let rest = &file[pos + "/registry/src/".len()..];
        if let Some(slash) = rest.find('/') {
            return rest[slash + 1..].to_string();
        }
    }
    if let Some(pos) = file.find("/rustc/") {
        return format!("std:{}", &file[pos + 7..].split_once('/').map(|x| x.1).unwrap_or(file));
    }
    file.to_string()
}

static LAST_PANIC: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info.location().map(|l| format!("{}:{}:{}", tidy_path(l.file()), l.line(), l.column())).unwrap_or_default();
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            String::new()
        };
        let msg: String = msg.chars().take(400).collect();
        if let Ok(mut g) = LAST_PANIC.lock() {
            *g = Some((format!("panic at {}", loc), msg));
        }
    }));
}

fn put(buf: &mut [u8], len: &AtomicUsize, text: &str) {
    let b = text.as_bytes();
    let n = b.len().min(buf.len());
    buf[..n].copy_from_slice(&b[..n]);
    len.store(n, Relaxed);
}

fn get(buf: &[u8], len: &AtomicUsize) -> String {
    String::from_utf8_lossy(&buf[..len.load(Relaxed).min(buf.len())]).to_string()
}

// ------------------------------------------------------------------ options

struct Opts {
    target: String,
    root: PathBuf,
    seconds: u64,
    seed: u64,
    blind: bool,
    corpus: Option<PathBuf>,
    crashes: PathBuf,
    known: Option<PathBuf>,
    stats: Option<PathBuf>,
    timeout_ms: u64,
    malloc_limit_mb: usize,
    rss_limit_mb: usize,
    minimize_ms: u64,
    replay: Vec<PathBuf>,
    quiet: bool,
    /// start from one empty input and the grammar's tokens only
    empty_seed: bool,
}

fn usage() -> ! {
    eprintln!("usage: uol-covfuzz --target NAME [--seconds N] [--seed N] [--blind] [--root DIR] [--corpus DIR]");
    eprintln!("                   [--crashes DIR] [--known FILE] [--stats FILE] [--timeout-ms N]");
    eprintln!("                   [--malloc-limit-mb N] [--rss-limit-mb N] [--minimize-ms N] [--quiet] [--empty-seed]");
    eprintln!("       uol-covfuzz --target NAME --replay FILE...");
    eprintln!("       uol-covfuzz --list");
    std::process::exit(2)
}

fn parse_opts() -> Opts {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut o = Opts {
        target: String::new(),
        root: PathBuf::from("."),
        seconds: 10,
        seed: 1,
        blind: false,
        corpus: None,
        crashes: PathBuf::from("fuzz/crashes"),
        known: None,
        stats: None,
        timeout_ms: 3000,
        malloc_limit_mb: 512,
        rss_limit_mb: 2048,
        minimize_ms: 30_000,
        replay: Vec::new(),
        quiet: false,
        empty_seed: false,
    };
    let mut i = 0;
    let num = |v: Option<&String>| -> u64 { v.and_then(|s| s.parse().ok()).unwrap_or_else(|| usage()) };
    while i < args.len() {
        let a = args[i].as_str();
        let v = args.get(i + 1);
        match a {
            "--list" => {
                for t in targets() {
                    println!("{:12} {}", t.name, t.about);
                }
                std::process::exit(0)
            }
            "--target" => o.target = v.cloned().unwrap_or_else(|| usage()),
            "--root" => o.root = PathBuf::from(v.unwrap_or_else(|| usage())),
            "--seconds" => o.seconds = num(v),
            "--seed" => o.seed = num(v),
            "--corpus" => o.corpus = Some(PathBuf::from(v.unwrap_or_else(|| usage()))),
            "--crashes" => o.crashes = PathBuf::from(v.unwrap_or_else(|| usage())),
            "--known" => o.known = Some(PathBuf::from(v.unwrap_or_else(|| usage()))),
            "--stats" => o.stats = Some(PathBuf::from(v.unwrap_or_else(|| usage()))),
            "--timeout-ms" => o.timeout_ms = num(v),
            "--malloc-limit-mb" => o.malloc_limit_mb = num(v) as usize,
            "--rss-limit-mb" => o.rss_limit_mb = num(v) as usize,
            "--minimize-ms" => o.minimize_ms = num(v),
            "--blind" => {
                o.blind = true;
                i += 1;
                continue;
            }
            "--quiet" => {
                o.quiet = true;
                i += 1;
                continue;
            }
            "--empty-seed" => {
                o.empty_seed = true;
                i += 1;
                continue;
            }
            "--replay" => {
                o.replay.extend(args[i + 1..].iter().map(PathBuf::from));
                break;
            }
            _ => usage(),
        }
        i += 2;
    }
    if o.target.is_empty() {
        usage()
    }
    o
}

/// `{"target": {"signature": "why it is known"}}`
fn known_signatures(o: &Opts) -> HashSet<String> {
    let Some(path) = &o.known else { return HashSet::new() };
    let Ok(text) = std::fs::read_to_string(path) else { return HashSet::new() };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        eprintln!("uol-covfuzz: {} is not JSON", path.display());
        std::process::exit(2)
    };
    v[&o.target].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default()
}

// ------------------------------------------------------------------ one run

/// What running one input did.
#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    Ok,
    /// a signature (what dedups findings) and a detail (a message)
    Finding(String, String),
}

fn now_ms(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis() as u64 + 1
}

/// Run `input` once in a child process, on the target's stack, and say what
/// happened: the way a finding is reproduced and minimised.
fn run_forked(t: &Target, input: &[u8], timeout_ms: u64, scratch: &Path) -> Outcome {
    let sh = shared();
    sh.kind.store(0, Relaxed);
    sh.sig_len.store(0, Relaxed);
    sh.detail_len.store(0, Relaxed);
    let errfile = scratch.join(format!("stderr-{}", std::process::id()));
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let pid = unsafe { fork() };
    if pid == 0 {
        if let Ok(f) = std::fs::File::create(&errfile) {
            use std::os::fd::AsRawFd;
            unsafe { dup2(f.as_raw_fd(), 2) };
            std::mem::forget(f);
        }
        let code = run_once_on_stack(t, input.to_vec());
        unsafe { _exit(code) }
    }
    let status = wait_with_timeout(pid, timeout_ms);
    let err = std::fs::read_to_string(&errfile).unwrap_or_default();
    let _ = std::fs::remove_file(&errfile);
    classify(status, &err)
}

fn run_once_on_stack(t: &Target, input: Vec<u8>) -> c_int {
    let run = t.run;
    let job = std::thread::Builder::new().stack_size(t.stack).spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&input)));
        match r {
            Ok(()) => 0,
            Err(_) => {
                let (sig, msg) = LAST_PANIC.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
                let sh = shared_mut();
                put(&mut sh.sig, &sh.sig_len, &sig);
                put(&mut sh.detail, &sh.detail_len, &msg);
                EXIT_PANIC
            }
        }
    });
    match job {
        Ok(h) => h.join().unwrap_or(EXIT_PANIC),
        Err(_) => 3,
    }
}

/// `None`: the time ran out (the child was killed); else the wait status.
fn wait_with_timeout(pid: c_int, timeout_ms: u64) -> Option<c_int> {
    let start = Instant::now();
    let mut status = 0;
    loop {
        let r = unsafe { waitpid(pid, &mut status, WNOHANG) };
        if r == pid {
            return Some(status);
        }
        if start.elapsed() > Duration::from_millis(timeout_ms) {
            unsafe {
                kill(pid, SIGKILL);
                waitpid(pid, &mut status, 0);
            }
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn classify(status: Option<c_int>, stderr: &str) -> Outcome {
    let sh = shared();
    let Some(status) = status else {
        return Outcome::Finding("timeout".into(), "the input ran past the time limit".into());
    };
    let termsig = status & 0x7f;
    let code = (status >> 8) & 0xff;
    if termsig == 0 {
        return match code {
            0 => Outcome::Ok,
            EXIT_PANIC => Outcome::Finding(get(&sh.sig, &sh.sig_len), get(&sh.detail, &sh.detail_len)),
            c => Outcome::Finding(format!("exit {}", c), stderr.lines().last().unwrap_or("").to_string()),
        };
    }
    if sh.kind.load(Relaxed) == KIND_ALLOC {
        return Outcome::Finding(
            "allocation over the limit".into(),
            format!("one allocation of {} bytes", sh.alloc_size.load(Relaxed)),
        );
    }
    if stderr.contains("has overflowed its stack") {
        return Outcome::Finding("stack overflow".into(), stderr.lines().find(|l| l.contains("overflowed")).unwrap_or("").into());
    }
    let last = stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
    Outcome::Finding(format!("signal {}", termsig), last)
}

// ------------------------------------------------------------------ minimising

fn minimize(t: &Target, input: &[u8], want: &str, o: &Opts, scratch: &Path) -> Vec<u8> {
    let start = Instant::now();
    let budget = Duration::from_millis(o.minimize_ms);
    // a hang costs the whole time limit per try: try with a shorter one, and fewer
    let timeout = if want == "timeout" { o.timeout_ms } else { o.timeout_ms.max(1000) };
    let same = |cand: &[u8]| matches!(run_forked(t, cand, timeout, scratch), Outcome::Finding(s, _) if s == want);
    let mut best = input.to_vec();
    // the shortest end of the input that still fails, then the shortest start
    // of that: chunks cut at aligned offsets cannot drop a prefix of any other
    // length, and a framed input (a language server session) needs exactly that
    if best.len() <= 1 << 14 {
        for i in (1..best.len()).rev() {
            if start.elapsed() > budget / 3 {
                break;
            }
            if same(&best[i..]) {
                best = best[i..].to_vec();
                break;
            }
        }
        for i in 1..best.len() {
            if start.elapsed() > budget * 2 / 3 {
                break;
            }
            if same(&best[..i]) {
                best.truncate(i);
                break;
            }
        }
    }
    let mut chunk = (best.len() / 2).max(1);
    while chunk >= 1 && start.elapsed() < budget {
        let mut i = 0;
        let mut progressed = false;
        while i < best.len() && start.elapsed() < budget {
            let end = (i + chunk).min(best.len());
            let mut cand = best[..i].to_vec();
            cand.extend_from_slice(&best[end..]);
            if !cand.is_empty() && same(&cand) {
                best = cand;
                progressed = true;
            } else {
                i += chunk;
            }
        }
        if !progressed {
            if chunk == 1 {
                break;
            }
            chunk /= 2;
        }
    }
    best
}

fn slug(sig: &str) -> String {
    let kind = if sig.starts_with("panic") {
        "panic"
    } else if sig.starts_with("stack") {
        "stack-overflow"
    } else if sig.starts_with("allocation") {
        "alloc"
    } else if sig.starts_with("timeout") {
        "timeout"
    } else if sig.starts_with("resident") {
        "rss"
    } else {
        "crash"
    };
    kind.to_string()
}

struct Found {
    sig: String,
    detail: String,
    file: String,
    known: bool,
    size: usize,
}

fn save_finding(t: &Target, o: &Opts, sig: &str, detail: &str, input: &[u8], known: bool) -> Found {
    let dir = o.crashes.join(t.name);
    let _ = std::fs::create_dir_all(&dir);
    let name = format!("{}-{:016x}", slug(sig), fnv(input));
    let path = dir.join(&name);
    let _ = std::fs::write(&path, input);
    let _ = std::fs::write(dir.join(format!("{}.txt", name)), format!("target: {}\nsignature: {}\ndetail: {}\nsize: {}\n", t.name, sig, detail, input.len()));
    Found { sig: sig.to_string(), detail: detail.to_string(), file: path.display().to_string(), known, size: input.len() }
}

// ------------------------------------------------------------------ the fuzzing child

struct Fuzzer<'a> {
    t: &'a Target,
    rng: Rng,
    corpus: Vec<Vec<u8>>,
    dict: Vec<Vec<u8>>,
    regions: Vec<(usize, usize)>,
    virgin: &'static mut [u8],
    guided: bool,
    seen: HashSet<String>,
    corpus_dir: Option<PathBuf>,
    epoch: Instant,
}

/// Tokens of the seeds: words, numbers and quoted strings, for the dictionary.
fn harvest(seeds: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = HashSet::new();
    for s in seeds {
        let mut i = 0;
        while i < s.len() && out.len() < 4096 {
            let c = s[i];
            if c.is_ascii_alphanumeric() || c == b'_' {
                let j = s[i..].iter().position(|b| !(b.is_ascii_alphanumeric() || *b == b'_')).map(|p| i + p).unwrap_or(s.len());
                if (3..=32).contains(&(j - i)) {
                    out.insert(s[i..j].to_vec());
                }
                i = j;
            } else if c == b'"' {
                if let Some(p) = s[i + 1..].iter().take(40).position(|b| *b == b'"') {
                    out.insert(s[i..i + p + 2].to_vec());
                }
                i += 1;
            } else {
                i += 1;
            }
        }
    }
    let mut v: Vec<Vec<u8>> = out.into_iter().collect();
    v.sort();
    v
}

const INTERESTING: &[u8] = &[0, 1, 0x7f, 0x80, 0xff, b'0', b'9', b'a', b'z', b' ', b'\n', b'"', b'\\', b'{', b'}', b'(', b')', b'/', b'\''];

impl<'a> Fuzzer<'a> {
    /// Run one input; true when it set something never seen.
    fn exec(&mut self, input: &[u8]) -> (bool, Option<(String, String)>) {
        for &(s, l) in &self.regions {
            unsafe { std::ptr::write_bytes(s as *mut u8, 0, l) };
        }
        let sh = shared_mut();
        let n = input.len().min(MAX_INPUT);
        sh.cur[..n].copy_from_slice(&input[..n]);
        sh.cur_len.store(n, Relaxed);
        sh.exec_start.store(now_ms(self.epoch), Relaxed);
        let run = self.t.run;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(input)));
        sh.exec_start.store(0, Relaxed);
        sh.execs.fetch_add(1, Relaxed);
        let mut new = false;
        let mut base = 0usize;
        for &(s, l) in &self.regions {
            let counters = unsafe { std::slice::from_raw_parts(s as *const u8, l) };
            let mut i = 0;
            while i < l {
                if i + 8 <= l && unsafe { std::ptr::read_unaligned(counters.as_ptr().add(i) as *const u64) } == 0 {
                    i += 8;
                    continue;
                }
                let v = counters[i];
                if v != 0 {
                    let b = bucket(v);
                    let slot = &mut self.virgin[base + i];
                    if *slot & b == 0 {
                        if *slot == 0 {
                            sh.edges.fetch_add(1, Relaxed);
                        }
                        *slot |= b;
                        new = true;
                    }
                }
                i += 1;
            }
            base += l;
        }
        let crash = match r {
            Ok(()) => None,
            Err(_) => Some(LAST_PANIC.lock().ok().and_then(|g| g.clone()).unwrap_or_default()),
        };
        (new, crash)
    }

    fn token(&mut self) -> Vec<u8> {
        // in guided mode, half the time a constant the target compared with
        if self.guided && self.rng.below(2) == 0 {
            let slot = self.rng.below(CMP_SLOTS);
            let (v, w) = (CMP_VALUE[slot].load(Relaxed), CMP_WIDTH[slot].load(Relaxed));
            if w != 0 {
                return match self.rng.below(3) {
                    0 => v.to_le_bytes()[..w as usize].to_vec(),
                    1 => match char::from_u32(v as u32).filter(|_| v <= u32::MAX as u64) {
                        Some(c) => c.to_string().into_bytes(),
                        None => v.to_string().into_bytes(),
                    },
                    _ => v.to_string().into_bytes(),
                };
            }
        }
        if self.dict.is_empty() {
            return vec![b'a'];
        }
        self.dict[self.rng.below(self.dict.len())].clone()
    }

    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut d = base.to_vec();
        let limit = self.t.max_len.max(base.len());
        let rounds = 1 << self.rng.below(4);
        for _ in 0..rounds {
            let len = d.len();
            match self.rng.below(12) {
                0 if len > 0 => {
                    let i = self.rng.below(len);
                    d[i] ^= 1 << self.rng.below(8);
                }
                1 if len > 0 => {
                    let i = self.rng.below(len);
                    d[i] = self.rng.next() as u8;
                }
                2 if len > 0 => {
                    let i = self.rng.below(len);
                    d[i] = INTERESTING[self.rng.below(INTERESTING.len())];
                }
                3 if len > 1 => {
                    let i = self.rng.below(len);
                    let span = if self.rng.below(4) == 0 { 256 } else { 16 };
                    let n = 1 + self.rng.below((len - i).min(span));
                    d.drain(i..i + n);
                }
                4 => {
                    let i = self.rng.below(len + 1);
                    let n = 1 + self.rng.below(8);
                    let bytes: Vec<u8> = (0..n).map(|_| self.rng.next() as u8).collect();
                    d.splice(i..i, bytes);
                }
                5 if len > 0 => {
                    let i = self.rng.below(len);
                    let n = 1 + self.rng.below((len - i).min(64));
                    let piece = d[i..i + n].to_vec();
                    let at = self.rng.below(len + 1);
                    d.splice(at..at, piece);
                }
                6 | 7 => {
                    let tok = self.token();
                    let i = self.rng.below(len + 1);
                    d.splice(i..i, tok);
                }
                8 if len > 0 => {
                    let tok = self.token();
                    let i = self.rng.below(len);
                    let end = (i + tok.len()).min(len);
                    d.splice(i..end, tok);
                }
                9 if self.corpus.len() > 1 => {
                    let other = self.corpus[self.rng.below(self.corpus.len())].clone();
                    let p = self.rng.below(len + 1);
                    let q = self.rng.below(other.len() + 1);
                    d.truncate(p);
                    d.extend_from_slice(&other[q..]);
                }
                10 if len > 0 => {
                    let i = self.rng.below(len);
                    let delta = 1 + self.rng.below(35) as u8;
                    d[i] = if self.rng.below(2) == 0 { d[i].wrapping_add(delta) } else { d[i].wrapping_sub(delta) };
                }
                11 if len > 1 => {
                    // swap two spans of the same length
                    let n = 1 + self.rng.below((len / 2).min(32));
                    let a = self.rng.below(len - n + 1);
                    let b = self.rng.below(len - n + 1);
                    if a + n <= b || b + n <= a {
                        for k in 0..n {
                            d.swap(a + k, b + k);
                        }
                    }
                }
                _ => {
                    let i = self.rng.below(len + 1);
                    d.insert(i, INTERESTING[self.rng.below(INTERESTING.len())]);
                }
            }
            if d.len() > limit {
                d.truncate(limit);
            }
        }
        d
    }

    fn keep(&mut self, input: Vec<u8>) {
        if let Some(dir) = &self.corpus_dir {
            let _ = std::fs::write(dir.join(format!("{:016x}", fnv(&input))), &input);
        }
        self.corpus.push(input);
        shared().corpus.store(self.corpus.len() as u64, Relaxed);
    }

    /// A panic never seen: the watcher takes it from here.
    fn die_of(&self, sig: &str, msg: &str) -> ! {
        let sh = shared_mut();
        put(&mut sh.sig, &sh.sig_len, sig);
        put(&mut sh.detail, &sh.detail_len, msg);
        unsafe { _exit(EXIT_PANIC) }
    }

    fn run(&mut self, inputs: Vec<Vec<u8>>, from_disk: Vec<Vec<u8>>, bad: &HashSet<u64>, deadline: Instant) {
        // the seeds first, all of them kept, so the blind baseline starts from
        // the same corpus; then what earlier children of this run kept
        for s in inputs.into_iter().chain(from_disk) {
            if bad.contains(&fnv(&s)) {
                continue;
            }
            let (_, crash) = self.exec(&s);
            if let Some((sig, msg)) = crash {
                if !self.seen.contains(&sig) {
                    self.die_of(&sig, &msg)
                }
                continue;
            }
            self.corpus.push(s);
        }
        shared().corpus.store(self.corpus.len() as u64, Relaxed);
        let _ = shared().seed_edges.compare_exchange(0, shared().edges.load(Relaxed), Relaxed, Relaxed);
        if self.corpus.is_empty() {
            self.corpus.push(Vec::new());
        }
        let seeds = self.corpus.len();
        while Instant::now() < deadline {
            // newer inputs are where the frontier is: half the picks come from
            // the inputs this run added, when there are any
            let pick = if self.guided && self.corpus.len() > seeds && self.rng.below(2) == 0 {
                seeds + self.rng.below(self.corpus.len() - seeds)
            } else {
                self.rng.below(self.corpus.len())
            };
            let base = self.corpus[pick].clone();
            let cand = self.mutate(&base);
            let (new, crash) = self.exec(&cand);
            if let Some((sig, msg)) = crash {
                if !self.seen.contains(&sig) {
                    self.die_of(&sig, &msg)
                }
                continue;
            }
            if new && self.guided {
                self.keep(cand);
            }
        }
    }
}

fn read_dir_inputs(dir: &Path) -> Vec<Vec<u8>> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    names.sort();
    names.into_iter().filter(|p| p.is_file()).filter_map(|p| std::fs::read(p).ok()).collect()
}

// ------------------------------------------------------------------ the watcher

fn rss_mb(pid: c_int) -> usize {
    std::fs::read_to_string(format!("/proc/{}/statm", pid))
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse::<usize>().ok()))
        .map(|pages| pages * 4096 / (1 << 20))
        .unwrap_or(0)
}

fn main() {
    let o = parse_opts();
    // leaked: the forked child's fuzzing thread borrows the target for good
    let all: &'static [Target] = Box::leak(targets().into_boxed_slice());
    let Some(t) = all.iter().find(|t| t.name == o.target) else {
        eprintln!("uol-covfuzz: no target {:?}; --list names them", o.target);
        std::process::exit(2)
    };
    let shared_ptr = shared_bytes(std::mem::size_of::<Shared>()).as_mut_ptr();
    SHARED.store(shared_ptr as usize, Relaxed);
    install_panic_hook();
    unsafe { setrlimit(RLIMIT_CORE, &[0, 0]) };
    let scratch = std::env::temp_dir().join(format!("uol-covfuzz-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&scratch);
    let known = known_signatures(&o);
    ALLOC_LIMIT.store(o.malloc_limit_mb << 20, Relaxed);

    if !o.replay.is_empty() {
        std::process::exit(replay(t, &o, &known, &scratch));
    }

    let regions = counters();
    let total: usize = regions.iter().map(|r| r.1).sum();
    if total == 0 {
        eprintln!("uol-covfuzz: this binary has no coverage counters: build it with tools/covfuzz.py --build");
        std::process::exit(2)
    }
    let virgin = shared_bytes(total);
    let seeds = if o.empty_seed { vec![Vec::new()] } else { (t.seeds)(&o.root) };
    let mut dict = (t.dict)();
    dict.extend(harvest(&seeds));
    // what a child keeps outlives it: the next child, after a finding, starts
    // from it. Without --corpus it lives in the scratch directory of this run.
    let mut o = o;
    if o.corpus.is_none() {
        o.corpus = Some(scratch.join("corpus"));
    }
    if let Some(dir) = &o.corpus {
        let _ = std::fs::create_dir_all(dir);
    }

    let epoch = Instant::now();
    let deadline = epoch + Duration::from_secs(o.seconds);
    let mut seen: HashSet<String> = known.clone();
    let mut bad: HashSet<u64> = HashSet::new();
    let mut found: Vec<Found> = Vec::new();
    let mut timeline: Vec<(u64, u64)> = Vec::new();
    let mut restarts = 0u64;
    let mut child_no = 0u64;
    let mut last_report = Instant::now();
    let sh = shared();

    'outer: while Instant::now() < deadline {
        let from_disk = o.corpus.as_ref().map(|d| read_dir_inputs(d)).unwrap_or_default();
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        sh.kind.store(0, Relaxed);
        sh.exec_start.store(0, Relaxed);
        let pid = unsafe { fork() };
        if pid == 0 {
            let guided = !o.blind;
            let seeds = seeds.clone();
            let mut fz = Fuzzer {
                t,
                rng: Rng(o.seed ^ child_no.wrapping_mul(0x5851_F42D_4C95_7F2D)),
                corpus: Vec::new(),
                dict: dict.clone(),
                regions: regions.clone(),
                virgin: unsafe { std::slice::from_raw_parts_mut(virgin.as_ptr() as *mut u8, virgin.len()) },
                guided,
                seen: seen.clone(),
                corpus_dir: if guided { o.corpus.clone() } else { None },
                epoch,
            };
            let disk = if guided { from_disk } else { Vec::new() };
            let bad = bad.clone();
            let job = std::thread::Builder::new().stack_size(t.stack).spawn_scoped_free(move || fz.run(seeds, disk, &bad, deadline));
            unsafe { _exit(job) }
        }
        child_no += 1;
        // watch the child
        let status = loop {
            let mut status = 0;
            let r = unsafe { waitpid(pid, &mut status, WNOHANG) };
            if r == pid {
                break Some(status);
            }
            let start = sh.exec_start.load(Relaxed);
            if start != 0 && now_ms(epoch).saturating_sub(start) > o.timeout_ms {
                unsafe {
                    kill(pid, SIGKILL);
                    waitpid(pid, &mut status, 0);
                }
                break None;
            }
            if rss_mb(pid) > o.rss_limit_mb {
                unsafe {
                    kill(pid, SIGKILL);
                    waitpid(pid, &mut status, 0);
                }
                let input = sh.cur[..sh.cur_len.load(Relaxed)].to_vec();
                handle_finding(t, &o, "resident size over the limit", &format!("over {} MB", o.rss_limit_mb), input, &known, &mut seen, &mut bad, &mut found, &scratch);
                restarts += 1;
                continue 'outer;
            }
            let secs = epoch.elapsed().as_secs();
            if timeline.last().map(|l| l.0 + 5 <= secs).unwrap_or(true) {
                timeline.push((secs, sh.edges.load(Relaxed)));
            }
            if !o.quiet && last_report.elapsed() >= Duration::from_secs(10) {
                last_report = Instant::now();
                eprintln!("[{} {}] {:>4}s  execs {:>9}  edges {:>6}/{}  corpus {:>5}  findings {}", t.name,
                          if o.blind { "blind" } else { "guided" }, secs, sh.execs.load(Relaxed), sh.edges.load(Relaxed), total,
                          sh.corpus.load(Relaxed), found.len());
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let input = sh.cur[..sh.cur_len.load(Relaxed)].to_vec();
        let outcome = match status {
            Some(s) if s & 0x7f == 0 && (s >> 8) & 0xff == 0 => break 'outer,
            other => classify(other, ""),
        };
        restarts += 1;
        if let Outcome::Finding(sig, detail) = outcome {
            // a signal: run it again alone, with its stderr kept, to name it
            let (sig, detail) = if sig.starts_with("signal") {
                match run_forked(t, &input, o.timeout_ms, &scratch) {
                    Outcome::Finding(s, d) => (s, d),
                    Outcome::Ok => (format!("{} (flaky: alone, the input ran)", sig), detail),
                }
            } else {
                (sig, detail)
            };
            handle_finding(t, &o, &sig, &detail, input, &known, &mut seen, &mut bad, &mut found, &scratch);
        }
    }

    let secs = epoch.elapsed().as_secs_f64();
    timeline.push((secs as u64, sh.edges.load(Relaxed)));
    let new: Vec<&Found> = found.iter().filter(|f| !f.known).collect();
    let summary = serde_json::json!({
        "target": t.name,
        "mode": if o.blind { "blind" } else { "guided" },
        "seed": o.seed,
        "seconds": (secs * 10.0).round() / 10.0,
        "execs": sh.execs.load(Relaxed),
        "execs_per_second": (sh.execs.load(Relaxed) as f64 / secs).round(),
        "corpus": sh.corpus.load(Relaxed),
        "seeds": seeds.len(),
        "edges": sh.edges.load(Relaxed),
        "seed_edges": sh.seed_edges.load(Relaxed),
        "empty_seed": o.empty_seed,
        "counters": total,
        "restarts": restarts,
        "timeline": timeline.iter().map(|(s, e)| serde_json::json!([s, e])).collect::<Vec<_>>(),
        "findings": found.iter().map(|f| serde_json::json!({"signature": f.sig, "detail": f.detail, "file": f.file, "known": f.known, "size": f.size})).collect::<Vec<_>>(),
    });
    if let Some(path) = &o.stats {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(path, serde_json::to_string_pretty(&summary).unwrap());
    }
    println!("{} {}: {} execs in {:.0}s, {} of {} counters hit, corpus {} (from {} seeds), {} new finding(s)",
             t.name, if o.blind { "blind" } else { "guided" }, sh.execs.load(Relaxed), secs, sh.edges.load(Relaxed), total,
             sh.corpus.load(Relaxed), seeds.len(), new.len());
    for f in &found {
        println!("  {} {}: {} ({} bytes) -> {}", if f.known { "known" } else { "NEW" }, f.sig, f.detail, f.size, f.file);
    }
    let _ = std::fs::remove_dir_all(&scratch);
    std::process::exit(if new.is_empty() { 0 } else { 1 })
}

#[allow(clippy::too_many_arguments)]
fn handle_finding(
    t: &Target,
    o: &Opts,
    sig: &str,
    detail: &str,
    input: Vec<u8>,
    known: &HashSet<String>,
    seen: &mut HashSet<String>,
    bad: &mut HashSet<u64>,
    found: &mut Vec<Found>,
    scratch: &Path,
) {
    bad.insert(fnv(&input));
    if seen.contains(sig) && !sig.starts_with("timeout") && !sig.starts_with("resident") {
        return;
    }
    if found.iter().any(|f| f.sig == sig) {
        return;
    }
    seen.insert(sig.to_string());
    let small = minimize(t, &input, sig, o, scratch);
    // the detail of the minimised input, which is the one saved
    let detail = match run_forked(t, &small, o.timeout_ms, scratch) {
        Outcome::Finding(s, d) if s == sig => d,
        _ => detail.to_string(),
    };
    let detail = detail.as_str();
    if !o.quiet {
        eprintln!("[{}] finding: {}: {} ({} bytes, {} after minimising)", t.name, sig, detail, input.len(), small.len());
    }
    found.push(save_finding(t, o, sig, detail, &small, known.contains(sig)));
}

fn replay(t: &Target, o: &Opts, known: &HashSet<String>, scratch: &Path) -> i32 {
    let mut bad = 0;
    for p in &o.replay {
        if p.extension().map(|e| e == "txt").unwrap_or(false) || p.is_dir() {
            continue;
        }
        let Ok(input) = std::fs::read(p) else { continue };
        match run_forked(t, &input, o.timeout_ms, scratch) {
            Outcome::Ok => println!("ok       {}", p.display()),
            Outcome::Finding(sig, detail) => {
                let k = known.contains(&sig);
                println!("{} {}: {}: {}", if k { "known   " } else { "FAILS   " }, p.display(), sig, detail);
                if !k {
                    bad += 1;
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(scratch);
    if bad == 0 {
        0
    } else {
        1
    }
}

/// `Builder::spawn` for a job that does not return to `main`: the child's
/// fuzzing loop. It joins and gives the exit code.
trait SpawnFree {
    fn spawn_scoped_free<F: FnOnce() + Send + 'static>(self, f: F) -> c_int;
}
impl SpawnFree for std::thread::Builder {
    fn spawn_scoped_free<F: FnOnce() + Send + 'static>(self, f: F) -> c_int {
        match self.spawn(f) {
            Ok(h) => match h.join() {
                Ok(()) => 0,
                Err(_) => 4,
            },
            Err(_) => 3,
        }
    }
}
