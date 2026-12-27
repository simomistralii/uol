//! Locked memory for the secrets the signer keeps: out of swap, out of dumps.
//!
//! [`crate::memory`] wipes every freed block and keeps the live ones from
//! other processes, but a live block can still be paged out to disk. The
//! secrets that live longest are the ones the signer keeps under a handle:
//! the 64-byte seed of each open phrase and each FROST signing share, held
//! from the moment they are opened until they are closed or the process ends.
//! They live here, in one small pool of memory that is
//!
//! - mapped on its own (`mmap`), so no other data shares its pages;
//! - locked (`mlock`), so the kernel never writes those pages to swap;
//! - marked `MADV_DONTDUMP`, so it is left out of a core file even where the
//!   core-file limit could not be set to zero.
//!
//! The pool is mapped and locked once, at the first secret it holds, and is
//! never unmapped: there are no per-page lock counts to get wrong. A slot is
//! wiped when the value that owns it is dropped, then given back.
//!
//! Locking can fail: `RLIMIT_MEMLOCK` may be smaller than the pool, or the
//! system may refuse. Then the pool is still mapped and still excluded from
//! dumps, but it is reported as not locked, never claimed: [`status`] says so
//! and why, the first secret placed in it prints one warning on stderr, and
//! with `UOL_REQUIRE_MLOCK=1` no secret is placed in it at all
//! (`UOL-KEY-017`). Off Linux the pool is ordinary heap memory, reported as
//! not locked.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// The bytes of one slot: a seed (64 bytes) or a share (32 bytes).
pub const SLOT: usize = 64;
/// Slots in the pool: every seed and every share the signer may keep open at
/// once (`MAX_OPEN_SEEDS` of each), and room to spare.
pub const SLOTS: usize = 2 * crate::MAX_OPEN_SEEDS + 128;
const WORDS: usize = SLOTS.div_ceil(64);

/// The refusal when locked memory is required and the pool is not locked.
pub const REFUSAL: &str = "UOL-KEY-017";

/// The environment variable that makes locked memory a requirement.
pub const REQUIRE_ENV: &str = "UOL_REQUIRE_MLOCK";

/// What the pool could put in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// every slot of the pool is in locked pages
    pub locked: bool,
    /// the pool is left out of core files (MADV_DONTDUMP)
    pub no_dump: bool,
    /// the size of the pool, in bytes (whole pages)
    pub bytes: usize,
    /// slots in use now
    pub in_use: usize,
    /// `UOL_REQUIRE_MLOCK=1` is set
    pub required: bool,
    /// what was done, or why the pool is not locked
    pub detail: String,
}

impl Status {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "locked": self.locked,
            "no_dump": self.no_dump,
            "bytes": self.bytes,
            "in_use": self.in_use,
            "required": self.required,
            "detail": self.detail,
        })
    }

    /// One line for `uol doctor` and the warning.
    pub fn line(&self) -> String {
        if self.locked {
            format!(
                "locked memory: yes, {} bytes for the seeds and shares the signer keeps, out of swap{}",
                self.bytes,
                if self.no_dump { " and out of core files" } else { "" }
            )
        } else {
            format!("locked memory: no ({}); a seed or a share the signer keeps may be written to swap", self.detail)
        }
    }
}

struct Pool {
    base: *mut u8,
    bytes: usize,
    used: [u64; WORDS],
    locked: bool,
    no_dump: bool,
    detail: String,
}

// the pool's memory is reached only under the mutex, or through the slot a
// `Locked` value owns alone
unsafe impl Send for Pool {}

static POOL: Mutex<Option<Pool>> = Mutex::new(None);
static WARNED: AtomicBool = AtomicBool::new(false);

fn pool() -> std::sync::MutexGuard<'static, Option<Pool>> {
    POOL.lock().unwrap_or_else(|e| e.into_inner())
}

/// `UOL_REQUIRE_MLOCK=1` (or `true`, `yes`): refuse to hold a secret in
/// memory that is not locked.
pub fn required() -> bool {
    matches!(std::env::var(REQUIRE_ENV).as_deref(), Ok("1") | Ok("true") | Ok("yes"))
}

/// Linux on the architectures whose `mmap` flags are the generic ones: the
/// pool is mapped and locked. Elsewhere it is heap memory, not locked.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
mod sys {
    use std::os::raw::{c_int, c_long, c_ulong, c_void};

    const PROT_READ: c_int = 1;
    const PROT_WRITE: c_int = 2;
    const MAP_PRIVATE: c_int = 0x02;
    const MAP_ANONYMOUS: c_int = 0x20;
    const MADV_DONTDUMP: c_int = 16;
    const SC_PAGESIZE: c_int = 30;
    const RLIMIT_MEMLOCK: c_int = 8;

    #[repr(C)]
    struct Rlimit {
        cur: c_ulong,
        max: c_ulong,
    }

    extern "C" {
        fn mmap(addr: *mut c_void, len: usize, prot: c_int, flags: c_int, fd: c_int, off: c_long) -> *mut c_void;
        fn mlock(addr: *const c_void, len: usize) -> c_int;
        fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
        fn sysconf(name: c_int) -> c_long;
        fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
    }

    /// The soft RLIMIT_MEMLOCK, in bytes; `None` for no limit.
    pub fn memlock_limit() -> Option<u64> {
        let mut r = Rlimit { cur: 0, max: 0 };
        if unsafe { getrlimit(RLIMIT_MEMLOCK, &mut r) } != 0 || r.cur == c_ulong::MAX {
            return None;
        }
        #[allow(clippy::unnecessary_cast)] // c_ulong is 32 bits on 32-bit targets
        Some(r.cur as u64)
    }

    pub fn page_size() -> usize {
        match unsafe { sysconf(SC_PAGESIZE) } {
            p if p > 0 => p as usize,
            _ => 4096,
        }
    }

    /// Map `bytes` on their own, leave them out of core files and lock them:
    /// the memory, whether it is out of core files, and whether it is locked
    /// (or why not). `Err` when the mapping itself is refused.
    pub fn map(bytes: usize) -> Result<(*mut u8, bool, Result<(), String>), String> {
        unsafe {
            let p = mmap(std::ptr::null_mut(), bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if p as isize == -1 || p.is_null() {
                return Err(format!("mmap refused {} bytes ({})", bytes, std::io::Error::last_os_error()));
            }
            let no_dump = madvise(p, bytes, MADV_DONTDUMP) == 0;
            let locked = if mlock(p as *const c_void, bytes) == 0 {
                Ok(())
            } else {
                let e = std::io::Error::last_os_error();
                let limit = match memlock_limit() {
                    Some(n) => format!("{} bytes", n),
                    None => "unlimited".to_string(),
                };
                Err(format!("mlock refused {} bytes: {}; RLIMIT_MEMLOCK is {}", bytes, e, limit))
            };
            Ok((p as *mut u8, no_dump, locked))
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
)))]
mod sys {
    pub fn memlock_limit() -> Option<u64> {
        None
    }

    pub fn page_size() -> usize {
        4096
    }

    pub fn map(_bytes: usize) -> Result<(*mut u8, bool, Result<(), String>), String> {
        Err("memory locking is implemented on Linux only".to_string())
    }
}

/// The soft `RLIMIT_MEMLOCK` in bytes, `None` when there is none or off Linux.
pub fn memlock_limit() -> Option<u64> {
    sys::memlock_limit()
}

/// Heap memory for the pool, where nothing better is available.
fn heap(bytes: usize) -> *mut u8 {
    let layout = std::alloc::Layout::from_size_align(bytes, SLOT).expect("pool layout");
    // never freed: the pool lives as long as the process
    let p = unsafe { std::alloc::alloc_zeroed(layout) };
    if p.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    p
}

fn map() -> Pool {
    let page = sys::page_size();
    let bytes = (SLOTS * SLOT).div_ceil(page) * page;
    let (base, no_dump, locked, detail) = match sys::map(bytes) {
        Ok((base, no_dump, Ok(()))) => (base, no_dump, true, format!("mlock of {} bytes", bytes)),
        Ok((base, no_dump, Err(why))) => (base, no_dump, false, why),
        Err(why) => (heap(bytes), false, false, why),
    };
    Pool { base, bytes, used: [0; WORDS], locked, no_dump, detail }
}

fn status_of(p: &Pool) -> Status {
    Status {
        locked: p.locked,
        no_dump: p.no_dump,
        bytes: p.bytes,
        in_use: p.used.iter().map(|w| w.count_ones() as usize).sum(),
        required: required(),
        detail: p.detail.clone(),
    }
}

/// What the pool has in place. Maps and locks the pool if no secret has yet,
/// so the answer is the one the next secret will get.
pub fn status() -> Status {
    let mut guard = pool();
    status_of(guard.get_or_insert_with(map))
}

/// A secret of `N` bytes (at most [`SLOT`]) in the pool. It derefs to
/// `[u8; N]`, is wiped when dropped, and cannot be copied by `Clone`.
pub struct Locked<const N: usize> {
    ptr: *mut u8,
    slot: usize,
}

// a slot belongs to one `Locked` value only
unsafe impl<const N: usize> Send for Locked<N> {}
unsafe impl<const N: usize> Sync for Locked<N> {}

impl<const N: usize> Locked<N> {
    const FITS: () = assert!(N <= SLOT, "a locked secret is at most SLOT bytes");

    /// A zeroed slot. Refused with `UOL-KEY-017` when locked memory is
    /// required and the pool is not locked; otherwise, the first secret placed
    /// in memory that is not locked prints one warning on stderr.
    pub fn new() -> Result<Self, String> {
        #[allow(clippy::let_unit_value)]
        let () = Self::FITS;
        let mut guard = pool();
        let p = guard.get_or_insert_with(map);
        if !p.locked {
            if required() {
                return Err(format!(
                    "{}: locked memory is required ({}=1), and the memory for seeds and shares could not be locked: {}",
                    REFUSAL, REQUIRE_ENV, p.detail
                ));
            }
            if !WARNED.swap(true, Ordering::SeqCst) {
                eprintln!(
                    "uol: warning: {}. Set {}=1 (uol run --require-locked-memory) to refuse instead.",
                    status_of(p).line(),
                    REQUIRE_ENV
                );
            }
        }
        let slot = (0..SLOTS)
            .find(|i| p.used[i / 64] & (1u64 << (i % 64)) == 0)
            .ok_or_else(|| format!("the locked memory for secrets is full ({} slots)", SLOTS))?;
        p.used[slot / 64] |= 1u64 << (slot % 64);
        let ptr = unsafe { p.base.add(slot * SLOT) };
        Ok(Locked { ptr, slot })
    }

    /// A slot holding a copy of `bytes` (exactly `N` of them).
    pub fn copy_of(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != N {
            return Err(format!("a locked secret of {} bytes, not {}", N, bytes.len()));
        }
        let mut s = Self::new()?;
        s.copy_from_slice(bytes);
        Ok(s)
    }

    /// Where the bytes are, for the tests.
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    /// Which slot of the pool holds them, for the tests.
    pub fn slot(&self) -> usize {
        self.slot
    }
}

impl<const N: usize> Deref for Locked<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        unsafe { &*(self.ptr as *const [u8; N]) }
    }
}

impl<const N: usize> DerefMut for Locked<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        unsafe { &mut *(self.ptr as *mut [u8; N]) }
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        // the whole slot, under the lock, before it can be handed out again
        let mut guard = pool();
        unsafe { crate::memory::wipe(self.ptr, SLOT) };
        if let Some(p) = guard.as_mut() {
            p.used[self.slot / 64] &= !(1u64 << (self.slot % 64));
        }
    }
}

impl<const N: usize> std::fmt::Debug for Locked<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Locked<{}>([secret])", N)
    }
}

/// Whether a slot is free and all zero: `None` when another secret took it
/// in the meantime, for the tests.
pub fn slot_is_clear(slot: usize) -> Option<bool> {
    let guard = pool();
    let p = guard.as_ref()?;
    if p.used[slot / 64] & (1u64 << (slot % 64)) != 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(p.base.add(slot * SLOT), SLOT) };
    Some(bytes.iter().all(|b| *b == 0))
}

/// The pool's first byte, for the tests that find its mapping.
pub fn base() -> usize {
    let mut guard = pool();
    guard.get_or_insert_with(map).base as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_reads_back_and_is_wiped_when_dropped() {
        for _ in 0..20 {
            let mut s = Locked::<64>::new().unwrap();
            assert!(s.iter().all(|b| *b == 0), "a new slot is zero");
            s.copy_from_slice(&[0xA5; 64]);
            assert_eq!(s[63], 0xA5);
            let slot = s.slot();
            drop(s);
            match slot_is_clear(slot) {
                Some(clear) => {
                    assert!(clear, "a dropped secret left bytes in its slot");
                    return;
                }
                None => continue, // another test took the slot at once; try again
            }
        }
        panic!("the slot was never free to inspect");
    }

    #[test]
    fn a_secret_is_inside_the_pool_and_does_not_fit_twice() {
        let a = Locked::<32>::copy_of(&[1; 32]).unwrap();
        let b = Locked::<32>::copy_of(&[2; 32]).unwrap();
        let st = status();
        let base = base();
        for s in [&a, &b] {
            let at = s.as_ptr() as usize;
            assert!(at >= base && at + SLOT <= base + st.bytes);
        }
        assert_ne!(a.slot(), b.slot());
        assert_eq!(*a, [1; 32]);
        assert_eq!(*b, [2; 32]);
        assert!(Locked::<32>::copy_of(&[1; 31]).is_err());
        assert!(format!("{:?}", a).contains("[secret]"));
    }

    /// The mapping of the pool in /proc/self/smaps: its `Locked:` size in bytes
    /// and its flags.
    #[cfg(target_os = "linux")]
    fn mapping_of(base: usize) -> Option<(u64, String)> {
        let text = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let mut inside = false;
        let mut locked = None;
        for line in text.lines() {
            // a mapping starts with its range, `start-end`, in hex
            let first = line.split_whitespace().next().unwrap_or("");
            if let Some((start, end)) = first.split_once('-') {
                if let (Ok(s), Ok(_)) = (usize::from_str_radix(start, 16), usize::from_str_radix(end, 16)) {
                    inside = s == base;
                    continue;
                }
            }
            if !inside {
                continue;
            }
            if let Some(v) = line.strip_prefix("Locked:") {
                let kb: u64 = v.trim().trim_end_matches("kB").trim().parse().ok()?;
                locked = Some(kb * 1024);
            }
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                return Some((locked?, flags.trim().to_string()));
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_pool_is_locked_when_the_limit_allows() {
        let st = status();
        let room = memlock_limit().map(|l| l >= st.bytes as u64).unwrap_or(true);
        if !room && !st.locked {
            eprintln!("skipped: RLIMIT_MEMLOCK is smaller than the pool ({})", st.detail);
            return;
        }
        assert!(st.locked, "the limit allows {} bytes, yet: {}", st.bytes, st.detail);
        assert!(st.no_dump);
        let (locked, flags) = mapping_of(base()).expect("the pool's mapping in /proc/self/smaps");
        assert_eq!(locked, st.bytes as u64, "every page of the pool is locked");
        let flags: Vec<&str> = flags.split_whitespace().collect();
        assert!(flags.contains(&"lo"), "VM_LOCKED: {:?}", flags);
        assert!(flags.contains(&"dd"), "VM_DONTDUMP: {:?}", flags);
        // the process status counts it too
        let vmlck = std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:").map(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap()))
            .unwrap();
        assert!(vmlck * 1024 >= st.bytes as u64);
        assert!(st.line().starts_with("locked memory: yes"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_lock_is_reported_not_hidden() {
        use std::os::unix::process::CommandExt;
        // a child of this test binary, under a limit of one page and without
        // CAP_IPC_LOCK (which would let root lock past any limit)
        extern "C" {
            fn setrlimit(resource: i32, rlim: *const [std::os::raw::c_ulong; 2]) -> i32;
            fn prctl(option: i32, ...) -> i32;
        }
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "locked::tests::child_under_a_tiny_limit", "--ignored", "--nocapture", "--test-threads=1"])
            .env("UOL_LOCKED_CHILD", "1")
            .env_remove(REQUIRE_ENV);
        unsafe {
            cmd.pre_exec(|| {
                let page: [std::os::raw::c_ulong; 2] = [4096, 4096];
                setrlimit(8, &page); // RLIMIT_MEMLOCK
                prctl(24, 14 as std::os::raw::c_ulong); // PR_CAPBSET_DROP, CAP_IPC_LOCK
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{}\n{}", stdout, stderr);
        let field = |name: &str| {
            stdout
                .lines()
                // the harness may print the test's name on the same line first
                .find_map(|l| l.split_once(&format!("CHILD {}=", name)).map(|(_, v)| v.to_string()))
                .unwrap_or_else(|| panic!("no {} from the child:\n{}\n{}", name, stdout, stderr))
        };
        if field("locked") == "true" {
            eprintln!("skipped: this machine let the child lock past a one-page limit");
            return;
        }
        assert!(field("detail").contains("RLIMIT_MEMLOCK is 4096 bytes"), "{}", field("detail"));
        assert!(field("line").starts_with("locked memory: no ("));
        assert!(field("strict").starts_with("UOL-KEY-017: locked memory is required"), "{}", field("strict"));
        assert_eq!(field("lenient"), "held");
        assert_eq!(field("signed"), "yes");
        // the warning, once, on stderr
        assert_eq!(stderr.matches("uol: warning: locked memory: no (").count(), 1, "{}", stderr);
    }

    /// Run only by the test above, in a child under a tiny RLIMIT_MEMLOCK.
    #[test]
    #[ignore]
    fn child_under_a_tiny_limit() {
        if std::env::var("UOL_LOCKED_CHILD").is_err() {
            return;
        }
        let st = status();
        println!("CHILD locked={}", st.locked);
        println!("CHILD detail={}", st.detail);
        println!("CHILD line={}", st.line());
        std::env::set_var(REQUIRE_ENV, "1");
        let strict = crate::open_seed(zeroize::Zeroizing::new([7u8; 64]));
        println!("CHILD strict={}", strict.err().unwrap_or_else(|| "held".to_string()));
        std::env::remove_var(REQUIRE_ENV);
        let lenient = crate::open_seed(crate::bip39_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        ));
        println!("CHILD lenient={}", if lenient.is_ok() { "held".to_string() } else { lenient.clone().unwrap_err() });
        // a second secret: no second warning, and signing still works
        let again = crate::open_seed(zeroize::Zeroizing::new([9u8; 64])).unwrap();
        let req = serde_json::json!({"op": "sign_ecdsa", "handle": lenient.unwrap(), "path": "m/44'/60'/0'/0/0",
                                     "digest": "00".repeat(32)});
        println!("CHILD signed={}", if crate::handle(&req).get("r").is_some() { "yes" } else { "no" });
        crate::close_seed(&again).unwrap();
    }
}
