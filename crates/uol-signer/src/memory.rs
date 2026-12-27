//! What a secret leaves behind in the process once it is no longer used.
//!
//! `Zeroizing` wipes the buffers this crate names. It cannot reach the copies
//! that ordinary code makes of a value along the way: a recovery phrase held
//! in a program variable is cloned when it is read, written into a JSON
//! request, and copied when a `String` grows. Each of those buffers goes back
//! to the allocator when it is dropped, with the phrase still in it.
//!
//! [`ZeroOnFree`] closes that gap for the whole process: every block is
//! overwritten with zeros before it is returned to the allocator, so no freed
//! copy of a phrase, a seed or a key can be read back later from the heap.
//! The `uol` command and the `uol-signer` binary both install it.
//!
//! [`harden`] keeps the live ones out of reach of the rest of the machine on
//! Linux: no core file is written, and no other process of the same user
//! (a debugger included) may read this one's memory.
//!
//! [`crate::locked`] keeps the seeds and shares the signer holds under a
//! handle out of swap and out of core files, in locked pages.

use std::alloc::{GlobalAlloc, Layout, System};

/// An allocator that wipes each block before it gives it back. A block that
/// moves on `realloc` is wiped at its old place too, since the default
/// `realloc` allocates, copies and frees through `dealloc`.
pub struct ZeroOnFree<A: GlobalAlloc = System>(pub A);

impl ZeroOnFree<System> {
    pub const fn system() -> Self {
        ZeroOnFree(System)
    }
}

/// Overwrite `len` bytes at `ptr` with zeros, with writes the compiler may
/// not remove even though nothing reads them afterwards.
///
/// # Safety
/// `ptr` must be valid for `len` bytes of writes.
pub unsafe fn wipe(ptr: *mut u8, len: usize) {
    for i in 0..len {
        std::ptr::write_volatile(ptr.add(i), 0);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        wipe(ptr, layout.size());
        self.0.dealloc(ptr, layout)
    }
    // realloc is left to the default: alloc, copy, then dealloc (which wipes)
}

/// What [`harden`] could put in place, for the run record and the tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Hardening {
    /// no core file will be written if the process crashes
    pub no_core_file: bool,
    /// other processes of the same user cannot read this one's memory
    pub not_dumpable: bool,
}

#[cfg(target_os = "linux")]
mod sys {
    use std::os::raw::{c_int, c_ulong};

    #[repr(C)]
    pub struct Rlimit {
        pub cur: c_ulong,
        pub max: c_ulong,
    }

    pub const RLIMIT_CORE: c_int = 4;
    pub const PR_SET_DUMPABLE: c_int = 4;
    pub const PR_GET_DUMPABLE: c_int = 3;

    extern "C" {
        pub fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
        pub fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
        pub fn prctl(option: c_int, ...) -> c_int;
    }
}

/// Keep this process's memory to itself. On Linux: no core file, and the
/// process is marked not dumpable, which also stops another process of the
/// same user from attaching to it or reading `/proc/<pid>/mem`. Elsewhere it
/// does nothing and says so. It never fails the run: a refusal to harden is
/// reported, not raised.
pub fn harden() -> Hardening {
    #[cfg(target_os = "linux")]
    unsafe {
        let zero = sys::Rlimit { cur: 0, max: 0 };
        let no_core_file = sys::setrlimit(sys::RLIMIT_CORE, &zero) == 0;
        let _ = sys::prctl(sys::PR_SET_DUMPABLE, 0 as std::os::raw::c_ulong);
        let not_dumpable = sys::prctl(sys::PR_GET_DUMPABLE) == 0;
        Hardening { no_core_file, not_dumpable }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Hardening::default()
    }
}

/// The current core-file limit, for the tests. `None` off Linux.
pub fn core_limit() -> Option<u64> {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut r = sys::Rlimit { cur: 1, max: 1 };
        if sys::getrlimit(sys::RLIMIT_CORE, &mut r) == 0 {
            return Some(r.cur as u64);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An allocator that checks every block it is given back: it counts the
    /// blocks that still held a non-zero byte.
    struct Inspect {
        freed: AtomicUsize,
        dirty: AtomicUsize,
    }

    unsafe impl GlobalAlloc for Inspect {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            System.alloc(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            self.freed.fetch_add(1, Ordering::SeqCst);
            let bytes = std::slice::from_raw_parts(ptr, layout.size());
            if bytes.iter().any(|b| *b != 0) {
                self.dirty.fetch_add(1, Ordering::SeqCst);
            }
            System.dealloc(ptr, layout)
        }
    }

    fn inspected() -> ZeroOnFree<Inspect> {
        ZeroOnFree(Inspect { freed: AtomicUsize::new(0), dirty: AtomicUsize::new(0) })
    }

    #[test]
    fn a_freed_block_is_wiped_first() {
        let a = inspected();
        let phrase = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        unsafe {
            let layout = Layout::from_size_align(phrase.len(), 1).unwrap();
            let p = a.alloc(layout);
            std::ptr::copy_nonoverlapping(phrase.as_ptr(), p, phrase.len());
            a.dealloc(p, layout);
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 1);
        assert_eq!(a.0.dirty.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_block_that_moves_on_realloc_is_wiped_where_it_was() {
        let a = inspected();
        unsafe {
            let layout = Layout::from_size_align(16, 1).unwrap();
            let p = a.alloc(layout);
            std::ptr::write_bytes(p, 0xA5, 16);
            // growing far past the block makes it move
            let q = a.realloc(p, layout, 1 << 20);
            assert!(!q.is_null());
            assert_eq!(*q.add(15), 0xA5, "the contents moved with the block");
            a.dealloc(q, Layout::from_size_align(1 << 20, 1).unwrap());
        }
        assert_eq!(a.0.freed.load(Ordering::SeqCst), 2);
        assert_eq!(a.0.dirty.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn without_it_the_block_would_still_hold_the_secret() {
        // the check above is not vacuous: freeing directly leaves the bytes
        let inner = Inspect { freed: AtomicUsize::new(0), dirty: AtomicUsize::new(0) };
        unsafe {
            let layout = Layout::from_size_align(32, 1).unwrap();
            let p = inner.alloc(layout);
            std::ptr::write_bytes(p, 0x5A, 32);
            inner.dealloc(p, layout);
        }
        assert_eq!(inner.dirty.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn harden_turns_off_core_files_and_dumping() {
        let h = harden();
        assert!(h.no_core_file);
        assert!(h.not_dumpable);
        assert_eq!(core_limit(), Some(0));
        // a second call is harmless
        assert_eq!(harden(), h);
    }
}
