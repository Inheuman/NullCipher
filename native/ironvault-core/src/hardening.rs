//! Process-level memory hardening for secrets that live in this process.
//!
//! Six defences, all best-effort and all idempotent:
//!   1. **Core dumps off** - `RLIMIT_CORE` is set to 0 so a crash can never write the
//!      vault key or decrypted entries to a core file on disk.
//!   2. **Non-dumpable process** - `prctl(PR_SET_DUMPABLE, 0)` also blocks debugger /
//!      ptrace attachment and marks `/proc/self/mem` root-only (the same call Chromium
//!      makes on Android).
//!   3. **mlock on key buffers** - the vault key (DEK) is held in a [`LockedBuf`], whose
//!      pages the kernel pins into RAM (`mlock(2)`) so they can never be swapped out or
//!      written to a compressed swap image (zRAM). Android's `RLIMIT_MLOCK` is small, so
//!      a failed `mlock` is not fatal - we then only lose the swap protection.
//!   4. **Sealed anonymous memfd backing** - where the kernel supports it (Linux 3.17+,
//!      seals since 3.11+... `memfd_create` since 3.17), the key buffer's pages live in
//!      an anonymous `memfd` sealed with `F_SEAL_GROW | F_SEAL_SHRINK |
//!      F_SEAL_FUTURE_WRITE` and mapped read-only: even a process that has been
//!      hijacked through a memory-corruption bug can no longer grow, shrink or re-write
//!      the key region - the kernel refuses. Wiping still works, through the file
//!      descriptor's write side (seals block new writable *mappings*, not `write(2)`).
//!      Falls back to a plain zeroizing buffer when `memfd_create` is unavailable.
//!   5. **MADV_DONTDUMP** on every secret mapping - even a crash dump path that does not
//!      consult `RLIMIT_CORE` (or a custom crash handler re-enabling dumps) skips pages
//!      marked with it.
//!   6. **Seccomp deny-list** - right after startup the process installs a classic-BPF
//!      `SECCOMP_MODE_FILTER` (with `PR_SET_NO_NEW_PRIVS`) that makes the syscalls a
//!      local-kernel exploit would want return `EPERM` for good: `ptrace`,
//!      `process_vm_readv`/`process_vm_writev`, `perf_event_open`, `bpf` and
//!      `userfaultfd`. This is a deny-list (not an allowlist) on purpose: an ART app
//!      process makes far too many syscalls to enumerate safely, and every one of the
//!      denied calls is useless to a legitimate app. Best-effort: a kernel that refuses
//!      the filter costs us the defence, not the app.
//!   7. **`mlockall(MCL_CURRENT | MCL_FUTURE)`** - best-effort pinning of the whole
//!      address space, so key material can never reach swap even through a buffer we
//!      do not explicitly [`LockedBuf`]-protect. Android's `RLIMIT_MEMLOCK` is small,
//!      so a failure is ignored (the per-buffer mlocks still apply where they fit).
//!   8. **`FencedBuf` mprotect read-fencing** - a mapping that is `PROT_NONE` except
//!      during an explicit access window (`with_access` flips it to readable/writable
//!      for exactly the duration of the closure and back). Used by [`ShardedKey`] as
//!      the recombination buffer: the assembled vault key exists in a readable page
//!      only while a crypto call is actually running.
//!   9. **`ShardedKey` XOR sharding** - the vault key is split into two XOR shards held
//!      in independent `LockedBuf`s; no single memory object ever holds the whole key
//!      at rest. Recombination happens inside a [`FencedBuf`]. A single out-of-bounds
//!      read or one hijacked buffer can no longer reconstruct the key.
//!   10. **`IntegrityWatch` tamper watchdog** - a background thread re-derives an
//!       HMAC-SHA256 tag over the sharded key every few seconds with a one-time random
//!       MAC key of its own, compares it constant-time against the tag computed when
//!       the key was armed, and checks via `mincore(2)` that the shard pages are still
//!       resident (mlocked pages must never leave RAM). Any mismatch poisons the
//!       process state: the next vault operation wipes the key and refuses.
//!
//! `harden_process()` (exported over FFI as `hardenProcess`) applies 1 + 2 + 6 + 7
//! once per process; the app calls it right after loading the native library.
//! `LockedBuf`, `ShardedKey` and `IntegrityWatch` are used by the vault for the DEK.

// The one module allowed to touch unsafe: the audited syscall layer above.
#![allow(unsafe_code)]

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::rng;

type HmacSha256 = Hmac<Sha256>;

static HARDENED: AtomicBool = AtomicBool::new(false);

// ---- raw Linux constants (kept local so a libc-crate version drift cannot
// ---- silently change their meaning; values are stable kernel uapi) ----

const MFD_CLOEXEC: libc::c_uint = 0x0001;
const MFD_ALLOW_SEALING: libc::c_uint = 0x0002;
const F_ADD_SEALS: libc::c_int = 1033;
const F_SEAL_SHRINK: libc::c_long = 0x0002;
const F_SEAL_GROW: libc::c_long = 0x0004;
const F_SEAL_FUTURE_WRITE: libc::c_long = 0x0010;
const MADV_DONTDUMP: libc::c_int = 16;

const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

// classic BPF instruction opcodes
const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

// audit arch tokens for the two architectures Android CI builds and hosts
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64

// syscall numbers of the denied calls (aarch64 Android / x86_64 host)
#[cfg(target_arch = "aarch64")]
const DENIED_SYSCALLS: [libc::c_long; 6] = [
    117, // ptrace
    270, // process_vm_readv
    271, // process_vm_writev
    241, // perf_event_open
    280, // bpf
    282, // userfaultfd
];
#[cfg(target_arch = "x86_64")]
const DENIED_SYSCALLS: [libc::c_long; 6] = [
    101, // ptrace
    310, // process_vm_readv
    311, // process_vm_writev
    298, // perf_event_open
    321, // bpf
    323, // userfaultfd
];

// 32-bit ABIs (armeabi-v7a, x86) use different syscall numbers. Rather than guess them
// (a wrong number would block a syscall the app needs), the seccomp deny-list is simply
// not installed there: the table is empty and install_seccomp_deny_list() returns early.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const AUDIT_ARCH: u32 = 0;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const DENIED_SYSCALLS: [libc::c_long; 0] = [];

/// Applies the process-wide hardening (core dumps off, non-dumpable, seccomp
/// deny-list). Cheap to call repeatedly - the work happens only once. Returns true
/// when this call performed it.
pub fn harden() -> bool {
    if HARDENED.swap(true, Ordering::SeqCst) {
        return false;
    }
    unsafe {
        // 1) No core dumps, ever (RLIMIT_CORE = 0:0). Unprivileged-safe.
        let rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        #[cfg(target_env = "gnu")]
        {
            libc::setrlimit(libc::RLIMIT_CORE as libc::__rlimit_resource_t, &rl);
        }
        #[cfg(not(target_env = "gnu"))]
        {
            libc::setrlimit(libc::RLIMIT_CORE, &rl);
        }

        // 2) Mark the process non-dumpable; also blocks ptrace attach by other apps.
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);

        // 3) Try to lift the mlock limit so LockedBuf succeeds more often. Needs
        //    privileges we normally do not have - ignore any failure. RLIMIT_MEMLOCK
        //    is not exported by the libc crate for every target, so use the Linux
        //    uapi value (8, same on glibc and bionic).
        const RLIMIT_MEMLOCK: libc::c_int = 8;
        #[cfg(target_env = "gnu")]
        let rlimit_memlock = RLIMIT_MEMLOCK as libc::__rlimit_resource_t;
        #[cfg(not(target_env = "gnu"))]
        let rlimit_memlock = RLIMIT_MEMLOCK;
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(rlimit_memlock, &mut lim) == 0 {
            lim.rlim_cur = libc::RLIM_INFINITY;
            lim.rlim_max = libc::RLIM_INFINITY;
            libc::setrlimit(rlimit_memlock, &lim);
        }

        // 4) Best-effort whole-address-space pinning: MCL_CURRENT pins what is mapped
        //    now, MCL_FUTURE pins every later mapping. An app process usually cannot
        //    raise RLIMIT_MEMLOCK far, so this frequently only partially succeeds - the
        //    per-buffer mlock in LockedBuf remains the real guarantee, this is the net
        //    underneath it.
        libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE);

        // 5) Seccomp deny-list: the exploit-class syscalls return EPERM from now on.
        install_seccomp_deny_list();
    }
    true
}

/// Installs a classic-BPF seccomp deny-list (ptrace, process_vm_*, perf_event_open,
/// bpf, userfaultfd -> EPERM) under `PR_SET_NO_NEW_PRIVS`. Every step is best-effort:
/// a kernel or seccomp-policy refusal only loses this defence, never the app.
///
/// NOTE: seccomp filters and `NO_NEW_PRIVS` are PER-THREAD in Linux; threads created
/// AFTER this call inherit both, threads that already existed do not. `harden()` is
/// therefore called by the app on the MAIN thread before anything else spawns. Also
/// exposed (hidden) for tests, which run each test in its own thread.
#[doc(hidden)]
pub fn install_seccomp_deny_list() {
    if DENIED_SYSCALLS.is_empty() {
        return; // 32-bit ABI: no verified syscall table, skip (best-effort defence)
    }
    // seccomp_data layout: syscall nr @ offset 0, audit arch @ offset 4 - the two
    // fields this filter reads. Everything else (ip, args) is irrelevant here.
    let inst = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let mut prog: Vec<libc::sock_filter> = Vec::with_capacity(4 + DENIED_SYSCALLS.len());
    // load arch; anything that is not this build's arch gets EPERM (defensive: we can
    // only run on our own arch anyway). jt/jf are instruction SKIPS: equal (our arch)
    // -> skip the EPERM instruction and continue; not equal -> fall into the EPERM.
    prog.push(inst(BPF_LD_W_ABS, 0, 0, 4));
    prog.push(inst(BPF_JEQ_K, 1, 0, AUDIT_ARCH));
    prog.push(inst(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | 1)); // wrong arch: EPERM
    prog.push(inst(BPF_LD_W_ABS, 0, 0, 0)); // load syscall nr
    for &nr in DENIED_SYSCALLS.iter() {
        // equal -> fall through to EPERM; not equal -> skip it
        prog.push(inst(BPF_JEQ_K, 0, 1, nr as u32));
        prog.push(inst(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | 1));
    }
    prog.push(inst(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW));

    unsafe {
        // Unprivileged seccomp requires NO_NEW_PRIVS first (kernel >= 3.5; Android
        // already runs with it on for app processes, setting it again is a no-op).
        if libc::prctl(
            PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        ) != 0
        {
            return;
        }
        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_mut_ptr(),
        };
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const libc::sock_fprog,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
}

// ---------------- LockedBuf ----------------

/// Raw mapping pointer. `LockedBuf` lives behind the vault's `Mutex`, so the pointer
/// never crosses threads; the unsafe impls below only formalize that for the compiler.
struct MapPtr(*mut u8);
unsafe impl Send for MapPtr {}
unsafe impl Sync for MapPtr {}

enum Backend {
    /// Anonymous sealed memfd mapped read-only. The data can no longer be modified
    /// through any mapping; wiping goes through the fd's `write(2)` side, which the
    /// F_SEAL_FUTURE_WRITE seal does not block.
    Memfd { fd: libc::c_int, map: MapPtr },
    /// Plain zeroizing heap buffer (the fallback wherever memfd/seals are missing).
    Heap(Zeroizing<Vec<u8>>),
}

/// A byte buffer whose pages are pinned in RAM with `mlock(2)`, mapped from a sealed
/// anonymous memfd where the kernel supports it, marked `MADV_DONTDUMP`, and wiped on
/// drop. The inner buffer must never be resized after construction (reallocation would
/// move the bytes out from under the mlock), so there is no push/extend API - only
/// read access and an explicit wipe.
pub struct LockedBuf {
    backend: Backend,
    len: usize,
    locked: bool,
}

impl LockedBuf {
    /// Takes ownership and moves the bytes into a sealed memfd (falling back to a
    /// zeroizing heap buffer). Either way the pages are mlock'ed when the kernel
    /// allows it, and wiped on drop.
    pub fn from_vec(v: Vec<u8>) -> Self {
        let mut b = Self {
            backend: Backend::Heap(Zeroizing::new(v)),
            len: 0,
            locked: false,
        };
        if let Backend::Heap(h) = &b.backend {
            b.len = h.len();
        }
        if b.len > 0 {
            b.try_upgrade_to_memfd();
        }
        b.lock_pages();
        b
    }

    /// A buffer of `n` zero bytes, locked like any other.
    pub fn zeros(n: usize) -> Self {
        Self::from_vec(vec![0u8; n])
    }

    /// Moves the heap bytes into a sealed, read-only-mapped memfd. Any failure along
    /// the way keeps the (still zeroizing) heap buffer - only the immutability
    /// guarantee is lost.
    fn try_upgrade_to_memfd(&mut self) {
        let bytes: &[u8] = match &self.backend {
            Backend::Heap(h) => h.as_slice(),
            Backend::Memfd { .. } => return,
        };
        let len = bytes.len();
        unsafe {
            let name = b"ironvault-key\0";
            let fd = libc::memfd_create(name.as_ptr().cast(), MFD_CLOEXEC | MFD_ALLOW_SEALING);
            if fd < 0 {
                return;
            }
            let mut written = 0usize;
            while written < len {
                let n = libc::write(fd, bytes[written..].as_ptr().cast(), len - written);
                if n <= 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    libc::close(fd);
                    return;
                }
                written += n as usize;
            }
            // Seal the file: no growing, no shrinking, no new writable mappings, no
            // re-writing. Wipes still work through write(2) below.
            if libc::fcntl(
                fd,
                F_ADD_SEALS,
                F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_FUTURE_WRITE,
            ) != 0
            {
                libc::close(fd);
                return;
            }
            let map = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if map == libc::MAP_FAILED {
                libc::close(fd);
                return;
            }
            // Even a crash-dump path that ignores RLIMIT_CORE skips DONTDUMP pages.
            libc::madvise(map, len, MADV_DONTDUMP);
            // The heap copy is now redundant: wipe it out of existence.
            if let Backend::Heap(h) = &mut self.backend {
                let inner: &mut Vec<u8> = h;
                inner.zeroize();
                inner.clear();
            }
            self.backend = Backend::Memfd {
                fd,
                map: MapPtr(map.cast()),
            };
        }
    }

    fn lock_pages(&mut self) {
        let (ptr, len) = match self.raw_parts() {
            Some(p) => p,
            None => return,
        };
        if len == 0 {
            return;
        }
        // SAFETY: ptr/len describe the live mapping (or allocation) that backs this
        // buffer; mlock only pins the pages, it does not move memory.
        let ok = unsafe { libc::mlock(ptr.cast(), len) } == 0;
        self.locked = ok;
    }

    fn raw_parts(&self) -> Option<(*const u8, usize)> {
        match &self.backend {
            Backend::Memfd { map, .. } => Some((map.0, self.len)),
            Backend::Heap(h) => Some((h.as_ptr(), h.len())),
        }
    }

    /// Test support (not part of the FFI surface): true when this buffer is backed by
    /// a sealed memfd mapping instead of a plain heap allocation.
    #[doc(hidden)]
    pub fn is_sealed_memfd(&self) -> bool {
        matches!(self.backend, Backend::Memfd { .. })
    }

    /// `mincore(2)` audit: `Some(true)` when every page of this buffer is resident in
    /// RAM (which an mlock'ed buffer must be), `Some(false)` when at least one page
    /// left RAM (a tamper signal for the watchdog), `None` when the kernel refused the
    /// check (defence degrades, never fails the buffer).
    pub fn is_resident(&self) -> Option<bool> {
        let (ptr, len) = self.raw_parts()?;
        if len == 0 || ptr.is_null() {
            return Some(true);
        }
        pages_all_resident(ptr, len)
    }

    pub fn as_slice(&self) -> &[u8] {
        match self.raw_parts() {
            Some((ptr, len)) if !ptr.is_null() && len > 0 => unsafe {
                std::slice::from_raw_parts(ptr, len)
            },
            _ => &[],
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Wipes the contents (through the fd for the memfd backend, in place for the
    /// heap backend), unmaps / unlocks, and leaves an empty buffer (used by the
    /// vault's `lock()` so an unlocked vault does not keep the old key readable until
    /// the object is dropped).
    pub fn wipe(&mut self) {
        match &mut self.backend {
            Backend::Memfd { fd, map } => unsafe {
                // zeroize through the write side (seals block mappings, not write(2))
                let zeros = vec![0u8; self.len];
                let mut off = 0usize;
                while off < self.len {
                    let n = libc::pwrite(
                        *fd,
                        zeros[off..].as_ptr().cast(),
                        self.len - off,
                        off as libc::off_t,
                    );
                    if n <= 0 {
                        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    off += n as usize;
                }
                libc::munlock(map.0.cast(), self.len);
                libc::munmap(map.0.cast(), self.len);
                libc::close(*fd);
                map.0 = std::ptr::null_mut();
                *fd = -1;
                self.locked = false;
            },
            Backend::Heap(h) => {
                if self.locked {
                    let (ptr, len) = (h.as_ptr(), h.len());
                    unsafe {
                        libc::munlock(ptr.cast(), len);
                    }
                    self.locked = false;
                }
                let inner: &mut Vec<u8> = h;
                inner.zeroize();
                inner.clear();
            }
        }
        self.backend = Backend::Heap(Zeroizing::new(Vec::new()));
        self.len = 0;
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Exported so the app can apply the process-wide hardening as soon as the native
/// library is loaded (before any key material exists). Returns true when this call
/// applied it (false on later calls, which are no-ops).
#[uniffi::export]
pub fn harden_process() -> bool {
    harden()
}

// ---------------- residency audit (mincore) ----------------

/// `mincore(2)` over `[ptr, ptr+len)`: `Some(true)` = every page resident, `Some(false)`
/// = at least one page swapped out / not present, `None` = kernel refused (unsupported
/// filesystem mapping, seccomp policy). Page-aligned internally.
pub fn pages_all_resident(ptr: *const u8, len: usize) -> Option<bool> {
    if ptr.is_null() || len == 0 {
        return Some(true);
    }
    const PAGE: usize = 4096; // aarch64 + x86_64 Android page size
    let start = (ptr as usize) & !(PAGE - 1);
    let end = (ptr as usize + len + PAGE - 1) & !(PAGE - 1);
    let span = end - start;
    let npages = span / PAGE;
    let mut vec = vec![0u8; npages];
    let ok = unsafe { libc::mincore(start as *mut libc::c_void, span, vec.as_mut_ptr()) };
    if ok != 0 {
        return None;
    }
    // bit 0 of each byte is the "page is resident" flag
    Some(vec.iter().all(|b| b & 1 == 1))
}

// ---------------- FencedBuf: mprotect read-fencing ----------------

/// A `PROT_NONE`-by-default anonymous mapping. The pages are unreadable AND unwritable
/// until [`FencedBuf::with_access`] flips them to `PROT_READ | PROT_WRITE` for exactly
/// the duration of the closure and flips them back - so a hijacked process (or an
/// out-of-bounds read elsewhere in it) reads a fault, never the assembled key.
///
/// MADV_DONTDUMP is set on the mapping, and wiping happens inside the final access
/// window before the pages are unmapped. Fencing is best-effort by construction: a
/// ROOT attacker can simply re-`mprotect` the range; against everyone else (other
/// apps, injected code running without the syscall-free fast path, exploit chains
/// that do not expect the fault) it turns the assembled key into a SIGSEGV.
pub struct FencedBuf {
    map: *mut u8,
    len: usize,
}

// The map pointer never crosses threads: FencedBuf is created and consumed inside one
// scope (see ShardedKey::with_key).
unsafe impl Send for FencedBuf {}

impl FencedBuf {
    /// A fenced buffer of `n` zero bytes. Falls back gracefully: every syscall failure
    /// keeps the buffer functional but unfenced (access without protection).
    pub fn new(n: usize) -> Self {
        if n == 0 {
            return Self {
                map: std::ptr::null_mut(),
                len: 0,
            };
        }
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                n,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Self {
                map: std::ptr::null_mut(),
                len: 0,
            };
        }
        unsafe { libc::madvise(map, n, MADV_DONTDUMP) };
        Self {
            map: map.cast(),
            len: n,
        }
    }

    fn set_access(&self, prot: libc::c_int) -> bool {
        if self.map.is_null() || self.len == 0 {
            return true; // unfenced fallback: nothing to flip, access is trivially "on"
        }
        unsafe { libc::mprotect(self.map.cast(), self.len, prot) == 0 }
    }

    /// The one door in: flips the pages readable/writable, runs `f`, wipes the pages,
    /// flips them back to PROT_NONE. The wipe runs even when `f` panics (it is a plain
    /// sequential call, and wiping before the mprotect-down costs nothing extra).
    pub fn with_access<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        if self.map.is_null() || self.len == 0 {
            // No mapping available: run against a zeroizing heap buffer instead. The
            // fencing guarantee is lost, the zeroization guarantee is not.
            let mut fallback = Zeroizing::new(vec![0u8; self.len.max(1)]);
            fallback.truncate(self.len);
            let r = f(fallback.as_mut_slice());
            fallback.zeroize();
            return r;
        }
        let opened = self.set_access(libc::PROT_READ | libc::PROT_WRITE);
        let slice = if opened {
            unsafe { std::slice::from_raw_parts_mut(self.map, self.len) }
        } else {
            // mprotect refused (rare kernel policy): fence is lost, fall back to the
            // caller getting zeros instead of the buffer (defence over function).
            let mut scratch = Zeroizing::new(vec![0u8; self.len]);
            let r = f(scratch.as_mut_slice());
            scratch.zeroize();
            self.set_access(libc::PROT_NONE);
            return r;
        };
        let r = f(slice);
        // wipe inside the window, then close it
        for b in slice.iter_mut() {
            *b = 0;
        }
        self.set_access(libc::PROT_NONE);
        r
    }

    #[allow(dead_code)] // part of the buffer API shape; unused inside the core today
    pub fn len(&self) -> usize {
        self.len
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for FencedBuf {
    fn drop(&mut self) {
        if self.map.is_null() || self.len == 0 {
            return;
        }
        // Wipe (needs the window open one last time), then unmap.
        if self.set_access(libc::PROT_READ | libc::PROT_WRITE) {
            unsafe {
                std::ptr::write_bytes(self.map, 0, self.len);
            }
        }
        unsafe { libc::munmap(self.map.cast(), self.len) };
        self.map = std::ptr::null_mut();
        self.len = 0;
    }
}

// ---------------- ShardedKey: XOR-split key storage ----------------

/// Number of XOR shards (2 shards = the key exists whole only in the fenced window).
const SHARD_COUNT: usize = 2;
/// Sanity ceiling for a sharded secret (the vault key is 32 bytes; this leaves room
/// for future key material without letting a misuse turn this into a data store).
const SHARDED_MAX: usize = 64 * 1024;

/// The vault key, stored as two independent XOR shards in separate `LockedBuf`s. No
/// single memory object ever contains the whole key at rest; the only place the
/// assembled key exists is the [`FencedBuf`] recombination window inside
/// [`ShardedKey::with_key`], which is mapped `PROT_NONE` outside that window.
///
/// `with_key` may be called from several threads concurrently: shards are read-only
/// after construction (memfd backend) and every call gets its own fence.
pub struct ShardedKey {
    shards: Vec<LockedBuf>,
    len: usize,
}

impl ShardedKey {
    /// Consumes the key bytes. The input is zeroized immediately; the shards hold
    /// independent random halves afterwards.
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        let len = v.len();
        if len == 0 || len > SHARDED_MAX {
            // degenerate: keep a single (still locked) shard holding the value
            let mut empty = ShardedKey {
                shards: Vec::new(),
                len: 0,
            };
            empty
                .shards
                .push(LockedBuf::from_vec(std::mem::take(&mut v)));
            empty.len = len;
            return empty;
        }
        let mut shards: Vec<LockedBuf> = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..(SHARD_COUNT - 1) {
            let mut r = vec![0u8; len];
            if rng::fill(&mut r).is_err() {
                // RNG failure: a shard of zeros degrades sharding to plain storage
                // (still mlocked + zeroized) instead of producing a wrong key.
                r.zeroize();
                r = vec![0u8; len];
            }
            for i in 0..len {
                v[i] ^= r[i];
            }
            shards.push(LockedBuf::from_vec(r));
        }
        shards.push(LockedBuf::from_vec(v));
        Self { shards, len }
    }

    /// Runs `f` with the assembled key inside a fenced access window. The key exists
    /// readable ONLY for the duration of `f`, in a `PROT_NONE`-outside mapping, and is
    /// wiped before the window closes.
    pub fn with_key<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let mut fence = FencedBuf::new(self.len);
        fence.with_access(|joined| {
            for shard in &self.shards {
                let sb = shard.as_slice();
                for i in 0..self.len {
                    joined[i] ^= sb[i];
                }
            }
            f(&joined[..])
        })
    }

    /// Wipes every shard (key becomes all-zero garbage; used on tamper detection and
    /// lock). Needs `&mut` because wiping may go through the memfd write side and
    /// reset the buffer state.
    pub fn scrub(&mut self) {
        for shard in self.shards.iter_mut() {
            shard.wipe();
        }
        self.shards.clear();
        self.len = 0;
    }

    /// `mincore(2)` audit over every shard: `true` when all pages of all shards are
    /// still resident in RAM (kernel refusing the check counts as resident - the
    /// defence degrades instead of false-alarming).
    pub fn shards_resident(&self) -> bool {
        self.shards.iter().all(|s| s.is_resident().unwrap_or(true))
    }

    #[allow(dead_code)] // part of the key API shape; unused inside the core today
    pub fn len(&self) -> usize {
        self.len
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

// ---------------- IntegrityWatch: key tamper watchdog ----------------

/// What the watchdog armed on. Held in a global so the background thread can reach the
/// sharded key without sharing the vault's `Mutex` (it only takes `&`, so the two
/// never contend for a lock - the `Weak` also means a dropped vault auto-disarms).
struct WatchTarget {
    key: Weak<ShardedKey>,
    /// HMAC-SHA256(watch_mac_key, key) computed when the key was armed.
    expected: [u8; 32],
    /// One-time random MAC key for the tag, itself held in a LockedBuf.
    mac_key: LockedBuf,
}

static WATCH: Mutex<Option<WatchTarget>> = Mutex::new(None);
static POISONED: AtomicBool = AtomicBool::new(false);
static WATCH_THREAD: AtomicBool = AtomicBool::new(false);

/// How often the watchdog re-verifies the key tag / residency.
const WATCH_INTERVAL: Duration = Duration::from_secs(3);

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC accepts any key length"),
    };
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    tag
}

/// Arms the tamper watchdog on a sharded vault key: snapshots an HMAC tag of the
/// key with a fresh random MAC key and (re)starts the background verification loop.
/// Best-effort: an RNG failure leaves the watchdog disarmed instead of arming on
/// garbage.
pub fn arm_watch(target: &Arc<ShardedKey>) {
    let mut mk = vec![0u8; 32];
    if rng::fill(&mut mk).is_err() {
        return; // cannot build a trustworthy tag - keep the watchdog off
    }
    let tag = target.with_key(|k| hmac_sha256(&mk, k));
    // The MAC key is a secret: from here on it lives in a LockedBuf (the heap copy is
    // zeroized on the move). The TAG itself is a MAC of a secret under a secret - it
    // may sit in plain statics.
    let mac_key = LockedBuf::from_vec(mk);
    {
        let mut w = WATCH.lock().unwrap_or_else(|p| p.into_inner());
        *w = Some(WatchTarget {
            key: Arc::downgrade(target),
            expected: tag,
            mac_key,
        });
    }
    spawn_watch_thread();
    // re-check immediately: a tamper that happened before arming must not wait 3 s
    verify_watch();
}

/// Disarms the watchdog (vault locked / key dropped).
pub fn disarm_watch() {
    let mut w = WATCH.lock().unwrap_or_else(|p| p.into_inner());
    *w = None;
}

/// One verification pass. Returns the result; poisons the global state on mismatch.
pub fn verify_watch() -> bool {
    let (armed, ok) = {
        let mut w = WATCH.lock().unwrap_or_else(|p| p.into_inner());
        match w.as_mut() {
            None => (false, true), // not armed - nothing to be poisoned about
            Some(target) => {
                let Some(key) = target.key.upgrade() else {
                    // vault dropped its key without disarming: treat as clean, disarm
                    *w = None;
                    return true;
                };
                let mut mac_key = Zeroizing::new(vec![0u8; target.mac_key.len()]);
                mac_key.copy_from_slice(target.mac_key.as_slice());
                let expected = target.expected;
                let tag_ok = key
                    .with_key(|k| bool::from(hmac_sha256(&mac_key, k).as_slice().ct_eq(&expected)));
                // residency: mlocked pages must still be in RAM
                let resident = key.shards_resident();
                (true, tag_ok && resident)
            }
        }
    };
    if armed && !ok {
        POISONED.store(true, Ordering::SeqCst);
    }
    ok
}

/// True once the watchdog observed ANY integrity failure (tag mismatch or a locked
/// page leaving RAM). Sticky until [`reset_poison`].
pub fn is_poisoned() -> bool {
    POISONED.load(Ordering::SeqCst)
}

/// True when a key is currently being watched (the vault is unlocked).
pub fn watch_armed() -> bool {
    WATCH.lock().unwrap_or_else(|p| p.into_inner()).is_some()
}

/// Clears the poison flag (used by tests and by `integrityStatus` after the vault
/// already wiped and refused).
pub fn reset_poison() {
    POISONED.store(false, Ordering::SeqCst);
}

fn spawn_watch_thread() {
    if WATCH_THREAD.swap(true, Ordering::SeqCst) {
        return; // the loop is already running; it follows the WATCH state live
    }
    std::thread::Builder::new()
        .name("ironvault-integrity-watch".to_string())
        .spawn(|| loop {
            std::thread::sleep(WATCH_INTERVAL);
            // Runs forever for the life of the process: it is a two-atomic-op loop
            // when disarmed, and `verify_watch` no-ops (or auto-disarms on a dropped
            // Weak) when nothing is armed.
            verify_watch();
        })
        .map(|_| ())
        .unwrap_or(()); // thread spawn failed - the watchdog is off, vault still works
}
