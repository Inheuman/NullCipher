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
//!
//! `harden_process()` (exported over FFI as `hardenProcess`) applies 1 + 2 + 6 once per
//! process; the app calls it right after loading the native library. `LockedBuf` is
//! used by the vault for the DEK.

// The one module allowed to touch unsafe: the audited syscall layer above.
#![allow(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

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

        // 4) Seccomp deny-list: the exploit-class syscalls return EPERM from now on.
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
                    if *libc::__errno_location() == libc::EINTR {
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
                        if *libc::__errno_location() == libc::EINTR {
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
