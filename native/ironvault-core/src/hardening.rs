//! Process-level memory hardening for secrets that live in this process.
//!
//! Three defences, all best-effort and all idempotent:
//!   1. **Core dumps off** - `RLIMIT_CORE` is set to 0 so a crash can never write the
//!      vault key or decrypted entries to a core file on disk.
//!   2. **Non-dumpable process** - `prctl(PR_SET_DUMPABLE, 0)` also blocks debugger /
//!      ptrace attachment and marks `/proc/self/mem` root-only (the same call Chromium
//!      makes on Android).
//!   3. **mlock on key buffers** - the vault key (DEK) is held in a [`LockedBuf`], whose
//!      pages the kernel pins into RAM (`mlock(2)`) so they can never be swapped out or
//!      written to a compressed swap image (zRAM). The buffer is zeroized and unlocked
//!      on drop. Android's `RLIMIT_MLOCK` is typically small, so a failed `mlock` is
//!      not fatal - the key still lives only in native memory and is zeroized on drop;
//!      we merely lose the swap protection for it.
//!
//! `harden_process()` (exported over FFI as `hardenProcess`) applies 1 + 2 once per
//! process; the app calls it right after loading the native library. `LockedBuf` is
//! used by the vault for the DEK.

use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

static HARDENED: AtomicBool = AtomicBool::new(false);

/// Applies the process-wide hardening (core dumps off, non-dumpable). Cheap to call
/// repeatedly - the work happens only once. Returns true when this call performed it.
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
    }
    true
}

/// A byte buffer whose pages are pinned in RAM with `mlock(2)` and wiped with
/// `zeroize` on drop. The inner `Vec` must never be resized after construction
/// (reallocation would move the bytes out from under the mlock), so there is no
/// push/extend API - only read access and an explicit wipe.
pub struct LockedBuf {
    data: Zeroizing<Vec<u8>>,
    locked: bool,
}

impl LockedBuf {
    /// Takes ownership and locks the buffer's pages. On `mlock` failure the buffer is
    /// still zeroized on drop - only the swap protection is lost.
    pub fn from_vec(v: Vec<u8>) -> Self {
        let mut b = Self {
            data: Zeroizing::new(v),
            locked: false,
        };
        b.lock_pages();
        b
    }

    /// A buffer of `n` zero bytes, locked like any other.
    pub fn zeros(n: usize) -> Self {
        Self::from_vec(vec![0u8; n])
    }

    fn lock_pages(&mut self) {
        let (ptr, len) = (self.data.as_ptr(), self.data.len());
        if len == 0 {
            return;
        }
        // SAFETY: ptr/len describe the live allocation of self.data, which is never
        // resized; mlock only pins the pages, it does not move memory.
        let ok = unsafe { libc::mlock(ptr.cast(), len) } == 0;
        self.locked = ok;
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Unlocks the pages and wipes the contents in place (used by the vault's
    /// `lock()` so an unlocked vault does not keep the old key readable until the
    /// object is dropped).
    pub fn wipe(&mut self) {
        if self.locked {
            // SAFETY: same allocation that lock_pages pinned; still alive here.
            unsafe {
                libc::munlock(self.data.as_ptr().cast(), self.data.len());
            }
            self.locked = false;
        }
        let inner: &mut Vec<u8> = &mut self.data;
        inner.zeroize();
        inner.clear();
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
