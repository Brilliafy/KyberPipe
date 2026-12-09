use std::ops::Deref;
use zeroize::Zeroize;

/// Fixed-size heap secret buffer that requests `mlock(2)` on Unix to keep
/// long-lived key material off swap/hibernate pages, then explicitly zeroizes
/// and `munlock(2)`s the allocation on drop.
///
/// The `Box<[u8; N]>` backing allocation has a stable virtual address across
/// moves of the outer wrapper (for example, inside `Arc` or map buckets).
/// Locking is best-effort: unprivileged containers with tiny `RLIMIT_MEMLOCK`
/// may return `ENOMEM`/`EPERM`, in which case we still maintain strict
/// heap allocation and drop-time zeroization without failing startup.
pub struct LockedKey<const N: usize> {
    bytes: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> LockedKey<N> {
    /// Allocate and zeroize-guard `secret`, locking its backing page(s) in RAM
    /// on Unix when permitted by `RLIMIT_MEMLOCK`.
    pub fn new(mut secret: [u8; N]) -> Self {
        let mut boxed = Box::new(secret);
        secret.zeroize();
        let locked = lock_memory(boxed.as_mut_ptr(), N);
        Self {
            bytes: boxed,
            locked,
        }
    }

    /// Returns true if the OS granted `mlock(2)` for this key buffer.
    pub fn is_memory_locked(&self) -> bool {
        self.locked
    }

    /// Borrow the underlying fixed-size byte array.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }
}

impl<const N: usize> Deref for LockedKey<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl<const N: usize> Zeroize for LockedKey<N> {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl<const N: usize> Drop for LockedKey<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_memory(self.bytes.as_ptr(), N);
            self.locked = false;
        }
    }
}

#[cfg(unix)]
fn lock_memory(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    // SAFETY: `ptr` points to a valid initialized allocation of `len` bytes
    // owned by `Box<[u8; N]>` whose address remains fixed until `Drop`.
    unsafe { libc::mlock(ptr.cast(), len) == 0 }
}

#[cfg(unix)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: Only called on the exact `ptr`/`len` previously locked by
    // `lock_memory`, before `Box<[u8; N]>` is freed.
    unsafe {
        let _ = libc::munlock(ptr.cast(), len);
    }
}

#[cfg(not(unix))]
fn lock_memory(_ptr: *const u8, _len: usize) -> bool {
    false
}

#[cfg(not(unix))]
fn unlock_memory(_ptr: *const u8, _len: usize) {}

#[cfg(test)]
mod tests {
    use super::LockedKey;
    use zeroize::Zeroize;

    #[test]
    fn locked_key_stores_and_zeroizes_secret() {
        let secret = [0xA5u8; 32];
        let mut locked = LockedKey::new(secret);
        assert_eq!(&*locked, &[0xA5u8; 32]);
        assert_eq!(locked.as_bytes(), &[0xA5u8; 32]);
        // Must succeed or cleanly degrade without panicking under RLIMIT_MEMLOCK.
        let _ = locked.is_memory_locked();
        locked.zeroize();
        assert_eq!(&*locked, &[0u8; 32]);
    }
}
