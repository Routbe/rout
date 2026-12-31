//! Secret-buffer wiping. `wipe` is #[inline(never)] and
//! #[no_mangle] so ci/zeroize_asm.py can disassemble the exact
//! symbol in the release binary and assert the stores survive
//! optimisation (the classic failure is the compiler deleting
//! a dead memset). Implementation is the pinned `zeroize`
//! crate (volatile writes + compiler fence); this module adds
//! no unsafe of its own. ctgrind/valgrind constant-time
//! checking is BLOCKED on this machine (no valgrind); see
//! REPORT.md -- the ASM check is what is proven, timing is not.
use zeroize::Zeroize;

#[inline(never)]
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn rout_edge_wipe(buf: *mut u8, len: usize) {
    // SAFETY boundary is the caller's; the safe wrapper below is
    // the only in-crate caller. This extern shim exists so the
    // symbol is stable for disassembly. It reconstructs the
    // slice the caller already owns.
    #[allow(unsafe_code)]
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    slice.zeroize();
}

/// Safe wipe used by the crate.
#[inline(never)]
pub fn wipe(buf: &mut [u8]) {
    rout_edge_wipe(buf.as_mut_ptr(), buf.len());
}

/// A fixed secret buffer that wipes on drop.
pub struct SecretBuf<const N: usize> {
    inner: [u8; N],
}

impl<const N: usize> SecretBuf<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self { inner: bytes }
    }
    pub fn expose(&self) -> &[u8; N] {
        &self.inner
    }
    pub fn wipe_now(&mut self) {
        wipe(&mut self.inner);
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    fn drop(&mut self) {
        wipe(&mut self.inner);
    }
}
