use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

#[allow(unsafe_code)]
#[inline(never)]
pub fn scrub_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe { write_volatile(byte, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub trait Scrub {
    fn scrub(&mut self);
}
