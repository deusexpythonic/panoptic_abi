use core::fmt;

use crate::scrub::{scrub_bytes, Scrub};

pub const BLOCK_SIZE: usize = 512;
pub const DIODE_MAGIC: [u8; 4] = *b"PNPT";
pub const DIODE_PAYLOAD_MAX:usize =240;
pub const SVM_PAYLOAD_MAX:usize = 256;

#[repr(C)]
pub struct Seed32(pub [u8; 32]);

impl Scrub for Seed32 {
    #[inline]
    fn scrub(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

impl Drop for Seed32 {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl fmt::Debug for Seed32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed32([REDACTED])")
    }
}

#[repr(C)]
pub struct KeyShare {
    pub participant_id: u16,
    pub threshold: u8,
    pub total: u8, 
    pub reserved: [u8; 4],
    pub scalar: [u8; 32],
}

impl Scrub for KeyShare {
    #[inline]
    fn scrub(&mut self) {
        scrub_bytes(&mut self.scalar);
    }
}

impl Drop for KeyShare {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("participant_id", &self.participant_id)
            .field("threshold", &self.threshold)
            .field("total", &self.total)
            .field("scalar", &"[REDACTED]")
            .finish()
        }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Pubkey32(pub [u8; 32]);

impl Pubkey32 {
    pub const fn zeroed() -> Self {
        Self([0u8; 32])
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Signature64(pub [u8; 64]);

impl Signature64 {
    pub const fn zeroed() -> Self {
        Self([0u8; 64])
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FixedBlock(pub [u8; BLOCK_SIZE]);

impl FixedBlock {
    pub const fn zeroed() -> Self {
        Self([0u8; BLOCK_SIZE])
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DiodeFrame {
    pub magic: [u8; 4],
    pub seq_index: u16,
    pub total_frames: u16,
    pub payload_len: u16,
    pub flags: u16,
    pub crc32: u32,
    pub payload: [u8; DIODE_PAYLOAD_MAX],
}

impl DiodeFrame {
    pub const fn zeroed() -> Self {
        Self {
            magic: DIODE_MAGIC,
            seq_index: 0,
            total_frames: 0,
            payload_len: 0,
            flags: 0,
            crc32:0,
            payload: [0u8; DIODE_PAYLOAD_MAX],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StealthMeta {
    pub ephemeral_pubkey: Pubkey32,
    pub stealth_pubkey: Pubkey32,
    pub view_tag: u8,
    pub reserved: [u8; 7],
}

impl StealthMeta {
    pub const fn zeroed() -> Self {
        Self {
            ephemeral_pubkey: Pubkey32::zeroed(),
            stealth_pubkey: Pubkey32::zeroed(),
            view_tag: 0,
            reserved: [0u8; 7],
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SvmEnvelope {
    pub version: u8,
    pub flags: u8,
    pub payload_len: u16,
    pub reserved: [u8; 4],
    pub durable_nonce: [u8; 32],
    pub stealth: StealthMeta,
    pub signature: Signature64,
    pub payload: [u8; SVM_PAYLOAD_MAX],
}

impl SvmEnvelope {
    pub const fn zeroed() -> Self {
        Self {
            version: 1,
            flags: 0,
            payload_len: 0,
            reserved: [0u8; 4],
            durable_nonce: [0u8; 32],
            stealth: StealthMeta::zeroed(),
            signature: Signature64::zeroed(),
            payload: [0u8; SVM_PAYLOAD_MAX],
        }
    }
}
