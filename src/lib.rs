#![no_std]
#![deny(unsafe_code)]

pub mod error;
pub mod scrub;
pub mod traits;
pub mod types;

pub use error::PanopticError;
pub use scrub::{scrub_bytes, Scrub};
pub use traits::{
    BaremetalHandler, EntropySource, GasSponsor, ObliviousStore, OpticalDiode, PlausibleVault,
    StealthResolver, StealthTransport, ThresholdSigner,
};
pub use types::{
    DiodeFrame, FixedBlock, KeyShare, Pubkey32, Seed32, Signature64, StealthMeta, SvmEnvelope,
    BLOCK_SIZE, DIODE_MAGIC, DIODE_PAYLOAD_MAX, SVM_PAYLOAD_MAX,
};

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of, MaybeUninit};
    use core::ptr::read_volatile;

    use super::*;

    #[test]
    fn wire_sizes_and_alignements() {
        assert_eq!(size_of::<PanopticError>(), 1);
        assert_eq!(align_of::<PanopticError>(), 1);
        assert_eq!(size_of::<Seed32>(), 32);
        assert_eq!(align_of::<Seed32>(), 1);
        assert_eq!(size_of::<KeyShare>(), 40);
        assert_eq!(align_of::<KeyShare>(), 2);
        assert_eq!(size_of::<Pubkey32>(), 32);
        assert_eq!(align_of::<Pubkey32>(), 1);
        assert_eq!(size_of::<Signature64>(), 64);
        assert_eq!(align_of::<Signature64>(), 1);
        assert_eq!(size_of::<FixedBlock>(), 512);
        assert_eq!(align_of::<FixedBlock>(), 1);
        assert_eq!(size_of::<DiodeFrame>(), 256);
        assert_eq!(align_of::<DiodeFrame>(), 4);
        assert_eq!(size_of::<StealthMeta>(), 72);
        assert_eq!(align_of::<StealthMeta>(), 1);
        assert_eq!(size_of::<SvmEnvelope>(), 432);
        assert_eq!(align_of::<SvmEnvelope>(), 2);
    }

    #[test]
    fn zero_implicite_padding_offsets() {
        assert_eq!(offset_of!(KeyShare, participant_id), 0);
        assert_eq!(offset_of!(KeyShare, threshold), 2);
        assert_eq!(offset_of!(KeyShare, total), 3);
        assert_eq!(offset_of!(KeyShare, reserved), 4);
        assert_eq!(offset_of!(KeyShare, scalar), 8);

        assert_eq!(offset_of!(DiodeFrame, magic), 0);
        assert_eq!(offset_of!(DiodeFrame, seq_index), 4);
        assert_eq!(offset_of!(DiodeFrame, total_frames), 6);
        assert_eq!(offset_of!(DiodeFrame, payload_len), 8);
        assert_eq!(offset_of!(DiodeFrame, flags), 10);
        assert_eq!(offset_of!(DiodeFrame, crc32), 12);
        assert_eq!(offset_of!(DiodeFrame, payload), 16);

        assert_eq!(offset_of!(StealthMeta, ephemeral_pubkey), 0);
        assert_eq!(offset_of!(StealthMeta, stealth_pubkey), 32);
        assert_eq!(offset_of!(StealthMeta, view_tag), 64);
        assert_eq!(offset_of!(StealthMeta, reserved), 65);

        assert_eq!(offset_of!(SvmEnvelope, version), 0);
        assert_eq!(offset_of!(SvmEnvelope, flags), 1);
        assert_eq!(offset_of!(SvmEnvelope, payload_len), 2);
        assert_eq!(offset_of!(SvmEnvelope, reserved), 4);
        assert_eq!(offset_of!(SvmEnvelope, durable_nonce), 8);
        assert_eq!(offset_of!(SvmEnvelope, stealth), 40);
        assert_eq!(offset_of!(SvmEnvelope, signature), 112);
        assert_eq!(offset_of!(SvmEnvelope, payload), 176);
    }

    #[test]
    fn error_codes_roundtrip() {
        for code in 0x01u8..=0x0Du8 {
            let err = PanopticError::try_from(code).expect("valid code");
            assert_eq!(u32::from(err), u32::from(code));
        }
        assert!(PanopticError::try_from(0x00).is_err());
        assert!(PanopticError::try_from(0x0E).is_err());
        assert!(PanopticError::try_from(0xFF).is_err());
    }

    #[test]
    fn scrub_bytes_and_trait_clear_memory() {
        let mut buf = [0xAAu8; 64];
        scrub_bytes(&mut buf);
        assert_eq!(buf, [0u8; 64]);

        let mut seed = Seed32([0x5Au8; 32]);
        seed.scrub();
        assert_eq!(seed.0, [0u8; 32]);

        let mut share = KeyShare {
            participant_id: 7,
            threshold: 2,
            total: 3,
            reserved: [0u8; 4],
            scalar: [0xCCu8; 32],
        };
        share.scrub();
        assert_eq!(share.scalar, [0u8; 32]);
    }

    #[test]
    #[allow(unsafe_code)]
    fn drop_scrubs_seed32_in_place() {
        let mut slot = MaybeUninit::new(Seed32([0xA5u8; 32]));
        unsafe { slot.assume_init_drop() };
        let base = slot.as_ptr().cast::<u8>();

        for i in 0..32 {
            let byte = unsafe { read_volatile(base.add(i)) };
            assert_eq!(byte, 0u8);
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn drop_scrub_share_scalar_in_place() {
        let mut slot = MaybeUninit::new(KeyShare {
            participant_id: 1,
            threshold: 2,
            total: 3,
            reserved: [0u8; 4],
            scalar: [0xFEu8; 32],
        });
        unsafe { slot.assume_init_drop() };
        let base = slot.as_ptr().cast::<u8>();
        let off = offset_of!(KeyShare, scalar);

        for i in 0..32 {
            let byte = unsafe {read_volatile(base.add(off + i)) };
            assert_eq!(byte, 0u8);
        }
    }

    #[test]
    fn entropy_source_default_next_seed() {
        struct MockEntropy(u8);

        impl EntropySource for MockEntropy {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PanopticError> {
                for b in dest.iter_mut() {
                    self.0 = self.0.wrapping_add(1);
                    *b = self.0;
                }
                Ok(())
            }
        }

        let mut rng = MockEntropy(0);
        let seed = rng.next_seed().expect("next_seed ok");
        assert_eq!(seed.0[0], 1);
        assert_eq!(seed.0[31], 32);
    }
}
