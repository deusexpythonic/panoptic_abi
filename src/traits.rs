use crate::error::PanopticError;
use crate::types::{
    DiodeFrame, FixedBlock, KeyShare, Pubkey32, Seed32, Signature64, StealthMeta, SvmEnvelope, 
};

pub trait EntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), PanopticError>;

    fn next_seed(&mut self) -> Result<Seed32, PanopticError> {
        let mut buf = [0u8; 32];
        self.fill_bytes(&mut buf)?;
        Ok(Seed32(buf))
    }
}

pub trait PlausibleVault {
    #[allow(clippy::too_many_arguments)]
    fn seal_volume<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        decoy_key: &Seed32,
        decoy_data: &[u8],
        hidden_key: &Seed32,
        hidden_data: &[u8],
        out_container: &mut [u8],
    ) -> Result<usize, PanopticError>;

    fn open_volume(
        &self,
        container: &[u8],
        key: &Seed32,
        out_plain: &mut [u8],
    ) -> Result<usize, PanopticError>;
}

pub trait ObliviousStore {
    fn oblivious_read<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        block_id: u32,
        out_block: &mut FixedBlock,
    ) -> Result<(), PanopticError>;

    fn oblivious_write<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        block_id: u32,
        in_block: &FixedBlock,
    ) -> Result<(), PanopticError>;
}

pub trait ThresholdSigner {
    fn sign_partial<E: EntropySource>(
        &mut self,
        entropy: &mut E,
        share: &KeyShare,
        message: &[u8],
        out_partial: &mut [u8; 64],
    ) -> Result<(), PanopticError>;

    fn aggregate(
        &self,
        partials: &[[u8; 64]],
        group_pubkey: &Pubkey32,
        message: &[u8],
    ) -> Result<Signature64, PanopticError>;
}

pub trait OpticalDiode {
    fn encode_frames(
        &self,
        payload: &[u8],
        out_frames: &mut [DiodeFrame],
    ) -> Result<usize, PanopticError>;

    fn decode_frames(
        &self,
        frames: &[DiodeFrame],
        out_payload: &mut [u8],
    ) -> Result<usize, PanopticError>;
}

pub trait StealthTransport {
    fn dispatch_opaque(&mut self, envelope_bytes: &[u8]) -> Result<(), PanopticError>;
}

pub trait GasSponsor {
    fn wrap_sponsored(
        &self,
        envelope: &SvmEnvelope,
        fee_payer: &Pubkey32,
        out_tx_bytes: &mut [u8],
    ) -> Result<usize, PanopticError>;
}

pub trait StealthResolver {
    fn derive_stealth<E: EntropySource>(
        &self,
        entropy: &mut E,
        recipient_view: &Pubkey32,
        recipient_spend: &Pubkey32,
    ) -> Result<StealthMeta, PanopticError>;

    fn check_view_tag(self, view_secret: &Seed32, meta: &StealthMeta) -> bool;
}

pub trait BaremetalHandler {
    fn process_envelope(&self, envelope: &SvmEnvelope) -> Result<(), PanopticError>;
}
