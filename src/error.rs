#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PanopticError {
    EntropyDepleted = 0x01,
    EntropyBiasDetected = 0x02,
    VaultAuthFailed = 0x03,
    OramBondsError = 0x04,
    QuorumThresholdNotMet = 0x05,
    InvalidSignature = 0x06,
    DiodeFrameCorrupted = 0x07,
    DiodeIncomplete = 0x08,
    RouteUnavailable = 0x09,
    GasSponsorRejected =0x0A,
    StealthTagMismatch = 0x0B,
    BufferTooSmall = 0x0C,
    InvalidAlignement = 0x0D,
}

impl From<PanopticError> for u32 {
    #[inline]
    fn from(err: PanopticError) -> Self {
        err as u32
    }
}

impl TryFrom<u8> for PanopticError {
    type Error = ();

    #[inline]
    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            0x01 => Ok(Self::EntropyDepleted),
            0x02 => Ok(Self::EntropyBiasDetected),
            0x03 => Ok(Self::VaultAuthFailed),
            0x04 => Ok(Self::OramBondsError),
            0x05 => Ok(Self::QuorumThresholdNotMet),
            0x06 => Ok(Self::InvalidSignature),
            0x07 => Ok(Self::DiodeFrameCorrupted),
            0x08 => Ok(Self::DiodeIncomplete),
            0x09 => Ok(Self::RouteUnavailable),
            0x0A => Ok(Self::GasSponsorRejected),
            0x0B => Ok(Self::StealthTagMismatch),
            0x0C => Ok(Self::BufferTooSmall),
            0x0D => Ok(Self::InvalidAlignement),
            _ => Err(()),
        }
    }
}
