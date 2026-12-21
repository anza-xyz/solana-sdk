use {
    super::{v2, TransactionVersion, VersionedTransaction},
    solana_sanitize::SanitizeError,
};

/// Transactions across all wire versions. Legacy, v0 and v1 share a fixed
/// signature type; v2 carries a scheme per signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyTransaction {
    Versioned(VersionedTransaction),
    V2(v2::Transaction),
}

impl From<VersionedTransaction> for AnyTransaction {
    fn from(tx: VersionedTransaction) -> Self {
        Self::Versioned(tx)
    }
}

impl From<v2::Transaction> for AnyTransaction {
    fn from(tx: v2::Transaction) -> Self {
        Self::V2(tx)
    }
}

impl AnyTransaction {
    pub fn version(&self) -> TransactionVersion {
        match self {
            Self::Versioned(tx) => tx.version(),
            Self::V2(_) => TransactionVersion::Number(2),
        }
    }

    pub fn sanitize(&self) -> Result<(), SanitizeError> {
        match self {
            Self::Versioned(tx) => tx.sanitize(),
            Self::V2(tx) => tx.sanitize(),
        }
    }

    pub fn is_signed(&self) -> bool {
        match self {
            Self::Versioned(tx) => tx.is_signed(),
            Self::V2(tx) => tx.is_signed(),
        }
    }

    #[cfg(feature = "verify")]
    pub fn verify_and_hash_message(&self) -> crate::TransactionResult<solana_hash::Hash> {
        match self {
            Self::Versioned(tx) => tx.verify_and_hash_message(),
            Self::V2(tx) => tx.verify_and_hash_message(),
        }
    }

    /// Entry Merkle leaves in signer order. Each leaf counts as one signature
    /// for fees, regardless of its length.
    pub fn signature_bytes(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        let count = match self {
            Self::Versioned(tx) => tx.signatures.len(),
            Self::V2(tx) => tx.signatures.len(),
        };
        (0..count).map(move |i| match self {
            Self::Versioned(tx) => tx.signatures[i].as_ref(),
            Self::V2(tx) => tx.signatures[i].signature_bytes(),
        })
    }

    /// Write the underlying transaction without adding an enum discriminator.
    #[cfg(feature = "wincode")]
    pub fn serialize(&self) -> Result<alloc::vec::Vec<u8>, SanitizeError> {
        match self {
            Self::Versioned(tx) => {
                tx.sanitize()?;
                wincode::serialize(tx).map_err(|_| SanitizeError::InvalidValue)
            }
            Self::V2(tx) => tx.serialize(),
        }
    }

    /// Decode and sanitize a complete transaction of any supported version.
    #[cfg(feature = "wincode")]
    pub fn deserialize(bytes: &[u8]) -> wincode::ReadResult<Self> {
        if bytes.first() == Some(&solana_message::v2::V2_PREFIX) {
            v2::Transaction::deserialize(bytes).map(Self::V2)
        } else {
            let tx: VersionedTransaction = wincode::deserialize_exact(bytes)?;
            tx.sanitize()
                .map_err(|_| wincode::ReadError::Custom("invalid transaction"))?;
            Ok(Self::Versioned(tx))
        }
    }
}
