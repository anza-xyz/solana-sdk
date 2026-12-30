//! SIMD-0759 v2 transactions with typed signers.
//!
//! ```
//! use {
//!     solana_keypair::{Keypair, MlDsa44Keypair, Signer},
//!     solana_message::MessageHeader,
//!     solana_transaction::versioned::v2::{Message, Transaction, TransactionConfig},
//! };
//! let payer = MlDsa44Keypair::generate()?;
//! let other = Keypair::new();
//! let message = Message::new(
//!     MessageHeader { num_required_signatures: 2, ..Default::default() },
//!     TransactionConfig::empty(),
//!     Default::default(),
//!     vec![payer.address(), other.pubkey()],
//!     vec![],
//! );
//! let tx = Transaction::try_new(message, &[&other, &payer])?;
//! let decoded = Transaction::deserialize(&tx.serialize()?)?;
//! decoded.verify_and_hash_message()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#[cfg(feature = "wincode")]
pub use solana_signer::TypedSigner;
use {
    alloc::{vec, vec::Vec},
    solana_sanitize::{Sanitize, SanitizeError},
    solana_signature::Signature,
};
#[cfg(feature = "wincode")]
use {
    core::cmp::Ordering, solana_hash::Hash, solana_signer::SignerError,
    solana_transaction_error::TransactionError,
};
pub use {
    solana_message::v2::{Message, TransactionConfig},
    solana_signature::TypedSignature,
};
#[cfg(feature = "verify")]
use {solana_message::VersionedMessage, solana_transaction_error::TransactionResult};

/// A SIMD-0759 v2 transaction carrying one [`TypedSignature`] per required signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub message: Message,
    pub signatures: Vec<TypedSignature>,
}

impl Transaction {
    /// Creates an unsigned v2 transaction with default Ed25519 placeholders.
    pub fn new_unsigned(message: Message) -> Self {
        let count = message.num_required_signatures();
        Self {
            message,
            signatures: vec![TypedSignature::Ed25519(Signature::default()); count],
        }
    }

    /// Returns whether all required signature slots are non-zero (does not verify).
    pub fn is_signed(&self) -> bool {
        self.signatures.len() == self.message.num_required_signatures()
            && self
                .signatures
                .iter()
                .all(|sig| sig.signature_bytes().iter().any(|&byte| byte != 0))
    }

    /// Serialized wire size in bytes, including scheme identifiers and inline public keys.
    pub fn serialized_size(&self) -> usize {
        self.signatures
            .iter()
            .fold(self.message.serialized_size(), |size, sig| {
                size.saturating_add(sig.wire_size())
            })
    }

    pub fn sanitize(&self) -> Result<(), SanitizeError> {
        self.message.sanitize()?;
        if self.signatures.len() != self.message.num_required_signatures() {
            return Err(SanitizeError::IndexOutOfBounds);
        }
        Ok(())
    }

    /// Creates and fully signs a v2 transaction. Signers may be passed in any order.
    #[cfg(feature = "wincode")]
    pub fn try_new(message: Message, signers: &[&dyn TypedSigner]) -> Result<Self, SignerError> {
        let mut tx = Self::new_unsigned(message);
        tx.sanitize().map_err(TransactionError::from)?;
        match signers.len().cmp(&tx.signatures.len()) {
            Ordering::Greater => return Err(SignerError::TooManySigners),
            Ordering::Less => return Err(SignerError::NotEnoughSigners),
            Ordering::Equal => (),
        }
        for (index, signature) in Self::collect_signatures(&tx.message, signers)? {
            tx.signatures[index] = signature;
        }
        Ok(tx)
    }

    /// Signs a subset of required signers in any order.
    ///
    /// If `lifetime` differs from the message's current lifetime specifier, all prior
    /// signatures are cleared before applying the new ones. On error, `self` is unchanged.
    #[cfg(feature = "wincode")]
    pub fn try_partial_sign(
        &mut self,
        signers: &[&dyn TypedSigner],
        lifetime: Hash,
    ) -> Result<(), SignerError> {
        self.sanitize().map_err(TransactionError::from)?;
        if lifetime != self.message.body.lifetime_specifier {
            let mut updated = self.message.clone();
            updated.body.lifetime_specifier = lifetime;
            let signed = Self::collect_signatures(&updated, signers)?;
            self.message = updated;
            self.signatures
                .fill(TypedSignature::Ed25519(Signature::default()));
            for (index, signature) in signed {
                self.signatures[index] = signature;
            }
        } else {
            for (index, signature) in Self::collect_signatures(&self.message, signers)? {
                self.signatures[index] = signature;
            }
        }
        Ok(())
    }

    #[cfg(feature = "wincode")]
    fn collect_signatures(
        message: &Message,
        signers: &[&dyn TypedSigner],
    ) -> Result<Vec<(usize, TypedSignature)>, SignerError> {
        let required = &message.body.account_keys[..message.num_required_signatures()];
        let mut positions = Vec::with_capacity(signers.len());
        for signer in signers {
            let address = signer.try_address()?;
            let index = required
                .iter()
                .position(|key| key == &address)
                .ok_or(SignerError::KeypairPubkeyMismatch)?;
            if positions.contains(&index) {
                return Err(SignerError::KeypairPubkeyMismatch);
            }
            positions.push(index);
        }

        let message_bytes = message.serialize().map_err(TransactionError::from)?;
        positions
            .into_iter()
            .zip(signers)
            .map(|(index, signer)| Ok((index, signer.try_sign_typed_message(&message_bytes)?)))
            .collect()
    }

    #[cfg(feature = "wincode")]
    pub fn serialize(&self) -> Result<Vec<u8>, SanitizeError> {
        self.sanitize()?;
        let mut bytes = self.message.serialize()?;
        bytes.reserve(self.serialized_size().saturating_sub(bytes.len()));
        for signature in &self.signatures {
            signature.encode(&mut bytes);
        }
        Ok(bytes)
    }

    /// Parses and sanitizes one complete v2 transaction without verifying signatures.
    #[cfg(feature = "wincode")]
    pub fn deserialize(bytes: &[u8]) -> wincode::ReadResult<Self> {
        let (message, mut rest) = Message::split_transaction(bytes)?;
        let count = message.num_required_signatures();
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            let (signature, suffix) = TypedSignature::decode(rest)
                .ok_or(wincode::ReadError::Custom("invalid typed signature"))?;
            signatures.push(signature);
            rest = suffix;
        }
        if !rest.is_empty() {
            return Err(wincode::ReadError::Custom("trailing v2 transaction bytes"));
        }
        Ok(Self {
            message,
            signatures,
        })
    }

    #[cfg(feature = "verify")]
    fn verify_and_serialize_message(&self) -> TransactionResult<Vec<u8>> {
        self.sanitize()?;
        let bytes = self.message.serialize()?;
        for (signature, address) in self.signatures.iter().zip(&self.message.body.account_keys) {
            if !signature.verify(address, &bytes) {
                return Err(TransactionError::SignatureFailure);
            }
        }
        Ok(bytes)
    }

    #[cfg(feature = "verify")]
    pub fn verify(&self) -> TransactionResult<()> {
        self.verify_and_serialize_message().map(drop)
    }

    #[cfg(feature = "verify")]
    pub fn verify_and_hash_message(&self) -> TransactionResult<Hash> {
        Ok(VersionedMessage::hash_raw_message(
            &self.verify_and_serialize_message()?,
        ))
    }
}
