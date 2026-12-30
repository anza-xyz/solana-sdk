//! SIMD-0759 v2 message format.
//!
//! Identical in body layout and sanitization rules to [`v1::Message`], but serialized
//! with [`V2_PREFIX`] (`130`) instead of [`v1::V1_PREFIX`] (`129`).

pub use crate::v1::TransactionConfig;
use {
    crate::{
        compiled_instruction::CompiledInstruction, v1, Address, CompileError, Hash, Instruction,
        MessageHeader, MESSAGE_VERSION_PREFIX,
    },
    alloc::vec::Vec,
    solana_sanitize::{Sanitize, SanitizeError},
};

/// Version byte for v2 messages (decimal 130).
pub const V2_PREFIX: u8 = MESSAGE_VERSION_PREFIX | 2;

/// A v2 transaction message sharing the [`v1::Message`] body layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub body: v1::Message,
}

impl From<v1::Message> for Message {
    fn from(body: v1::Message) -> Self {
        Self { body }
    }
}

impl Message {
    pub fn new(
        header: MessageHeader,
        config: TransactionConfig,
        lifetime_specifier: Hash,
        account_keys: Vec<Address>,
        instructions: Vec<CompiledInstruction>,
    ) -> Self {
        Self::from(v1::Message::new(
            header,
            config,
            lifetime_specifier,
            account_keys,
            instructions,
        ))
    }

    /// Compiles instructions into a v2 message for the given fee payer.
    pub fn try_compile_with_config(
        payer: &Address,
        instructions: &[Instruction],
        lifetime_specifier: Hash,
        config: TransactionConfig,
    ) -> Result<Self, CompileError> {
        v1::Message::try_compile_with_config(payer, instructions, lifetime_specifier, config)
            .map(Self::from)
    }

    pub fn fee_payer(&self) -> Option<&Address> {
        self.body.fee_payer()
    }

    pub fn num_required_signatures(&self) -> usize {
        usize::from(self.body.header.num_required_signatures)
    }

    /// Serialized length of the signed payload in bytes, including [`V2_PREFIX`].
    pub fn serialized_size(&self) -> usize {
        self.body.size().saturating_add(1)
    }

    /// Serializes the complete signed payload (`V2_PREFIX || body`).
    #[cfg(feature = "wincode")]
    pub fn serialize(&self) -> Result<Vec<u8>, SanitizeError> {
        self.sanitize()?;
        wincode::serialize(&(V2_PREFIX, &self.body)).map_err(|_| SanitizeError::InvalidValue)
    }

    /// Deserializes and validates the v2 message prefix, returning the message and
    /// the remaining typed signature bytes.
    #[cfg(feature = "wincode")]
    pub fn split_transaction(input: &[u8]) -> wincode::ReadResult<(Self, &[u8])> {
        let Some((&V2_PREFIX, mut rest)) = input.split_first() else {
            return Err(wincode::ReadError::Custom("expected v2 message"));
        };
        let body: v1::Message = wincode::deserialize_from(&mut rest)?;
        body.validate()
            .map_err(|_| wincode::ReadError::Custom("invalid v2 message"))?;
        Ok((Self::from(body), rest))
    }
}

impl Sanitize for Message {
    fn sanitize(&self) -> Result<(), SanitizeError> {
        self.body.sanitize()
    }
}
