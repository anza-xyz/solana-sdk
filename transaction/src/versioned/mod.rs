//! Defines a transaction which supports multiple versions of messages.

#[cfg(feature = "serde")]
use serde_derive::{Deserialize, Serialize};
#[cfg(feature = "stable-abi")]
use solana_frozen_abi_macro::{frozen_abi, AbiExample, StableAbi};
#[cfg(any(feature = "stable-abi", feature = "wincode"))]
use solana_signature::Signature;
use {
    crate::Transaction,
    alloc::{vec, vec::Vec},
    core::cmp::Ordering,
    solana_message::{inline_nonce::is_advance_nonce_instruction_data, VersionedMessage},
    solana_sanitize::SanitizeError,
    solana_sdk_ids::system_program,
    solana_typed_signature::TypedSignature,
};
#[cfg(feature = "wincode")]
use {
    alloc::string::ToString,
    solana_address::Address,
    solana_signer::{signers::Signers, SignerError},
    solana_typed_signature::TypedSigners,
};
#[cfg(feature = "wincode")]
use {
    core::mem::MaybeUninit,
    solana_message::{v1::SIGNATURE_SIZE, MESSAGE_VERSION_PREFIX},
    solana_short_vec::ShortU16,
    wincode::{
        config::Config,
        io::{Reader, Writer},
        len::SeqLen,
        ReadError, ReadResult, SchemaRead, SchemaReadContext, SchemaWrite, WriteError, WriteResult,
    },
};

pub mod sanitized;

/// Type that serializes to the string "legacy"
#[cfg_attr(
    feature = "serde",
    derive(Deserialize, Serialize),
    serde(rename_all = "camelCase")
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Legacy {
    Legacy,
}

#[cfg_attr(
    feature = "serde",
    derive(Deserialize, Serialize),
    serde(rename_all = "camelCase", untagged)
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionVersion {
    Legacy(Legacy),
    Number(u8),
}

impl TransactionVersion {
    pub const LEGACY: Self = Self::Legacy(Legacy::Legacy);
}

// NOTE: Serialization-related changes must be paired with the direct read at sigverify.
/// An atomic transaction
///
/// Each signature is a [`TypedSignature`]. Signatures other than Ed25519 are
/// only valid in v2 transactions ([SIMD-0759]).
///
/// [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
#[cfg_attr(
    feature = "stable-abi",
    derive(AbiExample, StableAbi),
    frozen_abi(
        abi_digest = "4JbGBnybyrwVvXAnPMZhvnXpbiudbsP1b5d2XCXPgvLX",
        abi_serializer = "wincode",
        test_roundtrip = "eq_and_wire"
    )
)]
#[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
#[derive(Debug, PartialEq, Default, Eq, Clone)]
pub struct VersionedTransaction {
    /// List of signatures
    #[cfg_attr(feature = "serde", serde(with = "ed25519_short_vec"))]
    pub signatures: Vec<TypedSignature>,
    /// Message to sign.
    pub message: VersionedMessage,
}

// `StableAbi` is provided through a manual `Distribution` (rather than the
// `StableAbiSample` derive) because the sampled value must be self-consistent to
// survive a serialize/deserialize roundtrip. The component types are still
// sampled with their derived `StableAbi::random`; only the parts that the wire
// format couples together are constrained here:
//   * The legacy message has no version prefix, so its first byte (the header's
//     `num_required_signatures`) must stay below `MESSAGE_VERSION_PREFIX`,
//     otherwise it would decode as a versioned message. Legacy is therefore only
//     selected when the sampled header allows it.
//   * V0/legacy signatures use a `ShortU16` length prefix; the derived 0..=5
//     count fits in a single prefix byte, so the derived sampling is reused.
//   * V1 and V2 write signatures as a fixed-length array sized by the header,
//     so the signature count must equal `num_required_signatures`.
#[cfg(feature = "stable-abi")]
impl solana_frozen_abi::rand::prelude::Distribution<VersionedTransaction>
    for solana_frozen_abi::rand::distr::StandardUniform
{
    fn sample<R: solana_frozen_abi::rand::Rng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> VersionedTransaction {
        fn ed25519_signatures(signatures: Vec<Signature>) -> Vec<TypedSignature> {
            signatures
                .into_iter()
                .map(TypedSignature::Ed25519)
                .collect()
        }

        use {
            solana_address::Address,
            solana_frozen_abi::stable_abi::StableAbi,
            solana_message::{
                compiled_instruction::CompiledInstruction, v0, v1, Message as LegacyMessage,
                MessageHeader, MESSAGE_VERSION_PREFIX,
            },
        };

        let header = MessageHeader::random(rng);
        let legacy_representable = header.num_required_signatures & MESSAGE_VERSION_PREFIX == 0;

        // 0 = legacy, 1 = v0, 2 = v1, 3 = v2.
        let version = if legacy_representable {
            rng.random_range(0u8..4)
        } else {
            rng.random_range(1u8..4)
        };

        // `Vec` has several context-specific `StableAbi` impls, so the element
        // type is named explicitly to select the default-context one (which draws
        // a small, single-byte-prefix-sized length); the other fields infer it.
        let (message, signatures) = match version {
            0 => (
                VersionedMessage::Legacy(LegacyMessage {
                    header,
                    account_keys: <Vec<Address> as StableAbi>::random(rng),
                    recent_blockhash: StableAbi::random(rng),
                    instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                }),
                ed25519_signatures(<Vec<Signature> as StableAbi>::random(rng)),
            ),
            1 => (
                VersionedMessage::V0(v0::Message {
                    header,
                    account_keys: <Vec<Address> as StableAbi>::random(rng),
                    recent_blockhash: StableAbi::random(rng),
                    instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                    address_table_lookups:
                        <Vec<v0::MessageAddressTableLookup> as StableAbi>::random(rng),
                }),
                ed25519_signatures(<Vec<Signature> as StableAbi>::random(rng)),
            ),
            2 | 3 => {
                let signatures = ed25519_signatures(
                    (0..header.num_required_signatures)
                        .map(|_| Signature::random(rng))
                        .collect(),
                );
                let message = v1::Message {
                    header,
                    config: StableAbi::random(rng),
                    lifetime_specifier: StableAbi::random(rng),
                    account_keys: <Vec<Address> as StableAbi>::random(rng),
                    instructions: <Vec<CompiledInstruction> as StableAbi>::random(rng),
                };
                let message = if version == 2 {
                    VersionedMessage::V1(message)
                } else {
                    VersionedMessage::V2(message)
                };
                (message, signatures)
            }
            _ => unreachable!(),
        };

        VersionedTransaction {
            signatures,
            message,
        }
    }
}

impl From<Transaction> for VersionedTransaction {
    fn from(transaction: Transaction) -> Self {
        Self {
            signatures: transaction
                .signatures
                .into_iter()
                .map(TypedSignature::Ed25519)
                .collect(),
            message: VersionedMessage::Legacy(transaction.message),
        }
    }
}

impl VersionedTransaction {
    /// Creates an unsigned transaction with a [default](TypedSignature::default)
    /// signature for each required signer.
    pub fn new_unsigned(message: VersionedMessage) -> Self {
        Self {
            signatures: vec![
                TypedSignature::default();
                usize::from(message.header().num_required_signatures)
            ],
            message,
        }
    }

    /// Signs the transaction with a subset of its required signers.
    ///
    /// Signers may be supplied in any order and in multiple calls. Signing with
    /// the same signer again replaces its signature.
    ///
    /// If `recent_blockhash` differs from the message's current blockhash (or
    /// lifetime specifier for v1 and v2), the message is updated and all prior
    /// signatures are cleared before signing.
    ///
    /// # Errors
    ///
    /// Returns [`SignerError::InvalidInput`] if the message has fewer static
    /// account keys than required signers or the signature count is incorrect,
    /// [`SignerError::KeypairPubkeyMismatch`] if a supplied signer is not required,
    /// or an error returned by a signer when retrieving its key or signing.
    #[cfg(feature = "wincode")]
    pub fn try_partial_sign<T: Signers + ?Sized>(
        &mut self,
        keypairs: &T,
        recent_blockhash: solana_hash::Hash,
    ) -> Result<(), SignerError> {
        self.try_partial_sign_with(&keypairs.try_pubkeys()?, recent_blockhash, |message| {
            sign_ed25519(keypairs, message)
        })
    }

    /// Signs a versioned message and if successful, returns a signed
    /// transaction.
    #[cfg(feature = "wincode")]
    pub fn try_new<T: Signers + ?Sized>(
        message: VersionedMessage,
        keypairs: &T,
    ) -> Result<Self, SignerError> {
        Self::try_new_with(message, &keypairs.try_pubkeys()?, |message| {
            sign_ed25519(keypairs, message)
        })
    }

    pub(crate) fn sanitize_signatures_inner(
        num_required_signatures: usize,
        num_static_account_keys: usize,
        num_signatures: usize,
    ) -> Result<(), SanitizeError> {
        match num_required_signatures.cmp(&num_signatures) {
            Ordering::Greater => Err(SanitizeError::IndexOutOfBounds),
            Ordering::Less => Err(SanitizeError::InvalidValue),
            Ordering::Equal => Ok(()),
        }?;

        // Signatures are verified before message keys are loaded so all signers
        // must correspond to static account keys.
        if num_signatures > num_static_account_keys {
            return Err(SanitizeError::IndexOutOfBounds);
        }

        Ok(())
    }

    /// Signs the transaction with a subset of its required typed signers.
    ///
    /// Behaves as [`VersionedTransaction::try_partial_sign`], except that
    /// signers may use any signature scheme, which requires a v2 message for
    /// schemes other than Ed25519.
    ///
    /// # Errors
    ///
    /// As for [`VersionedTransaction::try_partial_sign`], and
    /// [`SignerError::InvalidInput`] if a signer other than Ed25519 signs a
    /// message other than v2.
    #[cfg(feature = "wincode")]
    pub fn try_partial_sign_typed<T: TypedSigners + ?Sized>(
        &mut self,
        signers: &T,
        recent_blockhash: solana_hash::Hash,
    ) -> Result<(), SignerError> {
        self.try_partial_sign_with(&signers.try_addresses()?, recent_blockhash, |message| {
            signers.try_sign_typed_message(message)
        })
    }

    /// Signs a versioned message with typed signers and if successful,
    /// returns a signed transaction.
    ///
    /// Every [`Signer`](solana_signer::Signer) is a typed signer, so Ed25519
    /// and typed signers can be mixed. Signers other than Ed25519 require a v2
    /// message.
    #[cfg(feature = "wincode")]
    pub fn try_new_typed<T: TypedSigners + ?Sized>(
        message: VersionedMessage,
        signers: &T,
    ) -> Result<Self, SignerError> {
        Self::try_new_with(message, &signers.try_addresses()?, |message| {
            signers.try_sign_typed_message(message)
        })
    }

    /// Returns whether every required signature is present.
    ///
    /// This checks for default signatures and the signature count; it does not
    /// verify the signatures.
    pub fn is_signed(&self) -> bool {
        self.signatures.len() == usize::from(self.message.header().num_required_signatures)
            && self
                .signatures
                .iter()
                .all(|signature| *signature != TypedSignature::default())
    }

    #[cfg(feature = "wincode")]
    fn try_partial_sign_with(
        &mut self,
        signer_keys: &[Address],
        recent_blockhash: solana_hash::Hash,
        sign: impl FnOnce(&[u8]) -> Result<Vec<TypedSignature>, SignerError>,
    ) -> Result<(), SignerError> {
        validate_message(&self.message)?;
        let num_required_signatures = usize::from(self.message.header().num_required_signatures);
        let required_signers = self
            .message
            .static_account_keys()
            .get(..num_required_signatures)
            .ok_or_else(|| SignerError::InvalidInput("invalid message".to_string()))?;
        if self.signatures.len() != required_signers.len() {
            return Err(SignerError::InvalidInput("invalid signatures".to_string()));
        }
        let positions = signer_keys
            .iter()
            .map(|key| {
                required_signers
                    .iter()
                    .position(|required| required == key)
                    .ok_or(SignerError::KeypairPubkeyMismatch)
            })
            .collect::<Result<Vec<_>, _>>()?;

        if recent_blockhash != *self.message.recent_blockhash() {
            self.message.set_recent_blockhash(recent_blockhash);
            self.signatures.fill(TypedSignature::default());
        }

        let signatures = sign(&self.message.serialize())?;
        if signatures.len() != positions.len() {
            return Err(SignerError::InvalidInput("invalid keypairs".to_string()));
        }
        check_signature_schemes(&self.message, &signatures)?;
        for (position, signature) in positions.into_iter().zip(signatures) {
            self.signatures[position] = signature;
        }
        Ok(())
    }

    #[cfg(feature = "wincode")]
    fn try_new_with(
        message: VersionedMessage,
        signer_keys: &[Address],
        sign: impl FnOnce(&[u8]) -> Result<Vec<TypedSignature>, SignerError>,
    ) -> Result<Self, SignerError> {
        validate_message(&message)?;
        let static_account_keys = message.static_account_keys();
        if static_account_keys.len() < message.header().num_required_signatures as usize {
            return Err(SignerError::InvalidInput("invalid message".to_string()));
        }

        let expected_signer_keys =
            &static_account_keys[0..message.header().num_required_signatures as usize];

        match signer_keys.len().cmp(&expected_signer_keys.len()) {
            Ordering::Greater => Err(SignerError::TooManySigners),
            Ordering::Less => Err(SignerError::NotEnoughSigners),
            Ordering::Equal => Ok(()),
        }?;

        let message_data = message.serialize();
        let signature_indexes: Vec<usize> = expected_signer_keys
            .iter()
            .map(|signer_key| {
                signer_keys
                    .iter()
                    .position(|key| key == signer_key)
                    .ok_or(SignerError::KeypairPubkeyMismatch)
            })
            .collect::<Result<_, SignerError>>()?;

        let unordered_signatures = sign(&message_data)?;
        check_signature_schemes(&message, &unordered_signatures)?;
        let signatures: Vec<TypedSignature> = signature_indexes
            .into_iter()
            .map(|index| {
                unordered_signatures
                    .get(index)
                    .cloned()
                    .ok_or_else(|| SignerError::InvalidInput("invalid keypairs".to_string()))
            })
            .collect::<Result<_, SignerError>>()?;

        Ok(Self {
            signatures,
            message,
        })
    }

    pub fn sanitize(&self) -> Result<(), SanitizeError> {
        self.message.sanitize()?;
        self.sanitize_signatures()?;
        Ok(())
    }

    pub(crate) fn sanitize_signatures(&self) -> Result<(), SanitizeError> {
        Self::sanitize_signatures_inner(
            usize::from(self.message.header().num_required_signatures),
            self.message.static_account_keys().len(),
            self.signatures.len(),
        )?;
        sanitize_signature_schemes(
            matches!(self.message, VersionedMessage::V2(_)),
            &self.signatures,
        )
    }

    /// Returns the version of the transaction
    pub fn version(&self) -> TransactionVersion {
        match self.message {
            VersionedMessage::Legacy(_) => TransactionVersion::LEGACY,
            VersionedMessage::V0(_) => TransactionVersion::Number(0),
            VersionedMessage::V1(_) => TransactionVersion::Number(1),
            VersionedMessage::V2(_) => TransactionVersion::Number(2),
        }
    }

    /// Returns a legacy transaction if the transaction message is legacy.
    pub fn into_legacy_transaction(self) -> Option<Transaction> {
        match self.message {
            VersionedMessage::Legacy(message) => Some(Transaction {
                signatures: self
                    .signatures
                    .iter()
                    .map(|signature| signature.as_ed25519().copied())
                    .collect::<Option<_>>()?,
                message,
            }),
            _ => None,
        }
    }

    #[cfg(feature = "verify")]
    /// Verify the transaction and hash its message
    pub fn verify_and_hash_message(
        &self,
    ) -> solana_transaction_error::TransactionResult<solana_hash::Hash> {
        self.sanitize()?;
        let message_bytes = self.message.serialize();
        crate::verify_typed_signatures(
            &self.signatures,
            self.message.static_account_keys(),
            &message_bytes,
        )?;
        Ok(VersionedMessage::hash_raw_message(&message_bytes))
    }

    /// Returns true if transaction begins with an advance nonce instruction.
    pub fn uses_durable_nonce(&self) -> bool {
        let message = &self.message;
        message
            .instructions()
            .get(crate::NONCED_TX_MARKER_IX_INDEX as usize)
            .filter(|instruction| {
                // Is system program
                matches!(
                    message.static_account_keys().get(instruction.program_id_index as usize),
                    Some(program_id) if system_program::check_id(program_id)
                ) && is_advance_nonce_instruction_data(&instruction.data)
            })
            .is_some()
    }
}

/// Validates a v1 or v2 message before signing.
#[cfg(feature = "wincode")]
fn validate_message(message: &VersionedMessage) -> Result<(), SignerError> {
    if let VersionedMessage::V1(message) | VersionedMessage::V2(message) = message {
        message
            .validate()
            .map_err(|_| SignerError::InvalidInput("invalid message".to_string()))?;
    }
    Ok(())
}

/// Signs `message` with Ed25519 `signers`.
#[cfg(feature = "wincode")]
fn sign_ed25519<T: Signers + ?Sized>(
    signers: &T,
    message: &[u8],
) -> Result<Vec<TypedSignature>, SignerError> {
    Ok(signers
        .try_sign_message(message)?
        .into_iter()
        .map(TypedSignature::Ed25519)
        .collect())
}

/// Checks that only a v2 message is signed with signatures other than Ed25519.
#[cfg(feature = "wincode")]
fn check_signature_schemes(
    message: &VersionedMessage,
    signatures: &[TypedSignature],
) -> Result<(), SignerError> {
    sanitize_signature_schemes(matches!(message, VersionedMessage::V2(_)), signatures)
        .map_err(|_| SignerError::InvalidInput("typed signatures require a v2 message".to_string()))
}

/// Signatures other than Ed25519 are only valid in v2 transactions.
pub(crate) fn sanitize_signature_schemes(
    is_v2: bool,
    signatures: &[TypedSignature],
) -> Result<(), SanitizeError> {
    if !is_v2
        && signatures
            .iter()
            .any(|signature| signature.as_ed25519().is_none())
    {
        return Err(SanitizeError::InvalidValue);
    }
    Ok(())
}

/// Returns the signatures as Ed25519 signatures, as written in a legacy, v0 or
/// v1 transaction.
#[cfg(feature = "wincode")]
fn ed25519_signatures(
    signatures: &[TypedSignature],
) -> impl Iterator<Item = WriteResult<&Signature>> {
    signatures.iter().map(|signature| {
        signature
            .as_ed25519()
            .ok_or(WriteError::Custom("typed signatures require a v2 message"))
    })
}

#[cfg(feature = "wincode")]
unsafe impl<C: Config> SchemaWrite<C> for VersionedTransaction {
    type Src = Self;

    #[allow(clippy::arithmetic_side_effects)]
    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        let message_size = <VersionedMessage as SchemaWrite<C>>::size_of(&src.message)?;
        match src.message {
            VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => {
                ed25519_signatures(&src.signatures)
                    .try_for_each(|signature| signature.map(drop))?;
                Ok(
                    <ShortU16 as SeqLen<C>>::write_bytes_needed(src.signatures.len())?
                        + src.signatures.len() * SIGNATURE_SIZE
                        + message_size,
                )
            }
            VersionedMessage::V1(_) => {
                // V1 transasction signatures are written as a fixed length array
                // without a length prefix.
                ed25519_signatures(&src.signatures)
                    .try_for_each(|signature| signature.map(drop))?;
                Ok(message_size + src.signatures.len() * SIGNATURE_SIZE)
            }
            VersionedMessage::V2(_) => {
                // V2 transaction signatures are written as a fixed length array
                // of typed signatures without a length prefix.
                Ok(message_size
                    + src
                        .signatures
                        .iter()
                        .map(TypedSignature::serialized_size)
                        .sum::<usize>())
            }
        }
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        match src.message {
            VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => {
                // `signatures` are written with `ShortU16Len` length prefix.
                <ShortU16 as SeqLen<C>>::write(writer.by_ref(), src.signatures.len())?;
                for signature in ed25519_signatures(&src.signatures) {
                    writer.write(signature?.as_ref())?;
                }
                <VersionedMessage as SchemaWrite<C>>::write(writer, &src.message)
            }
            VersionedMessage::V1(_) => {
                <VersionedMessage as SchemaWrite<C>>::write(writer.by_ref(), &src.message)?;
                for signature in ed25519_signatures(&src.signatures) {
                    writer.write(signature?.as_ref())?;
                }
                Ok(())
            }
            VersionedMessage::V2(_) => {
                <VersionedMessage as SchemaWrite<C>>::write(writer.by_ref(), &src.message)?;
                for signature in &src.signatures {
                    <TypedSignature as SchemaWrite<C>>::write(writer.by_ref(), signature)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(feature = "wincode")]
unsafe impl<'de, C: Config> SchemaRead<'de, C> for VersionedTransaction {
    type Dst = Self;

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        // Peek the discriminator to decide how to read the transaction data.
        //
        // - For `Legacy` and `V0` messages, the first byte is part of the `short_vec` length
        //   prefix for the `signatures` field. Since `signatures < 128` is always true, if
        //   the top bit is `0`, we expect the message to be either `Legacy` or `V0`.
        //
        // - For `V1` and `V2` messages, the first byte is the message version byte, which is
        //   always `> 128` and the top bit is always `1`.

        use solana_message::{v1::V1_PREFIX, v2::V2_PREFIX};
        let discriminator = reader.take_byte()?;

        if discriminator & MESSAGE_VERSION_PREFIX == 0 {
            // Legacy or V0 transaction

            // Here `discriminator < 0x80`, so it is a canonical one-byte `ShortU16`.
            let signatures = read_ed25519_signatures(reader.by_ref(), discriminator as usize)?;
            let message = <VersionedMessage as SchemaRead<C>>::get(reader)?;

            // validate that we got either a legacy or V0 message
            if !matches!(
                message,
                VersionedMessage::Legacy(_) | VersionedMessage::V0(_)
            ) {
                return Err(ReadError::Custom("invalid message version"));
            }

            dst.write(Self {
                signatures,
                message,
            });
        } else if discriminator == V1_PREFIX || discriminator == V2_PREFIX {
            // V1 or V2 transaction

            let message = <VersionedMessage as SchemaReadContext<C, _>>::get_with_context(
                // `discriminator` is the already-consumed first byte of the serialized
                // `VersionedMessage`, so pass it as read context instead of reading it again.
                discriminator,
                reader.by_ref(),
            )?;

            let num_signatures = message.header().num_required_signatures as usize;
            let signatures = match message {
                VersionedMessage::V1(_) => read_ed25519_signatures(reader, num_signatures)?,
                VersionedMessage::V2(_) => read_typed_signatures::<C>(reader, num_signatures)?,
                _ => return Err(ReadError::Custom("invalid message version")),
            };

            dst.write(Self {
                signatures,
                message,
            });
        } else {
            return Err(ReadError::Custom("invalid transaction discriminator"));
        }

        Ok(())
    }
}

/// Reads `num_signatures` Ed25519 signatures, as written in a legacy, v0 or v1
/// transaction.
#[cfg(feature = "wincode")]
fn read_ed25519_signatures<'de>(
    mut reader: impl Reader<'de>,
    num_signatures: usize,
) -> ReadResult<Vec<TypedSignature>> {
    (0..num_signatures)
        .map(|_| {
            Ok(TypedSignature::Ed25519(Signature::from(
                reader.take_array()?,
            )))
        })
        .collect()
}

/// Reads `num_signatures` typed signatures, as written in a v2 transaction.
#[cfg(feature = "wincode")]
fn read_typed_signatures<'de, C: Config>(
    mut reader: impl Reader<'de>,
    num_signatures: usize,
) -> ReadResult<Vec<TypedSignature>> {
    (0..num_signatures)
        .map(|_| <TypedSignature as SchemaRead<C>>::get(reader.by_ref()))
        .collect()
}

/// Serializes Ed25519 signatures with a short-vec length prefix, the serde
/// format of legacy, v0 and v1 transaction signatures.
///
/// Signatures other than Ed25519 have no serde representation, so a
/// transaction carrying any must be serialized with wincode.
#[cfg(feature = "serde")]
mod ed25519_short_vec {
    use {
        alloc::vec::Vec,
        serde::{de::Deserializer, ser::Error as _, Serializer},
        solana_signature::Signature,
        solana_typed_signature::TypedSignature,
    };

    pub(super) fn serialize<S: Serializer>(
        signatures: &[TypedSignature],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let signatures = signatures
            .iter()
            .map(|signature| signature.as_ed25519().copied())
            .collect::<Option<Vec<Signature>>>()
            .ok_or_else(|| {
                S::Error::custom("signatures other than Ed25519 are not serde-serializable")
            })?;
        solana_short_vec::serialize(&signatures, serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<TypedSignature>, D::Error> {
        let signatures: Vec<Signature> = solana_short_vec::deserialize(deserializer)?;
        Ok(signatures
            .into_iter()
            .map(TypedSignature::Ed25519)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::vec,
        solana_address::{Address, ADDRESS_BYTES},
        solana_hash::Hash,
        solana_instruction::{AccountMeta, Instruction},
        solana_keypair::Keypair,
        solana_message::{
            compiled_instruction::CompiledInstruction,
            v0::Message as MessageV0,
            v1::{
                Message, TransactionConfig, WireInstructionHeader, FIXED_HEADER_SIZE,
                SIGNATURE_SIZE,
            },
            Message as LegacyMessage, MessageHeader,
        },
        solana_pubkey::Pubkey,
        solana_signature::Signature,
        solana_signer::Signer,
        solana_system_interface::instruction as system_instruction,
        test_case::test_case,
    };

    fn signing_message(version: u8, payer: Pubkey, signer: Pubkey) -> VersionedMessage {
        let header = MessageHeader {
            num_required_signatures: 2,
            ..MessageHeader::default()
        };
        let account_keys = vec![payer, signer];
        match version {
            0 => VersionedMessage::Legacy(LegacyMessage {
                header,
                account_keys,
                ..LegacyMessage::default()
            }),
            1 => VersionedMessage::V0(MessageV0 {
                header,
                account_keys,
                ..MessageV0::default()
            }),
            2 => VersionedMessage::V1(Message {
                header,
                account_keys,
                ..Message::default()
            }),
            3 => VersionedMessage::V2(Message {
                header,
                account_keys,
                ..Message::default()
            }),
            _ => unreachable!(),
        }
    }

    #[test_case(0; "legacy")]
    #[test_case(1; "v0")]
    #[test_case(2; "v1")]
    #[test_case(3; "v2")]
    fn test_partial_sign(version: u8) {
        let payer = Keypair::new();
        let signer = Keypair::new();
        let message = signing_message(version, payer.pubkey(), signer.pubkey());
        let blockhash = Hash::new_unique();
        let mut tx = VersionedTransaction::new_unsigned(message.clone());
        assert_eq!(tx.message, message);
        assert_eq!(tx.signatures, vec![Signature::default(); 2]);
        assert!(!tx.is_signed());
        tx.try_partial_sign(&[&signer], blockhash).unwrap();
        assert_eq!(*tx.message.recent_blockhash(), blockhash);
        assert_eq!(tx.signatures[0], Signature::default());
        assert_eq!(
            tx.signatures[1],
            signer.sign_message(&tx.message.serialize())
        );
        assert!(!tx.is_signed());

        let partial_tx = tx.clone();
        tx.try_partial_sign(&[&signer, &signer], blockhash).unwrap();
        assert_eq!(tx, partial_tx);
        tx.try_partial_sign(&[&payer], blockhash).unwrap();
        assert!(tx.is_signed());
        assert!(tx.verify_and_hash_message().is_ok());
        assert_eq!(
            tx,
            VersionedTransaction::try_new(tx.message.clone(), &[&signer, &payer]).unwrap()
        );

        let signed_tx = tx.clone();
        tx.try_partial_sign(&[] as &[&dyn Signer], blockhash)
            .unwrap();
        assert_eq!(tx, signed_tx);

        let new_blockhash = Hash::new_unique();
        tx.try_partial_sign(&[&payer], new_blockhash).unwrap();
        assert_eq!(*tx.message.recent_blockhash(), new_blockhash);
        assert_eq!(tx.signatures[1], Signature::default());
        assert!(!tx.is_signed());
        tx.try_partial_sign(&[&signer], new_blockhash).unwrap();
        assert!(tx.is_signed());
        assert!(tx.verify_and_hash_message().is_ok());

        tx.try_partial_sign(&[] as &[&dyn Signer], blockhash)
            .unwrap();
        assert_eq!(tx.signatures, vec![Signature::default(); 2]);
    }

    #[test_case(0; "legacy")]
    #[test_case(1; "v0")]
    #[test_case(2; "v1")]
    #[test_case(3; "v2")]
    fn test_partial_sign_errors(version: u8) {
        use solana_presigner::Presigner;

        let payer = Keypair::new();
        let signer = Keypair::new();
        let outsider = Keypair::new();
        let message = signing_message(version, payer.pubkey(), signer.pubkey());
        let mut tx = VersionedTransaction::new_unsigned(message);
        let original = tx.clone();
        assert_eq!(
            tx.try_partial_sign(&[&outsider], Hash::new_unique()),
            Err(SignerError::KeypairPubkeyMismatch)
        );
        assert_eq!(tx, original);

        let presigner = Presigner::new(&payer.pubkey(), &Signature::default());
        assert_eq!(
            tx.try_partial_sign(&[&presigner], Hash::default()),
            Err(SignerError::PresignerError(
                solana_signer::PresignerError::VerificationFailure
            ))
        );
        assert_eq!(tx, original);

        // A placeholder signer leaves its signature absent.
        let null_signer = solana_signer::null_signer::NullSigner::new(&payer.pubkey());
        tx.try_partial_sign(&[&null_signer], Hash::default())
            .unwrap();
        assert!(!tx.is_signed());

        tx.signatures.pop();
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid signatures".to_string()))
        );
        tx.signatures = vec![TypedSignature::default(); 3];
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid signatures".to_string()))
        );

        tx.message = signing_message(version, payer.pubkey(), signer.pubkey());
        match &mut tx.message {
            VersionedMessage::Legacy(message) => message.account_keys.clear(),
            VersionedMessage::V0(message) => message.account_keys.clear(),
            VersionedMessage::V1(message) | VersionedMessage::V2(message) => {
                message.account_keys.clear()
            }
        }
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::default()),
            Err(SignerError::InvalidInput("invalid message".to_string()))
        );
    }

    #[test]
    fn test_is_signed_signature_count() {
        let mut tx = VersionedTransaction::new_unsigned(VersionedMessage::default());
        assert!(tx.is_signed());
        tx.message = signing_message(0, Pubkey::new_unique(), Pubkey::new_unique());
        assert!(!tx.is_signed());
        let signature = TypedSignature::from(Keypair::new().sign_message(&[]));
        tx.signatures = vec![signature.clone()];
        assert!(!tx.is_signed());
        tx.signatures = vec![signature.clone(); 2];
        assert!(tx.is_signed());
        tx.signatures.push(signature);
        assert!(!tx.is_signed());
    }

    #[test]
    fn test_try_new() {
        let keypair0 = Keypair::new();
        let keypair1 = Keypair::new();
        let keypair2 = Keypair::new();

        let message = VersionedMessage::Legacy(LegacyMessage::new(
            &[Instruction::new_with_bytes(
                Pubkey::new_unique(),
                &[],
                vec![
                    AccountMeta::new_readonly(keypair1.pubkey(), true),
                    AccountMeta::new_readonly(keypair2.pubkey(), false),
                ],
            )],
            Some(&keypair0.pubkey()),
        ));

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair0]),
            Err(SignerError::NotEnoughSigners)
        );

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair0, &keypair0]),
            Err(SignerError::KeypairPubkeyMismatch)
        );

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&keypair1, &keypair2]),
            Err(SignerError::KeypairPubkeyMismatch)
        );

        match VersionedTransaction::try_new(message.clone(), &[&keypair0, &keypair1]) {
            Ok(tx) => assert!(tx.verify_and_hash_message().is_ok()),
            Err(err) => assert_eq!(Some(err), None),
        }

        match VersionedTransaction::try_new(message, &[&keypair1, &keypair0]) {
            Ok(tx) => assert!(tx.verify_and_hash_message().is_ok()),
            Err(err) => assert_eq!(Some(err), None),
        }
    }

    #[test_case(300, 0; "accounts")]
    #[test_case(0, 65_536; "data")]
    fn test_v1_signing_rejects_unrepresentable_instruction(num_accounts: usize, data_len: usize) {
        let payer = Keypair::new();
        let program = Address::new_unique();
        let account = Address::new_unique();
        let mut message = VersionedMessage::V1(
            Message::try_compile_with_config(
                &payer.pubkey(),
                &[Instruction {
                    program_id: program,
                    accounts: vec![AccountMeta::new_readonly(account, false)],
                    data: vec![],
                }],
                Hash::new_unique(),
                TransactionConfig::empty(),
            )
            .unwrap(),
        );
        let VersionedMessage::V1(v1_message) = &mut message else {
            unreachable!()
        };
        v1_message.instructions[0].accounts = vec![1; num_accounts];
        v1_message.instructions[0].data = vec![0; data_len];
        let expected_error = || SignerError::InvalidInput("invalid message".to_string());

        assert_eq!(
            VersionedTransaction::try_new(message.clone(), &[&payer]),
            Err(expected_error())
        );

        let mut tx = VersionedTransaction::new_unsigned(message);
        assert_eq!(
            tx.try_partial_sign(&[&payer], Hash::new_unique()),
            Err(expected_error())
        );
        assert_eq!(tx.signatures, vec![Signature::default()]);
    }

    #[test]
    fn test_verify_and_hash_message() {
        let keypair = Keypair::new();
        let message = VersionedMessage::V0(
            MessageV0::try_compile(&keypair.pubkey(), &[], &[], Hash::default()).unwrap(),
        );
        let tx = VersionedTransaction::try_new(message, &[&keypair]).unwrap();

        assert!(tx.verify_and_hash_message().is_ok());

        let mut tx_with_missing_signature = tx.clone();
        tx_with_missing_signature.signatures.clear();
        assert_eq!(
            tx_with_missing_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_extra_signature = tx.clone();
        tx_with_extra_signature
            .signatures
            .push(TypedSignature::default());
        assert_eq!(
            tx_with_extra_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_missing_static_key = tx.clone();
        if let VersionedMessage::V0(message) = &mut tx_with_missing_static_key.message {
            message.account_keys.clear();
        }
        assert_eq!(
            tx_with_missing_static_key.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SanitizeFailure)
        );

        let mut tx_with_invalid_signature = tx;
        tx_with_invalid_signature.signatures[0] = TypedSignature::default();
        assert_eq!(
            tx_with_invalid_signature.verify_and_hash_message(),
            Err(solana_transaction_error::TransactionError::SignatureFailure)
        );
    }

    fn nonced_transfer_tx() -> (Pubkey, Pubkey, VersionedTransaction) {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
        ];
        let message = LegacyMessage::new(&instructions, Some(&nonce_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        (from_pubkey, nonce_pubkey, tx.into())
    }

    #[test]
    fn tx_uses_nonce_ok() {
        let (_, _, tx) = nonced_transfer_tx();
        assert!(tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_empty_ix_fail() {
        let tx: VersionedTransaction = VersionedTransaction {
            message: VersionedMessage::V0(MessageV0::default()),
            signatures: vec![],
        };
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_bad_prog_id_idx_fail() {
        let (_, _, mut tx) = nonced_transfer_tx();
        match &mut tx.message {
            VersionedMessage::Legacy(message) => {
                message.instructions.get_mut(0).unwrap().program_id_index = 255u8;
            }
            _ => unreachable!(),
        };
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_first_prog_id_not_nonce_fail() {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
            system_instruction::advance_nonce_account(&nonce_pubkey, &nonce_pubkey),
        ];
        let message = LegacyMessage::new(&instructions, Some(&from_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        let tx = VersionedTransaction::from(tx);
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn tx_uses_nonce_wrong_first_nonce_ix_fail() {
        let from_keypair = Keypair::new();
        let from_pubkey = from_keypair.pubkey();
        let nonce_keypair = Keypair::new();
        let nonce_pubkey = nonce_keypair.pubkey();
        let instructions = [
            system_instruction::withdraw_nonce_account(
                &nonce_pubkey,
                &nonce_pubkey,
                &from_pubkey,
                42,
            ),
            system_instruction::transfer(&from_pubkey, &nonce_pubkey, 42),
        ];
        let message = LegacyMessage::new(&instructions, Some(&nonce_pubkey));
        let tx = Transaction::new(&[&from_keypair, &nonce_keypair], message, Hash::default());
        let tx = VersionedTransaction::from(tx);
        assert!(!tx.uses_durable_nonce());
    }

    #[test]
    fn test_sanitize_signatures_inner() {
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 0),
            Err(SanitizeError::IndexOutOfBounds)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 2),
            Err(SanitizeError::InvalidValue)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(2, 1, 2),
            Err(SanitizeError::IndexOutOfBounds)
        );
        assert_eq!(
            VersionedTransaction::sanitize_signatures_inner(1, 1, 1),
            Ok(())
        );
    }

    #[test]
    fn v1_sanitize_accepts_counts_above_old_policy_limits() {
        let message = Message {
            header: MessageHeader {
                num_required_signatures: 13,
                ..MessageHeader::default()
            },
            account_keys: (0..96).map(|_| Address::new_unique()).collect(),
            instructions: vec![
                CompiledInstruction {
                    program_id_index: 13,
                    accounts: vec![0],
                    data: vec![],
                };
                65
            ],
            ..Message::default()
        };
        let tx = VersionedTransaction {
            signatures: vec![TypedSignature::default(); 13],
            message: VersionedMessage::V1(message),
        };

        assert_eq!(tx.sanitize(), Ok(()));
    }

    #[test]
    fn versioned_transaction_wincode_bincode_roundtrip() {
        use {
            super::*,
            proptest::prelude::*,
            solana_address::{Address, ADDRESS_BYTES},
            solana_hash::{Hash, HASH_BYTES},
            solana_message::{
                compiled_instruction::CompiledInstruction,
                v0::{self, MessageAddressTableLookup},
                Message as LegacyMessage, MessageHeader,
            },
            solana_short_vec as short_vec,
            solana_signature::SIGNATURE_BYTES,
        };

        // Bincode version of VersionedTransaction for cross-checking serialization
        // with wincode. This only applies to legacy/v0 transactions since v1
        // transaction format is not compatible with bincode.
        #[cfg_attr(feature = "serde", derive(Deserialize, Serialize))]
        #[derive(Debug, PartialEq, Default, Eq, Clone)]
        struct BincodeVersionedTransaction {
            /// List of signatures
            #[cfg_attr(feature = "serde", serde(with = "short_vec"))]
            pub signatures: Vec<Signature>,
            /// Message to sign.
            pub message: VersionedMessage,
        }

        fn strat_byte_vec(max_len: usize) -> impl Strategy<Value = Vec<u8>> {
            proptest::collection::vec(any::<u8>(), 0..=max_len)
        }

        fn strat_signature() -> impl Strategy<Value = Signature> {
            any::<[u8; SIGNATURE_BYTES]>().prop_map(Signature::from)
        }

        fn strat_address() -> impl Strategy<Value = Address> {
            any::<[u8; ADDRESS_BYTES]>().prop_map(Address::new_from_array)
        }

        fn strat_hash() -> impl Strategy<Value = Hash> {
            any::<[u8; HASH_BYTES]>().prop_map(Hash::new_from_array)
        }

        fn strat_message_header() -> impl Strategy<Value = MessageHeader> {
            (0u8..128, any::<u8>(), any::<u8>()).prop_map(|(a, b, c)| MessageHeader {
                num_required_signatures: a,
                num_readonly_signed_accounts: b,
                num_readonly_unsigned_accounts: c,
            })
        }

        fn strat_compiled_instruction() -> impl Strategy<Value = CompiledInstruction> {
            (any::<u8>(), strat_byte_vec(128), strat_byte_vec(128)).prop_map(
                |(program_id_index, accounts, data)| {
                    CompiledInstruction::new_from_raw_parts(program_id_index, accounts, data)
                },
            )
        }

        fn strat_address_table_lookup() -> impl Strategy<Value = MessageAddressTableLookup> {
            (strat_address(), strat_byte_vec(128), strat_byte_vec(128)).prop_map(
                |(account_key, writable_indexes, readonly_indexes)| MessageAddressTableLookup {
                    account_key,
                    writable_indexes,
                    readonly_indexes,
                },
            )
        }

        fn strat_legacy_message() -> impl Strategy<Value = LegacyMessage> {
            (
                strat_message_header(),
                proptest::collection::vec(strat_address(), 0..=8),
                strat_hash(),
                proptest::collection::vec(strat_compiled_instruction(), 0..=8),
            )
                .prop_map(|(header, account_keys, recent_blockhash, instructions)| {
                    LegacyMessage {
                        header,
                        account_keys,
                        recent_blockhash,
                        instructions,
                    }
                })
        }

        fn strat_v0_message() -> impl Strategy<Value = v0::Message> {
            (
                strat_message_header(),
                proptest::collection::vec(strat_address(), 0..=8),
                strat_hash(),
                proptest::collection::vec(strat_compiled_instruction(), 0..=4),
                proptest::collection::vec(strat_address_table_lookup(), 0..=4),
            )
                .prop_map(
                    |(
                        header,
                        account_keys,
                        recent_blockhash,
                        instructions,
                        address_table_lookups,
                    )| {
                        v0::Message {
                            header,
                            account_keys,
                            recent_blockhash,
                            instructions,
                            address_table_lookups,
                        }
                    },
                )
        }

        fn strat_versioned_message() -> impl Strategy<Value = VersionedMessage> {
            prop_oneof![
                strat_legacy_message().prop_map(VersionedMessage::Legacy),
                strat_v0_message().prop_map(VersionedMessage::V0),
            ]
        }

        fn strat_versioned_transaction(
        ) -> impl Strategy<Value = (VersionedTransaction, BincodeVersionedTransaction)> {
            (
                proptest::collection::vec(strat_signature(), 0..=8),
                strat_versioned_message(),
            )
                .prop_map(|(signatures, message)| {
                    (
                        VersionedTransaction {
                            message: message.clone(),
                            signatures: signatures
                                .iter()
                                .copied()
                                .map(TypedSignature::Ed25519)
                                .collect(),
                        },
                        BincodeVersionedTransaction {
                            message: message.clone(),
                            signatures: signatures.clone(),
                        },
                    )
                })
        }

        proptest!(|(tx in strat_versioned_transaction())| {
            let wincode_serialized = wincode::serialize(&tx.0).unwrap();
            let bincode_serialized = bincode::serialize(&tx.1).unwrap();

            assert_eq!(bincode_serialized, wincode_serialized);
            // The serde format of Ed25519 signatures is unchanged.
            assert_eq!(bincode::serialize(&tx.0).unwrap(), bincode_serialized);

            let bincode_deserialized: BincodeVersionedTransaction = bincode::deserialize(&bincode_serialized).unwrap();
            let wincode_deserialized: VersionedTransaction = wincode::deserialize(&wincode_serialized).unwrap();

            assert_eq!(&bincode_deserialized.message, &wincode_deserialized.message);
            assert_eq!(
                bincode_deserialized.signatures.as_slice(),
                wincode_deserialized
                    .signatures
                    .iter()
                    .map(|signature| *signature.as_ed25519().unwrap())
                    .collect::<Vec<_>>()
                    .as_slice()
            );

            assert_eq!(wincode_deserialized, tx.0);
        });
    }

    #[test_case(4097 ; "over 4 KiB")]
    #[test_case(8193 ; "over 8 KiB")]
    #[allow(clippy::arithmetic_side_effects)]
    fn v1_transaction_serialization(transaction_size: usize) {
        // Calculate the instruction data size for a transaction of exactly
        // `transaction_size` bytes:
        // - 1 signature
        // - Fixed header (version + MessageHeader + config mask + lifetime + num_ix + num_addr)
        // - 2 addresses
        // - No config values (mask = 0)
        // - 1 instruction header
        // - 1 account index in instruction
        const NUM_SIGNATURES: usize = 1;
        const NUM_ADDRESSES: usize = 2;
        const NUM_INSTRUCTION_ACCOUNTS: usize = 1;

        let overhead = 1 // version byte
            + (NUM_SIGNATURES * SIGNATURE_SIZE)
            + FIXED_HEADER_SIZE
            + (NUM_ADDRESSES * ADDRESS_BYTES)
            + size_of::<WireInstructionHeader>()
            + NUM_INSTRUCTION_ACCOUNTS;

        let data = vec![0u8; transaction_size - overhead];

        let message = Message {
            header: MessageHeader {
                num_required_signatures: NUM_SIGNATURES as u8,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            config: TransactionConfig::default(),
            account_keys: vec![Address::new_unique(), Address::new_unique()],
            lifetime_specifier: Hash::new_unique(),
            instructions: vec![CompiledInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data,
            }],
        };

        let v1_tx = VersionedTransaction {
            message: VersionedMessage::V1(message),
            signatures: vec![TypedSignature::default()],
        };

        let serialized = wincode::serialize(&v1_tx).unwrap();

        assert_eq!(serialized.len(), transaction_size);

        let deserialized = wincode::deserialize(&serialized).unwrap();

        assert_eq!(
            v1_tx, deserialized,
            "Deserialized payload should match original"
        );
    }

    #[test]
    fn test_v1_message_in_legacy_transaction() {
        #[rustfmt::skip]
        let malformed_input: &[u8] = &[
            0x00,                   // 0 signatures via ShortU16 -> takes Legacy/V0 path
            0x81,                   // V1 message prefix
            // V1 LegacyHeader (3 bytes)
            0x01,                   // num_required_signatures = 1
            0x00,                   // num_readonly_signed_accounts = 0
            0x00,                   // num_readonly_unsigned_accounts = 0
            // TransactionConfigMask (4 bytes, little-endian)
            0x00, 0x00, 0x00, 0x00,
            // LifetimeSpecifier / blockhash (32 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // NumInstructions (1 byte)
            0x00,
            // NumAddresses (1 byte)
            0x01,
            // 1 address (32 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let result: Result<VersionedTransaction, _> = wincode::deserialize(malformed_input);

        if let Err(wincode::ReadError::Custom(msg)) = result {
            assert_eq!(msg, "invalid message version");
        } else {
            panic!("Deserialization should not succeed with a V1 message in Legacy/V0 format")
        }
    }

    mod typed_signatures {
        use {
            super::*,
            solana_ml_dsa_keypair::MlDsa44Keypair,
            solana_typed_signature::{MlDsa44, SignatureScheme, TypedSigner},
        };

        /// A transfer paid for by `fee_payer` and co-signed by `cosigner`.
        fn transfer_message(fee_payer: &Address, cosigner: &Address, v2: bool) -> VersionedMessage {
            let instruction = Instruction::new_with_bytes(
                system_program::ID,
                &[2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
                vec![
                    AccountMeta::new(*fee_payer, true),
                    AccountMeta::new(*cosigner, true),
                ],
            );
            let message = Message::try_compile_with_config(
                fee_payer,
                &[instruction],
                Hash::new_unique(),
                TransactionConfig::empty(),
            )
            .unwrap();
            if v2 {
                VersionedMessage::V2(message)
            } else {
                VersionedMessage::V1(message)
            }
        }

        /// A v2 transaction paid for by an ML-DSA-44 signer and co-signed by
        /// an Ed25519 signer.
        fn typed_transaction() -> (MlDsa44Keypair, Keypair, VersionedTransaction) {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = transfer_message(&fee_payer.address(), &cosigner.pubkey(), true);
            let signers: [&dyn TypedSigner; 2] = [&cosigner, &fee_payer];
            let tx = VersionedTransaction::try_new_typed(message, &signers).unwrap();
            (fee_payer, cosigner, tx)
        }

        #[test]
        fn test_try_new_typed() {
            let (fee_payer, cosigner, tx) = typed_transaction();
            assert_eq!(tx.version(), TransactionVersion::Number(2));
            assert_eq!(
                tx.signatures[0],
                fee_payer.sign_message(&tx.message.serialize())
            );
            assert_eq!(
                tx.signatures[1],
                cosigner.sign_message(&tx.message.serialize())
            );
            assert!(tx.sanitize().is_ok());
            assert!(tx.is_signed());
            assert!(tx.verify_and_hash_message().is_ok());
        }

        #[test]
        fn test_partial_sign_typed() {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = transfer_message(&fee_payer.address(), &cosigner.pubkey(), true);
            let blockhash = *message.recent_blockhash();
            let mut tx = VersionedTransaction::new_unsigned(message);

            tx.try_partial_sign_typed(&[&cosigner], blockhash).unwrap();
            assert!(!tx.is_signed());
            tx.try_partial_sign_typed(&[&fee_payer], blockhash).unwrap();
            assert!(tx.is_signed());
            assert!(tx.verify_and_hash_message().is_ok());

            // A new blockhash clears prior signatures.
            let new_blockhash = Hash::new_unique();
            tx.try_partial_sign_typed(&[&fee_payer], new_blockhash)
                .unwrap();
            assert_eq!(*tx.message.recent_blockhash(), new_blockhash);
            assert_eq!(tx.signatures[1], TypedSignature::default());
            tx.try_partial_sign_typed(&[&cosigner], new_blockhash)
                .unwrap();
            assert!(tx.verify_and_hash_message().is_ok());
        }

        #[test]
        fn test_typed_signers_require_v2() {
            let fee_payer = MlDsa44Keypair::new();
            let cosigner = Keypair::new();
            let message = transfer_message(&fee_payer.address(), &cosigner.pubkey(), false);
            let signers: [&dyn TypedSigner; 2] = [&fee_payer, &cosigner];
            assert_eq!(
                VersionedTransaction::try_new_typed(message.clone(), &signers),
                Err(SignerError::InvalidInput(
                    "typed signatures require a v2 message".to_string()
                ))
            );

            let mut tx = VersionedTransaction::new_unsigned(message.clone());
            assert_eq!(
                tx.try_partial_sign_typed(&[&fee_payer], *message.recent_blockhash()),
                Err(SignerError::InvalidInput(
                    "typed signatures require a v2 message".to_string()
                ))
            );

            // An ML-DSA-44 signature in a message other than v2 fails
            // sanitization and cannot be serialized.
            for message in [
                signing_message(0, fee_payer.address(), cosigner.pubkey()),
                signing_message(1, fee_payer.address(), cosigner.pubkey()),
                message,
            ] {
                let message_data = message.serialize();
                let tx = VersionedTransaction {
                    signatures: vec![
                        fee_payer.sign_message(&message_data),
                        cosigner.sign_message(&message_data).into(),
                    ],
                    message,
                };
                assert_eq!(tx.sanitize(), Err(SanitizeError::InvalidValue));
                assert!(sanitized::SanitizedVersionedTransaction::try_new(tx.clone()).is_err());
                assert!(wincode::serialized_size(&tx).is_err());
                assert!(wincode::serialize(&tx).is_err());
                assert!(tx.into_legacy_transaction().is_none());
            }
        }

        #[test]
        fn test_wire_layout() {
            let (fee_payer, cosigner, tx) = typed_transaction();
            let message_data = tx.message.serialize();
            let bytes = wincode::serialize(&tx).unwrap();
            assert_eq!(bytes[0], solana_message::v2::V2_PREFIX);
            assert_eq!(bytes[..message_data.len()], message_data);

            let TypedSignature::MlDsa44(ml_dsa) = &tx.signatures[0] else {
                panic!("expected an ML-DSA-44 signature");
            };
            let expected = [
                &[MlDsa44::ID, fee_payer.bump()][..],
                fee_payer.public_key().as_ref(),
                ml_dsa.signature.as_ref(),
                &[0x00],
                cosigner.sign_message(&message_data).as_ref(),
            ]
            .concat();
            assert_eq!(bytes[message_data.len()..], expected);
            assert_eq!(bytes.len(), message_data.len() + 3734 + 65);
            assert_eq!(wincode::serialized_size(&tx).unwrap(), bytes.len() as u64);

            let deserialized = wincode::deserialize_exact::<VersionedTransaction>(&bytes).unwrap();
            assert_eq!(deserialized, tx);
            assert!(deserialized.verify_and_hash_message().is_ok());

            // A v2 transaction must end at the end of its last signature.
            let mut trailing = bytes;
            trailing.push(0);
            assert!(wincode::deserialize_exact::<VersionedTransaction>(&trailing).is_err());
        }

        #[test]
        fn test_deserialize_rejects_malformed_typed_signatures() {
            let (_, _, tx) = typed_transaction();
            let bytes = wincode::serialize(&tx).unwrap();
            let offset = tx.message.serialize().len();

            let mut unknown_scheme = bytes.clone();
            unknown_scheme[offset] = 0x02;
            assert!(wincode::deserialize::<VersionedTransaction>(&unknown_scheme).is_err());

            let truncated = &bytes[..bytes.len() - 1];
            assert!(wincode::deserialize::<VersionedTransaction>(truncated).is_err());
        }

        #[test]
        fn test_ed25519_v2_transaction() {
            let payer = Keypair::new();
            let cosigner = Keypair::new();
            let message = transfer_message(&payer.pubkey(), &cosigner.pubkey(), true);
            let tx = VersionedTransaction::try_new(message, &[&payer, &cosigner]).unwrap();
            assert!(tx.verify_and_hash_message().is_ok());

            // Each Ed25519 signature is prefixed with its scheme.
            let bytes = wincode::serialize(&tx).unwrap();
            let signatures = &bytes[tx.message.serialize().len()..];
            assert_eq!(
                signatures,
                [
                    &[0x00][..],
                    tx.signatures[0].signature_bytes(),
                    &[0x00],
                    tx.signatures[1].signature_bytes()
                ]
                .concat()
            );
            assert_eq!(
                wincode::deserialize::<VersionedTransaction>(&bytes).unwrap(),
                tx
            );

            let serialized = bincode::serialize(&tx).unwrap();
            assert_eq!(
                bincode::deserialize::<VersionedTransaction>(&serialized).unwrap(),
                tx
            );
        }

        #[test]
        fn test_serde_rejects_typed_signatures() {
            let (_, _, tx) = typed_transaction();
            assert!(bincode::serialize(&tx).is_err());
        }

        #[test]
        fn test_verification_fails_on_tampering() {
            let (_, _, tx) = typed_transaction();
            let TypedSignature::MlDsa44(signature) = &tx.signatures[0] else {
                panic!("expected an ML-DSA-44 signature");
            };

            let mut wrong_bump = tx.clone();
            let mut tampered = signature.clone();
            tampered.bump = tampered.bump.wrapping_sub(1);
            wrong_bump.signatures[0] = TypedSignature::MlDsa44(tampered);
            assert!(wrong_bump.verify_and_hash_message().is_err());

            let mut wrong_public_key = tx.clone();
            let mut tampered = signature.clone();
            tampered.public_key = MlDsa44Keypair::new().public_key().clone();
            wrong_public_key.signatures[0] = TypedSignature::MlDsa44(tampered);
            assert!(wrong_public_key.verify_and_hash_message().is_err());

            let mut other_signer = tx.clone();
            other_signer.signatures[0] =
                MlDsa44Keypair::new().sign_message(&tx.message.serialize());
            assert!(other_signer.verify_and_hash_message().is_err());

            let mut other_message = tx;
            other_message
                .message
                .set_recent_blockhash(Hash::new_unique());
            assert!(other_message.verify_and_hash_message().is_err());
        }

        #[test]
        fn test_v1_and_v2_signatures_are_not_interchangeable() {
            // A v2 message signs over its own version byte, so a v2
            // transaction relabelled as v1 fails verification.
            let payer = Keypair::new();
            let cosigner = Keypair::new();
            let message = transfer_message(&payer.pubkey(), &cosigner.pubkey(), true);
            let tx = VersionedTransaction::try_new(message, &[&payer, &cosigner]).unwrap();
            let VersionedMessage::V2(message) = tx.message else {
                unreachable!()
            };
            let relabelled = VersionedTransaction {
                signatures: tx.signatures,
                message: VersionedMessage::V1(message),
            };
            assert_eq!(
                relabelled.verify_and_hash_message(),
                Err(solana_transaction_error::TransactionError::SignatureFailure)
            );
        }

        #[test]
        fn test_sanitized_transaction() {
            use {
                crate::sanitized::{MessageHash, SanitizedTransaction},
                solana_message::SimpleAddressLoader,
                std::collections::HashSet,
            };

            let (fee_payer, _, tx) = typed_transaction();
            let sanitized = SanitizedTransaction::try_create(
                tx.clone(),
                MessageHash::Compute,
                SimpleAddressLoader::Disabled,
                &HashSet::default(),
            )
            .unwrap();
            assert_eq!(sanitized.message().fee_payer(), &fee_payer.address());
            assert_eq!(sanitized.signature(), &tx.signatures[0]);
            assert!(sanitized.verify().is_ok());
            assert_eq!(sanitized.to_versioned_transaction(), tx);
        }
    }
}
