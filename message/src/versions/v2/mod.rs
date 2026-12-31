//! Version 2 messages ([SIMD-0759]).
//!
//! A v2 message is a [v1 message](crate::v1) with its own version byte. A
//! transaction with a v2 message carries a typed signature, rather than an
//! Ed25519 signature, for each required signer, so that its signers may use
//! other signature schemes.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759

use crate::MESSAGE_VERSION_PREFIX;

/// Version byte for V2 messages (decimal 130).
pub const V2_PREFIX: u8 = MESSAGE_VERSION_PREFIX | 2;

/// Serialize a v1 message with the V2 version prefix byte.
///
/// This is the message signed by every signer of a v2 transaction.
#[cfg(feature = "wincode")]
pub fn serialize(message: &crate::v1::Message) -> alloc::vec::Vec<u8> {
    wincode::serialize(&(V2_PREFIX, message)).unwrap()
}
