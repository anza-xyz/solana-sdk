//! Signature schemes.

#[cfg(feature = "curve25519")]
use crate::address::derive_address;
use core::{fmt::Debug, hash::Hash};
#[cfg(any(feature = "curve25519", feature = "verify"))]
use solana_address::Address;

/// A transaction signature scheme.
///
/// Each scheme has a one-byte identifier, which prefixes its signatures in a
/// v2 transaction, and a fixed-length signature.
pub trait SignatureScheme {
    /// Identifier prefixing the scheme's signatures in a v2 transaction.
    const ID: u8;

    /// Number of bytes in the scheme's signature.
    const SIGNATURE_SIZE: usize;

    /// The scheme's signature.
    type Signature: AsRef<[u8]> + Clone + Debug + Eq + Hash;
}

/// A signature scheme whose signers have derived addresses.
///
/// A signature under a derived scheme is accompanied by its signer's bump and
/// public key, from which the signer's address is derived (see
/// [`derive_address`]).
pub trait DerivedSignatureScheme: SignatureScheme {
    /// Number of bytes in the scheme's public key.
    const PUBLIC_KEY_SIZE: usize;

    /// The scheme's public key.
    type PublicKey: AsRef<[u8]> + Clone + Debug + Eq + Hash;

    /// Verifies `signature` over `message` by `public_key`, with the signer's
    /// `address` as the signing context.
    #[cfg(feature = "verify")]
    fn verify(
        public_key: &Self::PublicKey,
        address: &Address,
        message: &[u8],
        signature: &Self::Signature,
    ) -> bool;
}

/// The Ed25519 signature scheme, whose signers' addresses are their public
/// keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Ed25519;

impl SignatureScheme for Ed25519 {
    const ID: u8 = 0x00;
    const SIGNATURE_SIZE: usize = solana_signature::SIGNATURE_BYTES;
    type Signature = solana_signature::Signature;
}

/// A signature under a derived scheme, with its signer's bump and public key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DerivedSignature<S: DerivedSignatureScheme> {
    /// Bump of the signer's address.
    pub bump: u8,
    /// Public key of the signer.
    pub public_key: S::PublicKey,
    /// Signature over the message.
    pub signature: S::Signature,
}

impl<S: DerivedSignatureScheme> DerivedSignature<S> {
    /// Number of bytes in a serialized signature under `S`: its scheme
    /// identifier, bump, public key and signature.
    pub const SERIALIZED_SIZE: usize = 2 + S::PUBLIC_KEY_SIZE + S::SIGNATURE_SIZE;

    /// Returns the signer's address, or `None` if the bump and public key
    /// derive an on-curve address.
    #[cfg(feature = "curve25519")]
    pub fn address(&self) -> Option<Address> {
        derive_address::<S>(self.bump, &self.public_key)
    }

    /// Verifies the signature over `message` by the signer at `address`.
    ///
    /// The bump and public key must derive `address`, and the signature must
    /// verify against the public key with `address` as the signing context.
    #[cfg(feature = "verify")]
    pub fn verify(&self, address: &Address, message: &[u8]) -> bool {
        self.address().as_ref() == Some(address)
            && S::verify(&self.public_key, address, message, &self.signature)
    }
}
