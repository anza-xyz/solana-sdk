//! Typed transaction signers.

use {
    crate::TypedSignature,
    alloc::{boxed::Box, vec::Vec},
    solana_address::Address,
    solana_signer::{Signer, SignerError},
};

/// A signer that produces [`TypedSignature`]s.
///
/// Every Ed25519 [`Signer`] is a `TypedSigner`, so Ed25519 and typed signers
/// can sign the same transaction.
pub trait TypedSigner {
    /// Returns the signer's address.
    fn try_address(&self) -> Result<Address, SignerError>;

    /// Signs `message`.
    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError>;

    /// Returns whether signing requires interaction with the user.
    fn is_interactive(&self) -> bool;
}

impl<T: Signer + ?Sized> TypedSigner for T {
    fn try_address(&self) -> Result<Address, SignerError> {
        self.try_pubkey()
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError> {
        self.try_sign_message(message).map(TypedSignature::Ed25519)
    }

    fn is_interactive(&self) -> bool {
        Signer::is_interactive(self)
    }
}

macro_rules! impl_typed_signer_for_container {
    ($($container:ty),+) => {$(
        impl TypedSigner for $container {
            fn try_address(&self) -> Result<Address, SignerError> {
                (**self).try_address()
            }

            fn try_sign_typed_message(
                &self,
                message: &[u8],
            ) -> Result<TypedSignature, SignerError> {
                (**self).try_sign_typed_message(message)
            }

            fn is_interactive(&self) -> bool {
                (**self).is_interactive()
            }
        }
    )+};
}

impl_typed_signer_for_container!(&dyn TypedSigner, Box<dyn TypedSigner>);

/// Convenience trait for working with mixed collections of [`TypedSigner`]s.
pub trait TypedSigners {
    /// Returns the address of each signer.
    fn try_addresses(&self) -> Result<Vec<Address>, SignerError>;

    /// Signs `message` with each signer.
    fn try_sign_typed_message(&self, message: &[u8]) -> Result<Vec<TypedSignature>, SignerError>;

    /// Returns whether any signer requires interaction with the user.
    fn is_interactive(&self) -> bool;
}

/// Any `T` where `&T` iterates over [`TypedSigner`]s implements
/// `TypedSigners`.
///
/// This includes `[&dyn TypedSigner]`, `[Box<dyn TypedSigner>]`,
/// `[&dyn TypedSigner; N]`, `Vec<Keypair>`, and every collection that
/// implements [`Signers`](solana_signer::signers::Signers).
impl<T: ?Sized, S: TypedSigner + ?Sized> TypedSigners for T
where
    for<'a> &'a T: IntoIterator<Item = &'a S>,
{
    fn try_addresses(&self) -> Result<Vec<Address>, SignerError> {
        self.into_iter().map(TypedSigner::try_address).collect()
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<Vec<TypedSignature>, SignerError> {
        self.into_iter()
            .map(|signer| signer.try_sign_typed_message(message))
            .collect()
    }

    fn is_interactive(&self) -> bool {
        self.into_iter().any(TypedSigner::is_interactive)
    }
}
