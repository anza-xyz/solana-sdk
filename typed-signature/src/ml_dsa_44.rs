//! The ML-DSA-44 signature scheme.

#[cfg(feature = "verify")]
use solana_address::Address;
#[cfg(feature = "wincode")]
use wincode::{SchemaRead, SchemaWrite};
use {
    crate::scheme::{DerivedSignatureScheme, SignatureScheme},
    core::{array::TryFromSliceError, fmt},
};

/// The ML-DSA-44 signature scheme ([FIPS 204]).
///
/// Signatures are produced with `ML-DSA.Sign` and verified with
/// `ML-DSA.Verify`, with the signer's address as the context string.
/// Pre-hashed variants (`HashML-DSA`) are not supported.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlDsa44;

impl SignatureScheme for MlDsa44 {
    const ID: u8 = 0x01;
    const SIGNATURE_SIZE: usize = 2420;
    type Signature = MlDsa44Signature;
}

impl DerivedSignatureScheme for MlDsa44 {
    const PUBLIC_KEY_SIZE: usize = 1312;
    type PublicKey = MlDsa44PublicKey;

    #[cfg(feature = "verify")]
    fn verify(
        public_key: &MlDsa44PublicKey,
        address: &Address,
        message: &[u8],
        signature: &MlDsa44Signature,
    ) -> bool {
        let Some(signature) = ml_dsa::Signature::<ml_dsa::MlDsa44>::decode(&signature.0.into())
        else {
            return false;
        };
        ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&public_key.0.into()).verify_with_context(
            message,
            address.as_ref(),
            &signature,
        )
    }
}

macro_rules! byte_array_type {
    ($(#[$attr:meta])* $name:ident, $len:expr) => {
        $(#[$attr])*
        #[repr(transparent)]
        #[cfg_attr(feature = "wincode", derive(SchemaWrite, SchemaRead))]
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Returns a reference to the byte array.
            #[inline(always)]
            pub const fn as_array(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = TryFromSliceError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                <[u8; $len]>::try_from(bytes).map(Self)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, concat!(stringify!($name), "("))?;
                for byte in &self.0[..8] {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, "..)")
            }
        }
    };
}

byte_array_type!(
    /// An encoded ML-DSA-44 public key.
    MlDsa44PublicKey,
    <MlDsa44 as DerivedSignatureScheme>::PUBLIC_KEY_SIZE
);

byte_array_type!(
    /// An encoded ML-DSA-44 signature.
    MlDsa44Signature,
    <MlDsa44 as SignatureScheme>::SIGNATURE_SIZE
);
