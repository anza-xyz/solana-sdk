//! Typed transaction signatures ([SIMD-0759]).
//!
//! A typed signature is a signature under one of several [signature
//! schemes](SignatureScheme), identified by a one-byte scheme identifier:
//!
//! | Scheme | Algorithm | Bump | Public key | Signature |
//! | --- | --- | ---: | ---: | ---: |
//! | `0x00` | [Ed25519] | 0 B | 0 B | 64 B |
//! | `0x01` | [ML-DSA-44](MlDsa44) | 1 B | 1,312 B | 2,420 B |
//!
//! An Ed25519 signer's address is its public key. Signers under any other
//! scheme have [derived addresses](derive_address), so their signatures carry
//! the bump and public key that derive the address, and verification needs no
//! account state.
//!
//! A v2 transaction holds an array of typed signatures, each serialized as its
//! scheme identifier followed by its bump, public key and signature.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(feature = "frozen-abi", feature(min_specialization))]

extern crate alloc;

#[cfg(feature = "curve25519")]
mod address;
mod ml_dsa_44;
mod scheme;
#[cfg(feature = "signer")]
mod signer;

#[cfg(feature = "curve25519")]
pub use address::{derive_address, find_address, TYPED_SIGNER_SEED};
#[cfg(feature = "signer")]
pub use signer::{TypedSigner, TypedSigners};
#[cfg(feature = "curve25519")]
use solana_address::Address;
use {alloc::boxed::Box, core::fmt::Debug, solana_signature::Signature};
#[cfg(feature = "wincode")]
use {
    core::mem::MaybeUninit,
    wincode::{
        config::Config,
        error::invalid_tag_encoding,
        io::{Reader, Writer},
        ReadResult, SchemaRead, SchemaWrite, WriteResult,
    },
};
pub use {
    ml_dsa_44::{MlDsa44, MlDsa44PublicKey, MlDsa44Signature},
    scheme::{DerivedSignature, DerivedSignatureScheme, Ed25519, SignatureScheme},
};

/// A signature under any supported [signature scheme](SignatureScheme).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypedSignature {
    /// An [Ed25519] signature.
    Ed25519(Signature),
    /// An [ML-DSA-44](MlDsa44) signature, with its signer's bump and public
    /// key.
    MlDsa44(Box<DerivedSignature<MlDsa44>>),
}

impl TypedSignature {
    /// Returns the identifier of the signature's scheme.
    pub const fn scheme_id(&self) -> u8 {
        match self {
            Self::Ed25519(_) => Ed25519::ID,
            Self::MlDsa44(_) => MlDsa44::ID,
        }
    }

    /// Returns the signature, without its scheme identifier, bump or public
    /// key.
    ///
    /// This is the signature's leaf in its entry's Merkle tree.
    pub fn signature_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(signature) => signature.as_ref(),
            Self::MlDsa44(signature) => signature.signature.as_ref(),
        }
    }

    /// Returns the signature as an Ed25519 signature, if it is one.
    pub const fn as_ed25519(&self) -> Option<&Signature> {
        match self {
            Self::Ed25519(signature) => Some(signature),
            _ => None,
        }
    }

    /// Returns the derived address of the signer, or `None` for an Ed25519
    /// signature or if the signer's bump and public key derive an on-curve
    /// address.
    #[cfg(feature = "curve25519")]
    pub fn derived_address(&self) -> Option<Address> {
        match self {
            Self::Ed25519(_) => None,
            Self::MlDsa44(signature) => signature.address(),
        }
    }

    /// Returns the number of bytes in the serialized signature, including its
    /// scheme identifier.
    pub const fn serialized_size(&self) -> usize {
        const ED25519: usize = 1 + Ed25519::SIGNATURE_SIZE;
        match self {
            Self::Ed25519(_) => ED25519,
            Self::MlDsa44(_) => DerivedSignature::<MlDsa44>::SERIALIZED_SIZE,
        }
    }

    /// Verifies the signature over `message` by the signer at `address`.
    ///
    /// An Ed25519 signature must verify against `address` as the public key.
    /// Any other signature must carry a bump and public key that derive
    /// `address`, and must verify against the public key with `address` as
    /// the signing context.
    #[cfg(feature = "verify")]
    pub fn verify(&self, address: &Address, message: &[u8]) -> bool {
        match self {
            Self::Ed25519(signature) => signature.verify(address.as_ref(), message),
            Self::MlDsa44(signature) => signature.verify(address, message),
        }
    }
}

impl Default for TypedSignature {
    fn default() -> Self {
        Self::Ed25519(Signature::default())
    }
}

impl From<Signature> for TypedSignature {
    fn from(signature: Signature) -> Self {
        Self::Ed25519(signature)
    }
}

impl From<DerivedSignature<MlDsa44>> for TypedSignature {
    fn from(signature: DerivedSignature<MlDsa44>) -> Self {
        Self::MlDsa44(Box::new(signature))
    }
}

impl TryFrom<TypedSignature> for Signature {
    type Error = TypedSignature;

    /// Returns the Ed25519 signature, or the typed signature back if it uses
    /// another scheme.
    fn try_from(signature: TypedSignature) -> Result<Self, Self::Error> {
        match signature {
            TypedSignature::Ed25519(signature) => Ok(signature),
            signature => Err(signature),
        }
    }
}

impl PartialEq<Signature> for TypedSignature {
    fn eq(&self, other: &Signature) -> bool {
        self.as_ed25519() == Some(other)
    }
}

impl PartialEq<TypedSignature> for Signature {
    fn eq(&self, other: &TypedSignature) -> bool {
        other == self
    }
}

#[cfg(feature = "frozen-abi")]
impl solana_frozen_abi::abi_example::AbiExample for TypedSignature {
    fn example() -> Self {
        Self::default()
    }
}

#[cfg(feature = "wincode")]
unsafe impl<C: Config> SchemaWrite<C> for TypedSignature {
    type Src = Self;

    #[inline]
    fn size_of(src: &Self::Src) -> WriteResult<usize> {
        Ok(src.serialized_size())
    }

    #[inline]
    fn write(mut writer: impl Writer, src: &Self::Src) -> WriteResult<()> {
        writer.write(&[src.scheme_id()])?;
        match src {
            Self::Ed25519(signature) => writer.write(signature.as_ref())?,
            Self::MlDsa44(signature) => {
                writer.write(&[signature.bump])?;
                writer.write(signature.public_key.as_ref())?;
                writer.write(signature.signature.as_ref())?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "wincode")]
unsafe impl<'de, C: Config> SchemaRead<'de, C> for TypedSignature {
    type Dst = Self;

    #[inline]
    fn read(mut reader: impl Reader<'de>, dst: &mut MaybeUninit<Self::Dst>) -> ReadResult<()> {
        let signature = match reader.take_byte()? {
            Ed25519::ID => Self::Ed25519(Signature::from(reader.take_array()?)),
            MlDsa44::ID => Self::from(DerivedSignature::<MlDsa44> {
                bump: reader.take_byte()?,
                public_key: MlDsa44PublicKey::from(reader.take_array()?),
                signature: MlDsa44Signature::from(reader.take_array()?),
            }),
            scheme => return Err(invalid_tag_encoding(usize::from(scheme))),
        };
        dst.write(signature);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        alloc::vec::Vec,
        ml_dsa::{ExpandedSigningKey, MlDsa44 as Params},
        solana_keypair::Keypair,
        solana_sdk_ids::system_program,
        solana_signer::Signer,
    };

    /// Signs `message` with the ML-DSA-44 key derived from `seed`, for the
    /// signer at its canonical address.
    fn ml_dsa_44_signature(seed: u8, message: &[u8]) -> (Address, DerivedSignature<MlDsa44>) {
        let signing_key = ExpandedSigningKey::<Params>::from_seed(&[seed; 32].into());
        let public_key =
            MlDsa44PublicKey::try_from(signing_key.verifying_key().encode().as_slice()).unwrap();
        let (address, bump) = find_address::<MlDsa44>(&public_key).unwrap();
        let signature = signing_key
            .sign_deterministic(message, address.as_ref())
            .unwrap();
        let signature = MlDsa44Signature::try_from(signature.encode().as_slice()).unwrap();
        (
            address,
            DerivedSignature {
                bump,
                public_key,
                signature,
            },
        )
    }

    #[test]
    fn test_scheme_ids() {
        assert_eq!(Ed25519::ID, 0x00);
        assert_eq!(MlDsa44::ID, 0x01);
        assert_eq!(Ed25519::SIGNATURE_SIZE, 64);
        assert_eq!(MlDsa44::PUBLIC_KEY_SIZE, 1312);
        assert_eq!(MlDsa44::SIGNATURE_SIZE, 2420);
        assert_eq!(DerivedSignature::<MlDsa44>::SERIALIZED_SIZE, 3734);
        assert_eq!(TypedSignature::default().scheme_id(), Ed25519::ID);
    }

    #[test]
    fn test_address_is_off_curve_system_program_pda() {
        let public_key = MlDsa44PublicKey::from([7; MlDsa44::PUBLIC_KEY_SIZE]);
        let (address, bump) = find_address::<MlDsa44>(&public_key).unwrap();
        assert!(!address.is_on_curve());
        assert_eq!(derive_address::<MlDsa44>(bump, &public_key), Some(address));
        let expected = Address::create_program_address(
            &[
                b"typed-signer",
                &[0x01],
                solana_sha256_hasher::hash(public_key.as_ref()).as_ref(),
                &[bump],
            ],
            &system_program::ID,
        )
        .unwrap();
        assert_eq!(address, expected);
    }

    #[test]
    fn test_address_commits_to_public_key() {
        let public_key = [7; MlDsa44::PUBLIC_KEY_SIZE];
        let mut other = public_key;
        other[0] ^= 1;
        assert_ne!(
            find_address::<MlDsa44>(&public_key.into()),
            find_address::<MlDsa44>(&other.into())
        );
    }

    #[test]
    fn test_ed25519_verify() {
        let keypair = Keypair::new();
        let signature = TypedSignature::from(keypair.sign_message(b"message"));
        assert_eq!(signature.derived_address(), None);
        assert!(signature.verify(&keypair.pubkey(), b"message"));
        assert!(!signature.verify(&keypair.pubkey(), b"other"));
        assert!(!signature.verify(&Address::new_from_array([9; 32]), b"message"));
    }

    #[test]
    fn test_ml_dsa_44_verify() {
        let (address, signature) = ml_dsa_44_signature(1, b"message");
        assert_eq!(signature.address(), Some(address));
        let typed = TypedSignature::from(signature.clone());
        assert_eq!(typed.derived_address(), Some(address));
        assert_eq!(typed.signature_bytes(), signature.signature.as_ref());
        assert!(typed.verify(&address, b"message"));
        assert!(!typed.verify(&address, b"other"));
        assert!(!typed.verify(&Address::new_from_array([9; 32]), b"message"));
    }

    #[test]
    fn test_ml_dsa_44_verify_rejects_substitutions() {
        let (address, signature) = ml_dsa_44_signature(1, b"message");
        let (_, other) = ml_dsa_44_signature(2, b"message");

        let mut wrong_bump = signature.clone();
        wrong_bump.bump = wrong_bump.bump.wrapping_sub(1);
        assert!(!wrong_bump.verify(&address, b"message"));

        let mut wrong_public_key = signature.clone();
        wrong_public_key.public_key = other.public_key;
        assert!(!wrong_public_key.verify(&address, b"message"));

        let mut tampered = signature;
        let mut bytes = *tampered.signature.as_array();
        bytes[0] ^= 1;
        tampered.signature = bytes.into();
        assert!(!tampered.verify(&address, b"message"));
    }

    #[test]
    fn test_ml_dsa_44_context_is_address() {
        // A signature with an empty context string does not verify.
        let (address, signature) = ml_dsa_44_signature(1, b"message");
        let signing_key = ExpandedSigningKey::<Params>::from_seed(&[1; 32].into());
        let without_context = signing_key.sign_deterministic(b"message", &[]).unwrap();
        let without_context = DerivedSignature::<MlDsa44> {
            signature: MlDsa44Signature::try_from(without_context.encode().as_slice()).unwrap(),
            ..signature
        };
        assert!(!without_context.verify(&address, b"message"));
    }

    #[test]
    fn test_signature_conversions() {
        let signature = Signature::from([3; 64]);
        let typed = TypedSignature::from(signature);
        assert_eq!(typed, signature);
        assert_eq!(signature, typed);
        assert_eq!(typed.as_ed25519(), Some(&signature));
        assert_eq!(Signature::try_from(typed), Ok(signature));

        let (_, ml_dsa) = ml_dsa_44_signature(1, b"message");
        let typed = TypedSignature::from(ml_dsa);
        assert_ne!(typed, Signature::default());
        assert_eq!(typed.as_ed25519(), None);
        assert_eq!(Signature::try_from(typed.clone()), Err(typed));
    }

    #[test]
    fn test_wincode_layout() {
        let ed25519 = TypedSignature::from(Signature::from([3; 64]));
        let bytes = wincode::serialize(&ed25519).unwrap();
        assert_eq!(bytes, [&[0x00][..], &[3; 64]].concat());
        assert_eq!(bytes.len(), ed25519.serialized_size());
        assert_eq!(
            wincode::deserialize::<TypedSignature>(&bytes).unwrap(),
            ed25519
        );

        let (_, ml_dsa) = ml_dsa_44_signature(1, b"message");
        let typed = TypedSignature::from(ml_dsa.clone());
        let bytes = wincode::serialize(&typed).unwrap();
        let expected = [
            &[0x01, ml_dsa.bump][..],
            ml_dsa.public_key.as_ref(),
            ml_dsa.signature.as_ref(),
        ]
        .concat();
        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), 3734);
        assert_eq!(bytes.len(), typed.serialized_size());
        assert_eq!(
            wincode::deserialize::<TypedSignature>(&bytes).unwrap(),
            typed
        );
    }

    #[test]
    fn test_wincode_rejects_malformed() {
        assert!(wincode::deserialize::<TypedSignature>(&[]).is_err());
        assert!(wincode::deserialize::<TypedSignature>(&[0x02; 65]).is_err());
        assert!(wincode::deserialize::<TypedSignature>(&[0x00; 64]).is_err());
        assert!(wincode::deserialize::<TypedSignature>(&[0x01; 3733]).is_err());
        assert!(wincode::deserialize_exact::<TypedSignature>(&[0x00; 66]).is_err());
    }

    #[test]
    fn test_signers_are_typed_signers() {
        let keypair = Keypair::new();
        let signer: &dyn TypedSigner = &keypair;
        assert_eq!(signer.try_address(), Ok(keypair.pubkey()));
        assert_eq!(
            signer.try_sign_typed_message(b"message"),
            Ok(TypedSignature::Ed25519(keypair.sign_message(b"message")))
        );

        let other = Keypair::new();
        let signers: [&dyn TypedSigner; 2] = [&keypair, &other];
        assert_eq!(
            signers.try_addresses(),
            Ok([keypair.pubkey(), other.pubkey()].to_vec())
        );
        assert_eq!(
            TypedSigners::try_sign_typed_message(&signers, b"message")
                .unwrap()
                .iter()
                .map(|signature| *signature.as_ed25519().unwrap())
                .collect::<Vec<_>>(),
            [
                keypair.sign_message(b"message"),
                other.sign_message(b"message")
            ]
        );
        assert!(!TypedSigners::is_interactive(&signers));
        assert_eq!(
            [keypair, other].try_addresses().unwrap().len(),
            2,
            "a collection of Signers is TypedSigners"
        );
    }
}
