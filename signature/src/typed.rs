//! SIMD-0759 typed signature records.

use {
    crate::{Signature, SIGNATURE_BYTES},
    alloc::{boxed::Box, vec::Vec},
};
#[cfg(feature = "verify")]
use {
    ml_dsa::{MlDsa44, VerifyingKey},
    solana_address::Address,
};

pub const ED25519_SCHEME: u8 = 0;
pub const ML_DSA_44_SCHEME: u8 = 1;
pub const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
pub const ML_DSA_44_SIGNATURE_BYTES: usize = 2420;

pub type MlDsa44PublicKey = [u8; ML_DSA_44_PUBLIC_KEY_BYTES];
pub type MlDsa44Signature = [u8; ML_DSA_44_SIGNATURE_BYTES];

/// A single element of a v2 transaction's `TypedSignatures` array.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedSignature {
    Ed25519(Signature),
    MlDsa44 {
        bump: u8,
        public_key: Box<MlDsa44PublicKey>,
        signature: Box<MlDsa44Signature>,
    },
}

impl TypedSignature {
    pub const fn scheme(&self) -> u8 {
        match self {
            Self::Ed25519(_) => ED25519_SCHEME,
            Self::MlDsa44 { .. } => ML_DSA_44_SCHEME,
        }
    }

    /// Raw signature bytes used as the entry-hashing leaf (excludes scheme, bump, and public key).
    pub fn signature_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(sig) => sig.as_ref(),
            Self::MlDsa44 { signature, .. } => signature.as_slice(),
        }
    }

    /// Encoded wire size of this typed signature record in bytes.
    pub const fn wire_size(&self) -> usize {
        match self {
            Self::Ed25519(_) => 1 + SIGNATURE_BYTES,
            Self::MlDsa44 { .. } => 1 + 1 + ML_DSA_44_PUBLIC_KEY_BYTES + ML_DSA_44_SIGNATURE_BYTES,
        }
    }

    /// Appends the wire representation of this typed signature to `output`.
    pub fn encode(&self, output: &mut Vec<u8>) {
        output.push(self.scheme());
        if let Self::MlDsa44 {
            bump, public_key, ..
        } = self
        {
            output.push(*bump);
            output.extend_from_slice(public_key.as_slice());
        }
        output.extend_from_slice(self.signature_bytes());
    }

    /// Parses one typed signature record, returning the record and unconsumed suffix.
    ///
    /// Returns `None` for unknown scheme identifiers or truncated inputs.
    pub fn decode(input: &[u8]) -> Option<(Self, &[u8])> {
        match input.split_first()? {
            (&ED25519_SCHEME, bytes) => {
                let (sig, rest) = bytes.split_first_chunk::<SIGNATURE_BYTES>()?;
                Some((Self::Ed25519(Signature::from(*sig)), rest))
            }
            (&ML_DSA_44_SCHEME, bytes) => {
                let (&bump, bytes) = bytes.split_first()?;
                let (key, bytes) = bytes.split_first_chunk::<ML_DSA_44_PUBLIC_KEY_BYTES>()?;
                let (sig, rest) = bytes.split_first_chunk::<ML_DSA_44_SIGNATURE_BYTES>()?;
                Some((
                    Self::MlDsa44 {
                        bump,
                        public_key: Box::new(*key),
                        signature: Box::new(*sig),
                    },
                    rest,
                ))
            }
            _ => None,
        }
    }

    /// Verifies this signature over `message` against the expected signer `address`.
    #[cfg(feature = "verify")]
    pub fn verify(&self, address: &Address, message: &[u8]) -> bool {
        match self {
            Self::Ed25519(sig) => sig.verify(address.as_ref(), message),
            Self::MlDsa44 {
                bump,
                public_key,
                signature,
            } => {
                if Address::create_typed_signer_address(
                    ML_DSA_44_SCHEME,
                    public_key.as_slice(),
                    *bump,
                )
                .as_ref()
                    != Some(address)
                {
                    return false;
                }
                let Ok(sig) = ml_dsa::Signature::<MlDsa44>::try_from(signature.as_slice()) else {
                    return false;
                };
                VerifyingKey::<MlDsa44>::decode(public_key.as_ref().into()).verify_with_context(
                    message,
                    address.as_ref(),
                    &sig,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip_and_rejections() {
        let ed = TypedSignature::Ed25519(Signature::from([7u8; SIGNATURE_BYTES]));
        let ml = TypedSignature::MlDsa44 {
            bump: 254,
            public_key: Box::new([3u8; ML_DSA_44_PUBLIC_KEY_BYTES]),
            signature: Box::new([9u8; ML_DSA_44_SIGNATURE_BYTES]),
        };

        for record in [ed, ml] {
            let mut bytes = Vec::new();
            record.encode(&mut bytes);
            assert_eq!(bytes.len(), record.wire_size());

            let (decoded, rest) = TypedSignature::decode(&bytes).unwrap();
            assert_eq!(decoded, record);
            assert!(rest.is_empty());

            // Any truncation fails.
            assert!(TypedSignature::decode(&bytes[..bytes.len() - 1]).is_none());
            // Unknown scheme fails.
            bytes[0] = 0xff;
            assert!(TypedSignature::decode(&bytes).is_none());
        }
        assert!(TypedSignature::decode(&[]).is_none());
    }
}
