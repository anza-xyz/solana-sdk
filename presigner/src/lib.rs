#![cfg_attr(docsrs, feature(doc_cfg))]
pub use solana_signer::PresignerError;
use {
    solana_pubkey::Pubkey,
    solana_signature::{typed::TypedSignature, Signature},
    solana_signer::{Signer, SignerError, TypedSigner},
};

/// A `Signer` implementation that represents a `Signature` that has been
/// constructed externally. Performs a signature verification against the
/// expected message upon `sign()` requests to affirm its relationship to
/// the `message` bytes
#[derive(Clone, Debug, Default)]
pub struct Presigner {
    pubkey: Pubkey,
    signature: Signature,
}

impl Presigner {
    pub fn new(pubkey: &Pubkey, signature: &Signature) -> Self {
        Self {
            pubkey: *pubkey,
            signature: *signature,
        }
    }
}

impl Signer for Presigner {
    fn try_pubkey(&self) -> Result<Pubkey, SignerError> {
        Ok(self.pubkey)
    }

    fn try_sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        if self.signature.verify(self.pubkey.as_ref(), message) {
            Ok(self.signature)
        } else {
            Err(PresignerError::VerificationFailure.into())
        }
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

impl<T> PartialEq<T> for Presigner
where
    T: Signer,
{
    fn eq(&self, other: &T) -> bool {
        self.pubkey() == other.pubkey()
    }
}

/// An externally produced v2 signature, verified against both the expected
/// account address and signing payload before use.
#[derive(Clone, Debug)]
pub struct TypedPresigner {
    address: Pubkey,
    signature: TypedSignature,
}

impl TypedPresigner {
    pub fn new(address: Pubkey, signature: TypedSignature) -> Self {
        Self { address, signature }
    }

    pub fn address(&self) -> Pubkey {
        self.address
    }

    pub fn signature(&self) -> &TypedSignature {
        &self.signature
    }
}

impl TypedSigner for TypedPresigner {
    fn try_address(&self) -> Result<Pubkey, SignerError> {
        Ok(self.address)
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError> {
        if self.signature.verify(&self.address, message) {
            Ok(self.signature.clone())
        } else {
            Err(PresignerError::VerificationFailure.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_keypair::{keypair_from_seed, MlDsa44Keypair},
    };

    #[test]
    fn test_typed_presigner() {
        let keypair = MlDsa44Keypair::from_seed(&[7u8; 32]).unwrap();
        let data = b"typed-presigner-message";
        let sig = keypair.try_sign_typed_message(data).unwrap();

        let presigner = TypedPresigner::new(keypair.address(), sig.clone());
        assert_eq!(presigner.try_address().unwrap(), keypair.address());
        assert_eq!(presigner.try_sign_typed_message(data).unwrap(), sig);
        assert!(presigner.try_sign_typed_message(b"other").is_err());
    }

    #[test]
    fn test_presigner() {
        let keypair = keypair_from_seed(&[0u8; 32]).unwrap();
        let pubkey = keypair.pubkey();
        let data = [1u8];
        let sig = keypair.sign_message(&data);

        // Signer
        let presigner = Presigner::new(&pubkey, &sig);
        assert_eq!(presigner.try_pubkey().unwrap(), pubkey);
        assert_eq!(presigner.pubkey(), pubkey);
        assert_eq!(presigner.try_sign_message(&data).unwrap(), sig);
        assert_eq!(presigner.sign_message(&data), sig);
        let bad_data = [2u8];
        assert!(presigner.try_sign_message(&bad_data).is_err());
        assert_eq!(presigner.sign_message(&bad_data), Signature::default());

        // PartialEq
        assert_eq!(presigner, keypair);
        assert_eq!(keypair, presigner);
        let presigner2 = Presigner::new(&pubkey, &sig);
        assert_eq!(presigner, presigner2);
    }
}
