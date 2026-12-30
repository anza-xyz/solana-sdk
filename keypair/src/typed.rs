//! ML-DSA-44 keypair implementation for SIMD-0759 typed signers.
//!
//! [`EncodableKey`] uses an SDK-local JSON object with `scheme`, `seed`, `bump`,
//! and `address`. Both the file and the string returned by `write` contain the
//! **unencrypted secret seed**.

use {
    crate::{Address, EncodableKey, EncodableKeypair},
    core::fmt,
    ml_dsa::{Keypair, MlDsa44, SigningKey},
    serde_derive::{Deserialize, Serialize},
    solana_sha256_hasher::hashv,
    solana_signature::typed::{MlDsa44PublicKey, TypedSignature, ML_DSA_44_SCHEME},
    solana_signer::{SignerError, TypedSigner},
    std::{
        error::Error,
        io::{Read, Write},
    },
    zeroize::{Zeroize, Zeroizing},
};

const KEY_DERIVE_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";

/// An ML-DSA-44 keypair derived from a 32-byte wallet seed per SIMD-0759.
pub struct MlDsa44Keypair {
    seed: Zeroizing<[u8; Self::SEED_LENGTH]>,
    key: SigningKey<MlDsa44>,
    public_key: Box<MlDsa44PublicKey>,
    address: Address,
    bump: u8,
}

impl fmt::Debug for MlDsa44Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44Keypair")
            .field("address", &self.address)
            .field("bump", &self.bump)
            .finish_non_exhaustive()
    }
}

impl MlDsa44Keypair {
    pub const SEED_LENGTH: usize = 32;

    /// Generates a random ML-DSA-44 keypair at its canonical bump.
    pub fn generate() -> Result<Self, SignerError> {
        Self::from_seed(&Zeroizing::new(rand::random()))
    }

    /// Derives an ML-DSA-44 keypair from a 32-byte wallet seed at its canonical bump.
    pub fn from_seed(seed: &[u8; Self::SEED_LENGTH]) -> Result<Self, SignerError> {
        let xi = Zeroizing::new(hashv(&[KEY_DERIVE_DOMAIN, seed]).to_bytes());
        let key = SigningKey::<MlDsa44>::from_seed((&*xi).into());
        let public_key: Box<MlDsa44PublicKey> = Box::new(key.verifying_key().encode().into());
        let (address, bump) =
            Address::find_typed_signer_address(ML_DSA_44_SCHEME, public_key.as_slice())
                .ok_or_else(|| SignerError::InvalidInput("no valid typed signer bump".into()))?;
        Ok(Self {
            seed: Zeroizing::new(*seed),
            key,
            public_key,
            address,
            bump,
        })
    }

    /// Selects another valid off-curve address controlled by this keypair.
    pub fn with_bump(mut self, bump: u8) -> Result<Self, SignerError> {
        self.address = Address::create_typed_signer_address(
            ML_DSA_44_SCHEME,
            self.public_key.as_slice(),
            bump,
        )
        .ok_or_else(|| SignerError::InvalidInput("on-curve typed signer address".into()))?;
        self.bump = bump;
        Ok(self)
    }

    pub fn public_key(&self) -> &MlDsa44PublicKey {
        &self.public_key
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn bump(&self) -> u8 {
        self.bump
    }
}

impl TypedSigner for MlDsa44Keypair {
    fn try_address(&self) -> Result<Address, SignerError> {
        Ok(self.address)
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError> {
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(message, self.address.as_ref())
            .map_err(|_| SignerError::Custom("ML-DSA-44 signing failed".into()))?;
        Ok(TypedSignature::MlDsa44 {
            bump: self.bump,
            public_key: self.public_key.clone(),
            signature: Box::new(signature.encode().into()),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    scheme: u8,
    seed: [u8; MlDsa44Keypair::SEED_LENGTH],
    bump: u8,
    address: String,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl EncodableKey for MlDsa44Keypair {
    fn read<R: Read>(reader: &mut R) -> Result<Self, Box<dyn Error>> {
        let file: KeyFile = serde_json::from_reader(reader)?;
        if file.scheme != ML_DSA_44_SCHEME {
            return Err("expected an ML-DSA-44 key".into());
        }
        let key = Self::from_seed(&file.seed)?.with_bump(file.bump)?;
        if key.address.to_string() != file.address {
            return Err("typed signer address mismatch".into());
        }
        Ok(key)
    }

    fn write<W: Write>(&self, writer: &mut W) -> Result<String, Box<dyn Error>> {
        let json = serde_json::to_string(&KeyFile {
            scheme: ML_DSA_44_SCHEME,
            seed: *self.seed,
            bump: self.bump,
            address: self.address.to_string(),
        })?;
        writer.write_all(json.as_bytes())?;
        Ok(json)
    }
}

impl EncodableKeypair for MlDsa44Keypair {
    type Pubkey = Address;

    fn encodable_pubkey(&self) -> Address {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use {super::*, solana_sha256_hasher::hash};

    #[test]
    fn openssl_reference_vector() {
        // Verified against OpenSSL 3.5 ML-DSA-44 with hexseed = SHA256(domain || 0^32),
        // deterministic:1, and hexcontext-string = derived PDA.
        let key = MlDsa44Keypair::from_seed(&[0; 32]).unwrap();
        assert_eq!(
            hash(key.public_key()).to_bytes(),
            [
                39, 250, 102, 5, 166, 207, 174, 12, 57, 106, 172, 53, 49, 144, 208, 179, 140, 220,
                19, 25, 78, 201, 34, 76, 37, 38, 234, 54, 198, 62, 64, 20,
            ]
        );
        // Bump 255 lands on-curve for this key, so canonical bump is 254.
        assert!(
            Address::create_typed_signer_address(ML_DSA_44_SCHEME, key.public_key(), 255).is_none()
        );
        assert_eq!(key.bump(), 254);
        assert_eq!(
            key.address().to_bytes(),
            [
                51, 227, 148, 232, 227, 250, 62, 135, 158, 199, 179, 148, 93, 102, 227, 227, 166,
                227, 37, 141, 177, 33, 104, 191, 184, 75, 3, 37, 173, 201, 193, 26,
            ]
        );
        let sig = key.try_sign_typed_message(b"SIMD-0759").unwrap();
        assert_eq!(
            hash(sig.signature_bytes()).to_bytes(),
            [
                33, 212, 13, 131, 170, 234, 130, 248, 236, 86, 238, 125, 128, 95, 64, 153, 227,
                139, 160, 248, 164, 60, 111, 122, 129, 195, 83, 124, 73, 158, 96, 195,
            ]
        );
    }

    #[test]
    fn signing_context_isolates_bumps() {
        let key = MlDsa44Keypair::from_seed(&[1; 32]).unwrap();
        let mut sig = key.try_sign_typed_message(b"message").unwrap();
        assert!(sig.verify(&key.address(), b"message"));

        let on_curve_bump = (0..=u8::MAX)
            .find(|&b| {
                Address::create_typed_signer_address(ML_DSA_44_SCHEME, key.public_key(), b)
                    .is_none()
            })
            .unwrap();
        assert!(MlDsa44Keypair::from_seed(&[1; 32])
            .unwrap()
            .with_bump(on_curve_bump)
            .is_err());

        let other_bump = (0..key.bump())
            .find(|&b| {
                Address::create_typed_signer_address(ML_DSA_44_SCHEME, key.public_key(), b)
                    .is_some()
            })
            .unwrap();
        let other_key = key.with_bump(other_bump).unwrap();
        let TypedSignature::MlDsa44 { bump, .. } = &mut sig else {
            unreachable!()
        };
        *bump = other_bump;
        // Public key + bump now derive other_key.address(), but the signature context does not match.
        assert!(!sig.verify(&other_key.address(), b"message"));
    }

    #[test]
    fn key_file_roundtrip_and_tamper_detection() {
        let key = MlDsa44Keypair::from_seed(&[1; 32]).unwrap();
        let other_bump = (0..key.bump())
            .find(|&b| {
                Address::create_typed_signer_address(ML_DSA_44_SCHEME, key.public_key(), b)
                    .is_some()
            })
            .unwrap();
        let key = key.with_bump(other_bump).unwrap();

        let mut json = Vec::new();
        key.write(&mut json).unwrap();

        let restored = MlDsa44Keypair::read(&mut json.as_slice()).unwrap();
        assert_eq!(restored.bump(), other_bump);
        assert_eq!(restored.address(), key.address());
        assert!(restored
            .try_sign_typed_message(b"message")
            .unwrap()
            .verify(&key.address(), b"message"));

        let mut tampered: serde_json::Value = serde_json::from_slice(&json).unwrap();
        tampered["seed"][0] = 2.into();
        assert!(MlDsa44Keypair::read(&mut tampered.to_string().as_bytes()).is_err());
    }
}
