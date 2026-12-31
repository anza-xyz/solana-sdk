//! Concrete implementation of an ML-DSA-44 [`TypedSigner`] ([SIMD-0759]).
//!
//! A keypair is derived from a 32-byte secret seed:
//!
//! ```text
//! xi = sha256("solana-ml-dsa-44-key-derive-v1" || seed)
//! (public_key, private_key) = ML-DSA.KeyGen_internal(xi)
//! (address, bump) = find_address::<MlDsa44>(public_key)
//! ```
//!
//! where `ML-DSA.KeyGen_internal` is Algorithm 6 of [FIPS 204] and
//! [`find_address`] finds the signer's typed signer address. Every step is a
//! fixed, deterministic function, so a seed restores the same address in any
//! wallet.
//!
//! [SIMD-0759]: https://github.com/solana-foundation/solana-improvement-documents/pull/759
//! [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use {
    alloc::string::String,
    core::fmt,
    ml_dsa::ExpandedSigningKey,
    solana_signer::SignerError,
    solana_typed_signature::{
        find_address, DerivedSignature, DerivedSignatureScheme, MlDsa44, MlDsa44Signature,
        SignatureScheme,
    },
    zeroize::Zeroizing,
};
#[cfg(feature = "std")]
use {
    alloc::{boxed::Box, string::ToString, vec::Vec},
    solana_signer::{EncodableKey, EncodableKeypair},
    std::{
        error,
        io::{Read, Write},
        path::Path,
    },
};
pub use {
    solana_address::Address,
    solana_signature::error::Error as SignatureError,
    solana_typed_signature::{MlDsa44PublicKey, TypedSignature, TypedSigner},
};

/// Domain separator for deriving the ML-DSA-44 key generation seed from a
/// secret seed.
pub const KEY_DERIVATION_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";

/// Number of bytes in a serialized keypair: its secret seed followed by its
/// address.
pub const KEYPAIR_LENGTH: usize = 64;

/// An ML-DSA-44 keypair, derived from a secret seed.
pub struct MlDsa44Keypair {
    seed: Zeroizing<[u8; MlDsa44Keypair::SECRET_KEY_LENGTH]>,
    signing_key: ExpandedSigningKey<ml_dsa::MlDsa44>,
    public_key: MlDsa44PublicKey,
    address: Address,
    bump: u8,
}

impl MlDsa44Keypair {
    /// Number of bytes in a secret seed.
    pub const SECRET_KEY_LENGTH: usize = 32;

    /// Constructs a new, random `MlDsa44Keypair` using `OsRng`.
    #[cfg(feature = "rand")]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let seed = Zeroizing::new(rand::random::<[u8; Self::SECRET_KEY_LENGTH]>());
        Self::new_from_array(*seed)
    }

    /// Constructs a new `MlDsa44Keypair` from a secret seed.
    pub fn new_from_array(seed: [u8; Self::SECRET_KEY_LENGTH]) -> Self {
        let seed = Zeroizing::new(seed);
        let xi = Zeroizing::new(
            solana_sha256_hasher::hashv(&[KEY_DERIVATION_DOMAIN, seed.as_ref()]).to_bytes(),
        );
        let signing_key = ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(&(*xi).into());
        let public_key = MlDsa44PublicKey::from(<[u8; MlDsa44::PUBLIC_KEY_SIZE]>::from(
            signing_key.verifying_key().encode(),
        ));
        // No bump derives an off-curve address with probability about 2^-256.
        let (address, bump) =
            find_address::<MlDsa44>(&public_key).expect("an off-curve typed signer address");
        Self {
            seed,
            signing_key,
            public_key,
            address,
            bump,
        }
    }

    /// Returns this `MlDsa44Keypair` as a byte array: its secret seed followed
    /// by its address.
    pub fn to_bytes(&self) -> [u8; KEYPAIR_LENGTH] {
        let mut bytes = [0u8; KEYPAIR_LENGTH];
        let (seed, address) = bytes.split_at_mut(Self::SECRET_KEY_LENGTH);
        seed.copy_from_slice(self.seed.as_ref());
        address.copy_from_slice(self.address.as_ref());
        bytes
    }

    /// Recovers an `MlDsa44Keypair` from a base58-encoded string.
    pub fn try_from_base58_string(s: &str) -> Result<Self, SignatureError> {
        let mut buf = Zeroizing::new([0u8; KEYPAIR_LENGTH]);
        five8::decode_64(s, &mut buf).map_err(SignatureError::from_source)?;
        Self::try_from(&buf[..])
    }

    /// Recovers an `MlDsa44Keypair` from a base58-encoded string.
    ///
    /// # Panics
    ///
    /// Panics if given a malformed base58 string, or if the contents of the
    /// encoded string is invalid keypair data.
    pub fn from_base58_string(s: &str) -> Self {
        Self::try_from_base58_string(s).unwrap()
    }

    /// Returns this `MlDsa44Keypair` as a base58-encoded string.
    pub fn to_base58_string(&self) -> String {
        let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let len = five8::encode_64(&self.to_bytes(), &mut out);
        out[..usize::from(len)]
            .iter()
            .map(|&b| char::from(b))
            .collect()
    }

    /// Returns this `MlDsa44Keypair`'s secret seed.
    pub fn secret_bytes(&self) -> &[u8; Self::SECRET_KEY_LENGTH] {
        &self.seed
    }

    /// Returns this `MlDsa44Keypair`'s ML-DSA-44 public key.
    pub fn public_key(&self) -> &MlDsa44PublicKey {
        &self.public_key
    }

    /// Returns this `MlDsa44Keypair`'s typed signer address.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Returns the canonical bump of this `MlDsa44Keypair`'s address.
    pub fn bump(&self) -> u8 {
        self.bump
    }

    /// Signs `message`, returning its typed signature.
    ///
    /// Signs with the deterministic variant of `ML-DSA.Sign` ([FIPS 204],
    /// Algorithm 2), with this keypair's address as the context string.
    ///
    /// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
    pub fn sign_message(&self, message: &[u8]) -> TypedSignature {
        let signature = self
            .signing_key
            .sign_deterministic(message, self.address.as_ref())
            .expect("a 32-byte context is within the 255-byte limit");
        TypedSignature::from(DerivedSignature::<MlDsa44> {
            bump: self.bump,
            public_key: self.public_key.clone(),
            signature: MlDsa44Signature::from(<[u8; MlDsa44::SIGNATURE_SIZE]>::from(
                signature.encode(),
            )),
        })
    }

    /// Allows `MlDsa44Keypair` cloning.
    ///
    /// Note that the `Clone` trait is intentionally unimplemented because
    /// making a second copy of sensitive secret keys in memory is usually a bad
    /// idea.
    ///
    /// Only use this in tests or when strictly required.
    pub fn insecure_clone(&self) -> Self {
        Self::new_from_array(*self.seed)
    }
}

impl TryFrom<&[u8]> for MlDsa44Keypair {
    type Error = SignatureError;

    /// Recovers an `MlDsa44Keypair` from its secret seed followed by its
    /// address, checking that the seed derives the address.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let keypair_bytes: &[u8; KEYPAIR_LENGTH] = bytes.try_into().map_err(|_| {
            SignatureError::from_source(String::from(
                "candidate keypair byte array is the wrong length",
            ))
        })?;
        let (seed, address) = keypair_bytes.split_at(Self::SECRET_KEY_LENGTH);
        let seed = Zeroizing::new(
            <[u8; Self::SECRET_KEY_LENGTH]>::try_from(seed)
                .expect("secret seed length is checked above"),
        );
        let keypair = Self::new_from_array(*seed);
        if keypair.address.as_ref() != address {
            return Err(SignatureError::from_source(String::from(
                "keypair bytes do not specify same address as derived from their secret seed",
            )));
        }
        Ok(keypair)
    }
}

impl TypedSigner for MlDsa44Keypair {
    fn try_address(&self) -> Result<Address, SignerError> {
        Ok(self.address())
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError> {
        Ok(self.sign_message(message))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

impl TypedSigner for &MlDsa44Keypair {
    fn try_address(&self) -> Result<Address, SignerError> {
        (**self).try_address()
    }

    fn try_sign_typed_message(&self, message: &[u8]) -> Result<TypedSignature, SignerError> {
        (**self).try_sign_typed_message(message)
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

impl<T> PartialEq<T> for MlDsa44Keypair
where
    T: TypedSigner,
{
    fn eq(&self, other: &T) -> bool {
        other
            .try_address()
            .is_ok_and(|address| address == self.address)
    }
}

impl fmt::Debug for MlDsa44Keypair {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("MlDsa44Keypair")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl EncodableKey for MlDsa44Keypair {
    fn read<R: Read>(reader: &mut R) -> Result<Self, Box<dyn error::Error>> {
        read_keypair(reader)
    }

    fn write<W: Write>(&self, writer: &mut W) -> Result<String, Box<dyn error::Error>> {
        write_keypair(self, writer)
    }
}

#[cfg(feature = "std")]
impl EncodableKeypair for MlDsa44Keypair {
    type Pubkey = Address;

    /// Returns the keypair's address.
    fn encodable_pubkey(&self) -> Self::Pubkey {
        self.address()
    }
}

/// Reads a JSON-encoded `MlDsa44Keypair` from a `Reader` implementor.
#[cfg(feature = "std")]
pub fn read_keypair<R: Read>(reader: &mut R) -> Result<MlDsa44Keypair, Box<dyn error::Error>> {
    let mut buffer = Zeroizing::new(String::new());
    reader.read_to_string(&mut buffer)?;
    let contents = buffer
        .trim()
        .strip_prefix('[')
        .and_then(|contents| contents.strip_suffix(']'))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Input must be a JSON array",
            )
        })?;
    let mut bytes = Zeroizing::new([0u8; KEYPAIR_LENGTH]);
    let mut len = 0usize;
    for element in contents.split(',') {
        let byte = bytes.get_mut(len).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                std::format!("Expected {KEYPAIR_LENGTH} elements, found more"),
            )
        })?;
        *byte = element.trim().parse()?;
        len = len.saturating_add(1);
    }
    if len != KEYPAIR_LENGTH {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            std::format!("Expected {KEYPAIR_LENGTH} elements, found {len}"),
        )
        .into());
    }
    MlDsa44Keypair::try_from(&bytes[..]).map_err(|e| std::io::Error::other(e.to_string()).into())
}

/// Reads an `MlDsa44Keypair` from a file.
#[cfg(feature = "std")]
pub fn read_keypair_file<F: AsRef<Path>>(path: F) -> Result<MlDsa44Keypair, Box<dyn error::Error>> {
    MlDsa44Keypair::read_from_file(path)
}

/// Writes an `MlDsa44Keypair` to a `Write` implementor with JSON-encoding.
#[cfg(feature = "std")]
pub fn write_keypair<W: Write>(
    keypair: &MlDsa44Keypair,
    writer: &mut W,
) -> Result<String, Box<dyn error::Error>> {
    let bytes = Zeroizing::new(keypair.to_bytes());
    let elements: Vec<String> = bytes.iter().map(ToString::to_string).collect();
    let json = std::format!("[{}]", elements.join(","));
    writer.write_all(json.as_bytes())?;
    Ok(json)
}

/// Writes an `MlDsa44Keypair` to a file with JSON-encoding.
#[cfg(feature = "std")]
pub fn write_keypair_file<F: AsRef<Path>>(
    keypair: &MlDsa44Keypair,
    outfile: F,
) -> Result<String, Box<dyn error::Error>> {
    keypair.write_to_file(outfile)
}

#[cfg(all(test, feature = "rand", feature = "std"))]
mod tests {
    use {
        super::*,
        solana_typed_signature::{derive_address, TypedSigners},
        std::{format, fs, vec::Vec},
    };

    fn test_seed() -> [u8; MlDsa44Keypair::SECRET_KEY_LENGTH] {
        core::array::from_fn(|i| i as u8)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Fixed vectors for the seed-to-address chain, for checking independent
    /// implementations. The seed is `00 01 .. 1f`.
    #[test]
    fn test_seed_to_address_vectors() {
        let seed = test_seed();
        let keypair = MlDsa44Keypair::new_from_array(seed);
        assert_eq!(
            hex(&solana_sha256_hasher::hashv(&[KEY_DERIVATION_DOMAIN, &seed]).to_bytes()),
            "47d2ad5170ff3f2347201aafaf3f0897a63a2732f30c950f515a9c5f60b128b2"
        );
        assert_eq!(
            hex(solana_sha256_hasher::hash(keypair.public_key().as_ref()).as_ref()),
            "7b23206e4dcccb0e31ebf5983ea3690ef755e204341c8e726e7f8ec177869ca7"
        );
        assert_eq!(
            keypair.address().to_string(),
            "ANs5WiVVQwFjf89gEkMyDbSHCfKm2UznpRjMCkhfaRGz"
        );
        assert_eq!(keypair.bump(), 253);
        assert_eq!(
            derive_address::<MlDsa44>(keypair.bump(), keypair.public_key()),
            Some(keypair.address())
        );
    }

    #[test]
    fn test_keypair() {
        let keypair = MlDsa44Keypair::new();
        assert_eq!(keypair, keypair.insecure_clone());
        assert_ne!(keypair, MlDsa44Keypair::new());
        assert_eq!(keypair.try_address(), Ok(keypair.address()));
        assert!(!keypair.address().is_on_curve());
    }

    #[test]
    fn test_sign_message() {
        let keypair = MlDsa44Keypair::new();
        let signature = keypair.sign_message(b"message");
        assert_eq!(signature.derived_address(), Some(keypair.address()));
        assert!(signature.verify(&keypair.address(), b"message"));
        assert!(!signature.verify(&keypair.address(), b"other"));
        // Signing is deterministic.
        assert_eq!(signature, keypair.sign_message(b"message"));
        assert_eq!(keypair.try_sign_typed_message(b"message"), Ok(signature));
    }

    #[test]
    fn test_typed_signers() {
        let a = MlDsa44Keypair::new();
        let b = MlDsa44Keypair::new();
        assert_eq!(
            [&a, &b].try_addresses(),
            Ok([a.address(), b.address()].to_vec())
        );
        let signers: [&dyn TypedSigner; 2] = [&a, &b];
        let signatures = TypedSigners::try_sign_typed_message(&signers, b"message").unwrap();
        assert!(signatures[0].verify(&a.address(), b"message"));
        assert!(signatures[1].verify(&b.address(), b"message"));
    }

    #[test]
    fn test_try_from_bytes() {
        let keypair = MlDsa44Keypair::new();
        let bytes = keypair.to_bytes();
        assert_eq!(&bytes[..32], keypair.secret_bytes());
        assert_eq!(&bytes[32..], keypair.address().as_ref());
        assert_eq!(MlDsa44Keypair::try_from(&bytes[..]).unwrap(), keypair);

        assert!(MlDsa44Keypair::try_from(&bytes[..63]).is_err());
        let mut wrong_address = bytes;
        wrong_address[63] ^= 1;
        assert!(MlDsa44Keypair::try_from(&wrong_address[..]).is_err());
    }

    #[test]
    fn test_base58() {
        let keypair = MlDsa44Keypair::new();
        let encoded = keypair.to_base58_string();
        assert_eq!(MlDsa44Keypair::from_base58_string(&encoded), keypair);
        assert!(MlDsa44Keypair::try_from_base58_string("invalid").is_err());
    }

    #[test]
    fn test_write_and_read_keypair() {
        let keypair = MlDsa44Keypair::new();
        let mut buffer = Vec::new();
        let json = write_keypair(&keypair, &mut buffer).unwrap();
        assert_eq!(buffer, json.as_bytes());
        let bytes: Vec<u8> = serde_json::from_str(&json).unwrap();
        assert_eq!(bytes, keypair.to_bytes());
        assert_eq!(read_keypair(&mut buffer.as_slice()).unwrap(), keypair);

        assert!(read_keypair(&mut &b"1,2,3"[..]).is_err());
        assert!(read_keypair(&mut &b"[1,2,3]"[..]).is_err());
        let too_long = format!("[{}]", ["0"; KEYPAIR_LENGTH + 1].join(","));
        assert!(read_keypair(&mut too_long.as_bytes()).is_err());
    }

    #[test]
    fn test_write_keypair_file() {
        let dir = std::env::temp_dir().join(format!(
            "ml-dsa-keypair-{}",
            MlDsa44Keypair::new().address()
        ));
        let outfile = dir.join("keypair.json");
        let keypair = MlDsa44Keypair::new();
        write_keypair_file(&keypair, &outfile).unwrap();
        assert_eq!(read_keypair_file(&outfile).unwrap(), keypair);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&outfile).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_ed25519_keypair_bytes_are_rejected() {
        // Both keypair formats are 64 bytes, but neither parses as the other.
        let keypair = MlDsa44Keypair::new();
        let ed25519 = solana_keypair::Keypair::new();
        assert!(MlDsa44Keypair::try_from(&ed25519.to_bytes()[..]).is_err());
        assert!(solana_keypair::Keypair::try_from(&keypair.to_bytes()[..]).is_err());
    }
}
