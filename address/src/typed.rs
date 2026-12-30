//! SIMD-0759 typed signer address derivation.

use {
    crate::{Address, TYPED_SIGNER_SEED},
    solana_sha256_hasher::hash,
};

// `solana-sdk-ids` depends on this crate; the System Program ID is 32 zero bytes.
const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);
const ED25519_SCHEME: u8 = 0;

impl Address {
    /// Derives a SIMD-0759 typed signer address for a non-Ed25519 signature scheme and bump.
    ///
    /// Returns `None` for Ed25519 (`scheme == 0`, whose address is its public key directly)
    /// or if the derived address falls on the Ed25519 curve.
    pub fn create_typed_signer_address(scheme: u8, public_key: &[u8], bump: u8) -> Option<Self> {
        if scheme == ED25519_SCHEME {
            return None;
        }
        Self::derive_typed_signer_from_hash(scheme, hash(public_key).as_ref(), bump)
    }

    /// Finds the canonical (largest) bump in `0..=255` and off-curve address for a
    /// non-Ed25519 typed signer.
    ///
    /// Returns `None` for Ed25519 (`scheme == 0`) or if no bump yields an off-curve address.
    pub fn find_typed_signer_address(scheme: u8, public_key: &[u8]) -> Option<(Self, u8)> {
        if scheme == ED25519_SCHEME {
            return None;
        }
        let key_hash = hash(public_key);
        (0..=u8::MAX).rev().find_map(|bump| {
            Self::derive_typed_signer_from_hash(scheme, key_hash.as_ref(), bump)
                .map(|address| (address, bump))
        })
    }

    fn derive_typed_signer_from_hash(scheme: u8, key_hash: &[u8], bump: u8) -> Option<Self> {
        Self::create_program_address(
            &[TYPED_SIGNER_SEED, &[scheme], key_hash, &[bump]],
            &SYSTEM_PROGRAM_ID,
        )
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use crate::Address;

    #[test]
    fn typed_signer_address_derivation() {
        let public_key = [42u8; 64];
        assert!(Address::find_typed_signer_address(0, &public_key).is_none());
        assert!(Address::create_typed_signer_address(0, &public_key, 255).is_none());

        let (address, bump) = Address::find_typed_signer_address(1, &public_key).unwrap();
        assert!(!address.is_on_curve());
        assert_eq!(
            Address::create_typed_signer_address(1, &public_key, bump),
            Some(address)
        );
        // Every larger bump must have landed on-curve.
        for higher_bump in bump.saturating_add(1)..=u8::MAX {
            if higher_bump != bump {
                assert!(
                    Address::create_typed_signer_address(1, &public_key, higher_bump).is_none()
                );
            }
        }
        // Scheme commits to the address.
        assert_ne!(
            Address::create_typed_signer_address(2, &public_key, bump),
            Some(address)
        );
    }
}
