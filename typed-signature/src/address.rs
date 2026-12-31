//! Typed signer addresses.

use {
    crate::scheme::DerivedSignatureScheme, solana_address::Address, solana_sdk_ids::system_program,
};

/// Seed prefixing the seeds of every typed signer address.
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";

/// Derives the address of the signer with `public_key` under scheme `S`.
///
/// The address is the System Program derived address:
///
/// ```text
/// create_program_address(
///     &[b"typed-signer", &[S::ID], &sha256(public_key), &[bump]],
///     &system_program::ID,
/// )
/// ```
///
/// Returns `None` if the derived address is on-curve, as no signature can
/// authorize it.
pub fn derive_address<S: DerivedSignatureScheme>(
    bump: u8,
    public_key: &S::PublicKey,
) -> Option<Address> {
    let public_key_hash = solana_sha256_hasher::hash(public_key.as_ref());
    Address::create_program_address(
        &[
            TYPED_SIGNER_SEED,
            &[S::ID],
            public_key_hash.as_ref(),
            &[bump],
        ],
        &system_program::ID,
    )
    .ok()
}

/// Finds the address and canonical bump of the signer with `public_key` under
/// scheme `S`.
///
/// The canonical bump is the largest that derives an off-curve address (see
/// [`derive_address`]). Returns `None` in the statistically improbable event
/// that no bump does.
pub fn find_address<S: DerivedSignatureScheme>(public_key: &S::PublicKey) -> Option<(Address, u8)> {
    let public_key_hash = solana_sha256_hasher::hash(public_key.as_ref());
    Address::try_find_program_address(
        &[TYPED_SIGNER_SEED, &[S::ID], public_key_hash.as_ref()],
        &system_program::ID,
    )
}
