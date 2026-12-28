#![cfg(feature = "bytemuck")]

use {
    bytemuck::Pod,
    solana_bls_signatures::{
        proof_of_possession::{ProofOfPossession, ProofOfPossessionCompressed},
        pubkey::{Pubkey, PubkeyCompressed},
        signature::{Signature, SignatureCompressed},
    },
    static_assertions::{assert_impl_all, assert_not_impl_any},
};

macro_rules! assert_pod_but_not_in_option {
    ($($ty:ty),* $(,)?) => {
        $(
            assert_impl_all!($ty: Pod);
            // The discriminant of the `Option` is only valid for some bit patterns.
            assert_not_impl_any!(Option<$ty>: Pod);
        )*
    };
}

assert_pod_but_not_in_option!(
    ProofOfPossession,
    ProofOfPossessionCompressed,
    Pubkey,
    PubkeyCompressed,
    Signature,
    SignatureCompressed,
);
