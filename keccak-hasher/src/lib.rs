//! Hashing with the [keccak] (SHA-3) hash function, and the Keccak-p\[1600\]
//! permutation.
//!
//! [keccak]: https://keccak.team/keccak.html
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(all(feature = "sha3", not(any(target_os = "solana", target_arch = "bpf"))))]
use sha3::{Digest, Keccak256};
pub use solana_hash::{Hash, ParseHashError, HASH_BYTES, MAX_BASE58_LEN};

#[derive(Clone, Default)]
#[cfg(all(feature = "sha3", not(any(target_os = "solana", target_arch = "bpf"))))]
pub struct Hasher {
    hasher: Keccak256,
}

#[cfg(all(feature = "sha3", not(any(target_os = "solana", target_arch = "bpf"))))]
impl Hasher {
    pub fn hash(&mut self, val: &[u8]) {
        self.hasher.update(val);
    }
    pub fn hashv(&mut self, vals: &[&[u8]]) {
        for val in vals {
            self.hash(val);
        }
    }
    pub fn result(self) -> Hash {
        Hash::new_from_array(self.hasher.finalize().into())
    }
}

/// Return a Keccak256 hash for the given data.
#[cfg_attr(any(target_os = "solana", target_arch = "bpf"), inline(always))]
pub fn hashv(vals: &[&[u8]]) -> Hash {
    // Perform the calculation inline, calling this from within a program is
    // not supported
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        #[cfg(feature = "sha3")]
        {
            let mut hasher = Hasher::default();
            hasher.hashv(vals);
            hasher.result()
        }
        #[cfg(not(feature = "sha3"))]
        {
            core::hint::black_box(vals);
            panic!("hashv is only available on target `solana` or with the `sha3` feature enabled on this crate")
        }
    }
    // Call via a system call to perform the calculation
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        let mut hash_result = core::mem::MaybeUninit::<[u8; solana_hash::HASH_BYTES]>::uninit();
        // SAFETY: This is sound as sol_keccak256 always fills all 32 bytes of our hash
        unsafe {
            solana_define_syscall::definitions::sol_keccak256(
                vals as *const _ as *const u8,
                vals.len() as u64,
                hash_result.as_mut_ptr() as *mut u8,
            );
            Hash::new_from_array(hash_result.assume_init())
        }
    }
}

/// Return a Keccak256 hash for the given data.
#[cfg_attr(any(target_os = "solana", target_arch = "bpf"), inline(always))]
pub fn hash(val: &[u8]) -> Hash {
    hashv(&[val])
}

/// The number of `u64` lanes in a Keccak-p\[1600\] state.
pub const KECCAK_P1600_STATE_LANES: usize = 25;

/// The number of rounds applied by [`keccak_p1600`], as defined by SIMD-0579.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounds {
    /// 12 rounds, as used by TurboSHAKE and KangarooTwelve (RFC 9861).
    Turbo = 12,
    /// 24 rounds, i.e. the full Keccak-f\[1600\] permutation, as used by SHA-3
    /// and SHAKE (FIPS 202).
    Full = 24,
}

/// The error returned when converting a round count other than 12 or 24 into
/// [`Rounds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvalidRounds;

impl core::fmt::Display for InvalidRounds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid Keccak-p[1600] round count, expected 12 or 24")
    }
}

impl core::error::Error for InvalidRounds {}

impl TryFrom<u64> for Rounds {
    type Error = InvalidRounds;

    fn try_from(rounds: u64) -> Result<Self, Self::Error> {
        match rounds {
            x if x == Self::Turbo as u64 => Ok(Self::Turbo),
            x if x == Self::Full as u64 => Ok(Self::Full),
            _ => Err(InvalidRounds),
        }
    }
}

impl From<Rounds> for u64 {
    fn from(rounds: Rounds) -> Self {
        rounds as u64
    }
}

/// Apply Keccak-p\[1600, rounds\] to `state` in place.
///
/// Keccak-p\[1600, rounds\] is the Keccak permutation with the last `rounds`
/// round constants of FIPS 202, so [`Rounds::Full`] is Keccak-f\[1600\]. Lane
/// `state[x + 5 * y]` is the Keccak lane `A[x, y]`, with `0 <= x < 5` and
/// `0 <= y < 5`. The byte string of a state, as in FIPS 202 and SIMD-0579, is
/// the concatenation of its lanes in order, each encoded as little-endian.
///
/// On-chain this calls the `sol_keccak_p1600` syscall (SIMD-0579). The
/// syscall is behind a runtime feature gate. Until it is activated on a
/// cluster, calls to this function fail, and deploying a program that uses it
/// may be rejected.
///
/// # Panics
///
/// Off-chain, panics unless the `keccak` or `sha3` Cargo feature of this crate
/// is enabled.
#[cfg_attr(any(target_os = "solana", target_arch = "bpf"), inline(always))]
pub fn keccak_p1600(state: &mut [u64; KECCAK_P1600_STATE_LANES], rounds: Rounds) {
    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        #[cfg(feature = "keccak")]
        {
            keccak::p1600(state, rounds as usize);
        }
        #[cfg(not(feature = "keccak"))]
        {
            core::hint::black_box((state, rounds));
            panic!("keccak_p1600 is only available on target `solana` or with the `keccak` or `sha3` feature enabled on this crate")
        }
    }
    // Call via a system call to perform the calculation
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        // SAFETY: `state` is a valid, aligned and writable pointer to exactly
        // 25 `u64` lanes, and `rounds` is 12 or 24. The syscall permutes that
        // range in place. It returns 0 or aborts the VM, so the return value
        // carries no information.
        unsafe {
            solana_define_syscall::definitions::sol_keccak_p1600(state.as_mut_ptr(), rounds as u64);
        }
    }
}
