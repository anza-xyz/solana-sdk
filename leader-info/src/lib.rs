//! API for retrieving the leaders of the current slot.
//!
//! On-chain programs can use this API to read the identity and vote account
//! of the block producers for the current slot, using the `sol_get_leaders`
//! syscall defined in [SIMD-0558].
//!
//! [SIMD-0558]: https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0558-leader-info-syscall.md
#![cfg_attr(docsrs, feature(doc_cfg))]
#![no_std]

#[cfg(feature = "bytemuck")]
use bytemuck_derive::{Pod, Zeroable};
use solana_address::Address;

/// A block producer of the current slot.
///
/// This is the layout of one entry written by the `sol_get_leaders` syscall.
#[repr(C)]
#[cfg_attr(feature = "bytemuck", derive(Pod, Zeroable))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeaderInfo {
    /// Identity of the leader.
    pub identity: Address,
    /// Vote account of the leader.
    pub vote: Address,
}

impl LeaderInfo {
    /// Size of [`LeaderInfo`] in bytes, as written by the syscall.
    pub const SIZE: usize = 64;
}

const _: () = assert!(core::mem::size_of::<LeaderInfo>() == LeaderInfo::SIZE);
const _: () = assert!(core::mem::align_of::<LeaderInfo>() == 1);

/// Get the leaders of the current slot.
///
/// Fills `leaders` from the front and returns how many leaders the slot has.
/// That number can be larger than `leaders.len()`, in which case only the first
/// `leaders.len()` were written. Entries past the returned number are left
/// unchanged.
///
/// A slot currently always has one leader, but programs should not rely on it.
///
/// The syscall aborts the program if `leaders` is in the input region, for
/// example inside account data.
///
/// Off-chain builds have no runtime to query, so they return 0 and leave
/// `leaders` unchanged.
pub fn get_leaders(leaders: &mut [LeaderInfo]) -> usize {
    #[cfg(any(target_os = "solana", target_arch = "bpf"))]
    {
        // SAFETY: `leaders` is valid for writes of `leaders.len()` entries, and
        // the syscall writes at most that many. Any bytes are a valid
        // `LeaderInfo`.
        let leader_count = unsafe {
            solana_define_syscall::definitions::sol_get_leaders(
                leaders.as_mut_ptr() as *mut u8,
                leaders.len() as u64,
            )
        };
        leader_count as usize
    }

    #[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
    {
        core::hint::black_box(leaders);
        0
    }
}

#[cfg(test)]
mod tests {
    use {super::*, core::mem::offset_of};

    #[test]
    fn test_layout_matches_simd_0558() {
        assert_eq!(offset_of!(LeaderInfo, identity), 0);
        assert_eq!(offset_of!(LeaderInfo, vote), 32);
    }

    #[test]
    fn test_get_leaders_off_chain() {
        let leader = LeaderInfo {
            identity: Address::new_from_array([1; 32]),
            vote: Address::new_from_array([2; 32]),
        };
        let mut leaders = [leader];
        assert_eq!(get_leaders(&mut leaders), 0);
        assert_eq!(leaders, [leader]);
    }
}
