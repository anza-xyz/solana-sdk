#[cfg(feature = "stable-abi")]
use solana_frozen_abi_macro::{AbiExample, StableAbi, StableAbiSample};
#[cfg(all(feature = "wincode", target_endian = "little"))]
use wincode::ZeroCopy;
use {
    super::BLS_PUBLIC_KEY_COMPRESSED_SIZE,
    crate::{
        error::VoteError,
        state::{BlockTimestamp, VoteInitV2, VoteStateV4, MAX_EPOCH_CREDITS_HISTORY},
    },
    solana_clock::{Clock, Epoch, Slot},
    solana_instruction_error::InstructionError,
    solana_nullable::{MaybeNull, Nullable},
    solana_pubkey::Pubkey,
    std::{
        cmp::Ordering,
        mem::{offset_of, size_of},
    },
};

/// Discriminate between the different vote state versions.
pub const VOTE_STATE_V5_DISCRIMINANT: u32 = 4;
/// The actual vote state v5 size.  Note that this is actually larger than `size_of::<VoteStateV5>()`.
/// The tail is padded with 0 to allow for adding fields in the future.
pub const VOTE_STATE_V5_SIZE: usize = 951;
/// Maximum number of entries in the various commissions related arrays.
pub const MAX_ACCUMULATED_LAMPORTS: usize = 5;

/// Version 5 of VoteState as defined in
/// [SIMD](https://github.com/solana-foundation/solana-improvement-documents/pull/701).
///
/// Use constructors `from_account_data_ref` and `from_account_data_mut` for zero-copy access
/// when the memory is aligned and `from_account_data_unaligned` for an owned copy when the memory
/// is not aligned.
#[repr(C)]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct VoteStateV5 {
    /// The vote state v5 tag.
    discriminant: u32,
    /// The node that owns this account.
    pub node_pubkey: Pubkey,
    /// The signer for withdrawals.
    pub authorized_withdrawer: Pubkey,
    /// The collector account for inflation rewards.
    pub inflation_rewards_collector: Pubkey,
    /// The collector account for block revenue.
    pub block_revenue_collector: Pubkey,
    /// Location of the validator based on [SIMD](https://github.com/solana-foundation/solana-improvement-documents/pull/674).
    pub location: Location,
    /// Reward amount pending distribution to stake delegators.
    pub pending_delegator_rewards: u64,
    /// Compressed BLS pubkey.
    pub bls_pubkey_compressed: [u8; BLS_PUBLIC_KEY_COMPRESSED_SIZE],
    /// The latest slot that this validator voted in.
    pub latest_vote: MaybeNull<NullableSlot>,
    /// The latest root that this validator has observed.
    pub root_slot: MaybeNull<NullableSlot>,
    pub last_timestamp: BlockTimestamp,
    authorized_voter: AuthorizedVoter,
    pub inflation_rewards_commission_bps: Commission,
    pub block_revenue_commission_bps: Commission,
    /// Number of entries in `accumulated_lamports`.
    accumulated_lamports_len: u32,
    /// List of lamports that the validator has accumulated in rewards but have not yet been paid out.
    /// Entries are packed from the left with trailing zeros
    accumulated_lamports: [AccumulatedLamports; MAX_ACCUMULATED_LAMPORTS],
}

#[cfg(feature = "wincode")]
impl VoteStateV5 {
    /// Returns a mutable view returning error if the memory is not aligned.
    ///
    /// WARN: this assumes that the state is valid.  Future accesses may panic if not.
    #[cfg(target_endian = "little")]
    pub fn from_account_data_mut(bytes: &mut [u8]) -> Result<&mut Self, InstructionError> {
        Self::from_account_data_ref(bytes)?;
        ZeroCopy::from_bytes_mut(&mut bytes[..size_of::<Self>()])
            .map_err(|_| InstructionError::InvalidAccountData)
    }

    /// Returns an immutable view returning error if the memory is not aligned.
    ///
    /// WARN: this assumes that the state is valid.  Future accesses may panic if not.
    #[cfg(target_endian = "little")]
    pub fn from_account_data_ref(bytes: &[u8]) -> Result<&Self, InstructionError> {
        let bytes = Self::pre_checks(bytes)?;
        let state: &VoteStateV5 =
            ZeroCopy::from_bytes(bytes).map_err(|_| InstructionError::InvalidAccountData)?;
        Ok(state)
    }

    /// Returns an owned copy when the memory is not aligned.
    ///
    /// WARN: this assumes that the state is valid.  Future accesses may panic if not.
    pub fn from_account_data_unaligned(bytes: &[u8]) -> Result<Self, InstructionError> {
        let bytes = Self::pre_checks(bytes)?;
        let state: VoteStateV5 =
            wincode::deserialize(bytes).map_err(|_| InstructionError::InvalidAccountData)?;
        Ok(state)
    }

    /// Writes the full state into `buf`.  `buf` need not be aligned.
    pub fn write_account_data(&self, buf: &mut [u8]) -> Result<(), InstructionError> {
        if buf.len() != VOTE_STATE_V5_SIZE {
            return Err(InstructionError::InvalidArgument);
        }
        let (prefix, tail) = buf.split_at_mut(size_of::<Self>());
        wincode::serialize_into(prefix, self).map_err(|_| InstructionError::InvalidArgument)?;
        tail.fill(0);
        Ok(())
    }
}

impl VoteStateV5 {
    pub fn is_correct_size_and_initialized(bytes: &[u8]) -> bool {
        Self::pre_checks(bytes).is_ok()
    }

    pub fn new(
        vote_init: &VoteInitV2,
        inflation_rewards_collector: Pubkey,
        block_revenue_collector: Pubkey,
        clock: &Clock,
        location: Location,
    ) -> Self {
        Self {
            discriminant: VOTE_STATE_V5_DISCRIMINANT,
            node_pubkey: vote_init.node_pubkey,
            authorized_withdrawer: vote_init.authorized_withdrawer,
            inflation_rewards_collector,
            block_revenue_collector,
            location,
            pending_delegator_rewards: 0,
            bls_pubkey_compressed: vote_init.authorized_voter_bls_pubkey,
            latest_vote: MaybeNull::default(),
            root_slot: MaybeNull::default(),
            last_timestamp: BlockTimestamp::default(),
            authorized_voter: AuthorizedVoter {
                epoch: clock.epoch,
                pubkey: vote_init.authorized_voter,
            },
            inflation_rewards_commission_bps: Commission::new(
                vote_init.inflation_rewards_commission_bps,
            ),
            block_revenue_commission_bps: Commission::new(vote_init.block_revenue_commission_bps),
            accumulated_lamports_len: 0,
            accumulated_lamports: std::array::from_fn(|_| AccumulatedLamports::default()),
        }
    }

    pub fn from_v4(
        clock: &Clock,
        vote_state_v4: VoteStateV4,
        location: Location,
    ) -> Result<Self, InstructionError> {
        let bls_pubkey_compressed = vote_state_v4
            .bls_pubkey_compressed
            .ok_or(InstructionError::InvalidAccountData)?;

        // V5 stores a single authorized voter: keep the one active in the current epoch
        let authorized_voter = vote_state_v4
            .authorized_voters
            .iter()
            .rev()
            .find(|(&epoch, _)| epoch <= clock.epoch)
            .map(|(&epoch, &pubkey)| AuthorizedVoter { epoch, pubkey })
            .ok_or(InstructionError::InvalidAccountData)?;

        let credits = &vote_state_v4.epoch_credits;
        // runtime should ensure that v4 does not have more than these many entries.
        // Just a sanity check.
        if credits.len() > MAX_EPOCH_CREDITS_HISTORY {
            return Err(InstructionError::InvalidAccountData);
        }
        let recent_credits = &credits[credits.len().saturating_sub(MAX_ACCUMULATED_LAMPORTS)..];
        let mut accumulated_lamports = [AccumulatedLamports::default(); MAX_ACCUMULATED_LAMPORTS];
        for (entry, &(epoch, lamports, prev_lamports)) in
            accumulated_lamports.iter_mut().zip(recent_credits)
        {
            *entry = AccumulatedLamports {
                epoch,
                lamports,
                prev_lamports,
            };
        }

        let latest_vote = vote_state_v4
            .votes
            .back()
            .map_or(NullableSlot::NONE, |vote| NullableSlot(vote.slot()));
        let root_slot = vote_state_v4
            .root_slot
            .map_or(NullableSlot::NONE, NullableSlot);

        Ok(Self {
            discriminant: VOTE_STATE_V5_DISCRIMINANT,
            node_pubkey: vote_state_v4.node_pubkey,
            authorized_withdrawer: vote_state_v4.authorized_withdrawer,
            inflation_rewards_collector: vote_state_v4.inflation_rewards_collector,
            block_revenue_collector: vote_state_v4.block_revenue_collector,
            location,
            pending_delegator_rewards: vote_state_v4.pending_delegator_rewards,
            bls_pubkey_compressed,
            latest_vote: latest_vote.into(),
            root_slot: root_slot.into(),
            last_timestamp: vote_state_v4.last_timestamp,
            authorized_voter,
            inflation_rewards_commission_bps: Commission::new(
                vote_state_v4.inflation_rewards_commission_bps,
            ),
            block_revenue_commission_bps: Commission::new(
                vote_state_v4.block_revenue_commission_bps,
            ),
            accumulated_lamports_len: recent_credits.len() as u32,
            accumulated_lamports,
        })
    }

    pub fn authorized_voter(&self) -> &AuthorizedVoter {
        &self.authorized_voter
    }

    pub fn set_authorized_voter(
        &mut self,
        target_epoch: Epoch,
        pubkey: Pubkey,
    ) -> Result<(), InstructionError> {
        match target_epoch.cmp(&self.authorized_voter.epoch) {
            Ordering::Less => Err(InstructionError::InvalidArgument),
            Ordering::Equal => Err(VoteError::TooSoonToReauthorize.into()),
            Ordering::Greater => {
                self.authorized_voter = AuthorizedVoter {
                    epoch: target_epoch,
                    pubkey,
                };
                Ok(())
            }
        }
    }

    pub fn accumulated_lamports_ref(&self) -> Result<AccumulatedLamportsRef<'_>, InstructionError> {
        AccumulatedLamportsRef::new(&self.accumulated_lamports, self.accumulated_lamports_len)
    }

    pub fn accumulated_lamports_mut(
        &mut self,
    ) -> Result<AccumulatedLamportsMut<'_>, InstructionError> {
        AccumulatedLamportsMut::new(
            &mut self.accumulated_lamports,
            &mut self.accumulated_lamports_len,
        )
    }

    fn pre_checks(bytes: &[u8]) -> Result<&[u8; VOTE_STATE_V5_SIZE], InstructionError> {
        let bytes: &[u8; VOTE_STATE_V5_SIZE] = bytes
            .try_into()
            .map_err(|_| InstructionError::InvalidAccountData)?;
        let discriminant_bytes = bytes[..4].try_into().expect("checked length above");
        let discriminant = u32::from_le_bytes(discriminant_bytes);
        if discriminant != VOTE_STATE_V5_DISCRIMINANT {
            return Err(InstructionError::InvalidAccountData);
        }
        Ok(bytes)
    }
}

#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct NullableSlot(pub Slot);

impl Nullable for NullableSlot {
    const NONE: Self = Self(Slot::MAX);
}

#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct NullableEpoch(pub Epoch);

impl Nullable for NullableEpoch {
    const NONE: Self = Self(Epoch::MAX);
}

#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct NullableRank(pub u16);

impl Nullable for NullableRank {
    const NONE: Self = Self(u16::MAX);
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct AuthorizedVoter {
    pub epoch: u64,
    pub pubkey: Pubkey,
}

/// Stores the commission in basis-points.  It can be set above 100% but will be clamped to 100%
/// for reward calculations.
#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct Commission(u16);

impl Commission {
    pub fn new(commission: u16) -> Self {
        Self(commission)
    }

    /// Returns the actual commission stored even if above 100%.
    pub fn get_unclamped(&self) -> u16 {
        self.0
    }

    /// Returns commission clamped to 100%.
    pub fn get_clamped(&self) -> u16 {
        self.0.min(10_000)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct AccumulatedLamports {
    pub epoch: u64,
    pub lamports: u64,
    pub prev_lamports: u64,
}

impl AccumulatedLamports {
    fn is_alpenglow_migration_marker(&self) -> bool {
        self.epoch == u64::MAX && self.lamports == u64::MAX && self.prev_lamports == u64::MAX
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
pub struct Location {
    x: i32,
    y: i32,
    z: i32,
}

impl Location {
    #[allow(clippy::arithmetic_side_effects)]
    pub fn new(x: i32, y: i32, z: i32) -> Result<Self, InstructionError> {
        const COORD_MAX: i32 = 6_378_138;
        const SURFACE_DIST2: u64 = 40_680_631_590_769;
        const FLATTENING_CORRECTION: u64 = 442;
        const SURFACE_TOLERANCE: u64 = 12_756_274_000;

        let in_range = |c: i32| (-COORD_MAX..=COORD_MAX).contains(&c);
        if !(in_range(x) && in_range(y) && in_range(z)) {
            return Err(InstructionError::InvalidArgument);
        }
        let square = |c: i32| (c as i64 * c as i64) as u64;
        let z2 = square(z);
        let dist2 = square(x) + square(y) + z2 + ((FLATTENING_CORRECTION * z2) >> 16);
        if (SURFACE_DIST2 - SURFACE_TOLERANCE..=SURFACE_DIST2 + SURFACE_TOLERANCE).contains(&dist2)
        {
            Ok(Self { x, y, z })
        } else {
            Err(InstructionError::InvalidArgument)
        }
    }

    pub fn x(&self) -> i32 {
        self.x
    }

    pub fn y(&self) -> i32 {
        self.y
    }

    pub fn z(&self) -> i32 {
        self.z
    }
}

pub struct AccumulatedLamportsRef<'a>(&'a [AccumulatedLamports]);

impl<'a> AccumulatedLamportsRef<'a> {
    fn new(entries: &'a [AccumulatedLamports], len: u32) -> Result<Self, InstructionError> {
        if accumulated_lamports_is_valid(len, entries) {
            let len = len as usize;
            Ok(Self(&entries[..len]))
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn entries(&self) -> &'a [AccumulatedLamports] {
        self.0
    }
}

pub struct AccumulatedLamportsMut<'a> {
    entries: &'a mut [AccumulatedLamports],
    len: &'a mut u32,
}

impl<'a> AccumulatedLamportsMut<'a> {
    fn new(
        entries: &'a mut [AccumulatedLamports],
        len: &'a mut u32,
    ) -> Result<Self, InstructionError> {
        if accumulated_lamports_is_valid(*len, entries) {
            Ok(Self { entries, len })
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn entries(&self) -> &[AccumulatedLamports] {
        let len = *self.len as usize;
        &self.entries[..len]
    }

    /// Adds rewards for `epoch`, updating cumulative totals. Epochs cannot
    /// precede the latest non-marker entry. Errors leave the history unchanged.
    pub fn update(&mut self, epoch: Epoch, lamports: u64) -> Result<(), InstructionError> {
        let len = *self.len as usize;
        if len == 0 {
            self.append_entry(AccumulatedLamports {
                epoch,
                lamports,
                prev_lamports: 0,
            });
            return Ok(());
        }

        let latest_entry = &mut self.entries[len.checked_sub(1).expect("checked above")];
        if latest_entry.epoch > epoch && !latest_entry.is_alpenglow_migration_marker() {
            return Err(InstructionError::InvalidArgument);
        }

        if latest_entry.is_alpenglow_migration_marker() {
            let prev_lamports = if len >= 2 {
                let previous = &self.entries[len.checked_sub(2).expect("checked above")];
                if previous.epoch > epoch {
                    return Err(InstructionError::InvalidArgument);
                }
                previous.lamports
            } else {
                0
            };
            self.append_entry(AccumulatedLamports {
                epoch,
                lamports: lamports.saturating_add(prev_lamports),
                prev_lamports,
            });
            return Ok(());
        }

        if latest_entry.epoch == epoch {
            latest_entry.lamports = latest_entry.lamports.saturating_add(lamports);
            return Ok(());
        }

        debug_assert!(latest_entry.prev_lamports <= latest_entry.lamports);
        if latest_entry.prev_lamports == latest_entry.lamports {
            *latest_entry = AccumulatedLamports {
                epoch,
                lamports: latest_entry.lamports.saturating_add(lamports),
                prev_lamports: latest_entry.prev_lamports,
            };
            return Ok(());
        }

        let new_entry = AccumulatedLamports {
            epoch,
            lamports: latest_entry.lamports.saturating_add(lamports),
            prev_lamports: latest_entry.lamports,
        };
        self.append_entry(new_entry);
        Ok(())
    }

    fn append_entry(&mut self, entry: AccumulatedLamports) {
        let len = *self.len as usize;
        debug_assert!(len <= MAX_ACCUMULATED_LAMPORTS);
        if len < MAX_ACCUMULATED_LAMPORTS {
            self.entries[len] = entry;
            *self.len = self.len.saturating_add(1);
        } else {
            self.entries.rotate_left(1);
            self.entries[len.saturating_sub(1)] = entry;
        }
    }
}

#[must_use]
fn accumulated_lamports_is_valid(len: u32, entries: &[AccumulatedLamports]) -> bool {
    let len = len as usize;
    len <= MAX_ACCUMULATED_LAMPORTS
        && len <= entries.len()
        && entries[len..]
            .iter()
            .all(|entry| entry == &AccumulatedLamports::default())
}

const _: () = {
    assert!(size_of::<VoteStateV5>() == 400);
    assert!(offset_of!(VoteStateV5, discriminant) == 0);
    assert!(offset_of!(VoteStateV5, node_pubkey) == 4);
    assert!(offset_of!(VoteStateV5, authorized_withdrawer) == 36);
    assert!(offset_of!(VoteStateV5, inflation_rewards_collector) == 68);
    assert!(offset_of!(VoteStateV5, block_revenue_collector) == 100);
    assert!(offset_of!(VoteStateV5, location) == 132);
    assert!(offset_of!(VoteStateV5, pending_delegator_rewards) == 144);
    assert!(offset_of!(VoteStateV5, bls_pubkey_compressed) == 152);
    assert!(offset_of!(VoteStateV5, latest_vote) == 200);
    assert!(offset_of!(VoteStateV5, root_slot) == 208);
    assert!(offset_of!(VoteStateV5, last_timestamp) == 216);
    assert!(offset_of!(VoteStateV5, authorized_voter) == 232);
    assert!(offset_of!(VoteStateV5, inflation_rewards_commission_bps) == 272);
    assert!(offset_of!(VoteStateV5, block_revenue_commission_bps) == 274);
    assert!(offset_of!(VoteStateV5, accumulated_lamports_len) == 276);
    assert!(offset_of!(VoteStateV5, accumulated_lamports) == 280);
    assert!(size_of::<AuthorizedVoter>() == 40);
    assert!(size_of::<AccumulatedLamports>() == 24);
    assert!(size_of::<BlockTimestamp>() == 16);
};

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::{authorized_voters::AuthorizedVoters, state::Lockout},
        bytemuck::Pod,
    };

    fn test_location() -> Location {
        Location::new(-6_378_137, 1, 2).unwrap()
    }

    // Reference vectors from SIMD-0674.
    #[test]
    fn location_accepts_reference_coordinates() {
        for (x, y, z) in [
            (4_051_542, 618_526, 4_870_645),    // Frankfurt
            (3_977_778, 0, 4_969_055),          // London
            (1_333_729, -4_654_333, 4_138_065), // New York
            (-3_955_214, 3_355_452, 3_699_409), // Tokyo
        ] {
            let location = Location::new(x, y, z).unwrap();
            assert_eq!((location.x(), location.y(), location.z()), (x, y, z));
        }
    }

    #[test]
    fn location_enforces_coordinate_bounds() {
        assert!(Location::new(6_378_138, 0, 0).is_ok());
        assert!(Location::new(0, -6_378_138, 0).is_ok());

        for (x, y, z) in [
            (6_378_139, 0, 0),
            (0, -6_378_139, 0),
            (0, 0, i32::MIN),
            (0, 0, i32::MAX),
        ] {
            assert_eq!(
                Location::new(x, y, z),
                Err(InstructionError::InvalidArgument),
                "coordinates ({x}, {y}, {z})"
            );
        }
    }

    #[test]
    fn location_enforces_surface_tolerance() {
        assert!(Location::new(4_875_666, 4_113_547, 2).is_ok()); // Upper limit
        assert!(Location::new(4_846_432, 4_144_873, 4).is_ok()); // Lower limit

        for (x, y, z) in [
            (4_719_095, 4_292_264, 7),  // One above the upper limit
            (4_554_754, 4_463_417, 19), // One below the lower limit
            (0, 0, 0),
        ] {
            assert_eq!(
                Location::new(x, y, z),
                Err(InstructionError::InvalidArgument),
                "coordinates ({x}, {y}, {z})"
            );
        }
    }

    #[test]
    fn location_round_trips_through_account_data() {
        let location = test_location();
        let state = VoteStateV5::new(
            &VoteInitV2::default(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            &Clock::default(),
            location,
        );
        let mut storage = Aligned([0xff; VOTE_STATE_V5_SIZE + 8]);
        let buf = &mut storage.0[..VOTE_STATE_V5_SIZE];
        state.write_account_data(buf).unwrap();
        assert_eq!(
            &buf[offset_of!(VoteStateV5, location)
                ..offset_of!(VoteStateV5, pending_delegator_rewards)],
            [location.x, location.y, location.z]
                .map(i32::to_le_bytes)
                .as_flattened()
        );
        let state = VoteStateV5::from_account_data_ref(buf).unwrap();
        assert_eq!(state.location, location);
    }

    #[test]
    fn from_v4_preserves_vote_account_state() {
        let location = test_location();
        let clock = Clock {
            epoch: 42,
            ..Clock::default()
        };
        let mut v4 = VoteStateV4 {
            node_pubkey: Pubkey::new_unique(),
            authorized_withdrawer: Pubkey::new_unique(),
            inflation_rewards_collector: Pubkey::new_unique(),
            block_revenue_collector: Pubkey::new_unique(),
            inflation_rewards_commission_bps: 123,
            block_revenue_commission_bps: 456,
            pending_delegator_rewards: 789,
            bls_pubkey_compressed: Some([42; BLS_PUBLIC_KEY_COMPRESSED_SIZE]),
            votes: [Lockout::new(71).into(), Lockout::new(75).into()].into(),
            root_slot: Some(70),
            epoch_credits: vec![
                (36, 1, 0),
                (37, 4, 1),
                (38, 7, 4),
                (39, 9, 7),
                (u64::MAX, u64::MAX, u64::MAX),
                (40, 15, 9),
                (41, 23, 15),
            ],
            last_timestamp: BlockTimestamp {
                slot: 75,
                timestamp: 1234,
            },
            ..VoteStateV4::default()
        };
        let voters = [41, 42, 43, 44].map(|epoch| AuthorizedVoter {
            epoch,
            pubkey: Pubkey::new_unique(),
        });
        for voter in voters.iter().rev() {
            v4.authorized_voters.insert(voter.epoch, voter.pubkey);
        }

        let v5 = VoteStateV5::from_v4(&clock, v4.clone(), location).unwrap();
        assert_eq!(v5.node_pubkey, v4.node_pubkey);
        assert_eq!(v5.authorized_withdrawer, v4.authorized_withdrawer);
        assert_eq!(
            v5.inflation_rewards_collector,
            v4.inflation_rewards_collector
        );
        assert_eq!(v5.block_revenue_collector, v4.block_revenue_collector);
        assert_eq!(v5.location, location);
        assert_eq!(v5.pending_delegator_rewards, v4.pending_delegator_rewards);
        assert_eq!(Some(v5.bls_pubkey_compressed), v4.bls_pubkey_compressed);
        assert_eq!(v5.latest_vote.get(), Some(NullableSlot(75)));
        assert_eq!(v5.root_slot.get(), Some(NullableSlot(70)));
        assert_eq!(v5.last_timestamp, v4.last_timestamp);
        // The voter active at the current epoch is kept; future voters are dropped.
        assert_eq!(v5.authorized_voter(), &voters[1]);
        assert_eq!(v5.inflation_rewards_commission_bps, Commission::new(123));
        assert_eq!(v5.block_revenue_commission_bps, Commission::new(456));

        let recent_credits = v5.accumulated_lamports_ref().unwrap();
        assert_eq!(
            recent_credits.entries(),
            &[
                (38, 7, 4),
                (39, 9, 7),
                (u64::MAX, u64::MAX, u64::MAX),
                (40, 15, 9),
                (41, 23, 15),
            ]
            .map(|(epoch, lamports, prev_lamports)| AccumulatedLamports {
                epoch,
                lamports,
                prev_lamports,
            })
        );
        assert_state_round_trips(&v5);
    }

    #[test]
    fn from_v4_converts_single_voter_with_no_vote_history() {
        let voter = AuthorizedVoter {
            epoch: 41,
            pubkey: Pubkey::new_unique(),
        };
        let mut v4 = VoteStateV4 {
            bls_pubkey_compressed: Some([42; BLS_PUBLIC_KEY_COMPRESSED_SIZE]),
            ..VoteStateV4::default()
        };
        v4.authorized_voters.insert(voter.epoch, voter.pubkey);
        let clock = Clock {
            epoch: 50,
            ..Clock::default()
        };

        let v5 = VoteStateV5::from_v4(&clock, v4, test_location()).unwrap();
        assert_eq!(v5.authorized_voter(), &voter);
        assert!(v5.accumulated_lamports_ref().unwrap().entries().is_empty());
        assert_eq!(v5.latest_vote.get(), None);
        assert_eq!(v5.root_slot.get(), None);
        assert_eq!(v5.last_timestamp, BlockTimestamp::default());
        assert_state_round_trips(&v5);
    }

    #[test]
    fn from_v4_rejects_invalid_inputs() {
        let clock = Clock {
            epoch: 5,
            ..Clock::default()
        };
        let location = test_location();
        let mut v4 = VoteStateV4::default();
        v4.authorized_voters.insert(0, Pubkey::new_unique());
        assert!(v4.bls_pubkey_compressed.is_none());
        // cannot build v5 if no bls pubkey is specified
        assert_eq!(
            VoteStateV5::from_v4(&clock, v4.clone(), location),
            Err(InstructionError::InvalidAccountData)
        );

        v4.bls_pubkey_compressed = Some([42; BLS_PUBLIC_KEY_COMPRESSED_SIZE]);

        let mut prev_credits = 1;
        for epoch in 0..((MAX_EPOCH_CREDITS_HISTORY + 1) as u64) {
            v4.epoch_credits
                .push((epoch + 1, prev_credits, prev_credits + 1));
            prev_credits += 2;
        }
        assert!(v4.epoch_credits.len() > MAX_EPOCH_CREDITS_HISTORY);
        // cannot build v5 as more than `MAX_EPOCH_CREDITS_HISTORY` epoch_credits.
        assert_eq!(
            VoteStateV5::from_v4(&clock, v4.clone(), location),
            Err(InstructionError::InvalidAccountData)
        );
        v4.epoch_credits.pop();
        assert!(v4.epoch_credits.len() <= MAX_EPOCH_CREDITS_HISTORY);
        assert!(VoteStateV5::from_v4(&clock, v4.clone(), location).is_ok());

        // cannot build v5 if no authorized voter is active at the current epoch.
        let mut future_only = v4.clone();
        future_only.authorized_voters = AuthorizedVoters::new(6, Pubkey::new_unique());
        assert_eq!(
            VoteStateV5::from_v4(&clock, future_only, location),
            Err(InstructionError::InvalidAccountData)
        );
    }

    #[repr(C, align(8))]
    struct Aligned([u8; VOTE_STATE_V5_SIZE + 8]);

    fn put<T: Pod>(buf: &mut [u8], off: usize, v: T) {
        buf[off..off + size_of::<T>()].copy_from_slice(bytemuck::bytes_of(&v));
    }

    fn assert_state_round_trips(state: &VoteStateV5) {
        let mut storage = Aligned([0xff; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        state.write_account_data(data).unwrap();
        assert!(data[size_of::<VoteStateV5>()..]
            .iter()
            .all(|&byte| byte == 0));
        assert_eq!(VoteStateV5::from_account_data_ref(data).unwrap(), state);
        assert_eq!(VoteStateV5::from_account_data_mut(data).unwrap(), state);
        let owned = VoteStateV5::from_account_data_unaligned(data).unwrap();
        assert_eq!(&owned, state);
        let prefix = &data[..size_of::<VoteStateV5>()];
        assert_eq!(wincode::serialize(state).unwrap(), prefix);
        assert_eq!(
            &wincode::deserialize_exact::<VoteStateV5>(prefix).unwrap(),
            state
        );
    }

    #[test]
    fn set_authorized_voter_enforces_simd_rules() {
        let initial_voter = Pubkey::new_unique();
        let vote_init = VoteInitV2 {
            authorized_voter: initial_voter,
            ..VoteInitV2::default()
        };
        let clock = Clock {
            epoch: 10,
            ..Clock::default()
        };
        let mut state = VoteStateV5::new(
            &vote_init,
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            &clock,
            test_location(),
        );
        assert_eq!(
            state.authorized_voter(),
            &AuthorizedVoter {
                epoch: 10,
                pubkey: initial_voter,
            }
        );

        // Reauthorizing for the epoch already stored fails and leaves the state unchanged.
        let before = state.clone();
        assert_eq!(
            state.set_authorized_voter(10, Pubkey::new_unique()),
            Err(VoteError::TooSoonToReauthorize.into())
        );
        assert_eq!(state, before);

        // Reauthorizing for an older epoch fails and leaves the state unchanged.
        assert_eq!(
            state.set_authorized_voter(9, Pubkey::new_unique()),
            Err(InstructionError::InvalidArgument)
        );
        assert_eq!(state, before);

        // A later target epoch replaces the authorized voter and nothing else.
        let next_voter = Pubkey::new_unique();
        state.set_authorized_voter(11, next_voter).unwrap();
        let mut unchanged = state.clone();
        unchanged.authorized_voter = before.authorized_voter;
        assert_eq!(unchanged, before);
        assert_eq!(
            state.authorized_voter(),
            &AuthorizedVoter {
                epoch: 11,
                pubkey: next_voter,
            }
        );
        assert_eq!(
            state.set_authorized_voter(11, Pubkey::new_unique()),
            Err(VoteError::TooSoonToReauthorize.into())
        );
        assert_eq!(
            state.set_authorized_voter(10, Pubkey::new_unique()),
            Err(InstructionError::InvalidArgument)
        );

        // The setter writes through to the account data.
        let mut storage = Aligned([0xff; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        state.write_account_data(data).unwrap();
        let view = VoteStateV5::from_account_data_mut(data).unwrap();
        let third_voter = Pubkey::new_unique();
        view.set_authorized_voter(12, third_voter).unwrap();
        assert_eq!(
            VoteStateV5::from_account_data_ref(data)
                .unwrap()
                .authorized_voter(),
            &AuthorizedVoter {
                epoch: 12,
                pubkey: third_voter,
            }
        );
    }

    fn sample(buf: &mut [u8]) {
        buf.fill(0);
        put(
            buf,
            offset_of!(VoteStateV5, discriminant),
            VOTE_STATE_V5_DISCRIMINANT,
        );
        put(buf, offset_of!(VoteStateV5, node_pubkey), [0x11u8; 32]);
        put(
            buf,
            offset_of!(VoteStateV5, pending_delegator_rewards),
            999u64,
        );
        put(
            buf,
            offset_of!(VoteStateV5, authorized_voter) + offset_of!(AuthorizedVoter, epoch),
            11u64,
        );
        put(
            buf,
            offset_of!(VoteStateV5, authorized_voter) + offset_of!(AuthorizedVoter, pubkey),
            [0x22u8; 32],
        );
        put(
            buf,
            offset_of!(VoteStateV5, inflation_rewards_commission_bps),
            1234u16,
        );
        put(
            buf,
            offset_of!(VoteStateV5, block_revenue_commission_bps),
            5678u16,
        );
        put(buf, offset_of!(VoteStateV5, accumulated_lamports_len), 3u32);
        put(
            buf,
            offset_of!(VoteStateV5, accumulated_lamports),
            [[5u64, 10, 0], [6, 20, 10], [7, 30, 20]],
        );
        put(
            buf,
            offset_of!(VoteStateV5, last_timestamp) + offset_of!(BlockTimestamp, slot),
            4242u64,
        );
        put(
            buf,
            offset_of!(VoteStateV5, last_timestamp) + offset_of!(BlockTimestamp, timestamp),
            0i64,
        );
    }

    #[test]
    fn write_account_data_round_trips_at_every_alignment() {
        let mut expected = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let account = &mut expected.0[..VOTE_STATE_V5_SIZE];
        sample(account);
        let mut state = wincode::deserialize::<VoteStateV5>(account).unwrap();
        state.pending_delegator_rewards = 1234;
        state.latest_vote = MaybeNull::from(NullableSlot(5678));
        state.last_timestamp.timestamp = -42;
        state.bls_pubkey_compressed.fill(0xab);
        put(
            account,
            offset_of!(VoteStateV5, pending_delegator_rewards),
            1234u64,
        );
        put(account, offset_of!(VoteStateV5, latest_vote), 5678u64);
        put(
            account,
            offset_of!(VoteStateV5, last_timestamp) + offset_of!(BlockTimestamp, timestamp),
            -42i64,
        );
        let bls_offset = offset_of!(VoteStateV5, bls_pubkey_compressed);
        account[bls_offset..bls_offset + BLS_PUBLIC_KEY_COMPRESSED_SIZE].fill(0xab);
        assert_eq!(
            wincode::serialized_size(&state).unwrap(),
            size_of::<VoteStateV5>() as u64
        );
        assert_eq!(
            wincode::serialize(&state).unwrap(),
            account[..size_of::<VoteStateV5>()]
        );

        for offset in 0..8 {
            let mut output = Aligned([0xff; VOTE_STATE_V5_SIZE + 8]);
            let buf = &mut output.0[offset..offset + VOTE_STATE_V5_SIZE];
            let (prefix, tail) = buf.split_at_mut(size_of::<VoteStateV5>());
            wincode::serialize_into(&mut prefix[..], &state).unwrap();
            assert_eq!(prefix, &account[..size_of::<VoteStateV5>()]);
            assert!(tail.iter().all(|&byte| byte == 0xff));
            // The full-account writer also writes the reserved zero tail.
            state.write_account_data(buf).unwrap();
            assert_eq!(buf, account);
            let decoded = VoteStateV5::from_account_data_unaligned(buf).unwrap();
            assert_eq!(decoded.pending_delegator_rewards, 1234);
            assert_eq!(decoded.latest_vote.get().unwrap().0, 5678);
            assert_eq!(decoded.last_timestamp.timestamp, -42);
            if offset == 0 {
                VoteStateV5::from_account_data_ref(buf).unwrap();
            }
            assert!(output.0[..offset].iter().all(|&byte| byte == 0xff));
            assert!(output.0[offset + VOTE_STATE_V5_SIZE..]
                .iter()
                .all(|&byte| byte == 0xff));
        }
    }

    #[test]
    fn wincode_round_trips_prefixes_in_containers() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let account = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(account);
        let state = VoteStateV5::from_account_data_ref(account).unwrap().clone();
        let mut other = state.clone();
        other.pending_delegator_rewards = 123;
        let states = [state, other];
        let encoded = wincode::serialize(&states).unwrap();
        let prefix_size = size_of::<VoteStateV5>();
        assert_eq!(encoded.len(), 2 * prefix_size);
        assert_eq!(&encoded[..prefix_size], &account[..prefix_size]);
        states[1].write_account_data(account).unwrap();
        assert_eq!(&encoded[prefix_size..], &account[..prefix_size]);
        assert_eq!(
            wincode::deserialize_exact::<[VoteStateV5; 2]>(&encoded).unwrap(),
            states
        );
    }

    #[test]
    fn write_account_data_rejects_incorrect_sizes_without_writing() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        sample(&mut storage.0[..VOTE_STATE_V5_SIZE]);
        let state = VoteStateV5::from_account_data_ref(&storage.0[..VOTE_STATE_V5_SIZE]).unwrap();
        for len in [
            0,
            size_of::<VoteStateV5>(),
            VOTE_STATE_V5_SIZE - 1,
            VOTE_STATE_V5_SIZE + 1,
        ] {
            let mut output = vec![0xff; len];
            assert_eq!(
                state.write_account_data(&mut output),
                Err(InstructionError::InvalidArgument)
            );
            assert!(output.iter().all(|&byte| byte == 0xff));
        }
    }

    #[test]
    fn account_views_read_fields_and_mutate_backing_bytes() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let buf = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(buf);
        let s = VoteStateV5::from_account_data_ref(buf).unwrap();
        assert_eq!(s.discriminant, VOTE_STATE_V5_DISCRIMINANT);
        assert_eq!(s.pending_delegator_rewards, 999);
        assert_eq!(s.inflation_rewards_commission_bps, Commission::new(1234));
        assert_eq!(s.block_revenue_commission_bps, Commission::new(5678));
        assert_eq!(
            s.authorized_voter(),
            &AuthorizedVoter {
                epoch: 11,
                pubkey: Pubkey::new_from_array([0x22; 32]),
            }
        );
        assert_eq!(s.last_timestamp.slot, 4242);

        let s = VoteStateV5::from_account_data_mut(buf).unwrap();
        s.pending_delegator_rewards += 1;
        assert_eq!(
            u64::from_le_bytes(
                buf[offset_of!(VoteStateV5, pending_delegator_rewards)
                    ..offset_of!(VoteStateV5, pending_delegator_rewards) + size_of::<u64>()]
                    .try_into()
                    .unwrap()
            ),
            1000
        );
    }

    #[test]
    fn accumulated_lamports_accessors_reject_invalid_history() {
        let entries_offset = offset_of!(VoteStateV5, accumulated_lamports);
        for (offset, byte) in [
            (
                offset_of!(VoteStateV5, accumulated_lamports_len),
                MAX_ACCUMULATED_LAMPORTS as u8 + 1,
            ),
            (
                entries_offset
                    + 3 * size_of::<AccumulatedLamports>()
                    + offset_of!(AccumulatedLamports, lamports),
                1,
            ),
        ] {
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
            sample(data);
            data[offset] = byte;
            let malformed = data.to_vec();

            let state = VoteStateV5::from_account_data_ref(data).unwrap();
            assert_eq!(
                state.accumulated_lamports_ref().err(),
                Some(InstructionError::InvalidAccountData)
            );
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            assert_eq!(
                state.accumulated_lamports_mut().err(),
                Some(InstructionError::InvalidAccountData)
            );
            assert_eq!(data, malformed);
        }
    }

    #[test]
    fn accumulated_lamports_round_trips_with_a_migration_marker_at_any_position() {
        let entries = [
            AccumulatedLamports {
                epoch: 6,
                lamports: 50,
                prev_lamports: 40,
            },
            AccumulatedLamports {
                epoch: 7,
                lamports: 60,
                prev_lamports: 50,
            },
            AccumulatedLamports {
                epoch: u64::MAX,
                lamports: u64::MAX,
                prev_lamports: u64::MAX,
            },
            // Tower and Alpenglow entries can belong to the same epoch.
            AccumulatedLamports {
                epoch: 7,
                lamports: 70,
                prev_lamports: 60,
            },
            AccumulatedLamports {
                epoch: 8,
                lamports: 80,
                prev_lamports: 70,
            },
        ];
        for history in [&entries[2..3], &entries[2..], &entries[..3], &entries[..]] {
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
            sample(data);
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            state
                .accumulated_lamports
                .fill(AccumulatedLamports::default());
            state.accumulated_lamports[..history.len()].clone_from_slice(history);
            state.accumulated_lamports_len = history.len() as u32;
            let state = VoteStateV5::from_account_data_ref(data).unwrap();
            assert_eq!(state.accumulated_lamports_ref().unwrap().entries(), history);
            assert_eq!(
                &VoteStateV5::from_account_data_unaligned(data).unwrap(),
                state
            );
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            assert_eq!(state.accumulated_lamports_mut().unwrap().entries(), history);
        }
    }

    #[test]
    fn accumulated_lamports_updates_accumulate_reuse_and_roll_over() {
        let mut state = VoteStateV5::new(
            &VoteInitV2::default(),
            Pubkey::default(),
            Pubkey::default(),
            &Clock::default(),
            test_location(),
        );
        let original = state.clone();
        type RewardHistory = [(Epoch, u64, u64)];
        let updates: &[(Epoch, u64, &RewardHistory)] = &[
            (10, 100, &[(10, 100, 0)]),
            (10, 25, &[(10, 125, 0)]),
            (12, 0, &[(10, 125, 0), (12, 125, 125)]),
            (15, 50, &[(10, 125, 0), (15, 175, 125)]),
            (16, 10, &[(10, 125, 0), (15, 175, 125), (16, 185, 175)]),
            (
                17,
                10,
                &[(10, 125, 0), (15, 175, 125), (16, 185, 175), (17, 195, 185)],
            ),
            (
                18,
                10,
                &[
                    (10, 125, 0),
                    (15, 175, 125),
                    (16, 185, 175),
                    (17, 195, 185),
                    (18, 205, 195),
                ],
            ),
            (
                19,
                10,
                &[
                    (15, 175, 125),
                    (16, 185, 175),
                    (17, 195, 185),
                    (18, 205, 195),
                    (19, 215, 205),
                ],
            ),
        ];
        assert!(state
            .accumulated_lamports_mut()
            .unwrap()
            .entries()
            .is_empty());
        for &(epoch, amount, expected) in updates {
            {
                let mut history = state.accumulated_lamports_mut().unwrap();
                history.update(epoch, amount).unwrap();
                let actual: Vec<_> = history
                    .entries()
                    .iter()
                    .map(|entry| (entry.epoch, entry.lamports, entry.prev_lamports))
                    .collect();
                assert_eq!(actual, expected);
                assert!(history.entries[history.entries().len()..]
                    .iter()
                    .all(|entry| entry == &AccumulatedLamports::default()));
            }
            // Only the accumulated lamports change.
            let mut unchanged = state.clone();
            unchanged.accumulated_lamports_len = original.accumulated_lamports_len;
            unchanged.accumulated_lamports = original.accumulated_lamports;
            assert_eq!(unchanged, original);
            assert_state_round_trips(&state);
        }
    }

    #[test]
    fn accumulated_lamports_updates_saturate_totals() {
        for epoch in [7, 8] {
            let mut state = VoteStateV5::new(
                &VoteInitV2::default(),
                Pubkey::default(),
                Pubkey::default(),
                &Clock::default(),
                test_location(),
            );
            let mut history = state.accumulated_lamports_mut().unwrap();
            history.update(6, 90).unwrap();
            history.update(7, 10).unwrap();
            history.update(epoch, u64::MAX).unwrap();
            let history = state.accumulated_lamports_ref().unwrap().entries();
            assert_eq!(history.len(), if epoch == 7 { 2 } else { 3 });
            let latest = history.last().unwrap();
            assert_eq!(latest.epoch, epoch);
            assert_eq!(latest.lamports, u64::MAX);
            assert_eq!(latest.prev_lamports, if epoch == 7 { 90 } else { 100 });
            assert_state_round_trips(&state);

            state
                .accumulated_lamports_mut()
                .unwrap()
                .update(9, 1)
                .unwrap();
            let latest = state
                .accumulated_lamports_ref()
                .unwrap()
                .entries()
                .last()
                .unwrap();
            assert_eq!(latest.lamports, u64::MAX);
            assert_eq!(latest.prev_lamports, u64::MAX);
            assert_state_round_trips(&state);
        }
    }

    #[test]
    fn account_views_reject_misaligned_data() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let buf = &mut storage.0[4..4 + VOTE_STATE_V5_SIZE];
        sample(buf);
        VoteStateV5::from_account_data_ref(buf).unwrap_err();
        VoteStateV5::from_account_data_mut(buf).unwrap_err();
    }

    #[test]
    fn unaligned_account_reader_returns_independent_owned_copy() {
        // Exercise aligned data and every possible misalignment.
        for offset in 0..std::mem::align_of::<VoteStateV5>() {
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let buf = &mut storage.0[offset..offset + VOTE_STATE_V5_SIZE];
            sample(buf);
            let mut state = VoteStateV5::from_account_data_unaligned(buf).unwrap();
            assert_eq!(state.discriminant, VOTE_STATE_V5_DISCRIMINANT);
            assert_eq!(state.pending_delegator_rewards, 999);
            assert_eq!(
                state.inflation_rewards_commission_bps,
                Commission::new(1234)
            );
            assert_eq!(state.block_revenue_commission_bps, Commission::new(5678));
            assert_eq!(state.authorized_voter().epoch, 11);
            assert_eq!(state.last_timestamp.slot, 4242);
            state.pending_delegator_rewards = 1000;
            assert_eq!(
                u64::from_le_bytes(
                    buf[offset_of!(VoteStateV5, pending_delegator_rewards)
                        ..offset_of!(VoteStateV5, pending_delegator_rewards) + size_of::<u64>()]
                        .try_into()
                        .unwrap()
                ),
                999
            );
            buf.fill(0);
            assert_eq!(state.pending_delegator_rewards, 1000);
        }
    }

    #[test]
    fn account_readers_ignore_reserved_tail() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        let expected = VoteStateV5::from_account_data_ref(data).unwrap().clone();
        data[size_of::<VoteStateV5>()..].fill(0xff);

        assert_eq!(VoteStateV5::from_account_data_ref(data), Ok(&expected));
        assert_eq!(
            VoteStateV5::from_account_data_mut(data).as_deref(),
            Ok(&expected)
        );
        assert_eq!(VoteStateV5::from_account_data_unaligned(data), Ok(expected));
    }

    #[test]
    fn account_readers_reject_oversized_data() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0;
        sample(&mut data[..VOTE_STATE_V5_SIZE]);
        assert!(VoteStateV5::is_correct_size_and_initialized(
            &data[..VOTE_STATE_V5_SIZE]
        ));
        for len in [VOTE_STATE_V5_SIZE + 1, data.len()] {
            let oversized = &mut data[..len];
            assert!(!VoteStateV5::is_correct_size_and_initialized(oversized));
            assert_eq!(
                VoteStateV5::from_account_data_ref(oversized),
                Err(InstructionError::InvalidAccountData)
            );
            assert_eq!(
                VoteStateV5::from_account_data_mut(oversized),
                Err(InstructionError::InvalidAccountData)
            );
            assert_eq!(
                VoteStateV5::from_account_data_unaligned(oversized),
                Err(InstructionError::InvalidAccountData)
            );
        }
    }

    #[test]
    fn account_readers_reject_wrong_discriminant() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let buf = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(buf);
        put(buf, offset_of!(VoteStateV5, discriminant), 3u32);
        assert_eq!(
            VoteStateV5::from_account_data_ref(buf),
            Err(InstructionError::InvalidAccountData)
        );
        assert_eq!(
            VoteStateV5::from_account_data_mut(buf),
            Err(InstructionError::InvalidAccountData)
        );
        assert_eq!(
            VoteStateV5::from_account_data_unaligned(buf),
            Err(InstructionError::InvalidAccountData)
        );
    }
}
