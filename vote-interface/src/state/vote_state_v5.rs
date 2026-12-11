#[cfg(feature = "stable-abi")]
use solana_frozen_abi_macro::{AbiExample, StableAbi, StableAbiSample};
#[cfg(feature = "wincode")]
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
pub const MAX_COMMISSION_CHANGES: usize = 4;
/// Maximum number of entries in the authorized voters array.
pub const MAX_AUTHORIZED_VOTERS: usize = 4;
/// Maximum number of entries in the accumulated lamports array.
pub const MAX_ACCUMULATED_LAMPORTS: usize = 5;

const NONE_LAST_TIMESTAMP: BlockTimestamp = BlockTimestamp {
    slot: u64::MAX,
    timestamp: 0,
};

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
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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
    /// Number of entries in `inflation_rewards_commission_bps_epochs` and
    /// `inflation_rewards_commission_bps`.
    inflation_rewards_commission_bps_len: u32,
    /// Number of entries in `block_revenue_commission_bps_epochs` and
    /// `block_revenue_commission_bps`.
    block_revenue_commission_bps_len: u32,
    inflation_rewards_commission_bps_epochs: [Epoch; MAX_COMMISSION_CHANGES],
    inflation_rewards_commission_bps: [Commission; MAX_COMMISSION_CHANGES],
    block_revenue_commission_bps_epochs: [Epoch; MAX_COMMISSION_CHANGES],
    block_revenue_commission_bps: [Commission; MAX_COMMISSION_CHANGES],
    /// Compressed BLS pubkey.
    pub bls_pubkey_compressed: [u8; BLS_PUBLIC_KEY_COMPRESSED_SIZE],
    /// The latest slot that this validator voted in.
    pub latest_vote: MaybeNull<NullableSlot>,
    /// The latest root that this validator has observed.
    pub root_slot: MaybeNull<NullableSlot>,
    /// Number of entries in `authorized_votes`.
    authorized_voters_len: u32,
    /// Number of entries in `accumulated_lamports`.
    accumulated_lamports_len: u32,
    /// List of signers allowed to sign transactions along with the epoch when they became active.
    authorized_voters: [AuthorizedVoter; MAX_AUTHORIZED_VOTERS],
    /// List of lamports that the validator has accumulated in rewards but have not yet been paid out.
    /// Entries are packed from the left with trailing zeros
    accumulated_lamports: [AccumulatedLamports; MAX_ACCUMULATED_LAMPORTS],
    last_timestamp: BlockTimestamp,
    /// Reserved until rank support is introduced; must remain `u64::MAX`.
    pub rank_epoch: MaybeNull<NullableEpoch>,
    /// Reserved until rank support is introduced; must remain `u16::MAX`.
    pub rank: MaybeNull<NullableRank>,
    /// The first bytes of the spec's zeroed tail, which keep the struct free of padding: 618..624
    padding: [u8; 6],
}

#[cfg(feature = "wincode")]
impl VoteStateV5 {
    /// Returns a mutable view returning error if the memory is not aligned.
    ///
    /// WARN: this assumes that the state is valid.  Future accesses may panic if not.
    pub fn from_account_data_mut(bytes: &mut [u8]) -> Result<&mut Self, InstructionError> {
        Self::from_account_data_ref(bytes)?;
        ZeroCopy::from_bytes_mut(&mut bytes[..size_of::<Self>()])
            .map_err(|_| InstructionError::InvalidAccountData)
    }

    /// Returns an immutable view returning error if the memory is not aligned.
    ///
    /// WARN: this assumes that the state is valid.  Future accesses may panic if not.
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
        let mut inflation_rewards_commission_bps = [Commission::new(0); MAX_COMMISSION_CHANGES];
        inflation_rewards_commission_bps[0] =
            Commission::new(vote_init.inflation_rewards_commission_bps);
        let mut inflation_rewards_commission_bps_epochs = [0; MAX_COMMISSION_CHANGES];
        inflation_rewards_commission_bps_epochs[0] = clock.epoch;
        let mut block_revenue_commission_bps = [Commission::new(0); MAX_COMMISSION_CHANGES];
        block_revenue_commission_bps[0] = Commission::new(vote_init.block_revenue_commission_bps);
        let mut block_revenue_commission_bps_epochs = [0; MAX_COMMISSION_CHANGES];
        block_revenue_commission_bps_epochs[0] = clock.epoch;
        let mut authorized_voters = std::array::from_fn(|_| AuthorizedVoter::default());
        authorized_voters[0] = AuthorizedVoter {
            epoch: clock.epoch,
            pubkey: vote_init.authorized_voter,
        };
        Self {
            discriminant: VOTE_STATE_V5_DISCRIMINANT,
            node_pubkey: vote_init.node_pubkey,
            authorized_withdrawer: vote_init.authorized_withdrawer,
            inflation_rewards_collector,
            block_revenue_collector,
            location,
            pending_delegator_rewards: 0,
            inflation_rewards_commission_bps_len: 1,
            block_revenue_commission_bps_len: 1,
            inflation_rewards_commission_bps_epochs,
            inflation_rewards_commission_bps,
            block_revenue_commission_bps_epochs,
            block_revenue_commission_bps,
            bls_pubkey_compressed: vote_init.authorized_voter_bls_pubkey,
            latest_vote: MaybeNull::default(),
            root_slot: MaybeNull::default(),
            authorized_voters_len: 1,
            accumulated_lamports_len: 0,
            authorized_voters,
            accumulated_lamports: std::array::from_fn(|_| AccumulatedLamports::default()),
            last_timestamp: NONE_LAST_TIMESTAMP,
            rank_epoch: MaybeNull::default(),
            rank: MaybeNull::default(),
            padding: [0; 6],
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

        let mut inflation_rewards_commission_bps = [Commission::new(0); MAX_COMMISSION_CHANGES];
        inflation_rewards_commission_bps[0] =
            Commission::new(vote_state_v4.inflation_rewards_commission_bps);
        let mut block_revenue_commission_bps = [Commission::new(0); MAX_COMMISSION_CHANGES];
        block_revenue_commission_bps[0] =
            Commission::new(vote_state_v4.block_revenue_commission_bps);

        let commission_epoch = clock.epoch.saturating_add(2);
        let mut inflation_rewards_commission_bps_epochs = [0; MAX_COMMISSION_CHANGES];
        inflation_rewards_commission_bps_epochs[0] = commission_epoch;
        let mut block_revenue_commission_bps_epochs = [0; MAX_COMMISSION_CHANGES];
        block_revenue_commission_bps_epochs[0] = commission_epoch;

        let authorized_voters_len = vote_state_v4.authorized_voters.len();
        if authorized_voters_len > MAX_AUTHORIZED_VOTERS {
            return Err(InstructionError::InvalidAccountData);
        }
        let mut authorized_voters = [AuthorizedVoter::default(); MAX_AUTHORIZED_VOTERS];
        for (entry, (&epoch, &pubkey)) in authorized_voters
            .iter_mut()
            .zip(vote_state_v4.authorized_voters.iter())
        {
            *entry = AuthorizedVoter { epoch, pubkey };
        }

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
            inflation_rewards_commission_bps_len: 1,
            block_revenue_commission_bps_len: 1,
            inflation_rewards_commission_bps_epochs,
            inflation_rewards_commission_bps,
            block_revenue_commission_bps_epochs,
            block_revenue_commission_bps,
            bls_pubkey_compressed,
            latest_vote: latest_vote.into(),
            root_slot: root_slot.into(),
            authorized_voters_len: authorized_voters_len as u32,
            accumulated_lamports_len: recent_credits.len() as u32,
            authorized_voters,
            accumulated_lamports,
            last_timestamp: vote_state_v4.last_timestamp,
            rank_epoch: MaybeNull::default(),
            rank: MaybeNull::default(),
            padding: [0; 6],
        })
    }

    pub fn last_timestamp(&self) -> Option<&BlockTimestamp> {
        (self.last_timestamp != NONE_LAST_TIMESTAMP).then_some(&self.last_timestamp)
    }

    pub fn set_last_timestamp(&mut self, timestamp: Option<BlockTimestamp>) {
        match timestamp {
            None => self.last_timestamp = NONE_LAST_TIMESTAMP,
            Some(t) => self.last_timestamp = t,
        }
    }

    pub fn inflation_rewards_commission_ref(
        &self,
    ) -> Result<CommissionScheduleRef<'_>, InstructionError> {
        CommissionScheduleRef::new(
            &self.inflation_rewards_commission_bps_epochs,
            &self.inflation_rewards_commission_bps,
            self.inflation_rewards_commission_bps_len,
        )
    }

    pub fn inflation_rewards_commission_mut(
        &mut self,
    ) -> Result<CommissionScheduleMut<'_>, InstructionError> {
        CommissionScheduleMut::new(
            &mut self.inflation_rewards_commission_bps_epochs,
            &mut self.inflation_rewards_commission_bps,
            &mut self.inflation_rewards_commission_bps_len,
        )
    }

    pub fn block_revenue_commission_ref(
        &self,
    ) -> Result<CommissionScheduleRef<'_>, InstructionError> {
        CommissionScheduleRef::new(
            &self.block_revenue_commission_bps_epochs,
            &self.block_revenue_commission_bps,
            self.block_revenue_commission_bps_len,
        )
    }

    pub fn block_revenue_commission_mut(
        &mut self,
    ) -> Result<CommissionScheduleMut<'_>, InstructionError> {
        CommissionScheduleMut::new(
            &mut self.block_revenue_commission_bps_epochs,
            &mut self.block_revenue_commission_bps,
            &mut self.block_revenue_commission_bps_len,
        )
    }

    pub fn authorized_voters_ref(&self) -> Result<AuthorizedVotersRef<'_>, InstructionError> {
        AuthorizedVotersRef::new(&self.authorized_voters, self.authorized_voters_len)
    }

    pub fn authorized_voters_mut(&mut self) -> Result<AuthorizedVotersMut<'_>, InstructionError> {
        AuthorizedVotersMut::new(&mut self.authorized_voters, &mut self.authorized_voters_len)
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
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct NullableSlot(pub Slot);

impl Nullable for NullableSlot {
    const NONE: Self = Self(Slot::MAX);
}

#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct NullableEpoch(pub Epoch);

impl Nullable for NullableEpoch {
    const NONE: Self = Self(Epoch::MAX);
}

#[repr(transparent)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
pub struct NullableRank(pub u16);

impl Nullable for NullableRank {
    const NONE: Self = Self(u16::MAX);
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "stable-abi", derive(AbiExample, StableAbi, StableAbiSample))]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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
#[cfg_attr(feature = "wincode", wincode(assert_zero_copy))]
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

pub struct CommissionScheduleMut<'a> {
    epochs: &'a mut [Epoch],
    bps: &'a mut [Commission],
    len: &'a mut u32,
}

impl<'a> CommissionScheduleMut<'a> {
    fn new(
        epochs: &'a mut [Epoch],
        bps: &'a mut [Commission],
        len: &'a mut u32,
    ) -> Result<Self, InstructionError> {
        if commission_is_valid(*len, epochs, bps) {
            Ok(Self { epochs, bps, len })
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn epochs(&self) -> &[Epoch] {
        let len = *self.len as usize;
        &self.epochs[..len]
    }

    pub fn bps(&self) -> &[Commission] {
        let len = *self.len as usize;
        &self.bps[..len]
    }

    /// Records a commission rate starting at `effective_epoch`.
    /// The caller must calculate the effective epoch, including any required delay.
    pub fn update(
        &mut self,
        effective_epoch: Epoch,
        bps: Commission,
    ) -> Result<(), InstructionError> {
        let len = *self.len as usize;
        let last = len
            .checked_sub(1)
            .ok_or(InstructionError::InvalidAccountData)?;
        let latest_epoch = self.epochs[last];
        match effective_epoch.cmp(&latest_epoch) {
            Ordering::Less => return Err(InstructionError::InvalidArgument),
            Ordering::Equal => {
                self.bps[last] = bps;
            }
            Ordering::Greater => match len.cmp(&MAX_COMMISSION_CHANGES) {
                Ordering::Less => {
                    self.epochs[len] = effective_epoch;
                    self.bps[len] = bps;
                    *self.len = self.len.saturating_add(1);
                }
                Ordering::Equal => {
                    self.epochs.rotate_left(1);
                    self.bps.rotate_left(1);
                    self.epochs[last] = effective_epoch;
                    self.bps[last] = bps;
                }
                Ordering::Greater => return Err(InstructionError::InvalidAccountData),
            },
        }
        Ok(())
    }
}

pub struct CommissionScheduleRef<'a> {
    epochs: &'a [Epoch],
    bps: &'a [Commission],
}

impl<'a> CommissionScheduleRef<'a> {
    fn new(epochs: &'a [Epoch], bps: &'a [Commission], len: u32) -> Result<Self, InstructionError> {
        if commission_is_valid(len, epochs, bps) {
            let len = len as usize;
            Ok(Self {
                epochs: &epochs[..len],
                bps: &bps[..len],
            })
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn epochs(&self) -> &'a [Epoch] {
        self.epochs
    }

    pub fn bps(&self) -> &'a [Commission] {
        self.bps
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

pub struct AuthorizedVotersRef<'a>(&'a [AuthorizedVoter]);

impl<'a> AuthorizedVotersRef<'a> {
    fn new(entries: &'a [AuthorizedVoter], len: u32) -> Result<Self, InstructionError> {
        if authorized_voters_is_valid(len, entries) {
            let len = len as usize;
            Ok(Self(&entries[..len]))
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn entries(&self) -> &'a [AuthorizedVoter] {
        self.0
    }
}

pub struct AuthorizedVotersMut<'a> {
    entries: &'a mut [AuthorizedVoter],
    len: &'a mut u32,
}

impl<'a> AuthorizedVotersMut<'a> {
    fn new(entries: &'a mut [AuthorizedVoter], len: &'a mut u32) -> Result<Self, InstructionError> {
        if authorized_voters_is_valid(*len, entries) {
            Ok(Self { entries, len })
        } else {
            Err(InstructionError::InvalidAccountData)
        }
    }

    pub fn entries(&self) -> &[AuthorizedVoter] {
        let len = *self.len as usize;
        &self.entries[..len]
    }

    /// Appends a signer starting at an epoch later than the latest entry.
    /// The caller must calculate the effective epoch, including any required delay.
    pub fn update(
        &mut self,
        effective_epoch: Epoch,
        pubkey: Pubkey,
    ) -> Result<(), InstructionError> {
        let len = *self.len as usize;
        let Some(index) = len.checked_sub(1) else {
            self.entries[0] = AuthorizedVoter {
                epoch: effective_epoch,
                pubkey,
            };
            *self.len = 1;
            return Ok(());
        };
        match self.entries[index].epoch.cmp(&effective_epoch) {
            Ordering::Greater => Err(InstructionError::InvalidArgument),
            Ordering::Equal => Err(VoteError::TooSoonToReauthorize.into()),
            Ordering::Less => {
                if len == MAX_AUTHORIZED_VOTERS {
                    return Err(InstructionError::InvalidInstructionData);
                }
                self.entries[len] = AuthorizedVoter {
                    epoch: effective_epoch,
                    pubkey,
                };
                *self.len = self.len.saturating_add(1);
                Ok(())
            }
        }
    }

    /// Removes entries with epochs strictly less than `epoch`.
    pub fn purge_before(&mut self, epoch: Epoch) {
        let removed = self.entries().partition_point(|entry| entry.epoch < epoch);
        let len = *self.len as usize;
        let len = len.saturating_sub(removed);
        self.entries.rotate_left(removed);
        self.entries[len..].fill(AuthorizedVoter::default());
        *self.len = len as u32;
    }
}

#[must_use]
fn commission_is_valid(len: u32, epochs: &[u64], bps: &[Commission]) -> bool {
    let len = len as usize;
    (1..=MAX_COMMISSION_CHANGES).contains(&len)
        && epochs.len() == bps.len()
        && len <= epochs.len()
        && epochs[len..].iter().all(|b| b == &0)
        && bps[len..].iter().all(|b| b == &Commission(0))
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

#[must_use]
fn authorized_voters_is_valid(len: u32, entries: &[AuthorizedVoter]) -> bool {
    let len = len as usize;
    len <= MAX_AUTHORIZED_VOTERS
        && len <= entries.len()
        && entries[..len].windows(2).all(|w| w[0].epoch < w[1].epoch)
        && entries
            .iter()
            .skip(len)
            .all(|i| i == &AuthorizedVoter::default())
}

const _: () = {
    assert!(size_of::<VoteStateV5>() == 624);
    assert!(offset_of!(VoteStateV5, location) == 132);
    assert!(offset_of!(VoteStateV5, pending_delegator_rewards) == 144);
    assert!(offset_of!(VoteStateV5, block_revenue_commission_bps_len) == 156);
    assert!(offset_of!(VoteStateV5, inflation_rewards_commission_bps_epochs) == 160);
    assert!(offset_of!(VoteStateV5, block_revenue_commission_bps_epochs) == 200);
    assert!(offset_of!(VoteStateV5, bls_pubkey_compressed) == 240);
    assert!(offset_of!(VoteStateV5, accumulated_lamports_len) == 308);
    assert!(offset_of!(VoteStateV5, authorized_voters) == 312);
    assert!(offset_of!(VoteStateV5, accumulated_lamports) == 472);
    assert!(offset_of!(VoteStateV5, last_timestamp) == 592);
    assert!(offset_of!(VoteStateV5, rank_epoch) == 608);
    assert!(offset_of!(VoteStateV5, rank) == 616);
    assert!(offset_of!(VoteStateV5, padding) == 618);
    assert!(size_of::<AuthorizedVoter>() == 40);
    assert!(size_of::<AccumulatedLamports>() == 24);
    assert!(size_of::<BlockTimestamp>() == 16);
};

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {super::*, crate::state::Lockout, bytemuck::Pod};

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
    fn new_initializes_valid_commissions_and_authorized_voter() {
        let epoch = 42;
        let inflation_rewards_commission_bps = 123;
        let block_revenue_commission_bps = 432;
        let vote_init = VoteInitV2 {
            authorized_voter: Pubkey::new_unique(),
            inflation_rewards_commission_bps,
            block_revenue_commission_bps,
            ..VoteInitV2::default()
        };
        let clock = Clock {
            epoch,
            ..Clock::default()
        };
        let location = test_location();
        let state = VoteStateV5::new(
            &vote_init,
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            &clock,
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
        assert_eq!(state.rank_epoch.get(), None);
        assert_eq!(state.rank.get(), None);
        assert_eq!(
            state.inflation_rewards_commission_ref().unwrap().epochs(),
            &[epoch]
        );
        assert_eq!(
            state.inflation_rewards_commission_ref().unwrap().bps(),
            &[Commission::new(inflation_rewards_commission_bps)]
        );
        assert_eq!(
            state.block_revenue_commission_ref().unwrap().epochs(),
            &[epoch]
        );
        assert_eq!(
            state.block_revenue_commission_ref().unwrap().bps(),
            &[Commission::new(block_revenue_commission_bps)]
        );
        assert_eq!(
            state.authorized_voters_ref().unwrap().entries(),
            &[AuthorizedVoter {
                epoch,
                pubkey: vote_init.authorized_voter,
            }]
        );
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
        assert_eq!(v5.last_timestamp(), Some(&v4.last_timestamp));
        assert_eq!(v5.authorized_voters_ref().unwrap().entries(), &voters);
        assert_eq!(v5.rank_epoch.get(), None);
        assert_eq!(v5.rank.get(), None);

        let inflation = v5.inflation_rewards_commission_ref().unwrap();
        assert_eq!(inflation.epochs(), &[44]);
        assert_eq!(inflation.bps(), &[Commission::new(123)]);
        let block_revenue = v5.block_revenue_commission_ref().unwrap();
        assert_eq!(block_revenue.epochs(), &[44]);
        assert_eq!(block_revenue.bps(), &[Commission::new(456)]);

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

        let v5 = VoteStateV5::from_v4(&Clock::default(), v4, test_location()).unwrap();
        assert_eq!(v5.authorized_voters_ref().unwrap().entries(), &[voter]);
        assert!(v5.accumulated_lamports_ref().unwrap().entries().is_empty());
        assert_eq!(v5.latest_vote.get(), None);
        assert_eq!(v5.root_slot.get(), None);
        assert_eq!(v5.last_timestamp(), Some(&BlockTimestamp::default()));
        assert_state_round_trips(&v5);
    }

    #[test]
    fn from_v4_rejects_invalid_inputs() {
        let clock = Clock::default();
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

        for epoch in 1..=MAX_AUTHORIZED_VOTERS as Epoch {
            v4.authorized_voters.insert(epoch, Pubkey::new_unique());
        }
        assert!(v4.authorized_voters.len() > MAX_AUTHORIZED_VOTERS);
        // cannot build v5 as more than `MAX_AUTHORIZED_VOTERS`.
        assert_eq!(
            VoteStateV5::from_v4(&clock, v4, location),
            Err(InstructionError::InvalidAccountData)
        );
    }

    #[test]
    fn last_timestamp_getter_decodes_account_data() {
        for (slot, timestamp) in [(0, 0), (42, -42), (u64::MAX - 1, i64::MAX), (u64::MAX, 0)] {
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
            sample(data);
            put(
                data,
                offset_of!(VoteStateV5, last_timestamp) + offset_of!(BlockTimestamp, slot),
                slot,
            );
            put(
                data,
                offset_of!(VoteStateV5, last_timestamp) + offset_of!(BlockTimestamp, timestamp),
                timestamp,
            );
            let expected = (slot != u64::MAX).then_some(BlockTimestamp { slot, timestamp });
            assert_eq!(
                VoteStateV5::from_account_data_ref(data)
                    .unwrap()
                    .last_timestamp(),
                expected.as_ref()
            );
            assert_eq!(
                VoteStateV5::from_account_data_unaligned(data)
                    .unwrap()
                    .last_timestamp(),
                expected.as_ref()
            );
        }
    }

    #[test]
    fn last_timestamp_setter_updates_and_clears_backing_account_data() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        for expected in [
            Some(BlockTimestamp {
                slot: 0,
                timestamp: 0,
            }),
            Some(BlockTimestamp {
                slot: 42,
                timestamp: i64::MIN,
            }),
            None,
            None,
            Some(BlockTimestamp {
                slot: u64::MAX - 1,
                timestamp: i64::MAX,
            }),
            None,
        ] {
            VoteStateV5::from_account_data_mut(data)
                .unwrap()
                .set_last_timestamp(expected.clone());
            let state = VoteStateV5::from_account_data_ref(data).unwrap();
            assert_eq!(state.last_timestamp(), expected.as_ref());
            assert_eq!(
                state.last_timestamp,
                expected.unwrap_or(BlockTimestamp {
                    slot: u64::MAX,
                    timestamp: 0,
                })
            );
            assert_state_round_trips(state);
        }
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
            offset_of!(VoteStateV5, inflation_rewards_commission_bps_len),
            2u32,
        );
        put(
            buf,
            offset_of!(VoteStateV5, block_revenue_commission_bps_len),
            1u32,
        );
        put(
            buf,
            offset_of!(VoteStateV5, inflation_rewards_commission_bps_epochs),
            [5u64, 12],
        );
        put(
            buf,
            offset_of!(VoteStateV5, inflation_rewards_commission_bps),
            [1234u16, 4321],
        );
        put(
            buf,
            offset_of!(VoteStateV5, block_revenue_commission_bps_epochs),
            5u64,
        );
        put(
            buf,
            offset_of!(VoteStateV5, block_revenue_commission_bps),
            5678u16,
        );
        put(buf, offset_of!(VoteStateV5, authorized_voters_len), 2u32);
        put(buf, offset_of!(VoteStateV5, accumulated_lamports_len), 3u32);
        for (i, epoch) in [10u64, 11].into_iter().enumerate() {
            put(
                buf,
                offset_of!(VoteStateV5, authorized_voters)
                    + i * size_of::<AuthorizedVoter>()
                    + offset_of!(AuthorizedVoter, epoch),
                epoch,
            );
        }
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
        put(buf, offset_of!(VoteStateV5, rank_epoch), u64::MAX);
        put(buf, offset_of!(VoteStateV5, rank), u16::MAX);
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
    fn commission_construction_and_updates_preserve_raw_values_and_clamp_rewards() {
        for bps in [0, 10_000, 10_001, u16::MAX] {
            let state = VoteStateV5::new(
                &VoteInitV2 {
                    inflation_rewards_commission_bps: bps,
                    block_revenue_commission_bps: bps,
                    ..VoteInitV2::default()
                },
                Pubkey::default(),
                Pubkey::default(),
                &Clock::default(),
                test_location(),
            );
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
            state.write_account_data(data).unwrap();
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            for commission in [
                state.inflation_rewards_commission_ref().unwrap().bps()[0],
                state.block_revenue_commission_ref().unwrap().bps()[0],
            ] {
                assert_eq!(commission, Commission::new(bps));
                assert_eq!(commission.get_clamped(), bps.min(10_000));
                assert_eq!(commission.get_unclamped(), bps);
                assert_eq!(wincode::serialize(&commission).unwrap(), bps.to_le_bytes());
            }
            for epoch in 0..MAX_COMMISSION_CHANGES as Epoch {
                state
                    .inflation_rewards_commission_mut()
                    .unwrap()
                    .update(epoch, Commission::new(bps))
                    .unwrap();
                state
                    .block_revenue_commission_mut()
                    .unwrap()
                    .update(epoch, Commission::new(bps))
                    .unwrap();
            }
            let expected = state.clone();
            assert_eq!(VoteStateV5::from_account_data_ref(data).unwrap(), &expected);
            assert_eq!(
                VoteStateV5::from_account_data_unaligned(data).unwrap(),
                expected
            );
        }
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
    fn decoding_preserves_raw_commissions_and_clamps_rewards() {
        for (len_offset, epochs_offset, bps_offset) in [
            (
                offset_of!(VoteStateV5, inflation_rewards_commission_bps_len),
                offset_of!(VoteStateV5, inflation_rewards_commission_bps_epochs),
                offset_of!(VoteStateV5, inflation_rewards_commission_bps),
            ),
            (
                offset_of!(VoteStateV5, block_revenue_commission_bps_len),
                offset_of!(VoteStateV5, block_revenue_commission_bps_epochs),
                offset_of!(VoteStateV5, block_revenue_commission_bps),
            ),
        ] {
            // Check boundary values in a single active slot, then distinct values
            // in every slot of a full schedule.
            for values in [0u16, 10_000, 10_001, u16::MAX]
                .map(|bps| vec![bps])
                .into_iter()
                .chain(std::iter::once(vec![0, 10_000, 10_001, u16::MAX]))
            {
                let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
                let buf = &mut storage.0[..VOTE_STATE_V5_SIZE];
                sample(buf);
                put(buf, len_offset, values.len() as u32);
                // Keep unused entries zero when shortening the sample schedule.
                put(buf, bps_offset, [0u16; MAX_COMMISSION_CHANGES]);
                put(buf, epochs_offset, [0u64; MAX_COMMISSION_CHANGES]);
                for (index, &bps) in values.iter().enumerate() {
                    put(
                        buf,
                        epochs_offset + index * size_of::<Epoch>(),
                        index as Epoch,
                    );
                    put(buf, bps_offset + index * size_of::<u16>(), bps);
                }

                let state = VoteStateV5::from_account_data_ref(buf).unwrap();
                let schedule =
                    if bps_offset == offset_of!(VoteStateV5, inflation_rewards_commission_bps) {
                        state.inflation_rewards_commission_ref()
                    } else {
                        state.block_revenue_commission_ref()
                    }
                    .unwrap();
                let expected: Vec<_> = values.iter().copied().map(Commission::new).collect();
                assert_eq!(schedule.bps(), expected);
                for (commission, bps) in schedule.bps().iter().zip(values) {
                    assert_eq!(commission.get_clamped(), bps.min(10_000));
                    assert_eq!(commission.get_unclamped(), bps);
                }
                assert_eq!(&wincode::deserialize::<VoteStateV5>(buf).unwrap(), state);
                VoteStateV5::from_account_data_mut(buf).unwrap();
            }
        }
    }

    #[test]
    fn commission_accessors_reject_invalid_schedules() {
        let original = VoteStateV5::new(
            &VoteInitV2::default(),
            Pubkey::default(),
            Pubkey::default(),
            &Clock::default(),
            test_location(),
        );
        for (inflation, len_offset, epochs_offset, bps_offset) in [
            (
                true,
                offset_of!(VoteStateV5, inflation_rewards_commission_bps_len),
                offset_of!(VoteStateV5, inflation_rewards_commission_bps_epochs),
                offset_of!(VoteStateV5, inflation_rewards_commission_bps),
            ),
            (
                false,
                offset_of!(VoteStateV5, block_revenue_commission_bps_len),
                offset_of!(VoteStateV5, block_revenue_commission_bps_epochs),
                offset_of!(VoteStateV5, block_revenue_commission_bps),
            ),
        ] {
            for (offset, byte) in [
                (len_offset, 0),
                (len_offset, MAX_COMMISSION_CHANGES as u8 + 1),
                (epochs_offset + size_of::<Epoch>(), 1),
                (bps_offset + size_of::<Commission>(), 1),
            ] {
                let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
                let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
                original.write_account_data(data).unwrap();
                data[offset] = byte;
                let malformed = data.to_vec();

                let state = VoteStateV5::from_account_data_ref(data).unwrap();
                let result = if inflation {
                    state.inflation_rewards_commission_ref()
                } else {
                    state.block_revenue_commission_ref()
                };
                assert_eq!(result.err(), Some(InstructionError::InvalidAccountData));

                let state = VoteStateV5::from_account_data_mut(data).unwrap();
                let result = if inflation {
                    state.inflation_rewards_commission_mut()
                } else {
                    state.block_revenue_commission_mut()
                };
                assert_eq!(result.err(), Some(InstructionError::InvalidAccountData));
                assert_eq!(data, malformed);
            }
        }
    }

    #[test]
    fn commission_updates_overwrite_append_roll_over_and_preserve_other_schedule() {
        let updates: &[(Epoch, u16, &[Epoch], &[u16])] = &[
            (10, 111, &[10], &[111]),
            (11, 222, &[10, 11], &[111, 222]),
            (12, 333, &[10, 11, 12], &[111, 222, 333]),
            (13, 444, &[10, 11, 12, 13], &[111, 222, 333, 444]),
            (14, 555, &[11, 12, 13, 14], &[222, 333, 444, 555]),
            (14, 666, &[11, 12, 13, 14], &[222, 333, 444, 666]),
            (15, 777, &[12, 13, 14, 15], &[333, 444, 666, 777]),
        ];
        for inflation in [true, false] {
            let original = VoteStateV5::new(
                &VoteInitV2 {
                    inflation_rewards_commission_bps: 100,
                    block_revenue_commission_bps: 200,
                    ..VoteInitV2::default()
                },
                Pubkey::default(),
                Pubkey::default(),
                &Clock {
                    epoch: 10,
                    ..Clock::default()
                },
                test_location(),
            );
            let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
            let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
            original.write_account_data(data).unwrap();
            for &(effective_epoch, bps, expected_epochs, expected_bps) in updates {
                let expected_bps: Vec<_> =
                    expected_bps.iter().copied().map(Commission::new).collect();
                {
                    let state = VoteStateV5::from_account_data_mut(data).unwrap();
                    let mut schedule = if inflation {
                        state.inflation_rewards_commission_mut()
                    } else {
                        state.block_revenue_commission_mut()
                    }
                    .unwrap();
                    schedule
                        .update(effective_epoch, Commission::new(bps))
                        .unwrap();
                    assert_eq!(schedule.epochs(), expected_epochs);
                    assert_eq!(schedule.bps(), expected_bps);
                }
                let state = VoteStateV5::from_account_data_ref(data).unwrap();
                let (schedule, other, original_other, epochs_buffer, bps_buffer) = if inflation {
                    (
                        state.inflation_rewards_commission_ref().unwrap(),
                        state.block_revenue_commission_ref().unwrap(),
                        original.block_revenue_commission_ref().unwrap(),
                        &state.inflation_rewards_commission_bps_epochs,
                        &state.inflation_rewards_commission_bps,
                    )
                } else {
                    (
                        state.block_revenue_commission_ref().unwrap(),
                        state.inflation_rewards_commission_ref().unwrap(),
                        original.inflation_rewards_commission_ref().unwrap(),
                        &state.block_revenue_commission_bps_epochs,
                        &state.block_revenue_commission_bps,
                    )
                };
                assert_eq!(schedule.epochs(), expected_epochs);
                assert_eq!(schedule.bps(), expected_bps);
                assert_eq!(other.epochs(), original_other.epochs());
                assert_eq!(other.bps(), original_other.bps());
                assert!(epochs_buffer[expected_epochs.len()..]
                    .iter()
                    .all(|epoch| *epoch == 0));
                assert!(bps_buffer[expected_epochs.len()..]
                    .iter()
                    .all(|bps| *bps == Commission::new(0)));
                assert_eq!(
                    &VoteStateV5::from_account_data_unaligned(data).unwrap(),
                    state
                );
            }
        }
    }

    #[test]
    fn commission_mutable_view_tracks_length_across_updates() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        let state = VoteStateV5::from_account_data_mut(data).unwrap();
        let mut schedule = state.block_revenue_commission_mut().unwrap();
        assert_eq!(schedule.epochs(), &[5]);
        assert_eq!(schedule.bps(), &[Commission::new(5678)]);
        schedule.update(6, Commission::new(100)).unwrap();
        schedule.update(7, Commission::new(200)).unwrap();
        assert_eq!(schedule.epochs(), &[5, 6, 7]);
        assert_eq!(schedule.bps(), &[5678, 100, 200].map(Commission::new));
        schedule.update(7, Commission::new(300)).unwrap();
        assert_eq!(schedule.bps(), &[5678, 100, 300].map(Commission::new));
        VoteStateV5::from_account_data_ref(data).unwrap();
    }

    #[test]
    fn commission_update_rejects_older_epochs_without_modifying_account() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        let original = data.to_vec();
        let result = VoteStateV5::from_account_data_mut(data)
            .unwrap()
            .inflation_rewards_commission_mut()
            .unwrap()
            .update(0, Commission::new(100));
        assert_eq!(result, Err(InstructionError::InvalidArgument));
        assert_eq!(data, original);
    }

    #[test]
    fn account_views_read_fields_and_mutate_backing_bytes() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let buf = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(buf);
        let s = VoteStateV5::from_account_data_ref(buf).unwrap();
        assert_eq!(s.discriminant, VOTE_STATE_V5_DISCRIMINANT);
        assert_eq!(s.pending_delegator_rewards, 999);
        assert_eq!(
            s.inflation_rewards_commission_ref().unwrap().bps(),
            &[1234, 4321].map(Commission::new)
        );
        assert_eq!(
            s.block_revenue_commission_ref().unwrap().bps(),
            &[5678].map(Commission::new)
        );
        assert_eq!(s.authorized_voters_ref().unwrap().entries()[1].epoch, 11);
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
    fn authorized_voters_accessors_reject_invalid_entries() {
        let entries_offset = offset_of!(VoteStateV5, authorized_voters);
        let second_epoch_offset =
            entries_offset + size_of::<AuthorizedVoter>() + offset_of!(AuthorizedVoter, epoch);
        for (offset, byte) in [
            (
                offset_of!(VoteStateV5, authorized_voters_len),
                MAX_AUTHORIZED_VOTERS as u8 + 1,
            ),
            (second_epoch_offset, 10), // Duplicate the first epoch.
            (second_epoch_offset, 9),  // Put the second epoch before the first.
            (
                entries_offset
                    + 2 * size_of::<AuthorizedVoter>()
                    + offset_of!(AuthorizedVoter, pubkey),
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
                state.authorized_voters_ref().err(),
                Some(InstructionError::InvalidAccountData)
            );
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            assert_eq!(
                state.authorized_voters_mut().err(),
                Some(InstructionError::InvalidAccountData)
            );
            assert_eq!(data, malformed);
        }
    }

    #[test]
    fn authorized_voters_updates_append_and_reject_duplicate_older_and_overflowing_updates() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        let original = VoteStateV5::from_account_data_ref(data).unwrap().clone();
        let keys = std::array::from_fn::<_, 4, _>(|_| Pubkey::new_unique());
        {
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            let mut voters = state.authorized_voters_mut().unwrap();
            assert_eq!(voters.entries().len(), 2);
            voters.update(12, keys[0]).unwrap();
            voters.update(13, keys[1]).unwrap();
            assert_eq!(
                voters.entries(),
                &[
                    original.authorized_voters[0],
                    original.authorized_voters[1],
                    AuthorizedVoter {
                        epoch: 12,
                        pubkey: keys[0]
                    },
                    AuthorizedVoter {
                        epoch: 13,
                        pubkey: keys[1]
                    },
                ]
            );
            let before = voters.entries().to_vec();
            assert_eq!(
                voters.update(13, keys[2]),
                Err(VoteError::TooSoonToReauthorize.into())
            );
            assert_eq!(voters.entries(), before);
            for effective_epoch in [9, 12] {
                assert_eq!(
                    voters.update(effective_epoch, keys[3]),
                    Err(InstructionError::InvalidArgument)
                );
                assert_eq!(voters.entries(), before);
            }
            assert_eq!(
                voters.update(14, keys[3]),
                Err(InstructionError::InvalidInstructionData)
            );
            assert_eq!(voters.entries(), before);
            voters.purge_before(12);
            voters.update(14, keys[3]).unwrap(); // Append after purging makes room.
            assert_eq!(
                voters
                    .entries()
                    .iter()
                    .map(|entry| entry.epoch)
                    .collect::<Vec<_>>(),
                &[12, 13, 14]
            );
            assert_eq!(voters.entries()[2].pubkey, keys[3]);
            assert!(voters.entries[voters.entries().len()..]
                .iter()
                .all(|entry| entry == &AuthorizedVoter::default()));
        }
        let state = VoteStateV5::from_account_data_ref(data).unwrap();
        assert_eq!(state.accumulated_lamports, original.accumulated_lamports);
        assert_eq!(
            state.accumulated_lamports_len,
            original.accumulated_lamports_len
        );
        assert_eq!(
            state.inflation_rewards_commission_ref().unwrap().epochs(),
            original
                .inflation_rewards_commission_ref()
                .unwrap()
                .epochs()
        );
        assert_eq!(
            state.inflation_rewards_commission_ref().unwrap().bps(),
            original.inflation_rewards_commission_ref().unwrap().bps()
        );
        assert_state_round_trips(state);
    }

    #[test]
    fn authorized_voters_updates_preserve_explicit_effective_epochs() {
        let mut entries = [AuthorizedVoter::default(); MAX_AUTHORIZED_VOTERS];
        let mut len = 0;
        let mut voters = AuthorizedVotersMut::new(&mut entries, &mut len).unwrap();
        let initial_pubkey = Pubkey::new_unique();
        voters.update(0, initial_pubkey).unwrap();
        assert_eq!(
            voters.entries(),
            &[AuthorizedVoter {
                epoch: 0,
                pubkey: initial_pubkey,
            }]
        );
        for (effective_epoch, expected_epochs) in [
            (u64::MAX - 2, &[0, u64::MAX - 2][..]),
            (u64::MAX - 1, &[0, u64::MAX - 2, u64::MAX - 1][..]),
            (u64::MAX, &[0, u64::MAX - 2, u64::MAX - 1, u64::MAX][..]),
        ] {
            let pubkey = Pubkey::new_unique();
            voters.update(effective_epoch, pubkey).unwrap();
            assert_eq!(
                voters
                    .entries()
                    .iter()
                    .map(|entry| entry.epoch)
                    .collect::<Vec<_>>(),
                expected_epochs
            );
            assert_eq!(voters.entries()[0].pubkey, initial_pubkey);
            assert_eq!(voters.entries().last().unwrap().pubkey, pubkey);
        }
        let latest_pubkey = voters.entries().last().unwrap().pubkey;
        assert_eq!(
            voters.update(u64::MAX, Pubkey::new_unique()),
            Err(VoteError::TooSoonToReauthorize.into())
        );
        assert_eq!(voters.entries().last().unwrap().pubkey, latest_pubkey);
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
            assert_eq!(state.authorized_voters, original.authorized_voters);
            assert_eq!(state.authorized_voters_len, original.authorized_voters_len);
            assert_eq!(
                state.block_revenue_commission_ref().unwrap().epochs(),
                original.block_revenue_commission_ref().unwrap().epochs()
            );
            assert_eq!(
                state.block_revenue_commission_ref().unwrap().bps(),
                original.block_revenue_commission_ref().unwrap().bps()
            );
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
    fn authorized_voters_mutable_view_purges_and_clears_unused_entries() {
        let mut storage = Aligned([0; VOTE_STATE_V5_SIZE + 8]);
        let data = &mut storage.0[..VOTE_STATE_V5_SIZE];
        sample(data);
        {
            let state = VoteStateV5::from_account_data_mut(data).unwrap();
            let mut voters = state.authorized_voters_mut().unwrap();
            voters.purge_before(u64::MAX);
            assert!(voters.entries().is_empty());
            for effective_epoch in 0..MAX_AUTHORIZED_VOTERS as Epoch {
                voters
                    .update(effective_epoch, Pubkey::new_unique())
                    .unwrap();
            }
            for (epoch, expected) in [
                (0, &[0, 1, 2, 3][..]),
                (1, &[1, 2, 3][..]),
                (3, &[3][..]),
                (4, &[][..]),
            ] {
                voters.purge_before(epoch);
                let actual: Vec<_> = voters.entries().iter().map(|voter| voter.epoch).collect();
                assert_eq!(actual, expected);
                assert!(voters.entries[voters.entries().len()..]
                    .iter()
                    .all(|entry| entry == &AuthorizedVoter::default()));
            }
            voters.update(10, Pubkey::new_unique()).unwrap();
            assert_eq!(voters.entries().len(), 1);
            assert_eq!(voters.entries()[0].epoch, 10);
        }
        let state = VoteStateV5::from_account_data_ref(data).unwrap();
        assert_eq!(
            &VoteStateV5::from_account_data_unaligned(data).unwrap(),
            state
        );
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
                state.inflation_rewards_commission_ref().unwrap().bps(),
                &[1234, 4321].map(Commission::new)
            );
            assert_eq!(
                state.block_revenue_commission_ref().unwrap().bps(),
                &[5678].map(Commission::new)
            );
            assert_eq!(
                state.authorized_voters_ref().unwrap().entries()[1].epoch,
                11
            );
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
