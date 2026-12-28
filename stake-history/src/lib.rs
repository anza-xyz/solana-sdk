//! A type to hold data for the [`StakeHistory` sysvar][sv].
//!
//! [sv]: https://docs.anza.xyz/runtime/sysvars#stakehistory
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(feature = "frozen-abi", feature(min_specialization))]

#[cfg(feature = "stable-abi")]
extern crate std;

extern crate alloc;

#[cfg(feature = "sysvar")]
pub mod sysvar;

pub use solana_clock::Epoch;
use {
    alloc::{borrow::ToOwned, vec::Vec},
    core::ops::Deref,
};

pub const MAX_ENTRIES: usize = 512; // it should never take as many as 512 epochs to warm up or cool down

/// Serialized size of a single [`StakeHistoryItem`]
pub(crate) const EPOCH_AND_ENTRY_SERIALIZED_SIZE: usize = 32;
const _: () =
    assert!(EPOCH_AND_ENTRY_SERIALIZED_SIZE == size_of::<u64>() + size_of::<StakeHistoryEntry>());

const LEN_PREFIX: usize = size_of::<u64>();

/// Serialized size of `StakeHistory` sysvar account
pub const SIZE: usize = LEN_PREFIX + MAX_ENTRIES * EPOCH_AND_ENTRY_SERIALIZED_SIZE;
const _: () = assert!(SIZE == 16_392);

#[repr(C)]
#[cfg_attr(
    feature = "stable-abi",
    derive(
        solana_frozen_abi_macro::AbiExample,
        solana_frozen_abi_macro::StableAbi,
        solana_frozen_abi_macro::StableAbiSample
    )
)]
#[cfg_attr(
    feature = "serde",
    derive(serde_derive::Deserialize, serde_derive::Serialize)
)]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct StakeHistoryEntry {
    pub effective: u64,    // effective stake at this epoch
    pub activating: u64,   // sum of portion of stakes not fully warmed up
    pub deactivating: u64, // requested to be cooled down, not fully deactivated yet
}

impl StakeHistoryEntry {
    pub fn with_effective(effective: u64) -> Self {
        Self {
            effective,
            ..Self::default()
        }
    }

    pub fn with_effective_and_activating(effective: u64, activating: u64) -> Self {
        Self {
            effective,
            activating,
            ..Self::default()
        }
    }

    pub fn with_deactivating(deactivating: u64) -> Self {
        Self {
            effective: deactivating,
            deactivating,
            ..Self::default()
        }
    }

    pub fn checked_add(self, rhs: StakeHistoryEntry) -> Option<Self> {
        Some(Self {
            effective: self.effective.checked_add(rhs.effective)?,
            activating: self.activating.checked_add(rhs.activating)?,
            deactivating: self.deactivating.checked_add(rhs.deactivating)?,
        })
    }

    pub fn wrapping_add(self, rhs: StakeHistoryEntry) -> Self {
        Self {
            effective: self.effective.wrapping_add(rhs.effective),
            activating: self.activating.wrapping_add(rhs.activating),
            deactivating: self.deactivating.wrapping_add(rhs.deactivating),
        }
    }

    pub fn saturating_add(self, rhs: StakeHistoryEntry) -> Self {
        Self {
            effective: self.effective.saturating_add(rhs.effective),
            activating: self.activating.saturating_add(rhs.activating),
            deactivating: self.deactivating.saturating_add(rhs.deactivating),
        }
    }
}

// TODO: Remove once we are comfortable with adding breaking changes.
impl core::ops::Add for StakeHistoryEntry {
    type Output = StakeHistoryEntry;
    fn add(self, rhs: StakeHistoryEntry) -> Self::Output {
        Self {
            effective: self.effective.saturating_add(rhs.effective),
            activating: self.activating.saturating_add(rhs.activating),
            deactivating: self.deactivating.saturating_add(rhs.deactivating),
        }
    }
}

/// A single entry of the [`StakeHistory`] sysvar.
///
/// `#[repr(C)]` and padding-free so wincode decodes the whole sysvar in one copy.
#[repr(C)]
#[cfg_attr(
    feature = "stable-abi",
    derive(
        solana_frozen_abi_macro::AbiExample,
        solana_frozen_abi_macro::StableAbi,
        solana_frozen_abi_macro::StableAbiSample
    )
)]
#[cfg_attr(
    feature = "serde",
    derive(serde_derive::Deserialize, serde_derive::Serialize)
)]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
// Big-endian targets encode integers byte-swapped, so they never qualify as zero-copy.
#[cfg_attr(
    all(feature = "wincode", target_endian = "little"),
    wincode(assert_zero_copy)
)]
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct StakeHistoryItem {
    pub epoch: Epoch,
    pub entry: StakeHistoryEntry,
}

// Unlike `assert_zero_copy`, this also holds on big-endian targets.
const _: () = assert!(size_of::<StakeHistoryItem>() == EPOCH_AND_ENTRY_SERIALIZED_SIZE);

impl StakeHistoryItem {
    pub const fn new(epoch: Epoch, entry: StakeHistoryEntry) -> Self {
        Self { epoch, entry }
    }
}

impl From<(Epoch, StakeHistoryEntry)> for StakeHistoryItem {
    fn from((epoch, entry): (Epoch, StakeHistoryEntry)) -> Self {
        Self { epoch, entry }
    }
}

impl From<StakeHistoryItem> for (Epoch, StakeHistoryEntry) {
    fn from(StakeHistoryItem { epoch, entry }: StakeHistoryItem) -> Self {
        (epoch, entry)
    }
}

#[repr(C)]
#[cfg_attr(
    feature = "stable-abi",
    derive(
        solana_frozen_abi_macro::AbiExample,
        solana_frozen_abi_macro::StableAbi,
        solana_frozen_abi_macro::StableAbiSample
    )
)]
#[cfg_attr(
    feature = "serde",
    derive(serde_derive::Deserialize, serde_derive::Serialize)
)]
#[cfg_attr(feature = "wincode", derive(wincode::SchemaRead, wincode::SchemaWrite))]
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct StakeHistory(Vec<StakeHistoryItem>);

impl StakeHistory {
    #[inline]
    fn latest_epoch(&self) -> Option<&Epoch> {
        self.first().map(|item| &item.epoch)
    }

    pub fn get(&self, epoch: Epoch) -> Option<&StakeHistoryEntry> {
        let index = self.latest_epoch()?.checked_sub(epoch)?;
        match self.0.get(index as usize) {
            Some(item) if item.epoch == epoch => Some(&item.entry),
            _ => self.search(epoch),
        }
    }

    // `add` accepts any epoch, so the history can have gaps. An entry is then
    // closer to the front than its distance from the latest epoch.
    #[cold]
    fn search(&self, epoch: Epoch) -> Option<&StakeHistoryEntry> {
        if epoch < self.last()?.epoch {
            return None;
        }
        self.binary_search_by(|probe| epoch.cmp(&probe.epoch))
            .ok()
            .map(|index| &self.0[index].entry)
    }

    pub fn add(&mut self, epoch: Epoch, entry: StakeHistoryEntry) {
        let item = StakeHistoryItem { epoch, entry };
        match self.binary_search_by(|probe| epoch.cmp(&probe.epoch)) {
            Ok(index) => (self.0)[index] = item,
            Err(index) => (self.0).insert(index, item),
        }
        (self.0).truncate(MAX_ENTRIES);
    }
}

impl Deref for StakeHistory {
    type Target = Vec<StakeHistoryItem>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub trait StakeHistoryGetEntry {
    fn get_entry(&self, epoch: Epoch) -> Option<StakeHistoryEntry>;
}

impl StakeHistoryGetEntry for StakeHistory {
    fn get_entry(&self, epoch: Epoch) -> Option<StakeHistoryEntry> {
        self.get(epoch).map(|entry| entry.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stake_history() {
        let mut stake_history = StakeHistory::default();

        let current_epoch = MAX_ENTRIES as u64 + 1;
        for i in 0..current_epoch {
            stake_history.add(
                i,
                StakeHistoryEntry {
                    activating: i,
                    ..StakeHistoryEntry::default()
                },
            );
        }
        assert_eq!(stake_history.len(), MAX_ENTRIES);
        assert_eq!(
            stake_history.iter().map(|item| item.epoch).min().unwrap(),
            1
        );
        assert_eq!(stake_history.get(0), None);
        for epoch in 1..current_epoch {
            assert_eq!(
                stake_history.get(epoch),
                Some(&StakeHistoryEntry {
                    activating: epoch,
                    ..StakeHistoryEntry::default()
                })
            );
        }
        assert_eq!(stake_history.get(current_epoch), None);
    }

    #[test]
    fn test_stake_history_with_gaps() {
        let mut stake_history = StakeHistory::default();
        assert_eq!(stake_history.get(0), None);

        let epochs = [2, 3, 4, 7, 12, 13];
        for epoch in epochs {
            stake_history.add(epoch, StakeHistoryEntry::with_effective(epoch));
        }

        for epoch in 0..20 {
            let expected = epochs
                .contains(&epoch)
                .then(|| StakeHistoryEntry::with_effective(epoch));
            assert_eq!(stake_history.get(epoch), expected.as_ref());
            assert_eq!(stake_history.get_entry(epoch), expected);
        }
    }

    /// Deployed accounts fix the layout to a length prefix followed by packed
    /// epoch/entry pairs. Checked against the equivalent tuple encoding.
    #[cfg(feature = "wincode")]
    #[test]
    fn test_wire_compat() {
        let mut stake_history = StakeHistory::default();
        for i in 0..MAX_ENTRIES as u64 {
            stake_history.add(i, StakeHistoryEntry::with_effective(i));
        }
        let tuples: Vec<(Epoch, StakeHistoryEntry)> =
            stake_history.iter().cloned().map(Into::into).collect();

        let expected = wincode::serialize(&tuples).unwrap();
        assert_eq!(expected.len(), SIZE);
        assert_eq!(wincode::serialize(&stake_history).unwrap(), expected);
        assert_eq!(
            wincode::deserialize::<StakeHistory>(&expected).unwrap(),
            stake_history
        );
    }

    #[cfg(feature = "sysvar")]
    #[test]
    fn test_id() {
        use solana_sysvar_id::SysvarId;

        assert_eq!(
            StakeHistory::id(),
            solana_sdk_ids::sysvar::stake_history::id()
        );
    }
}
