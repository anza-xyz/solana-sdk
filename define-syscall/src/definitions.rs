//! This module is only for syscall definitions that bring in no extra dependencies.
use crate::define_syscall;

macro_rules! define_syscalls {
    ($($(#[$attr:meta])* fn $name:ident($($arg:ident: $typ:ty),* $(,)?) $(-> $ret:ty)?;)*) => {
        $(define_syscall!($(#[$attr])* fn $name($($arg: $typ),*) $(-> $ret)?);)*

        pub const SYSCALLS: &[&str] = &[$(stringify!($name)),*];
    };
}

define_syscalls! {
    fn sol_secp256k1_recover(hash: *const u8, recovery_id: u64, signature: *const u8, result: *mut u8) -> u64;
    fn sol_poseidon(parameters: u64, endianness: u64, vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_invoke_signed_c(instruction_addr: *const u8, account_infos_addr: *const u8, account_infos_len: u64, signers_seeds_addr: *const u8, signers_seeds_len: u64) -> u64;
    fn sol_invoke_signed_rust(instruction_addr: *const u8, account_infos_addr: *const u8, account_infos_len: u64, signers_seeds_addr: *const u8, signers_seeds_len: u64) -> u64;
    fn sol_set_return_data(data: *const u8, length: u64);
    fn sol_get_stack_height() -> u64;
    fn sol_log_(message: *const u8, len: u64);
    fn sol_log_64_(arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64);
    fn sol_log_compute_units_();
    fn sol_log_data(data: *const u8, data_len: u64);
    fn sol_memcpy_(dst: *mut u8, src: *const u8, n: u64);
    fn sol_memmove_(dst: *mut u8, src: *const u8, n: u64);
    fn sol_memcmp_(s1: *const u8, s2: *const u8, n: u64, result: *mut i32);
    fn sol_memset_(s: *mut u8, c: u8, n: u64);
    fn sol_log_pubkey(pubkey_addr: *const u8);
    fn sol_create_program_address(seeds_addr: *const u8, seeds_len: u64, program_id_addr: *const u8, address_bytes_addr: *const u8) -> u64;
    fn sol_try_find_program_address(seeds_addr: *const u8, seeds_len: u64, program_id_addr: *const u8, address_bytes_addr: *const u8, bump_seed_addr: *const u8) -> u64;
    fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_keccak256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_keccak_p1600(state: *mut u64, rounds: u64) -> u64;
    fn sol_blake3(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_sha512(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
    fn sol_curve_validate_point(curve_id: u64, point_addr: *const u8, result: *mut u8) -> u64;
    fn sol_curve_group_op(curve_id: u64, group_op: u64, left_input_addr: *const u8, right_input_addr: *const u8, result_point_addr: *mut u8) -> u64;
    fn sol_curve_multiscalar_mul(curve_id: u64, scalars_addr: *const u8, points_addr: *const u8, points_len: u64, result_point_addr: *mut u8) -> u64;
    fn sol_curve_pairing_map(curve_id: u64, num_pairs: u64, g1_points: *const u8, g2_points: *const u8, result: *mut u8) -> u64;
    fn sol_curve_decompress(curve_id: u64, point: *const u8, result: *mut u8) -> u64;
    fn sol_alt_bn128_group_op(group_op: u64, input: *const u8, input_size: u64, result: *mut u8) -> u64;
    fn sol_big_mod_exp(params: *const u8, result: *mut u8) -> u64;
    fn sol_remaining_compute_units() -> u64;
    fn sol_alt_bn128_compression(op: u64, input: *const u8, input_size: u64, result: *mut u8) -> u64;
    fn sol_get_sysvar(sysvar_id_addr: *const u8, result: *mut u8, offset: u64, length: u64) -> u64;
    fn sol_get_epoch_stake(vote_address: *const u8) -> u64;

    // `result` points to an array of `max_len` entries, each containing:
    // - `identity` (`[u8; 32]`): leader's identity address
    // - `vote` (`[u8; 32]`): leader's vote account address
    //
    // Returns the number of leaders, which can be larger than `max_len`.
    fn sol_get_leaders(result: *mut u8, max_len: u64) -> u64;
    #[deprecated(since = "5.5.0", note = "Never activated, SIMD-0558 replaced it with `sol_get_leaders`")] fn sol_get_leader(result: *mut u8) -> u64;

    fn sol_panic_(filename: *const u8, filename_len: u64, line: u64, column: u64) -> !;
    fn abort() -> !;

    // `program_id` points to an `Address` (`[u8; 32]`).
    fn sol_get_return_data(data: *mut u8, length: u64, program_id: *mut u8) -> u64;

    // `meta` points to a structure containing:
    // - `data_len` (`u64`): length of the instruction data
    // - `accounts_len` (`u64`): number of `AccountMeta` entries
    //
    // `program_id` points to an `Address` (`[u8; 32]`).
    //
    // `accounts` is a pointer to an array of `AccountMeta`, each containing:
    // - `address` (`[u8; 32]`): account address
    // - `is_signer` (`u8`): `true` if the instruction requires a signature
    // - `is_writable` (`u8`): `true` if the instruction requires the account to be writable
    fn sol_get_processed_sibling_instruction(index: u64, meta: *mut u8, program_id: *mut u8, data: *mut u8, accounts: *mut u8) -> u64;

    // these are deprecated - use sol_get_sysvar instead
    #[deprecated(since = "4.1.0", note = "Use `sol_get_sysvar` with `Clock` sysvar address instead")] fn sol_get_clock_sysvar(addr: *mut u8) -> u64;
    #[deprecated(since = "4.1.0", note = "Use `sol_get_sysvar` with `EpochSchedule` sysvar address instead")] fn sol_get_epoch_schedule_sysvar(addr: *mut u8) -> u64;
    #[deprecated(since = "4.1.0", note = "Use `sol_get_sysvar` with `Rent` sysvar address instead")] fn sol_get_rent_sysvar(addr: *mut u8) -> u64;
    #[deprecated(since = "4.1.0", note = "Use `sol_get_sysvar` with `LastRestartSlot` sysvar address instead")] fn sol_get_last_restart_slot(addr: *mut u8) -> u64;
    #[deprecated(since = "4.1.0", note = "Use `sol_get_sysvar` with `EpochRewards` sysvar address instead")] fn sol_get_epoch_rewards_sysvar(addr: *mut u8) -> u64;

    // this cannot go through sol_get_sysvar but can be removed once no longer in use
    fn sol_get_fees_sysvar(addr: *mut u8) -> u64;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_syscalls_list() {
        assert!(SYSCALLS.contains(&"sol_log_"));
        assert!(SYSCALLS.contains(&"abort"));
        assert!(SYSCALLS.contains(&"sol_get_clock_sysvar"));
        assert!(!SYSCALLS.contains(&"sol_not_a_syscall"));
    }
}
