#![cfg(test)]
use {
    crate::svm_message::{AccountAccess, SVMMessage, SVMStaticMessage},
    solana_hash::Hash,
    solana_message::{
        compiled_instruction::CompiledInstruction,
        legacy,
        v0::{self, LoadedAddresses, MessageAddressTableLookup},
        v1, MessageHeader, SanitizedMessage, SanitizedVersionedMessage, SimpleAddressLoader,
        VersionedMessage,
    },
    solana_pubkey::Pubkey,
    solana_sdk_ids::system_program,
    solana_system_interface::instruction::SystemInstruction,
    std::collections::HashSet,
    test_case::test_case,
};

#[test_case(false; "legacy")]
#[test_case(true; "SIMD-0602")]
fn test_get_durable_nonce(disallow_nonce_as_program_id: bool) {
    fn create_message_for_test(
        num_signers: u8,
        num_writable: u8,
        account_keys: Vec<Pubkey>,
        instructions: Vec<CompiledInstruction>,
        loaded_addresses: Option<LoadedAddresses>,
    ) -> SanitizedMessage {
        let header = MessageHeader {
            num_required_signatures: num_signers,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: u8::try_from(account_keys.len())
                .unwrap()
                .checked_sub(num_writable)
                .unwrap(),
        };
        let (versioned_message, loader) = match loaded_addresses {
            None => (
                VersionedMessage::Legacy(legacy::Message {
                    header,
                    account_keys,
                    recent_blockhash: Hash::default(),
                    instructions,
                }),
                SimpleAddressLoader::Disabled,
            ),
            Some(loaded_addresses) => (
                VersionedMessage::V0(v0::Message {
                    header,
                    account_keys,
                    recent_blockhash: Hash::default(),
                    instructions,
                    address_table_lookups: vec![MessageAddressTableLookup {
                        account_key: Pubkey::new_unique(),
                        writable_indexes: (0..loaded_addresses.writable.len())
                            .map(|x| x as u8)
                            .collect(),
                        readonly_indexes: (0..loaded_addresses.readonly.len())
                            .map(|x| loaded_addresses.writable.len().saturating_add(x) as u8)
                            .collect(),
                    }],
                }),
                SimpleAddressLoader::Enabled(loaded_addresses),
            ),
        };
        SanitizedMessage::try_new(
            SanitizedVersionedMessage::try_new(versioned_message).unwrap(),
            loader,
            &HashSet::new(),
        )
        .unwrap()
    }

    // No instructions - no nonce
    {
        let message = create_message_for_test(1, 1, vec![Pubkey::new_unique()], vec![], None);
        assert!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id).is_none()
        );
    }

    // system program id instruction - invalid
    {
        let message = create_message_for_test(
            1,
            1,
            vec![Pubkey::new_unique(), system_program::id()],
            vec![CompiledInstruction::new_from_raw_parts(1, vec![], vec![])],
            None,
        );
        assert!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id).is_none()
        );
    }

    // system program id instruction - not nonce
    {
        let message = create_message_for_test(
            1,
            1,
            vec![Pubkey::new_unique(), system_program::id()],
            vec![CompiledInstruction::new(
                1,
                &SystemInstruction::Transfer { lamports: 1 },
                vec![0, 0],
            )],
            None,
        );
        assert!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id).is_none()
        );
    }

    // system program id - nonce instruction (no accounts)
    {
        let message = create_message_for_test(
            1,
            1,
            vec![Pubkey::new_unique(), system_program::id()],
            vec![CompiledInstruction::new(
                1,
                &SystemInstruction::AdvanceNonceAccount,
                vec![],
            )],
            None,
        );
        assert!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id).is_none()
        );
    }

    // system program id - nonce instruction (non-fee-payer, non-writable)
    {
        let payer = Pubkey::new_unique();
        let nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            1,
            vec![payer, nonce, system_program::id()],
            vec![CompiledInstruction::new(
                1,
                &SystemInstruction::AdvanceNonceAccount,
                vec![1],
            )],
            None,
        );
        assert!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id).is_none()
        );
    }

    // system program id - nonce instruction fee-payer
    {
        let payer_nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            1,
            vec![payer_nonce, system_program::id()],
            vec![CompiledInstruction::new(
                1,
                &SystemInstruction::AdvanceNonceAccount,
                vec![0],
            )],
            None,
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            Some(&payer_nonce)
        );
    }

    // system program id - nonce instruction w/ trailing bytes fee-payer
    {
        let payer_nonce = Pubkey::new_unique();
        let mut instruction_bytes = vec![4, 0, 0, 0];
        instruction_bytes.push(0); // add a trailing byte
        let message = create_message_for_test(
            1,
            1,
            vec![payer_nonce, system_program::id()],
            vec![CompiledInstruction::new_from_raw_parts(
                1,
                instruction_bytes,
                vec![0],
            )],
            None,
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            Some(&payer_nonce)
        );
    }

    // system program id - nonce instruction (non-fee-payer)
    {
        let payer = Pubkey::new_unique();
        let nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            2,
            vec![payer, nonce, system_program::id()],
            vec![CompiledInstruction::new(
                2,
                &SystemInstruction::AdvanceNonceAccount,
                vec![1],
            )],
            None,
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            Some(&nonce)
        );
    }

    // system program id - nonce instruction (non-fee-payer, multiple accounts)
    {
        let payer = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            3,
            vec![payer, other, nonce, system_program::id()],
            vec![CompiledInstruction::new(
                3,
                &SystemInstruction::AdvanceNonceAccount,
                vec![2, 1, 0],
            )],
            None,
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            Some(&nonce)
        );
    }

    // system program id - nonce instruction (non-fee-payer, loaded account)
    {
        let payer = Pubkey::new_unique();
        let nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            1,
            vec![payer, system_program::id()],
            vec![CompiledInstruction::new(
                1,
                &SystemInstruction::AdvanceNonceAccount,
                vec![2, 0, 1],
            )],
            Some(LoadedAddresses {
                writable: vec![nonce],
                readonly: vec![],
            }),
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            None
        );
    }

    // system program id - nonce instruction (nonce is program id)
    {
        let payer = Pubkey::new_unique();
        let nonce = Pubkey::new_unique();
        let message = create_message_for_test(
            1,
            2,
            vec![payer, nonce, system_program::id()],
            vec![
                CompiledInstruction::new(2, &SystemInstruction::AdvanceNonceAccount, vec![1]),
                CompiledInstruction::new_from_raw_parts(1, vec![], vec![]),
            ],
            None,
        );
        assert_eq!(
            SVMStaticMessage::get_durable_nonce(&message, disallow_nonce_as_program_id),
            (!disallow_nonce_as_program_id).then_some(&nonce)
        );
    }
}

#[test]
fn test_get_ix_signers() {
    let signer0 = Pubkey::new_unique();
    let signer1 = Pubkey::new_unique();
    let non_signer = Pubkey::new_unique();
    let loader_key = Pubkey::new_unique();
    let instructions = vec![
        CompiledInstruction::new(3, &(), vec![2, 0]),
        CompiledInstruction::new(3, &(), vec![0, 1]),
        CompiledInstruction::new(3, &(), vec![0, 0]),
    ];

    let message = SanitizedMessage::try_from_legacy_message(
        legacy::Message::new_with_compiled_instructions(
            2,
            1,
            2,
            vec![signer0, signer1, non_signer, loader_key],
            Hash::default(),
            instructions,
        ),
        &HashSet::default(),
    )
    .unwrap();

    assert_eq!(
        SVMStaticMessage::get_ix_signers(&message, 0).collect::<HashSet<_>>(),
        HashSet::from_iter([&signer0])
    );
    assert_eq!(
        SVMStaticMessage::get_ix_signers(&message, 1).collect::<HashSet<_>>(),
        HashSet::from_iter([&signer0, &signer1])
    );
    assert_eq!(
        SVMStaticMessage::get_ix_signers(&message, 2).collect::<HashSet<_>>(),
        HashSet::from_iter([&signer0])
    );
    assert_eq!(
        SVMStaticMessage::get_ix_signers(&message, 3).collect::<HashSet<_>>(),
        HashSet::default()
    );
}

#[test]
fn test_is_requested_writable() {
    // 6 static keys: 3 signers, of which 1 readonly; 3 unsigned, of which 2
    // readonly. Plus 2 loaded addresses: 1 writable, 1 readonly.
    let message = SanitizedMessage::try_new(
        SanitizedVersionedMessage::try_new(VersionedMessage::V0(v0::Message {
            header: MessageHeader {
                num_required_signatures: 3,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 2,
            },
            account_keys: (0..6).map(|_| Pubkey::new_unique()).collect(),
            recent_blockhash: Hash::default(),
            instructions: vec![CompiledInstruction::new_from_raw_parts(1, vec![], vec![])],
            address_table_lookups: vec![MessageAddressTableLookup {
                account_key: Pubkey::new_unique(),
                writable_indexes: vec![0],
                readonly_indexes: vec![1],
            }],
        }))
        .unwrap(),
        SimpleAddressLoader::Enabled(LoadedAddresses {
            writable: vec![Pubkey::new_unique()],
            readonly: vec![Pubkey::new_unique()],
        }),
        &HashSet::new(),
    )
    .unwrap();

    assert!(SVMStaticMessage::is_requested_writable(&message, 0)); // writable signer
    assert!(SVMStaticMessage::is_requested_writable(&message, 1)); // writable signer
    assert!(!SVMStaticMessage::is_requested_writable(&message, 2)); // readonly signer
    assert!(SVMStaticMessage::is_requested_writable(&message, 3)); // writable unsigned
    assert!(!SVMStaticMessage::is_requested_writable(&message, 4)); // readonly unsigned
    assert!(!SVMStaticMessage::is_requested_writable(&message, 5)); // readonly unsigned
    assert!(SVMStaticMessage::is_requested_writable(&message, 6)); // writable loaded
    assert!(!SVMStaticMessage::is_requested_writable(&message, 7)); // readonly loaded
    assert!(!SVMStaticMessage::is_requested_writable(&message, 8)); // out of bounds
}

#[test]
fn test_account_keys_with_access_legacy() {
    let writable_signer = Pubkey::new_unique();
    let readonly_signer = Pubkey::new_unique();
    let writable_unsigned = Pubkey::new_unique();
    let demoted_program = Pubkey::new_unique();
    let readonly_unsigned = Pubkey::new_unique();

    let versioned_message = VersionedMessage::Legacy(legacy::Message {
        header: MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 1,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: vec![
            writable_signer,
            readonly_signer,
            writable_unsigned,
            demoted_program,
            readonly_unsigned,
        ],
        recent_blockhash: Hash::default(),
        instructions: vec![CompiledInstruction::new_from_raw_parts(3, vec![], vec![])],
    });
    let message = SanitizedMessage::try_new(
        SanitizedVersionedMessage::try_new(versioned_message).unwrap(),
        SimpleAddressLoader::Disabled,
        &HashSet::new(),
    )
    .unwrap();

    let account_keys_with_access =
        SVMMessage::account_keys_with_access(&message).collect::<Vec<_>>();
    assert_eq!(
        account_keys_with_access,
        vec![
            (&writable_signer, AccountAccess::Writable),
            (&readonly_signer, AccountAccess::Readonly),
            (&writable_unsigned, AccountAccess::Writable),
            (&demoted_program, AccountAccess::Readonly),
            (&readonly_unsigned, AccountAccess::Readonly),
        ]
    );
}

#[test]
fn test_account_keys_with_access_v0() {
    let writable_signer = Pubkey::new_unique();
    let readonly_signer = Pubkey::new_unique();
    let writable_unsigned = Pubkey::new_unique();
    let demoted_program = Pubkey::new_unique();
    let readonly_unsigned = Pubkey::new_unique();
    let writable_loaded = Pubkey::new_unique();
    let readonly_loaded = Pubkey::new_unique();

    let versioned_message = VersionedMessage::V0(v0::Message {
        header: MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 1,
            num_readonly_unsigned_accounts: 1,
        },
        account_keys: vec![
            writable_signer,
            readonly_signer,
            writable_unsigned,
            demoted_program,
            readonly_unsigned,
        ],
        recent_blockhash: Hash::default(),
        instructions: vec![CompiledInstruction::new_from_raw_parts(3, vec![], vec![])],
        address_table_lookups: vec![MessageAddressTableLookup {
            account_key: Pubkey::new_unique(),
            writable_indexes: vec![0],
            readonly_indexes: vec![1],
        }],
    });
    let loaded_addresses = LoadedAddresses {
        writable: vec![writable_loaded],
        readonly: vec![readonly_loaded],
    };
    let message = SanitizedMessage::try_new(
        SanitizedVersionedMessage::try_new(versioned_message).unwrap(),
        SimpleAddressLoader::Enabled(loaded_addresses),
        &HashSet::new(),
    )
    .unwrap();

    let account_keys_with_access =
        SVMMessage::account_keys_with_access(&message).collect::<Vec<_>>();
    assert_eq!(
        account_keys_with_access,
        vec![
            (&writable_signer, AccountAccess::Writable),
            (&readonly_signer, AccountAccess::Readonly),
            (&writable_unsigned, AccountAccess::Writable),
            (&demoted_program, AccountAccess::Readonly),
            (&readonly_unsigned, AccountAccess::Readonly),
            (&writable_loaded, AccountAccess::Writable),
            (&readonly_loaded, AccountAccess::Readonly),
        ]
    );
}

#[test]
fn test_account_keys_with_access_v1() {
    let writable_signer = Pubkey::new_unique();
    let readonly_signer = Pubkey::new_unique();
    let writable_unsigned = Pubkey::new_unique();
    let demoted_program = Pubkey::new_unique();
    let readonly_unsigned = Pubkey::new_unique();

    let versioned_message = VersionedMessage::V1(v1::Message::new(
        MessageHeader {
            num_required_signatures: 2,
            num_readonly_signed_accounts: 1,
            num_readonly_unsigned_accounts: 1,
        },
        v1::TransactionConfig::default(),
        Hash::default(),
        vec![
            writable_signer,
            readonly_signer,
            writable_unsigned,
            demoted_program,
            readonly_unsigned,
        ],
        vec![CompiledInstruction::new_from_raw_parts(3, vec![], vec![])],
    ));
    let message = SanitizedMessage::try_new(
        SanitizedVersionedMessage::try_new(versioned_message).unwrap(),
        SimpleAddressLoader::Disabled,
        &HashSet::new(),
    )
    .unwrap();

    let account_keys_with_access =
        SVMMessage::account_keys_with_access(&message).collect::<Vec<_>>();
    assert_eq!(
        account_keys_with_access,
        vec![
            (&writable_signer, AccountAccess::Writable),
            (&readonly_signer, AccountAccess::Readonly),
            (&writable_unsigned, AccountAccess::Writable),
            (&demoted_program, AccountAccess::Readonly),
            (&readonly_unsigned, AccountAccess::Readonly),
        ]
    );
}
