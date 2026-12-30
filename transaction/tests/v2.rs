use {
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::{Keypair, MlDsa44Keypair, Signer},
    solana_message::{v1, v2::V2_PREFIX, VersionedMessage},
    solana_presigner::TypedPresigner,
    solana_signature::{
        typed::{
            ED25519_SCHEME, ML_DSA_44_PUBLIC_KEY_BYTES, ML_DSA_44_SCHEME, ML_DSA_44_SIGNATURE_BYTES,
        },
        TypedSignature, SIGNATURE_BYTES,
    },
    solana_transaction::{
        v2::{Message, Transaction, TransactionConfig},
        versioned::{AnyTransaction, TransactionVersion, VersionedTransaction},
    },
};

const ML_DSA_44_WIRE_SIZE: usize = 1 + 1 + ML_DSA_44_PUBLIC_KEY_BYTES + ML_DSA_44_SIGNATURE_BYTES;
const ED25519_WIRE_SIZE: usize = 1 + SIGNATURE_BYTES;

fn mixed_message() -> (Message, MlDsa44Keypair, Keypair) {
    let payer = MlDsa44Keypair::from_seed(&[0; 32]).unwrap();
    let signer = Keypair::new_from_array([3; 32]);
    let ix = Instruction {
        program_id: solana_sdk_ids::system_program::ID,
        accounts: vec![AccountMeta::new_readonly(signer.pubkey(), true)],
        data: vec![1, 2, 3],
    };
    let config = TransactionConfig::empty().with_priority_fee(42);
    let message =
        Message::try_compile_with_config(&payer.address(), &[ix], Hash::default(), config).unwrap();
    (message, payer, signer)
}

#[test]
fn mixed_signers_wire_layout_and_verification() {
    let (message, payer, signer) = mixed_message();
    assert_eq!(message.fee_payer(), Some(&payer.address()));

    let mut expected_msg = message.body.serialize();
    expected_msg[0] = V2_PREFIX;

    let tx = Transaction::try_new(message, &[&signer, &payer]).unwrap();
    let wire = tx.serialize().unwrap();
    let msg_len = expected_msg.len();

    assert_eq!(tx.serialized_size(), wire.len());
    assert_eq!(&wire[..msg_len], expected_msg);
    assert_eq!(
        wire.len(),
        msg_len + ML_DSA_44_WIRE_SIZE + ED25519_WIRE_SIZE
    );

    let ml_slice = &wire[msg_len..msg_len + ML_DSA_44_WIRE_SIZE];
    assert_eq!(ml_slice[0], ML_DSA_44_SCHEME);
    assert_eq!(ml_slice[1], payer.bump());
    assert_eq!(
        &ml_slice[2..2 + ML_DSA_44_PUBLIC_KEY_BYTES],
        payer.public_key()
    );
    assert_eq!(
        &ml_slice[2 + ML_DSA_44_PUBLIC_KEY_BYTES..],
        tx.signatures[0].signature_bytes()
    );

    let ed_slice = &wire[msg_len + ML_DSA_44_WIRE_SIZE..];
    assert_eq!(ed_slice[0], ED25519_SCHEME);
    assert_eq!(&ed_slice[1..], signer.sign_message(&expected_msg).as_ref());

    assert_eq!(
        tx.verify_and_hash_message().unwrap(),
        VersionedMessage::hash_raw_message(&expected_msg)
    );

    let decoded = AnyTransaction::deserialize(&wire).unwrap();
    assert_eq!(decoded.version(), TransactionVersion::Number(2));
    assert!(decoded.is_signed());
    assert_eq!(decoded.serialize().unwrap(), wire);
    assert_eq!(
        decoded
            .signature_bytes()
            .map(<[u8]>::len)
            .collect::<Vec<_>>(),
        [ML_DSA_44_SIGNATURE_BYTES, SIGNATURE_BYTES]
    );
    assert_eq!(
        decoded.verify_and_hash_message(),
        tx.verify_and_hash_message()
    );
    assert_eq!(decoded, AnyTransaction::V2(tx));
    assert!(wincode::deserialize::<VersionedTransaction>(&wire).is_err());
}

#[test]
fn rejects_corrupted_truncated_unknown_and_trailing_wire_bytes() {
    let (message, payer, signer) = mixed_message();
    let msg_len = message.serialized_size();
    let tx = Transaction::try_new(message, &[&payer, &signer]).unwrap();
    let wire = tx.serialize().unwrap();

    // Mutating message, bump, public key, ML-DSA-44 signature, or Ed25519 signature fails verify.
    for index in [
        msg_len - 1,
        msg_len + 1,
        msg_len + 2,
        msg_len + 2 + ML_DSA_44_PUBLIC_KEY_BYTES,
        wire.len() - 1,
    ] {
        let mut corrupt = wire.clone();
        corrupt[index] ^= 1;
        assert!(Transaction::deserialize(&corrupt)
            .unwrap()
            .verify()
            .is_err());
    }

    // Unknown version byte or unknown scheme ID fails deserialization.
    for index in [0, msg_len, msg_len + ML_DSA_44_WIRE_SIZE] {
        let mut unknown = wire.clone();
        unknown[index] = 0xff;
        assert!(Transaction::deserialize(&unknown).is_err());
    }

    // Any truncation fails deserialization.
    for end in [
        0,
        1,
        msg_len - 1,
        msg_len,
        msg_len + 1 + ML_DSA_44_PUBLIC_KEY_BYTES,
        msg_len + ML_DSA_44_WIRE_SIZE - 1,
        wire.len() - 1,
    ] {
        assert!(Transaction::deserialize(&wire[..end]).is_err());
    }

    // Trailing bytes fail deserialization.
    let mut trailing = wire;
    trailing.push(0);
    assert!(Transaction::deserialize(&trailing).is_err());
}

#[test]
fn typed_presigner_verifies_payload() {
    let (message, payer, signer) = mixed_message();
    let tx = Transaction::try_new(message, &[&payer, &signer]).unwrap();

    let presigner = TypedPresigner::new(payer.address(), tx.signatures[0].clone());
    assert_eq!(
        Transaction::try_new(tx.message.clone(), &[&presigner, &signer]).unwrap(),
        tx
    );

    let mut modified = tx.message;
    modified.body.config.priority_fee = None;
    assert!(Transaction::try_new(modified, &[&presigner, &signer]).is_err());
}

#[test]
fn noncanonical_readonly_ml_dsa_signer() {
    let (mut message, key, ed) = mixed_message();
    let bump = (0..key.bump())
        .find(|&b| {
            Address::create_typed_signer_address(ML_DSA_44_SCHEME, key.public_key(), b).is_some()
        })
        .unwrap();
    let key = key.with_bump(bump).unwrap();
    message.body.account_keys[0] = ed.pubkey();
    message.body.account_keys[1] = key.address();
    assert_eq!(message.body.header.num_readonly_signed_accounts, 1);

    let tx = Transaction::try_new(message, &[&key, &ed]).unwrap();
    let mut wire = tx.serialize().unwrap();
    let decoded = AnyTransaction::deserialize(&wire).unwrap();
    assert_eq!(
        decoded
            .signature_bytes()
            .map(<[u8]>::len)
            .collect::<Vec<_>>(),
        [SIGNATURE_BYTES, ML_DSA_44_SIGNATURE_BYTES]
    );
    decoded.verify_and_hash_message().unwrap();

    wire[1] = 0; // Invalid v1-compatible message header: zero required signatures.
    assert!(Transaction::deserialize(&wire).is_err());
}

#[test]
fn partial_signing_and_error_rollback() {
    let (message, payer, signer) = mixed_message();
    assert!(Transaction::try_new(message.clone(), &[&payer, &payer]).is_err());

    let mut tx = Transaction::new_unsigned(message);
    tx.try_partial_sign(&[&payer], Hash::default()).unwrap();
    assert!(!tx.is_signed());
    assert!(tx.verify().is_err());

    tx.try_partial_sign(&[&signer], Hash::default()).unwrap();
    assert!(tx.is_signed());
    tx.verify().unwrap();

    // Updating the lifetime clears previous signatures.
    let new_lifetime = Hash::new_from_array([7; 32]);
    tx.try_partial_sign(&[&signer], new_lifetime).unwrap();
    assert!(!tx.is_signed());
    assert!(tx.verify().is_err());

    // Failing partial sign leaves the transaction unchanged.
    let unrelated = Keypair::new();
    let snapshot = tx.clone();
    assert!(tx
        .try_partial_sign(&[&payer, &unrelated], Hash::new_from_array([9; 32]))
        .is_err());
    assert_eq!(tx, snapshot);

    tx.signatures.pop();
    assert!(tx.verify().is_err());
}

#[test]
fn any_transaction_dispatches_legacy_v0_and_v1() {
    let signer = Keypair::new();
    let payer = signer.pubkey();
    let v1_body = v1::Message::try_compile_with_config(
        &payer,
        &[],
        Hash::default(),
        v1::TransactionConfig::empty(),
    )
    .unwrap();

    for message in [
        VersionedMessage::Legacy(solana_message::Message::new(&[], Some(&payer))),
        VersionedMessage::V0(
            solana_message::v0::Message::try_compile(&payer, &[], &[], Hash::default()).unwrap(),
        ),
        VersionedMessage::V1(v1_body.clone()),
    ] {
        let tx = VersionedTransaction::try_new(message, &[&signer]).unwrap();
        let mut wire = wincode::serialize(&tx).unwrap();
        let decoded = AnyTransaction::deserialize(&wire).unwrap();
        assert_eq!(decoded.version(), tx.version());
        assert_eq!(decoded.serialize().unwrap(), wire);
        assert_eq!(
            decoded.verify_and_hash_message().unwrap(),
            tx.verify_and_hash_message().unwrap()
        );
        assert_eq!(decoded, AnyTransaction::from(tx));

        wire.push(0);
        assert!(AnyTransaction::deserialize(&wire).is_err());
    }

    // A v1 Ed25519 signature cannot replay into a v2 transaction because the version byte differs.
    let v1_tx =
        VersionedTransaction::try_new(VersionedMessage::V1(v1_body.clone()), &[&signer]).unwrap();
    let mut v2_tx = Transaction::try_new(Message::from(v1_body), &[&signer]).unwrap();
    v2_tx.verify().unwrap();
    assert_eq!(
        v2_tx.serialize().unwrap().len(),
        wincode::serialize(&v1_tx).unwrap().len() + 1
    );
    v2_tx.signatures[0] = TypedSignature::Ed25519(v1_tx.signatures[0]);
    assert!(v2_tx.verify().is_err());
}
