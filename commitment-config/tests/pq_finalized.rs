use solana_commitment_config::{CommitmentConfig, CommitmentLevel};

#[test]
fn pq_finalized_is_opt_in() {
    let config = CommitmentConfig::pq_finalized();
    assert_eq!(config.commitment, CommitmentLevel::PqFinalized);
    assert!(config.is_pq_finalized());
    assert!(config.is_at_least_confirmed());
    assert!(!config.is_finalized());
    assert_eq!(config.ok(), Some(config));
    assert_eq!(CommitmentConfig::default(), CommitmentConfig::finalized());
    assert!(!CommitmentConfig::finalized().is_pq_finalized());
}

#[test]
fn pq_finalized_parses_both_spellings_and_displays_camel_case() {
    let config = CommitmentConfig::pq_finalized();
    for value in ["pqFinalized", "PQFinalized"] {
        assert_eq!(value.parse::<CommitmentConfig>().unwrap(), config);
    }
    assert_eq!(config.commitment.to_string(), "pqFinalized");
}

#[cfg(feature = "serde")]
#[test]
fn pq_finalized_json_round_trip() {
    let config = CommitmentConfig::pq_finalized();
    let canonical = r#"{"commitment":"pqFinalized"}"#;
    let alias = r#"{"commitment":"PQFinalized"}"#;
    assert_eq!(serde_json::to_string(&config).unwrap(), canonical);
    for json in [canonical, alias] {
        assert_eq!(
            serde_json::from_str::<CommitmentConfig>(json).unwrap(),
            config
        );
    }
}
