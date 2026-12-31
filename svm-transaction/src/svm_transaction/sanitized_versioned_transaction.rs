use {
    crate::svm_transaction::SVMStaticTransaction,
    solana_transaction::versioned::sanitized::SanitizedVersionedTransaction,
    solana_typed_signature::TypedSignature,
};

impl SVMStaticTransaction for SanitizedVersionedTransaction {
    fn signature(&self) -> &TypedSignature {
        &SanitizedVersionedTransaction::signatures(self)[0]
    }

    fn signatures(&self) -> &[TypedSignature] {
        SanitizedVersionedTransaction::signatures(self)
    }
}
