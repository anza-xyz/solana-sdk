use {
    crate::svm_transaction::SVMStaticTransaction,
    solana_transaction::sanitized::SanitizedTransaction, solana_typed_signature::TypedSignature,
};

impl SVMStaticTransaction for SanitizedTransaction {
    fn signature(&self) -> &TypedSignature {
        SanitizedTransaction::signature(self)
    }

    fn signatures(&self) -> &[TypedSignature] {
        SanitizedTransaction::signatures(self)
    }
}
