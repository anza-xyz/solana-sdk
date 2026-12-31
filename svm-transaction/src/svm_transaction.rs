use {
    crate::svm_message::{SVMMessage, SVMStaticMessage},
    solana_typed_signature::TypedSignature,
};

mod sanitized_transaction;
mod sanitized_versioned_transaction;

pub trait SVMStaticTransaction: SVMStaticMessage {
    /// Get the first signature of the message.
    fn signature(&self) -> &TypedSignature;

    /// Get all the signatures of the message.
    fn signatures(&self) -> &[TypedSignature];
}

pub trait SVMTransaction: SVMStaticTransaction + SVMMessage {}
impl<T: SVMStaticTransaction + SVMMessage> SVMTransaction for T {}
