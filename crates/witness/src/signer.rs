//! Where the witness's Ed25519 private keys live.
//!
//! [`Ed25519Signer`] is all the witness needs from a key: its public half and a
//! signature over a message. File keys ([`ed25519_dalek::SigningKey`]) are for
//! development; production keys stay in an HSM ([`crate::pkcs11`], feature `pkcs11`)
//! or a cloud KMS ([`crate::gcp_kms`], feature `gcp-kms`), which sign and never export.
//!
//! Every signature from a key outside this process is verified against the public
//! key before use ([`Checked`]): a faulty or substituted HSM fails here instead of
//! publishing a cosignature nobody can verify.

use ed25519_dalek::{Signature, SigningKey, Verifier as _, VerifyingKey};

/// Largest message signed: cosignature and attestation texts are a few hundred bytes,
/// and AWS KMS takes at most 4096.
pub const MESSAGE_BYTES_MAX: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("signer unavailable: {0}")]
    Unavailable(String),
    #[error("signer returned an invalid signature")]
    BadSignature,
    #[error("message of {0} bytes is over {MESSAGE_BYTES_MAX}")]
    TooLong(usize),
}

pub trait Ed25519Signer: Send + Sync {
    fn public_key(&self) -> [u8; 32];
    /// A pure Ed25519 (RFC 8032) signature over `message`.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError>;
}

impl Ed25519Signer for SigningKey {
    fn public_key(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
        Ok(ed25519_dalek::Signer::sign(self, message).to_bytes())
    }
}

/// A remote signer whose every signature is verified before it is returned, and whose
/// public key is read once at startup.
pub struct Checked<S> {
    inner: S,
    public: VerifyingKey,
}

impl<S: Ed25519Signer> Checked<S> {
    pub fn new(inner: S) -> Result<Checked<S>, SignerError> {
        let public = VerifyingKey::from_bytes(&inner.public_key()).map_err(|_| {
            SignerError::Unavailable("public key is not a valid Ed25519 point".into())
        })?;
        let checked = Checked { inner, public };
        // Prove the key signs before serving with it.
        checked.sign(b"arbor-witness signer self-test")?;
        Ok(checked)
    }
}

impl<S: Ed25519Signer> Ed25519Signer for Checked<S> {
    fn public_key(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
        if message.len() > MESSAGE_BYTES_MAX {
            return Err(SignerError::TooLong(message.len()));
        }
        let bytes = self.inner.sign(message)?;
        self.public
            .verify(message, &Signature::from_bytes(&bytes))
            .map_err(|_| SignerError::BadSignature)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signs with a different key than it reports: what a misconfigured HSM slot does.
    struct Swapped(SigningKey, SigningKey);

    impl Ed25519Signer for Swapped {
        fn public_key(&self) -> [u8; 32] {
            self.0.verifying_key().to_bytes()
        }
        fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
            Ok(ed25519_dalek::Signer::sign(&self.1, message).to_bytes())
        }
    }

    #[test]
    fn checked_refuses_a_signer_whose_signatures_do_not_verify() {
        let swapped = Swapped(
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        );
        assert!(matches!(
            Checked::new(swapped),
            Err(SignerError::BadSignature)
        ));
        let good = Checked::new(SigningKey::from_bytes(&[1; 32])).unwrap();
        assert!(good.sign(b"m").is_ok());
        assert!(matches!(
            good.sign(&vec![0; MESSAGE_BYTES_MAX + 1]),
            Err(SignerError::TooLong(_))
        ));
    }
}
