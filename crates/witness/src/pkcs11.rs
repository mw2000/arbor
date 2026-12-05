//! Ed25519 keys in a PKCS#11 token (feature `pkcs11`): SoftHSM2 for tests, and
//! hardware such as AWS CloudHSM, YubiHSM 2, Thales Luna, or Entrust nShield.
//!
//! The private key never leaves the token: it is found by label (a `CKO_PRIVATE_KEY`
//! of type `CKK_EC_EDWARDS`) and signs with `CKM_EDDSA` (pure Ed25519). The public
//! key is read from the matching `CKO_PUBLIC_KEY`. Wrap the signer in
//! [`crate::Checked`] so every signature is verified before use.

use std::path::Path;
use std::sync::Mutex;

use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;

use crate::signer::{Ed25519Signer, SignerError};

/// Longest token or key label accepted.
pub const LABEL_BYTES_MAX: usize = 64;

fn unavailable(what: &str, error: impl std::fmt::Display) -> SignerError {
    SignerError::Unavailable(format!("pkcs11 {what}: {error}"))
}

/// One PKCS#11 module, loaded and initialized once per process. Open one `Token` per
/// module: dropping the last handle finalizes the library for the whole process.
pub struct Token {
    context: Pkcs11,
    slot: cryptoki::slot::Slot,
    pin: AuthPin,
}

impl Token {
    /// Load `module` (such as /usr/lib/softhsm/libsofthsm2.so) and find the token whose
    /// label is `token_label`.
    pub fn open(module: &Path, token_label: &str, pin: &str) -> Result<Token, SignerError> {
        if token_label.is_empty() || token_label.len() > LABEL_BYTES_MAX {
            return Err(unavailable("token label", "must be 1..=64 bytes"));
        }
        let context = Pkcs11::new(module).map_err(|e| unavailable("load module", e))?;
        context
            .initialize(CInitializeArgs::OsThreads)
            .map_err(|e| unavailable("initialize", e))?;
        let mut found = None;
        for slot in context
            .get_slots_with_token()
            .map_err(|e| unavailable("slots", e))?
        {
            let info = context
                .get_token_info(slot)
                .map_err(|e| unavailable("token info", e))?;
            if info.label().trim_end() == token_label {
                if found.is_some() {
                    return Err(unavailable(
                        "token",
                        format!("two tokens are labeled {token_label:?}"),
                    ));
                }
                found = Some(slot);
            }
        }
        let slot = found
            .ok_or_else(|| unavailable("token", format!("no token labeled {token_label:?}")))?;
        Ok(Token {
            context,
            slot,
            pin: AuthPin::new(pin.to_string()),
        })
    }

    /// The Ed25519 key pair labeled `key_label`, in its own logged-in session.
    pub fn signer(&self, key_label: &str) -> Result<Pkcs11Signer, SignerError> {
        if key_label.is_empty() || key_label.len() > LABEL_BYTES_MAX {
            return Err(unavailable("key label", "must be 1..=64 bytes"));
        }
        let session = self
            .context
            .open_ro_session(self.slot)
            .map_err(|e| unavailable("open session", e))?;
        match session.login(UserType::User, Some(&self.pin)) {
            // Login is per token, not per session: a second key's session is already in.
            Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(e) => return Err(unavailable("login", e)),
        }
        let label = key_label.as_bytes().to_vec();
        let find = |class| {
            let objects = session
                .find_objects(&[
                    Attribute::Class(class),
                    Attribute::KeyType(KeyType::EC_EDWARDS),
                    Attribute::Label(label.clone()),
                ])
                .map_err(|e| unavailable("find key", e))?;
            match objects.as_slice() {
                [one] => Ok(*one),
                [] => Err(unavailable(
                    "find key",
                    format!("no Ed25519 key labeled {key_label:?}"),
                )),
                _ => Err(unavailable(
                    "find key",
                    format!("several keys labeled {key_label:?}"),
                )),
            }
        };
        let private = find(ObjectClass::PRIVATE_KEY)?;
        let public_handle = find(ObjectClass::PUBLIC_KEY)?;
        let attributes = session
            .get_attributes(public_handle, &[AttributeType::EcPoint])
            .map_err(|e| unavailable("read public key", e))?;
        let point = match attributes.as_slice() {
            [Attribute::EcPoint(point)] => point.clone(),
            _ => return Err(unavailable("read public key", "no CKA_EC_POINT")),
        };
        Ok(Pkcs11Signer {
            _context: self.context.clone(),
            session: Mutex::new(session),
            key: private,
            public: ec_point(&point)?,
        })
    }
}

/// CKA_EC_POINT for Ed25519 is the 32-byte key, DER-wrapped as an OCTET STRING by
/// PKCS#11 3.0; some tokens return it bare.
fn ec_point(point: &[u8]) -> Result<[u8; 32], SignerError> {
    let raw = match point {
        [0x04, 32, rest @ ..] if rest.len() == 32 => rest,
        bare if bare.len() == 32 => bare,
        _ => {
            return Err(unavailable(
                "read public key",
                "CKA_EC_POINT is not an Ed25519 key",
            ))
        }
    };
    Ok(raw.try_into().expect("32 bytes"))
}

pub struct Pkcs11Signer {
    /// Keeps the library initialized while this signer lives.
    _context: Pkcs11,
    /// Sessions are not shareable across threads; signing is short, so serialize.
    session: Mutex<Session>,
    key: ObjectHandle,
    public: [u8; 32],
}

impl Ed25519Signer for Pkcs11Signer {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
        let mechanism = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        let signature = self
            .session
            .lock()
            .expect("pkcs11 session lock")
            .sign(&mechanism, self.key, message)
            .map_err(|e| unavailable("sign", e))?;
        signature.try_into().map_err(|_| SignerError::BadSignature)
    }
}
