use std::sync::{Mutex, MutexGuard};

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_box::aead::{AeadCore, OsRng};
use crypto_box::SalsaBox;

pub static KEYGRIP: Mutex<Option<String>> = Mutex::new(None);
/// The client process of gpg-agent, from `OPTION owner`.
pub static OWNER: Mutex<Option<u32>> = Mutex::new(None);
/// What the dialog would say about the key, from `SETDESC`.
pub static DESCRIPTION: Mutex<Option<String>> = Mutex::new(None);
pub static ID: Mutex<Option<String>> = Mutex::new(None);
pub static ID_KEY: Mutex<Option<String>> = Mutex::new(None);
pub static STORE_TYPED: Mutex<bool> = Mutex::new(false);
pub static PUSH_GROUP: Mutex<Option<String>> = Mutex::new(None);

pub fn lock<T>(mutex: &'static Mutex<T>) -> MutexGuard<'static, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The association key is a random 24-byte value. KeepassXC only compares it
/// against the stored association, so one per installation is enough.
pub fn ensure_id_key() {
    let mut id_key = lock(&ID_KEY);
    if id_key.is_none() {
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        *id_key = Some(STANDARD.encode(nonce.as_slice()));
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{self, AssertUnwindSafe};

    use super::{ensure_id_key, lock, ID_KEY};
    use crate::harness::serial;

    #[test]
    fn lock_hands_out_the_value() {
        let _serial = serial();
        *lock(&ID_KEY) = Some("before".to_string());
        assert_eq!(lock(&ID_KEY).as_deref(), Some("before"));
    }

    #[test]
    fn lock_survives_a_poisoned_mutex() {
        let _serial = serial();
        let panicked = panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = lock(&ID_KEY);
            panic!("poison the mutex");
        }));
        assert!(panicked.is_err());
        let mut guard = lock(&ID_KEY);
        *guard = Some("recovered".to_string());
        assert_eq!(guard.as_deref(), Some("recovered"));
    }

    #[test]
    fn ensure_id_key_is_idempotent() {
        let _serial = serial();
        *lock(&ID_KEY) = None;
        ensure_id_key();
        let first = lock(&ID_KEY).clone().expect("an association key");
        // A SalsaBox nonce is 24 bytes, base64-encoded.
        assert_eq!(first.len(), 32);
        ensure_id_key();
        assert_eq!(lock(&ID_KEY).as_deref(), Some(first.as_str()));
    }
}
