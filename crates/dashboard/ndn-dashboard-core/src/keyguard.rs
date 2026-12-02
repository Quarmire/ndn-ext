//! KeyGuardian — the second factor that seals an operator identity.
//!
//! An operator identity is always persisted as a passphrase-encrypted SafeBag.
//! The *guardian* decides where that passphrase comes from:
//!
//! - [`GuardKind::Passphrase`]: a human-typed passphrase (portable fallback).
//! - [`GuardKind::OsKeychain`]: a random secret sealed in the OS keychain
//!   (Touch ID / Windows Hello / Secret Service) — passwordless, device-bound.
//!   Releasing it is gated by the OS (login / biometric), the "second factor".
//!
//! Future variants (`WebAuthnPrf`, `RemoteSigner`) plug into this same seam.
//!
//! This module owns only the OS-keychain secret; the SafeBag crypto stays in
//! `operator_keyring`. Everything degrades gracefully: if the keychain is
//! unavailable, OS-keychain seal/release returns an error and the operator
//! falls back to a passphrase.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// Which second factor protects a persisted identity's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum GuardKind {
    /// Human-typed passphrase (the portable default).
    #[default]
    #[serde(rename = "passphrase")]
    Passphrase,
    /// A random secret held in the OS keychain; release is OS-gated.
    #[serde(rename = "os-keychain")]
    OsKeychain,
    /// The key lives on a remote signer — a phone, another machine, a
    /// hardware token — that gates each signature there; the key never touches
    /// this host. Wired via `ndn_security::custodian::RemoteCustodian`; pairing +
    /// transport land with the signer app (see ndn-rs
    /// `docs/wiki/src/guides/remote-signer-pairing.md`).
    #[serde(rename = "remote-signer")]
    RemoteSigner,
}

impl GuardKind {
    pub fn label(self) -> &'static str {
        match self {
            GuardKind::Passphrase => "passphrase",
            GuardKind::OsKeychain => "this device",
            GuardKind::RemoteSigner => "remote signer",
        }
    }
}

/// Whether the OS keychain backend is usable on this build/platform.
pub fn os_keychain_available() -> bool {
    cfg!(feature = "desktop")
}

const KEYCHAIN_SERVICE: &str = "ndn-dashboard-operator-keyring";

/// Generate a fresh random secret, seal it in the OS keychain under
/// `fingerprint`, and return it for one-time use as the SafeBag passphrase.
/// The plaintext secret is never persisted by the dashboard — only the
/// keychain holds it.
pub fn os_keychain_seal(fingerprint: &str) -> Result<String, String> {
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut_slice()).map_err(|_| "rng failure".to_string())?;
    keychain_set(fingerprint, &raw)?;
    Ok(passphrase(&raw))
}

/// The SafeBag passphrase of a keychain secret: the hex text of its octets.
fn passphrase(raw: &[u8; 32]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// Release the keychain-held secret for `fingerprint` (the OS gates this with
/// login / biometric). Returns the SafeBag passphrase.
pub fn os_keychain_release(fingerprint: &str) -> Result<String, String> {
    keychain_get(fingerprint)
}

/// Remove the keychain secret for `fingerprint` (on Forget).
pub fn os_keychain_forget(fingerprint: &str) {
    keychain_delete(fingerprint);
}

// ── macOS: Security.framework with a per-use Touch ID / passcode gate ──────
//
// The item is stored with `USER_PRESENCE` access control, so *reading* it
// (release on Unlock) triggers the system Touch ID / device-passcode prompt.
// Writing (Save) does not prompt — that's expected; the gate is on use.
#[cfg(all(feature = "desktop", target_os = "macos"))]
fn keychain_set(fingerprint: &str, raw: &zeroize::Zeroizing<[u8; 32]>) -> Result<(), String> {
    let secret = zeroize::Zeroizing::new(passphrase(raw));
    use security_framework::passwords::set_generic_password_options;
    use security_framework::passwords_options::{AccessControlOptions, PasswordOptions};
    // Replace any prior item so the access control is applied cleanly.
    keychain_delete(fingerprint);

    // Prefer a biometric (USER_PRESENCE) item — reading it raises Touch ID /
    // passcode. This only succeeds in a *code-signed, entitled* app build;
    // unsigned/dev binaries get errSecMissingEntitlement.
    let mut bio = PasswordOptions::new_generic_password(KEYCHAIN_SERVICE, fingerprint);
    bio.set_access_control_options(AccessControlOptions::USER_PRESENCE);
    if set_generic_password_options(secret.as_bytes(), bio).is_ok() {
        return Ok(());
    }

    // Fallback: a plain login-keychain item — passwordless and device-bound,
    // but login-gated rather than per-use biometric (the cost of no signing).
    let plain = PasswordOptions::new_generic_password(KEYCHAIN_SERVICE, fingerprint);
    set_generic_password_options(secret.as_bytes(), plain)
        .map_err(|e| format!("keychain write: {e}"))
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
fn keychain_get(fingerprint: &str) -> Result<String, String> {
    // Reading a USER_PRESENCE item raises the Touch ID / passcode prompt.
    let bytes = security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, fingerprint)
        .map_err(|e| format!("keychain read: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "keychain secret is not UTF-8".to_string())
}

#[cfg(all(feature = "desktop", target_os = "macos"))]
fn keychain_delete(fingerprint: &str) {
    let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, fingerprint);
}

// ── Other desktop (Windows Credential Manager / Secret Service): the one
// OS keeper, `ndn_keychain::OsKeychain`. It keeps the 32 octets as base64;
// the SafeBag passphrase stays their hex text. ─────────────────────────────
//
// Migration of entries written before R8 (the one legacy form read): the
// keyguard then stored the passphrase itself — 64 lowercase hex digits — as
// the keychain password. Read through `OsKeychain::get` such an entry is
// `Malformed`. On release, and only for exactly that shape, the keyguard
// decodes it, writes the base64 form to the same entry, reads it back and
// compares, and only then uses it: the write is the replacement, so the hex
// is gone once the read-back matches. Any other malformed entry is refused
// `keychain-entry-malformed` and left as it is. One way, verified, no
// fallback.
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn keychain_entry(fingerprint: &str) -> ndn_security::KeeperEntry {
    ndn_security::KeeperEntry {
        service: KEYCHAIN_SERVICE.into(),
        account: fingerprint.into(),
    }
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn keychain_set(fingerprint: &str, raw: &zeroize::Zeroizing<[u8; 32]>) -> Result<(), String> {
    use ndn_security::SecretKeeper as _;
    ndn_keychain::OsKeychain::new()
        .put(&keychain_entry(fingerprint), raw)
        .map_err(|e| format!("OS keychain write failed: {e}"))
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn keychain_get(fingerprint: &str) -> Result<String, String> {
    let slot = OsSlot {
        keychain: ndn_keychain::OsKeychain::new(),
        at: keychain_entry(fingerprint),
    };
    Ok(passphrase(&*release_migrating(&slot)?))
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn keychain_delete(fingerprint: &str) {
    use ndn_security::SecretKeeper as _;
    let _ = ndn_keychain::OsKeychain::new().delete(&keychain_entry(fingerprint));
}

/// One keychain entry, as [`release_migrating`] reads and rewrites it.
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
trait SecretSlot {
    fn get(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, ndn_security::KeeperError>;
    fn stored_text(&self) -> Result<zeroize::Zeroizing<String>, ndn_security::KeeperError>;
    fn put(&self, raw: &zeroize::Zeroizing<[u8; 32]>) -> Result<(), ndn_security::KeeperError>;
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
struct OsSlot {
    keychain: ndn_keychain::OsKeychain,
    at: ndn_security::KeeperEntry,
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
impl SecretSlot for OsSlot {
    fn get(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, ndn_security::KeeperError> {
        use ndn_security::SecretKeeper as _;
        self.keychain.get(&self.at)
    }
    fn stored_text(&self) -> Result<zeroize::Zeroizing<String>, ndn_security::KeeperError> {
        self.keychain.stored_text(&self.at)
    }
    fn put(&self, raw: &zeroize::Zeroizing<[u8; 32]>) -> Result<(), ndn_security::KeeperError> {
        use ndn_security::SecretKeeper as _;
        self.keychain.put(&self.at, raw)
    }
}

/// The entry's 32 octets; an entry written before R8 (hex) is moved to the
/// base64 form first (see the section comment above).
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn release_migrating(slot: &impl SecretSlot) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use ndn_security::KeeperError;
    let read_failed = |e: KeeperError| format!("OS keychain read failed: {e}");
    let (at, reason) = match slot.get() {
        Err(KeeperError::Malformed { at, reason }) => (at, reason),
        other => return other.map_err(read_failed),
    };
    let text = slot.stored_text().map_err(read_failed)?;
    let Some(raw) = legacy_hex(&text) else {
        let code = ndn_cert::report::code::KEYCHAIN_ENTRY_MALFORMED;
        return Err(format!(
            "{}: the OS keychain entry {at} is not one this dashboard wrote ({reason}); \
             remove that entry in the OS keychain, then import this identity again from its \
             exported backup",
            code.code
        ));
    };
    slot.put(&raw).map_err(|e| {
        format!("OS keychain write failed while moving {at} to the current form: {e}")
    })?;
    let back = slot.get().map_err(read_failed)?;
    if *back != *raw {
        return Err(format!(
            "the OS keychain entry {at} did not read back as written while moving it to the \
             current form; try again, and if it persists import this identity again from its \
             exported backup"
        ));
    }
    Ok(raw)
}

/// The 32 octets of an entry written before R8: exactly 64 lowercase hex
/// digits (what [`passphrase`] wrote), else nothing.
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn legacy_hex(text: &str) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    for (i, pair) in digits.chunks_exact(2).enumerate() {
        raw[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(raw)
}

#[cfg(not(feature = "desktop"))]
fn keychain_set(_fingerprint: &str, _raw: &zeroize::Zeroizing<[u8; 32]>) -> Result<(), String> {
    Err("OS keychain is only available on the desktop build".into())
}

#[cfg(not(feature = "desktop"))]
fn keychain_get(_fingerprint: &str) -> Result<String, String> {
    Err("OS keychain is only available on the desktop build".into())
}

#[cfg(not(feature = "desktop"))]
fn keychain_delete(_fingerprint: &str) {}

#[cfg(all(test, feature = "desktop", not(target_os = "macos")))]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ndn_security::{KeeperEntry, KeeperError};
    use std::cell::RefCell;
    use zeroize::Zeroizing;

    /// One keychain entry, holding password text as the OS keychain does.
    struct Slot {
        text: RefCell<String>,
        put_takes: bool,
    }

    fn at() -> KeeperEntry {
        KeeperEntry {
            service: KEYCHAIN_SERVICE.into(),
            account: "fp".into(),
        }
    }

    impl SecretSlot for Slot {
        fn get(&self) -> Result<Zeroizing<[u8; 32]>, KeeperError> {
            let malformed = || KeeperError::Malformed {
                at: at(),
                reason: "not 32 base64 octets".into(),
            };
            let octets = base64::engine::general_purpose::STANDARD
                .decode(self.text.borrow().as_str())
                .map_err(|_| malformed())?;
            let raw: [u8; 32] = octets.try_into().map_err(|_| malformed())?;
            Ok(Zeroizing::new(raw))
        }
        fn stored_text(&self) -> Result<Zeroizing<String>, KeeperError> {
            Ok(Zeroizing::new(self.text.borrow().clone()))
        }
        fn put(&self, raw: &Zeroizing<[u8; 32]>) -> Result<(), KeeperError> {
            if self.put_takes {
                *self.text.borrow_mut() =
                    base64::engine::general_purpose::STANDARD.encode(raw.as_slice());
            }
            Ok(())
        }
    }

    fn raw() -> [u8; 32] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5)
    }

    /// An entry written before R8 holds the hex text (the old passphrase):
    /// it opens to the same passphrase and is rewritten as base64.
    #[test]
    fn a_legacy_hex_entry_opens_and_is_rewritten_as_base64() {
        let hex = passphrase(&raw());
        let slot = Slot {
            text: RefCell::new(hex.clone()),
            put_takes: true,
        };
        let opened = release_migrating(&slot).unwrap();
        assert_eq!(
            passphrase(&opened),
            hex,
            "the SafeBag passphrase is unchanged"
        );
        assert_eq!(
            *slot.text.borrow(),
            base64::engine::general_purpose::STANDARD.encode(raw()),
            "the entry now holds the base64 form"
        );
        assert_eq!(passphrase(&release_migrating(&slot).unwrap()), hex);
    }

    /// Any other malformed shape refuses with its code; nothing is written.
    #[test]
    fn another_malformed_entry_is_refused_with_its_code_and_left_alone() {
        for text in ["not hex or base64!", &"AB".repeat(32), &"0".repeat(63)] {
            let slot = Slot {
                text: RefCell::new(text.to_string()),
                put_takes: true,
            };
            let err = release_migrating(&slot).unwrap_err();
            assert!(err.contains("keychain-entry-malformed"), "{text:?}: {err}");
            assert_eq!(*slot.text.borrow(), text, "left as it was");
        }
    }

    /// The rewritten entry is read back and compared before it is used.
    #[test]
    fn a_rewrite_that_does_not_read_back_is_refused() {
        let slot = Slot {
            text: RefCell::new(passphrase(&raw())),
            put_takes: false,
        };
        assert!(release_migrating(&slot).is_err());
    }
}
