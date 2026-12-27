//! The OS keychain as a [`SecretKeeper`]: the Secret Service on Linux
//! (GNOME Keyring, KWallet), the login Keychain on macOS, the Credential
//! Manager on Windows.
//!
//! The keychain password of an entry is the base64 (standard) text of the
//! 32 octets it keeps — the encoding ndn-cert's root store has always used,
//! so entries made before open unchanged.
//!
//! Errors keep the platform's words and say which thing went wrong
//! ([`KeeperError`]): no keychain in this session, a locked one, a refusal
//! by the user or the keychain's access list, no such entry, or an entry
//! that is there but not one we wrote (malformed, or several match).
//!
//! Only [`probe`](SecretKeeper::probe) never waits for the user. On a locked
//! keychain the other calls may block until the user unlocks it: call them
//! where blocking is fine, or probe first.

use base64::Engine as _;
use ndn_security::{KeeperEntry, KeeperError, SecretKeeper};
use zeroize::Zeroizing;

/// The OS keychain of this session.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsKeychain;

impl OsKeychain {
    pub fn new() -> Self {
        Self
    }

    /// The password text stored at `at`, as it is, without decoding. Only
    /// for a reader that migrates a form it wrote before (the dashboard
    /// keyguard's hex entries, written before R8); every other reader uses
    /// [`SecretKeeper::get`].
    pub fn stored_text(&self, at: &KeeperEntry) -> Result<Zeroizing<String>, KeeperError> {
        Ok(Zeroizing::new(
            entry(at)?.get_password().map_err(|e| keeper_error(at, e))?,
        ))
    }
}

/// Where [`OsKeychain::probe`] looks; never written.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const PROBE_SERVICE: &str = "ndn keychain probe";

impl SecretKeeper for OsKeychain {
    fn kind(&self) -> &'static str {
        "os-keyring"
    }

    #[cfg(target_os = "linux")]
    fn probe(&self) -> Result<(), KeeperError> {
        // A search of a locked collection with no matching item finds
        // nothing rather than "locked": ask the collection itself.
        use dbus_secret_service::{EncryptionType, SecretService};
        let ss =
            SecretService::connect(EncryptionType::Plain).map_err(|e| secret_service_error(&e))?;
        let collection = ss
            .get_default_collection()
            .map_err(|e| secret_service_error(&e))?;
        if collection
            .is_locked()
            .map_err(|e| secret_service_error(&e))?
        {
            return Err(KeeperError::Locked {
                reason: "the default Secret Service collection is locked".into(),
            });
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn probe(&self) -> Result<(), KeeperError> {
        // As on Linux: a search of a locked keychain with no matching item
        // finds nothing rather than "locked", so ask the keychain itself.
        if !default_keychain_unlocked().map_err(|e| platform_error(&e))? {
            return Err(KeeperError::Locked {
                reason: "the default keychain is locked".into(),
            });
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn probe(&self) -> Result<(), KeeperError> {
        let at = KeeperEntry {
            service: PROBE_SERVICE.into(),
            account: PROBE_SERVICE.into(),
        };
        match entry(&at)?.get_password() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keeper_error(&at, e)),
        }
    }

    fn put(&self, at: &KeeperEntry, secret: &Zeroizing<[u8; 32]>) -> Result<(), KeeperError> {
        entry(at)?
            .set_password(&encode_secret(secret))
            .map_err(|e| keeper_error(at, e))
    }

    fn get(&self, at: &KeeperEntry) -> Result<Zeroizing<[u8; 32]>, KeeperError> {
        decode_secret(at, &self.stored_text(at)?)
    }

    fn delete(&self, at: &KeeperEntry) -> Result<(), KeeperError> {
        match entry(at)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(keeper_error(at, e)),
        }
    }
}

fn entry(at: &KeeperEntry) -> Result<keyring::Entry, KeeperError> {
    keyring::Entry::new(&at.service, &at.account).map_err(|e| keeper_error(at, e))
}

fn encode_secret(secret: &Zeroizing<[u8; 32]>) -> Zeroizing<String> {
    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(secret.as_slice()))
}

/// A password that is not the base64 text of 32 octets holds none of our
/// secrets: the entry is there, but malformed (not one we wrote).
fn decode_secret(at: &KeeperEntry, text: &str) -> Result<Zeroizing<[u8; 32]>, KeeperError> {
    let malformed = || KeeperError::Malformed {
        at: at.clone(),
        reason: "its password is not the base64 text of 32 octets".into(),
    };
    let octets = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|_| malformed())?,
    );
    let mut secret = Zeroizing::new([0u8; 32]);
    if octets.len() != secret.len() {
        return Err(malformed());
    }
    secret.copy_from_slice(&octets);
    Ok(secret)
}

fn keeper_error(at: &KeeperEntry, e: keyring::Error) -> KeeperError {
    match e {
        keyring::Error::NoEntry => KeeperError::Missing { at: at.clone() },
        keyring::Error::Ambiguous(found) => KeeperError::Malformed {
            at: at.clone(),
            reason: format!("{} entries match it", found.len()),
        },
        keyring::Error::NoStorageAccess(inner) | keyring::Error::PlatformFailure(inner) => {
            platform_error(&*inner)
        }
        other => KeeperError::Unreachable {
            reason: format!("keychain entry {at}: {other}"),
        },
    }
}

/// The keyring crate's platform error, read as one of the four.
#[cfg(target_os = "linux")]
fn platform_error(e: &(dyn std::error::Error + Send + Sync + 'static)) -> KeeperError {
    match e.downcast_ref::<dbus_secret_service::Error>() {
        Some(ss) => secret_service_error(ss),
        None => unreachable_because(e),
    }
}

/// The Secret Service has no access list: a collection is reachable, or
/// locked, or not there. Reading a locked item asks for an unlock prompt;
/// a prompt dismissed (or with no prompter to show it) leaves it locked.
#[cfg(target_os = "linux")]
fn secret_service_error(e: &dbus_secret_service::Error) -> KeeperError {
    use dbus_secret_service::Error as Ss;
    let reason = e.to_string();
    match e {
        Ss::Locked | Ss::Prompt => KeeperError::Locked { reason },
        Ss::Dbus(d) if d.name() == Some("org.freedesktop.Secret.Error.IsLocked") => {
            KeeperError::Locked { reason }
        }
        // NoResult: no default collection; Unavailable/Dbus: no service.
        _ => KeeperError::Unreachable { reason },
    }
}

/// Whether the user's default keychain is unlocked. It never prompts.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn default_keychain_unlocked() -> Result<bool, security_framework::base::Error> {
    /// `kSecUnlockStateStatus`.
    const UNLOCKED: u32 = 1;
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainGetStatus(keychain: *const std::ffi::c_void, status: *mut u32) -> i32;
    }
    let mut status = 0u32;
    // SAFETY: a null keychain means the default one, and `status` outlives
    // the call, which only writes it.
    match unsafe { SecKeychainGetStatus(std::ptr::null(), &raw mut status) } {
        0 => Ok(status & UNLOCKED != 0),
        code => Err(security_framework::base::Error::from_code(code)),
    }
}

#[cfg(target_os = "macos")]
fn platform_error(e: &(dyn std::error::Error + Send + Sync + 'static)) -> KeeperError {
    let Some(sf) = e.downcast_ref::<security_framework::base::Error>() else {
        return unreachable_because(e);
    };
    let reason = format!("Keychain: {sf} ({})", sf.code());
    match sf.code() {
        // errSecInteractionNotAllowed: locked, and no UI to unlock it.
        -25308 => KeeperError::Locked { reason },
        // errSecAuthFailed, userCanceledErr: the user or the ACL said no.
        -25293 | -128 => KeeperError::Denied { reason },
        // errSecNotAvailable, errSecNoSuchKeychain, …
        _ => KeeperError::Unreachable { reason },
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_error(e: &(dyn std::error::Error + Send + Sync + 'static)) -> KeeperError {
    unreachable_because(e)
}

fn unreachable_because(e: &(dyn std::error::Error + Send + Sync + 'static)) -> KeeperError {
    KeeperError::Unreachable {
        reason: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> KeeperEntry {
        KeeperEntry {
            service: "ndn device key".into(),
            account: "/alice/KEY/1 @ /pib".into(),
        }
    }

    #[test]
    fn no_entry_is_missing_at_that_entry() {
        assert_eq!(
            keeper_error(&at(), keyring::Error::NoEntry),
            KeeperError::Missing { at: at() }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn secret_service_errors_tell_locked_and_unreachable_apart() {
        use dbus_secret_service::Error as Ss;
        let locked = keyring::Error::NoStorageAccess(Box::new(Ss::Locked));
        assert!(matches!(
            keeper_error(&at(), locked),
            KeeperError::Locked { .. }
        ));
        let dismissed = keyring::Error::NoStorageAccess(Box::new(Ss::Prompt));
        assert!(matches!(
            keeper_error(&at(), dismissed),
            KeeperError::Locked { .. }
        ));
        let is_locked = dbus::Error::new_custom(
            "org.freedesktop.Secret.Error.IsLocked",
            "Cannot create an item in a locked collection",
        );
        let put_while_locked = keyring::Error::PlatformFailure(Box::new(Ss::Dbus(is_locked)));
        assert!(matches!(
            keeper_error(&at(), put_while_locked),
            KeeperError::Locked { .. }
        ));
        let no_collection = keyring::Error::NoStorageAccess(Box::new(Ss::NoResult));
        assert!(matches!(
            keeper_error(&at(), no_collection),
            KeeperError::Unreachable { .. }
        ));
        let no_service = keyring::Error::PlatformFailure(Box::new(Ss::Unavailable));
        assert!(matches!(
            keeper_error(&at(), no_service),
            KeeperError::Unreachable { .. }
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_errors_tell_locked_denied_and_unreachable_apart() {
        use security_framework::base::Error as Sf;
        let e = |code| keyring::Error::PlatformFailure(Box::new(Sf::from_code(code)));
        assert!(matches!(
            keeper_error(&at(), e(-25308)),
            KeeperError::Locked { .. }
        ));
        assert!(matches!(
            keeper_error(&at(), e(-25293)),
            KeeperError::Denied { .. }
        ));
        assert!(matches!(
            keeper_error(&at(), e(-128)),
            KeeperError::Denied { .. }
        ));
        let gone = keyring::Error::NoStorageAccess(Box::new(Sf::from_code(-25294)));
        assert!(matches!(
            keeper_error(&at(), gone),
            KeeperError::Unreachable { .. }
        ));
    }

    #[test]
    fn an_unknown_platform_failure_is_unreachable_and_keeps_its_words() {
        let e = keyring::Error::PlatformFailure("socket closed".into());
        match keeper_error(&at(), e) {
            KeeperError::Unreachable { reason } => assert!(reason.contains("socket closed")),
            other => panic!("{other:?}"),
        }
    }

    /// Roots made before (ndn-cert's root store) keep the base64 text of
    /// the 32 octets as the keychain password; it opens unchanged.
    #[test]
    fn the_password_is_the_base64_text_of_the_32_octets() {
        let octets: [u8; 32] = core::array::from_fn(|i| i as u8 * 7);
        let made_before = base64::engine::general_purpose::STANDARD.encode(octets);
        assert_eq!(
            *encode_secret(&zeroize::Zeroizing::new(octets)),
            made_before
        );
        assert_eq!(*decode_secret(&at(), &made_before).unwrap(), octets);
    }

    /// An entry that exists but holds no 32-octet base64 text is malformed,
    /// not missing: it is there, and "enroll again" would be false.
    #[test]
    fn a_password_that_is_not_32_base64_octets_is_malformed_not_missing() {
        let hex = "00".repeat(32);
        for text in ["not base64!", "AAAA", "", hex.as_str()] {
            assert!(
                matches!(
                    decode_secret(&at(), text).unwrap_err(),
                    KeeperError::Malformed { at: a, .. } if a == at()
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn several_matching_entries_are_malformed_not_unreachable() {
        assert!(matches!(
            keeper_error(&at(), keyring::Error::Ambiguous(Vec::new())),
            KeeperError::Malformed { .. }
        ));
    }
}
