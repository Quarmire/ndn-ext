//! Against a real keychain; `#[ignore]` by default. CI runs them in a
//! private session (Linux: `dbus-run-session` + `gnome-keyring-daemon`;
//! macOS: a throwaway keychain made the default). Never run them against a
//! user's own keychain: the second one locks it.

use ndn_keychain::OsKeychain;
use ndn_security::{KeeperEntry, KeeperError, SecretKeeper};
use zeroize::Zeroizing;

fn entry(what: &str) -> KeeperEntry {
    KeeperEntry {
        service: "ndn-keychain test".into(),
        account: format!("{what} {}", std::process::id()),
    }
}

#[test]
#[ignore = "needs a real keychain in a private session"]
fn a_secret_put_is_got_and_deleted() {
    let keychain = OsKeychain::new();
    keychain.probe().unwrap();
    let at = entry("round trip");
    let secret = Zeroizing::new([0x5au8; 32]);
    keychain.put(&at, &secret).unwrap();
    assert_eq!(*keychain.get(&at).unwrap(), *secret);
    let replaced = Zeroizing::new([0xa5u8; 32]);
    keychain.put(&at, &replaced).unwrap();
    assert_eq!(*keychain.get(&at).unwrap(), *replaced);
    keychain.delete(&at).unwrap();
    assert_eq!(
        keychain.get(&at).unwrap_err(),
        KeeperError::Missing { at: at.clone() }
    );
    keychain.delete(&at).unwrap();
}

#[test]
#[ignore = "needs a real keychain in a private session; locks it"]
fn a_locked_collection_is_locked_not_unreachable() {
    let keychain = OsKeychain::new();
    let at = entry("locked");
    keychain.put(&at, &Zeroizing::new([1u8; 32])).unwrap();
    lock_the_default_keychain();
    let locked = |r: Result<(), KeeperError>| match r {
        Err(KeeperError::Locked { .. }) => {}
        other => panic!("expected Locked, got {other:?}"),
    };
    locked(keychain.probe());
    locked(keychain.get(&at).map(drop));
    locked(keychain.put(&entry("while locked"), &Zeroizing::new([2u8; 32])));
}

#[cfg(target_os = "linux")]
fn lock_the_default_keychain() {
    use dbus_secret_service::{EncryptionType, SecretService};
    let ss = SecretService::connect(EncryptionType::Plain).unwrap();
    ss.get_default_collection().unwrap().lock().unwrap();
}

#[cfg(target_os = "macos")]
fn lock_the_default_keychain() {
    let status = std::process::Command::new("security")
        .arg("lock-keychain")
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn lock_the_default_keychain() {
    panic!("no way to lock this platform's keychain from a test");
}
