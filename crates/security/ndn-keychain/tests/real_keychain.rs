//! Against a real keychain; `#[ignore]` by default. CI runs them in a
//! private session (Linux: `dbus-run-session` + `gnome-keyring-daemon`;
//! macOS: a throwaway keychain made the default). Never run them against a
//! user's own keychain: the second one locks it. So `--ignored` alone does
//! not run them: each refuses unless the session is named private —
//! Linux: `NDN_KEYCHAIN_PRIVATE_BUS` equal to `DBUS_SESSION_BUS_ADDRESS`
//! and not the login session's bus (`$XDG_RUNTIME_DIR/bus`); macOS:
//! `NDN_KEYCHAIN_PRIVATE_KEYCHAIN` naming the default keychain's file.

use ndn_keychain::OsKeychain;
use ndn_security::{KeeperEntry, KeeperError, SecretKeeper};
use zeroize::Zeroizing;

fn entry(what: &str) -> KeeperEntry {
    KeeperEntry {
        service: "ndn-keychain test".into(),
        account: format!("{what} {}", std::process::id()),
    }
}

/// Refuses (panics) unless this session's keychain is named private.
fn private_session() {
    #[cfg(target_os = "linux")]
    {
        let named = std::env::var("NDN_KEYCHAIN_PRIVATE_BUS").unwrap_or_default();
        let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
        assert!(
            !named.is_empty() && named == bus,
            "refusing to touch a keychain: set NDN_KEYCHAIN_PRIVATE_BUS to the address of a \
             private session bus (run inside `dbus-run-session` and set it to \
             $DBUS_SESSION_BUS_ADDRESS)"
        );
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            assert!(
                !bus.contains(&format!("{runtime}/bus")),
                "refusing to touch a keychain: {bus} is the login session's bus, not a private one"
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let named = std::env::var("NDN_KEYCHAIN_PRIVATE_KEYCHAIN").unwrap_or_default();
        let out = std::process::Command::new("security")
            .args(["default-keychain", "-d", "user"])
            .output()
            .unwrap();
        let default = String::from_utf8_lossy(&out.stdout);
        assert!(
            !named.is_empty() && default.contains(&named),
            "refusing to touch a keychain: set NDN_KEYCHAIN_PRIVATE_KEYCHAIN to the file of a \
             throwaway keychain made the user's default (now: {default})"
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    panic!("refusing to touch a keychain: no private session is known on this platform");
}

#[test]
#[ignore = "needs a real keychain in a private session"]
fn a_secret_put_is_got_and_deleted() {
    private_session();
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
    private_session();
    let keychain = OsKeychain::new();
    let at = entry("locked");
    keychain.put(&at, &Zeroizing::new([1u8; 32])).unwrap();
    // A locked keychain asks its user to unlock it; here nobody can answer.
    #[cfg(target_os = "macos")]
    let _no_prompts =
        security_framework::os::macos::keychain::SecKeychain::disable_user_interaction().unwrap();
    lock_the_default_keychain();
    // A call that waits for an unlock is the failure this test is for: say
    // which one, instead of waiting with it.
    let locked = |what: &str, call: Box<dyn FnOnce() -> Result<(), KeeperError> + Send>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(call()));
        match rx.recv_timeout(std::time::Duration::from_secs(30)) {
            Ok(Err(KeeperError::Locked { .. })) => {}
            Ok(other) => panic!("{what}: expected Locked, got {other:?}"),
            Err(_) => panic!("{what}: still waiting after 30 s"),
        }
    };
    locked("probe", Box::new(|| OsKeychain::new().probe()));
    locked(
        "get",
        Box::new(move || OsKeychain::new().get(&at).map(drop)),
    );
    locked(
        "put",
        Box::new(|| OsKeychain::new().put(&entry("while locked"), &Zeroizing::new([2u8; 32]))),
    );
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
