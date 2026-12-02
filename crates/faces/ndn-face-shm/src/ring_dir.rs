//! The directory a ring's control socket lives in: `$XDG_RUNTIME_DIR/ndn/ring/` (SHAPES-RING §5.3
//! item 4, owner-approved), and under the same rules any other leaf of `$XDG_RUNTIME_DIR/ndn/`
//! (ndn-agent's person socket, `ndn/holder/`): one copy of SHAPES-RING §13.7's checks.
//!
//! A ring's control socket is where a reader proves the ring's secret and is handed its descriptors.
//! It used to be a world-visible path under `/tmp`; it is now a path inside a directory only its
//! owner can open, so a process of another user cannot even connect, and no one can plant or swap a
//! socket in it.
//!
//! * **Refused, not defaulted.** `XDG_RUNTIME_DIR` unset, empty or relative, or its last component or
//!   `ndn` or the leaf that is a symlink, is not a directory, is owned by another user, or that group
//!   or others can open (mode other than `0700`), is a refusal that says what is wrong and what to
//!   do. A leaf that is not one plain directory name (empty, `.`, `..`, a `/`, a NUL or another
//!   control character, or over 255 octets) is refused before anything is opened or made, and a
//!   socket's name is a [`SocketName`], which the same rule checks when it is made.
//!   (A symlink in the *parent* components of the environment's value, such as `/run -> /var/run`, is
//!   followed: the directory that is checked is the one that is used.) There is no fallback to `/tmp`:
//!   the fallback is the weakness this replaces.
//! * **Created if absent.** `ndn/` and the leaf are made `0700` when the owner offers a socket.
//! * **No race between the check and the use.** Each directory is opened with `O_NOFOLLOW`
//!   (`openat` from the one before, so no path is walked twice) and checked with `fstat` **on the
//!   descriptor**; the socket is then bound and connected through `/proc/self/fd/<fd>/<name>`, which
//!   is that descriptor's directory whatever happens to the path afterwards. A process that renames
//!   `ring/` away and plants another in its place changes nothing this process uses.

use std::ffi::{CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Why the ring directory cannot be used, and what to do.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct RingDirError(pub String);

/// A validated, open ring directory.
#[derive(Debug)]
pub struct RingDir {
    fd: OwnedFd,
    /// The directory's path as the environment names it, for messages and for display.
    shown: PathBuf,
}

/// The leaf of the ring sockets: `$XDG_RUNTIME_DIR/ndn/ring/`.
pub const RING_LEAF: &str = "ring";

impl RingDir {
    /// Open `$XDG_RUNTIME_DIR/ndn/<leaf>/`, creating `ndn/` and the leaf (mode `0700`) when
    /// `create`. `Ok(None)` when it does not exist and is not to be created. The ring sockets use
    /// [`RING_LEAF`]; another leaf (ndn-agent's `holder`) gets the same checks.
    pub fn open(leaf: &str, create: bool) -> Result<Option<RingDir>, RingDirError> {
        Self::open_with(std::env::var_os("XDG_RUNTIME_DIR"), leaf, create)
    }

    /// [`open`](Self::open) with the value of `XDG_RUNTIME_DIR` given (`None`: unset).
    pub fn open_with(
        base: Option<std::ffi::OsString>,
        leaf: &str,
        create: bool,
    ) -> Result<Option<RingDir>, RingDirError> {
        let Some(base) = base.filter(|v| !v.is_empty()) else {
            return Err(RingDirError(format!(
                "XDG_RUNTIME_DIR is not set: this socket lives in $XDG_RUNTIME_DIR/ndn/{leaf}/, a \
                 directory only you can open, which your login session provides. Start this \
                 process from a login session (systemd-logind sets it to /run/user/<uid>), or set \
                 XDG_RUNTIME_DIR to a directory you own with mode 0700"
            )));
        };
        Self::open_in(Path::new(&base), leaf, create)
    }

    /// [`open`](Self::open) under the runtime directory `base` instead of the environment's.
    ///
    /// # Errors
    ///
    /// A `leaf` that is not one plain directory name (empty, `.`, `..`, with a `/`, a NUL or
    /// another control character, or over 255 octets), before anything is opened or made; then
    /// each refusal of the rules above.
    pub fn open_in(base: &Path, leaf: &str, create: bool) -> Result<Option<RingDir>, RingDirError> {
        Self::walk(base, leaf, create, false)
    }

    /// Open `<base>/ndn/<leaf>/` as an attacher **inside a Flatpak sandbox** sees it (R21): the
    /// sandbox's runtime directory and `ndn/` are made by Flatpak (`ndn/` mode `0755`), so they
    /// must be ours and not writable by group or others, while the leaf the host shared must be
    /// `0700` and ours, as [`open_in`](Self::open_in) requires. No symlink is followed and nothing
    /// is created: `Ok(None)` when `ndn/` or the leaf is absent. [`open_in`](Self::open_in) stays
    /// strict; use this only where the sandbox makes the directories.
    ///
    /// # Errors
    ///
    /// As [`open_in`](Self::open_in), but a runtime directory or `ndn/` that group or others can
    /// read is accepted, and one they can write is refused.
    pub fn open_in_sandbox(base: &Path, leaf: &str) -> Result<Option<RingDir>, RingDirError> {
        Self::walk(base, leaf, false, true)
    }

    /// The one walk of both openers: `sandbox` relaxes the runtime directory and `ndn/` to "ours,
    /// not writable by group or others"; the leaf is always ours and `0700`.
    fn walk(
        base: &Path,
        leaf: &str,
        create: bool,
        sandbox: bool,
    ) -> Result<Option<RingDir>, RingDirError> {
        check_leaf(leaf)?;
        if !base.is_absolute() {
            return Err(RingDirError(format!(
                "XDG_RUNTIME_DIR is {base:?}, which is not an absolute path: set it to the absolute \
                 path of a directory you own with mode 0700 (/run/user/<uid>)"
            )));
        }
        let outer = if sandbox {
            Access::NoWrite
        } else {
            Access::Private
        };
        let mut shown = base.to_path_buf();
        let mut dir = open_dir(libc::AT_FDCWD, base.as_os_str(), &shown, "XDG_RUNTIME_DIR")?
            .ok_or_else(|| {
                RingDirError(format!(
                    "XDG_RUNTIME_DIR {base:?} does not exist: set it to a directory you own with \
                     mode 0700, or log in through a session that provides it"
                ))
            })?;
        check_mode(&dir, &shown, "XDG_RUNTIME_DIR", outer)?;
        for (comp, access) in [(ROOT, outer), (leaf, Access::Private)] {
            shown.push(comp);
            let opened = loop {
                match open_dir(dir.as_raw_fd(), OsStr::new(comp), &shown, comp)? {
                    Some(d) => break Some(d),
                    None if !create => break None,
                    None => mkdir(dir.as_raw_fd(), comp, &shown)?,
                }
            };
            let Some(next) = opened else {
                return Ok(None);
            };
            check_mode(&next, &shown, comp, access)?;
            dir = next;
        }
        Ok(Some(RingDir { fd: dir, shown }))
    }

    /// The path to a socket of this directory that can be bound or connected: through the open
    /// descriptor, so it is the directory that was checked.
    pub fn socket_path(&self, name: &SocketName) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}/{}", self.fd.as_raw_fd(), name.0))
    }

    /// The same socket as the environment names it: what a message or a person sees.
    pub fn shown_path(&self, name: &SocketName) -> PathBuf {
        self.shown.join(&name.0)
    }

    /// Whether a socket of that name exists in this directory.
    pub fn has(&self, name: &SocketName) -> bool {
        std::fs::symlink_metadata(self.socket_path(name)).is_ok()
    }

    /// The inode of the socket of that name in this directory, if there is one (not followed).
    pub fn ino(&self, name: &SocketName) -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(self.socket_path(name))
            .ok()
            .map(|m| m.ino())
    }

    /// Remove the socket of that name **if it is still the one with inode `ino`**: a socket a
    /// successor bound at the name since (a ring offered again after a crash) is not ours to
    /// unlink. The check and the unlink are two calls; what is left is a window of microseconds in
    /// which a same-user process would have to bind exactly then.
    pub fn remove_if(&self, name: &SocketName, ino: u64) {
        if self.ino(name) == Some(ino) {
            let _ = std::fs::remove_file(self.socket_path(name));
        }
    }

    /// Make the socket `0600`: the directory already keeps others out, this keeps it from being
    /// more than its owner's.
    pub fn private_socket(&self, name: &SocketName) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            self.socket_path(name),
            std::fs::Permissions::from_mode(0o600),
        )
    }
}

/// The name of a socket in a [`RingDir`]: one plain file name, checked when it is made, so every
/// path built from it stays in the directory that was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketName(String);

impl SocketName {
    /// # Errors
    ///
    /// A name that is not one plain file name: empty, `.`, `..`, with a `/`, a NUL or a control
    /// character, or longer than 255 octets.
    pub fn new(name: impl Into<String>) -> Result<SocketName, RingDirError> {
        let name = name.into();
        if let Some(fault) = component_fault(&name, "a socket name", "file") {
            return Err(RingDirError(format!(
                "{name:?} is not a socket name in $XDG_RUNTIME_DIR/ndn/<leaf>/: {fault}; pass a \
                 name such as \"0123456789abcdef.sock\""
            )));
        }
        Ok(SocketName(name))
    }

    /// The name as given.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SocketName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The directory under the runtime directory that every leaf lives in.
const ROOT: &str = "ndn";

/// The most octets one file name can have (Linux `NAME_MAX`).
const NAME_MAX: usize = 255;

/// Why `s` is not one plain path component (`what`, a `kind` name), or `None` when it is: never
/// empty, `.` or `..`, with no `/`, NUL or control character, and at most [`NAME_MAX`] octets.
fn component_fault(s: &str, what: &str, kind: &str) -> Option<String> {
    if s.len() > NAME_MAX {
        return Some(format!(
            "it is {} octets long, and {what} can be at most {NAME_MAX} octets",
            s.len()
        ));
    }
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains(char::is_control) {
        return Some(format!(
            "{what} is one plain {kind} name (not empty, `.` or `..`, with no `/`, NUL or \
             control character)"
        ));
    }
    None
}

/// A leaf is one plain directory name, so the walk stays one component under `ndn/`; checked
/// before anything is opened or made.
fn check_leaf(leaf: &str) -> Result<(), RingDirError> {
    if let Some(fault) = component_fault(leaf, "a leaf", "directory") {
        return Err(RingDirError(format!(
            "{leaf:?} is not a leaf of $XDG_RUNTIME_DIR/ndn/: {fault}; pass a name such as \
             \"{RING_LEAF}\""
        )));
    }
    Ok(())
}

/// `openat(dir, name, O_NOFOLLOW | O_DIRECTORY)`: `Ok(None)` when it does not exist.
fn open_dir(
    dir: libc::c_int,
    name: &OsStr,
    shown: &Path,
    what: &str,
) -> Result<Option<OwnedFd>, RingDirError> {
    let c = CString::new(name.as_bytes()).map_err(|_| {
        RingDirError(format!(
            "{what} {shown:?} holds a NUL octet: set it to a plain absolute path"
        ))
    })?;
    // SAFETY: openat reads the NUL-terminated name it is given and returns a descriptor or -1.
    let fd = unsafe {
        libc::openat(
            dir,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        // SAFETY: a descriptor openat just returned, owned by no one else.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
    }
    let e = std::io::Error::last_os_error();
    // `O_NOFOLLOW | O_DIRECTORY` on a symlink reports ENOTDIR on Linux (ELOOP without
    // `O_DIRECTORY`): ask what it is.
    if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) && is_symlink(dir, &c) {
        return Err(RingDirError(format!(
            "{what} {shown:?} is a symbolic link: a ring's socket directory must be a real \
             directory you own, not a link someone could repoint. Replace the link with the \
             directory (or set XDG_RUNTIME_DIR to the real path)"
        )));
    }
    match e.raw_os_error() {
        Some(libc::ENOENT) => Ok(None),
        Some(libc::ENOTDIR) => Err(RingDirError(format!(
            "{what} {shown:?} is not a directory: remove it, or set XDG_RUNTIME_DIR elsewhere"
        ))),
        Some(libc::EACCES) => Err(RingDirError(format!(
            "{what} {shown:?} cannot be opened by this user (permission denied): it must be a \
             directory you own with mode 0700"
        ))),
        _ => Err(RingDirError(format!(
            "{what} {shown:?} could not be opened ({e}): check it is a directory you own with mode \
             0700"
        ))),
    }
}

/// Whether `name` in `dir` is a symbolic link (not followed).
fn is_symlink(dir: libc::c_int, name: &CString) -> bool {
    // SAFETY: fstatat fills the struct it is given and reads the NUL-terminated name.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    r == 0 && st.st_mode & libc::S_IFMT == libc::S_IFLNK
}

fn mkdir(dir: libc::c_int, name: &str, shown: &Path) -> Result<(), RingDirError> {
    let c = CString::new(name).expect("a fixed name");
    // SAFETY: mkdirat reads the NUL-terminated name it is given.
    let r = unsafe { libc::mkdirat(dir, c.as_ptr(), 0o700) };
    if r == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    // Another process made it first: the next open finds it, and it is checked like any other.
    if e.raw_os_error() == Some(libc::EEXIST) {
        return Ok(());
    }
    Err(RingDirError(format!(
        "could not create {shown:?} ({e}): XDG_RUNTIME_DIR must be a directory you can write; fix \
         its permissions, or set it elsewhere"
    )))
}

/// What a directory of the walk may let group and others do.
#[derive(Clone, Copy)]
enum Access {
    /// Nothing: mode `0700`.
    Private,
    /// Read and search, never write (a sandbox's `ndn/`, mode `0755`).
    NoWrite,
}

/// The directory behind `fd` is owned by this user and lets group and others no more than `access`.
fn check_mode(fd: &OwnedFd, shown: &Path, what: &str, access: Access) -> Result<(), RingDirError> {
    // SAFETY: fstat fills the struct it is given.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(RingDirError(format!(
            "{what} {shown:?} could not be examined ({}): check it is a directory you own with \
             mode 0700",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: geteuid has no arguments.
    let me = unsafe { libc::geteuid() };
    if st.st_uid != me {
        return Err(RingDirError(format!(
            "{what} {shown:?} is owned by uid {}, not by uid {me} (this process): a ring's socket \
             directory must be yours alone. Use a directory you own (set XDG_RUNTIME_DIR), or run \
             this process as the user the directory belongs to",
            st.st_uid
        )));
    }
    let mode = st.st_mode & 0o7777;
    match access {
        Access::Private if st.st_mode & 0o077 != 0 => Err(RingDirError(format!(
            "{what} {shown:?} has mode {mode:04o}: group or others can open it, so a ring's socket \
             in it is not private. Run `chmod 700 {}`",
            shown.display()
        ))),
        Access::NoWrite if st.st_mode & 0o022 != 0 => Err(RingDirError(format!(
            "{what} {shown:?} has mode {mode:04o}: group or others can write it, so they could \
             swap the directory a socket is reached through. Run `chmod go-w {}`",
            shown.display()
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A scratch runtime directory (`0700`) of its own under `/tmp`, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "ringdir-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Scratch(p)
        }

        fn mode(&self, rel: &str, mode: u32) {
            std::fs::set_permissions(self.0.join(rel), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn refused(r: Result<Option<RingDir>, RingDirError>) -> String {
        match r {
            Err(e) => e.0,
            Ok(_) => panic!("the ring directory was accepted"),
        }
    }

    /// Every rule holds for the ring's leaf and for another one (ndn-agent's `holder`).
    const LEAVES: [&str; 2] = [RING_LEAF, "holder"];

    #[test]
    fn an_unset_or_empty_runtime_dir_is_refused_saying_what_to_set() {
        for leaf in LEAVES {
            for v in [None, Some(std::ffi::OsString::new())] {
                let why = refused(RingDir::open_with(v, leaf, true));
                assert!(
                    why.contains("XDG_RUNTIME_DIR is not set")
                        && why.contains(&format!("$XDG_RUNTIME_DIR/ndn/{leaf}/"))
                        && why.contains("systemd-logind")
                        && why.contains("mode 0700"),
                    "the refusal says why and what to do: {why}"
                );
            }
        }
    }

    #[test]
    fn a_relative_runtime_dir_is_refused() {
        for leaf in LEAVES {
            let why = refused(RingDir::open_in(Path::new("run/user/1000"), leaf, true));
            assert!(why.contains("not an absolute path"), "{why}");
        }
    }

    #[test]
    fn a_leaf_that_is_not_one_plain_component_is_refused_and_nothing_is_made() {
        let s = Scratch::new();
        for leaf in [
            "", ".", "..", "a/b", "/holder", "holder/", "a\0b", "../ring", "a\nb", "\u{7f}",
        ] {
            let why = refused(RingDir::open_in(&s.0, leaf, true));
            assert!(
                why.contains("one plain directory name"),
                "{leaf:?} is refused saying what a leaf is: {why}"
            );
        }
        let long = "a".repeat(256);
        let why = refused(RingDir::open_in(&s.0, &long, true));
        assert!(
            why.contains("255 octets"),
            "a leaf longer than a file name can be is refused saying so: {why}"
        );
        assert!(!s.0.join("ndn").exists(), "nothing was made for a bad leaf");
    }

    #[test]
    fn a_socket_name_that_is_not_one_plain_file_name_is_refused() {
        for name in [
            "",
            ".",
            "..",
            "../outside",
            "a/b",
            "/x.sock",
            "a\0b",
            "a\nb",
        ] {
            let why = SocketName::new(name)
                .expect_err("a name that leaves the directory")
                .0;
            assert!(
                why.contains("one plain file name"),
                "{name:?} is refused saying what a socket name is: {why}"
            );
        }
        let why = SocketName::new("a".repeat(256)).unwrap_err().0;
        assert!(why.contains("255 octets"), "{why}");
    }

    #[test]
    fn the_directories_are_made_0700_when_absent_and_not_made_for_a_reader() {
        for leaf in LEAVES {
            let s = Scratch::new();
            assert!(
                RingDir::open_in(&s.0, leaf, false).unwrap().is_none(),
                "a reader makes nothing"
            );
            assert!(!s.0.join("ndn").exists());
            let dir = RingDir::open_in(&s.0, leaf, true).unwrap().unwrap();
            for rel in ["ndn".to_owned(), format!("ndn/{leaf}")] {
                let mode = std::fs::metadata(s.0.join(&rel))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o700, "{rel} is 0700, was {mode:o}");
            }
            assert_eq!(
                dir.shown_path(&SocketName::new("a.sock").unwrap()),
                s.0.join(format!("ndn/{leaf}/a.sock"))
            );
            assert!(RingDir::open_in(&s.0, leaf, false).unwrap().is_some());
        }
    }

    #[test]
    fn a_runtime_dir_that_is_a_symlink_is_refused() {
        for leaf in LEAVES {
            let s = Scratch::new();
            let real = s.0.join("real");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&real)
                .unwrap();
            let link = s.0.join("link");
            symlink(&real, &link).unwrap();
            let why = refused(RingDir::open_in(&link, leaf, true));
            assert!(
                why.contains("symbolic link") && why.contains("Replace the link"),
                "{why}"
            );
        }
    }

    #[test]
    fn a_ring_directory_that_is_a_symlink_is_refused_not_followed() {
        for leaf in LEAVES {
            let s = Scratch::new();
            // `ndn` is a link to a directory an attacker (or a mistake) made: it is not followed.
            let elsewhere = s.0.join("elsewhere");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&elsewhere)
                .unwrap();
            symlink(&elsewhere, s.0.join("ndn")).unwrap();
            let why = refused(RingDir::open_in(&s.0, leaf, true));
            assert!(why.contains("symbolic link"), "{why}");
            assert!(
                !elsewhere.join(leaf).exists(),
                "nothing was created through the link"
            );
            // The leaf itself as a link is refused the same way.
            std::fs::remove_file(s.0.join("ndn")).unwrap();
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(s.0.join("ndn"))
                .unwrap();
            symlink(&elsewhere, s.0.join("ndn").join(leaf)).unwrap();
            let why = refused(RingDir::open_in(&s.0, leaf, true));
            assert!(why.contains("symbolic link"), "{leaf}: {why}");
        }
    }

    #[test]
    fn a_directory_that_group_or_others_can_open_is_refused_with_the_chmod_to_run() {
        for leaf in LEAVES {
            let leaf_rel = format!("ndn/{leaf}");
            for (rel, mode) in [("", 0o755), ("ndn", 0o750), (leaf_rel.as_str(), 0o701)] {
                let s = Scratch::new();
                RingDir::open_in(&s.0, leaf, true).unwrap().unwrap();
                s.mode(rel, mode);
                let why = refused(RingDir::open_in(&s.0, leaf, true));
                assert!(
                    why.contains(&format!("has mode {mode:04o}")) && why.contains("chmod 700"),
                    "{rel:?} at {mode:o}: {why}"
                );
                // Put back, so the scratch can be removed.
                s.mode(rel, 0o700);
            }
        }
    }

    /// R21: a Flatpak sandbox given `xdg-run/ndn/holder` makes `ndn/` itself, mode `0755`. The
    /// sandbox opener takes it; `open_in` stays strict and refuses it.
    #[test]
    fn a_sandbox_view_with_ndn_0755_opens_only_with_the_sandbox_opener() {
        for leaf in LEAVES {
            let s = Scratch::new();
            RingDir::open_in(&s.0, leaf, true).unwrap().unwrap();
            s.mode("ndn", 0o755);
            let dir = RingDir::open_in_sandbox(&s.0, leaf)
                .expect("the sandbox's view opens")
                .expect("and it exists");
            assert_eq!(
                dir.shown_path(&SocketName::new("a.sock").unwrap()),
                s.0.join(format!("ndn/{leaf}/a.sock"))
            );
            let why = refused(RingDir::open_in(&s.0, leaf, false));
            assert!(why.contains("has mode 0755"), "open_in stays strict: {why}");
            s.mode("ndn", 0o700);
        }
    }

    #[test]
    fn the_sandbox_opener_creates_nothing() {
        for leaf in LEAVES {
            let s = Scratch::new();
            assert!(RingDir::open_in_sandbox(&s.0, leaf).unwrap().is_none());
            assert!(!s.0.join("ndn").exists(), "nothing was made");
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(s.0.join("ndn"))
                .unwrap();
            assert!(RingDir::open_in_sandbox(&s.0, leaf).unwrap().is_none());
            assert!(!s.0.join("ndn").join(leaf).exists(), "no leaf was made");
        }
    }

    /// A group- or other-writable `ndn/`, a leaf of any mode but `0700`, a symlinked leaf and a bad
    /// leaf name are refused by both openers.
    #[test]
    fn what_open_in_refuses_for_a_writable_ndn_or_a_loose_or_linked_leaf_the_sandbox_opener_refuses_too()
     {
        for leaf in LEAVES {
            let leaf_rel = format!("ndn/{leaf}");
            for (rel, mode, says) in [
                ("ndn", 0o775, "group or others can write"),
                ("ndn", 0o757, "group or others can write"),
                (leaf_rel.as_str(), 0o750, "chmod 700"),
                (leaf_rel.as_str(), 0o755, "chmod 700"),
            ] {
                let s = Scratch::new();
                RingDir::open_in(&s.0, leaf, true).unwrap().unwrap();
                s.mode(rel, mode);
                let why = refused(RingDir::open_in_sandbox(&s.0, leaf));
                assert!(
                    why.contains(&format!("has mode {mode:04o}")) && why.contains(says),
                    "sandbox: {rel:?} at {mode:o}: {why}"
                );
                refused(RingDir::open_in(&s.0, leaf, false));
                s.mode(rel, 0o700);
            }
            let s = Scratch::new();
            let elsewhere = s.0.join("elsewhere");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&elsewhere)
                .unwrap();
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(s.0.join("ndn"))
                .unwrap();
            symlink(&elsewhere, s.0.join("ndn").join(leaf)).unwrap();
            let why = refused(RingDir::open_in_sandbox(&s.0, leaf));
            assert!(why.contains("symbolic link"), "sandbox: {why}");
            let why = refused(RingDir::open_in(&s.0, leaf, false));
            assert!(
                why.contains("symbolic link") || why.contains("has mode"),
                "{why}"
            );
        }
        let s = Scratch::new();
        for leaf in ["", "..", "a/b"] {
            let why = refused(RingDir::open_in_sandbox(&s.0, leaf));
            assert!(why.contains("one plain directory name"), "{why}");
        }
    }

    #[test]
    fn a_socket_path_is_the_directory_that_was_checked_whatever_happens_to_its_name() {
        for leaf in LEAVES {
            let s = Scratch::new();
            let dir = RingDir::open_in(&s.0, leaf, true).unwrap().unwrap();
            // Someone moves the checked directory away and plants another at its name.
            std::fs::rename(s.0.join("ndn").join(leaf), s.0.join("ndn/moved")).unwrap();
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(s.0.join("ndn").join(leaf))
                .unwrap();
            let x = SocketName::new("x.sock").unwrap();
            let path = dir.socket_path(&x);
            let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
            assert!(
                s.0.join("ndn/moved/x.sock").exists(),
                "the socket is in the directory that was checked"
            );
            assert!(
                !s.0.join("ndn").join(leaf).join("x.sock").exists(),
                "and not in the directory planted at its name"
            );
            assert!(dir.has(&x));
            // Only the socket that is still ours is removed: another inode at the name stays.
            let ino = dir.ino(&x).expect("the socket's inode");
            dir.remove_if(&x, ino + 1);
            assert!(dir.has(&x), "a socket that is not ours was removed");
            dir.remove_if(&x, ino);
            assert!(!dir.has(&x));
        }
    }
}
