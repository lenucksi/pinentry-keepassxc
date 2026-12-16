#![forbid(unsafe_code)]

use std::io::{BufRead, Write};

pub mod approval;
pub mod assuan;
pub mod config;
pub mod interrupt;
pub mod keepassxc;
pub mod keyring;
pub mod prompt;
pub mod requester;
pub mod state;

/// Keeps passphrases out of core dumps, and other programs of the same user out
/// of this process: no debugger, no `/proc/<pid>/mem`.
pub fn harden() {
    use rustix::process::{set_dumpable_behavior, DumpableBehavior};
    if let Err(error) = set_dumpable_behavior(DumpableBehavior::NotDumpable) {
        eprintln!("pinentry-keepassxc: memory stays readable: {error}");
    }
}

/// The session the pinentry wrapper runs: one agent command per line until BYE
/// or end of input. `fn main` is only the wire to the real stdin and stdout.
pub fn run(input: &mut impl BufRead, output: &mut impl Write) {
    config::load();
    state::ensure_id_key();
    assuan::init(output);

    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if !assuan::handle(&line, output) {
                    break;
                }
            }
        }
    }

    config::store();
}

#[cfg(test)]
pub(crate) mod harness {
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};

    /// Tests share process-global state — the module statics and the environment
    /// — so the ones that touch it take this lock.
    static SERIAL: Mutex<()> = Mutex::new(());

    pub(crate) fn serial() -> MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A directory that removes itself, so a run leaves nothing in /tmp.
    pub(crate) struct TempDir(PathBuf);
    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("pinentry-keepassxc-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create the test directory");
            Self(path)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A process to end.
    pub(crate) fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep")
    }

    /// A shell script that can be run as a program.
    pub(crate) fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).expect("write a script");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("make it executable");
    }

    /// Sets environment variables and restores their previous values, so a test
    /// cannot leak a `PATH` or a socket path into the next one.
    pub(crate) struct EnvGuard(Vec<(&'static str, Option<std::ffi::OsString>)>);

    fn assign(key: &str, value: &Option<std::ffi::OsString>) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    impl EnvGuard {
        pub(crate) fn new(vars: &[(&'static str, Option<&str>)]) -> Self {
            let saved = vars
                .iter()
                .map(|(key, _)| (*key, std::env::var_os(key)))
                .collect();
            for (key, value) in vars {
                assign(key, &value.map(std::ffi::OsString::from));
            }
            Self(saved)
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in &self.0 {
                assign(key, value);
            }
        }
    }
}
