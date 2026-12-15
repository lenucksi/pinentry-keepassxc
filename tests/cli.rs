//! `fn main` is a three-line wrapper, so the only honest way to cover it is to
//! run the binary the way gpg-agent does.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The config directory the child sees, so a test never touches the real one.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("pinentry-keepassxc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create the test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn answers_the_agent_and_exits_on_bye() {
    let dir = TempDir::new("cli");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pinentry-keepassxc"))
        .env("XDG_CONFIG_HOME", dir.path())
        .env(
            "KEEPASSXC_BROWSER_SOCKET_PATH",
            "/nonexistent/keepassxc.sock",
        )
        // No dialog on PATH, so the greeting is the built-in one.
        .env("PINENTRY_KEEPASSXC_PINENTRY", "/nonexistent/pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the wrapper");
    child
        .stdin
        .take()
        .expect("a piped stdin")
        .write_all(b"BYE\n")
        .expect("write the command");
    let output = child.wait_with_output().expect("wait for the wrapper");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "status {:?}", output.status);
    assert_eq!(stdout, "OK Pleased to meet you\nOK\n");
    assert!(
        !dir.path().join("pinentry-keepassxcrc").exists(),
        "an empty session must not write a config file"
    );
}
