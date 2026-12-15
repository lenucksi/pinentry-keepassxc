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

/// The wrapper with nothing of the user's around it.
fn wrapper(dir: &TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pinentry-keepassxc"));
    command
        .env("XDG_CONFIG_HOME", dir.path())
        .env(
            "KEEPASSXC_BROWSER_SOCKET_PATH",
            "/nonexistent/keepassxc.sock",
        )
        // No dialog on PATH, so the greeting is the built-in one.
        .env("PINENTRY_KEEPASSXC_PINENTRY", "/nonexistent/pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
fn answers_the_agent_and_exits_on_bye() {
    let dir = TempDir::new("cli");
    let mut child = wrapper(&dir).spawn().expect("spawn the wrapper");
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

/// The kernel gives the private files of a process that cannot be dumped to
/// root, which is how it keeps other programs of the same user out.
#[test]
fn other_programs_cannot_read_its_memory() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;

    let dir = TempDir::new("cli-memory");
    let mut child = wrapper(&dir).spawn().expect("spawn the wrapper");
    let mut greeting = String::new();
    BufReader::new(child.stdout.take().expect("a piped stdout"))
        .read_line(&mut greeting)
        .expect("the greeting");
    let memory = format!("/proc/{}/mem", child.id());
    let owner = std::fs::metadata(&memory).expect("stat the memory").uid();
    let readable = std::fs::File::open(&memory).is_ok();
    child.kill().expect("kill the wrapper");
    child.wait().expect("wait for the wrapper");
    assert_eq!((owner, readable), (0, false));
}

/// What gpg-agent does when its client is gone. The dialog has to go as well,
/// and the wrapper still answers before it leaves.
#[test]
fn an_interrupt_ends_the_dialog_and_the_request() {
    use std::os::unix::fs::PermissionsExt;

    use rustix::process::{kill_process, Pid, Signal};

    let dir = TempDir::new("cli-interrupt");
    let dialog = dir.path().join("pinentry");
    let opened = dir.path().join("opened");
    let script = format!(
        "#!/bin/sh\necho OK ready\nread -r line\ntouch '{}'\nexec sleep 60\n",
        opened.display()
    );
    std::fs::write(&dialog, script).expect("write the dialog");
    std::fs::set_permissions(&dialog, std::fs::Permissions::from_mode(0o755))
        .expect("make it executable");
    let mut child = wrapper(&dir)
        .env("PINENTRY_KEEPASSXC_PINENTRY", &dialog)
        .spawn()
        .expect("spawn the wrapper");
    let mut stdin = child.stdin.take().expect("a piped stdin");
    stdin.write_all(b"GETPIN\n").expect("write the command");
    while !opened.exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let pid = Pid::from_raw(child.id().try_into().expect("a pid")).expect("a pid");
    let started = std::time::Instant::now();
    kill_process(pid, Signal::INT).expect("interrupt the wrapper");
    drop(stdin);
    let output = child.wait_with_output().expect("wait for the wrapper");
    assert!(output.status.success(), "status {:?}", output.status);
    assert!(
        started.elapsed().as_secs() < 4,
        "it was not the last resort"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout, "OK ready\nERR 83886179 cancelled\n");
}
