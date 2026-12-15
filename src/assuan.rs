use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use crate::approval::{get_passphrase, Answer};
use crate::requester::parse_owner;
use crate::state::{lock, DESCRIPTION, KEYGRIP, OWNER};

struct ChildPinentry {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

static CHILD: Mutex<Option<ChildPinentry>> = Mutex::new(None);
/// A passphrase from KeePassXC went out, and whether the agent then complained.
static SENT: Mutex<bool> = Mutex::new(false);
static REFUSED: Mutex<bool> = Mutex::new(false);

const CANCELLED: &str = "ERR 83886179 cancelled\n";

/// Assuan data lines percent-escape `%`, CR and LF.
pub fn escape_data(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '%' => escaped.push_str("%25"),
            '\r' => escaped.push_str("%0D"),
            '\n' => escaped.push_str("%0A"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// The inverse of [`escape_data`], for a passphrase the user typed into the
/// dialog and that now has to travel back into the database as plain text.
pub fn unescape_data(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A passphrase from the child's answer to GETPIN: `D <data>` followed by OK.
/// An ERR line or a missing OK is not a passphrase worth keeping.
fn dialog_passphrase(reply: &str) -> Option<String> {
    let mut data = None;
    let mut confirmed = false;
    for line in reply.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("D ") {
            data = Some(unescape_data(rest));
        } else if line == "OK" || line.starts_with("OK ") {
            confirmed = true;
        }
    }
    if confirmed {
        data
    } else {
        None
    }
}

fn write(output: &mut impl Write, text: &str) {
    let _ = output.write_all(text.as_bytes());
    let _ = output.flush();
}

/// The child is the dialog; the package name is the default, an environment
/// variable points the tests at a script that answers like one.
fn pinentry_program() -> String {
    std::env::var("PINENTRY_KEEPASSXC_PINENTRY").unwrap_or_else(|_| "pinentry".to_string())
}

fn spawn() -> Option<ChildPinentry> {
    let mut child = Command::new(pinentry_program())
        .args(std::env::args().skip(1))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let stdin = BufWriter::new(child.stdin.take()?);
    let stdout = BufReader::new(child.stdout.take()?);
    Some(ChildPinentry {
        child,
        stdin,
        stdout,
    })
}

fn read_reply(reader: &mut impl BufRead) -> String {
    let mut reply = String::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                reply.push_str(&line);
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.starts_with("OK") || trimmed.starts_with("ERR") {
                    break;
                }
            }
        }
    }
    reply
}

fn forward(child: &mut ChildPinentry, command: &str) -> String {
    if child.stdin.write_all(command.as_bytes()).is_err() || child.stdin.flush().is_err() {
        return "ERR 83886179 io error\n".to_string();
    }
    read_reply(&mut child.stdout)
}

fn with_child(reply: impl FnOnce(&mut ChildPinentry) -> String) -> Option<String> {
    let mut guard = lock(&CHILD);
    guard.as_mut().map(reply)
}

pub fn init(output: &mut impl Write) {
    match spawn() {
        Some(mut child) => {
            let hello = read_reply(&mut child.stdout);
            write(output, &hello);
            *lock(&CHILD) = Some(child);
        }
        None => write(output, "OK Pleased to meet you\n"),
    }
}

fn getpin(command: &str) -> String {
    let answer = if *lock(&REFUSED) {
        Answer::Dialog("the passphrase in KeePassXC is wrong".to_string())
    } else {
        get_passphrase()
    };
    let reason = match answer {
        Answer::Passphrase(passphrase) => {
            *lock(&SENT) = true;
            return format!("D {}\nOK\n", escape_data(&passphrase));
        }
        Answer::Rejected(reason) => {
            eprintln!("pinentry-keepassxc: {reason}");
            return CANCELLED.to_string();
        }
        Answer::Dialog(reason) => reason,
    };
    eprintln!("pinentry-keepassxc: {reason}");
    let reply =
        with_child(|child| forward(child, command)).unwrap_or_else(|| CANCELLED.to_string());
    if let Some(passphrase) = dialog_passphrase(&reply) {
        crate::keepassxc::store_typed(&passphrase);
    }
    reply
}

/// Handles one agent command and returns false when the session is over.
pub fn handle(command: &str, output: &mut impl Write) -> bool {
    let name = command.split_whitespace().next().unwrap_or_default();
    let reply = match name {
        "BYE" => {
            let reply =
                with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string());
            write(output, &reply);
            if let Some(mut child) = lock(&CHILD).take() {
                let _ = child.child.wait();
            }
            return false;
        }
        "SETKEYINFO" => {
            // gpg-agent sends "n/<grip>", "s/<grip>" or "u/<cacheid>"; only the
            // first two identify a key. "--clear" means no key at all.
            let argument = command.split_whitespace().nth(1).unwrap_or_default();
            let keygrip = argument
                .split_once('/')
                .filter(|(mode, _)| *mode == "n" || *mode == "s")
                .map(|(_, grip)| grip);
            (*lock(&SENT), *lock(&REFUSED)) = (false, false);
            *lock(&KEYGRIP) = keygrip.filter(|grip| !grip.is_empty()).map(str::to_string);
            with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string())
        }
        "OPTION" => {
            let option = command.split_once(' ').map_or("", |(_, rest)| rest.trim());
            if let Some(pid) = parse_owner(option) {
                *lock(&OWNER) = Some(pid);
            }
            if option == "allow-external-password-cache" {
                // The dialog would answer out of the OS keyring without asking.
                "OK\n".to_string()
            } else {
                with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string())
            }
        }
        "SETDESC" => {
            let text = command
                .split_once(' ')
                .map_or("", |(_, rest)| rest.trim_end());
            *lock(&DESCRIPTION) = Some(unescape_data(text));
            with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string())
        }
        "SETERROR" => {
            // The agent tried the passphrase and it was wrong. The entry will
            // not change by itself, so the dialog takes over.
            if *lock(&SENT) {
                *lock(&REFUSED) = true;
            }
            with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string())
        }
        "GETPIN" => getpin(command),
        _ => with_child(|child| forward(child, command)).unwrap_or_else(|| "OK\n".to_string()),
    };
    write(output, &reply);
    true
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        dialog_passphrase, escape_data, getpin, handle, init, read_reply, unescape_data, CANCELLED,
        CHILD, REFUSED, SENT,
    };
    use crate::harness::{serial, EnvGuard, TempDir};
    use crate::state::{lock, DESCRIPTION, KEYGRIP, OWNER};

    const PROGRAM: &str = "PINENTRY_KEEPASSXC_PINENTRY";

    /// A child that answers like a pinentry dialog: one greeting, then one reply
    /// per command line, and an exit on BYE so `wait()` returns.
    const ECHO: &str = "printf 'OK ready\\n'
while read -r line; do
  case \"$line\" in
    BYE*) printf 'OK bye\\n'; exit 0 ;;
    *) printf 'OK\\n' ;;
  esac
done
";

    /// Writes an executable script and returns the directory that holds it.
    fn fake_pinentry(name: &str, body: &str) -> TempDir {
        let dir = TempDir::new(name);
        let path = dir.path().join("pinentry");
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).expect("write the fake pinentry");
        let mut permissions = std::fs::metadata(&path)
            .expect("stat the fake pinentry")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("make the fake pinentry executable");
        dir
    }

    fn with_program(program: &std::path::Path) -> EnvGuard {
        EnvGuard::new(&[(PROGRAM, Some(program.to_str().expect("a utf-8 path")))])
    }

    /// Drops the child the static holds, so a test leaves no process behind.
    fn reset_child() {
        if let Some(mut child) = lock(&CHILD).take() {
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
    }

    /// One dialog session: `body` is the child's script, `run` sees what the
    /// session wrote for the agent.
    fn session(name: &str, body: &str, run: impl FnOnce(&mut Vec<u8>)) {
        let dir = fake_pinentry(name, body);
        let _program = with_program(&dir.path().join("pinentry"));
        reset_child();
        let mut output = Vec::new();
        init(&mut output);
        run(&mut output);
        reset_child();
    }

    #[test]
    fn init_repeats_the_child_greeting() {
        let _serial = serial();
        session("assuan-init", ECHO, |output| {
            assert_eq!(String::from_utf8_lossy(output), "OK ready\n");
        });
    }

    #[test]
    fn init_answers_itself_without_a_child() {
        let _serial = serial();
        reset_child();
        let mut output = Vec::new();
        let _program = with_program(std::path::Path::new("/nonexistent/pinentry"));
        init(&mut output);
        assert_eq!(String::from_utf8_lossy(&output), "OK Pleased to meet you\n");
    }

    #[test]
    fn setkeyinfo_keeps_a_key_grip_and_drops_the_rest() {
        let _serial = serial();
        reset_child();
        let mut output = Vec::new();
        for (command, expected) in [
            ("SETKEYINFO n/ABC\n", Some("ABC")),
            ("SETKEYINFO s/DEF\n", Some("DEF")),
            ("SETKEYINFO u/cacheid\n", None),
            ("SETKEYINFO --clear\n", None),
            ("SETKEYINFO n/\n", None),
        ] {
            assert!(handle(command, &mut output));
            assert_eq!(lock(&KEYGRIP).as_deref(), expected, "for {command}");
        }
        assert_eq!(String::from_utf8_lossy(&output), "OK\n".repeat(5));
    }

    #[test]
    fn remembers_who_asks_and_for_which_key() {
        let _serial = serial();
        reset_child();
        let mut output = Vec::new();
        assert!(handle("OPTION owner=4711/1000 host\n", &mut output));
        assert!(handle("OPTION ttyname=/dev/pts/1\n", &mut output));
        assert!(handle("SETDESC Enter%0A\"John\"\n", &mut output));
        assert_eq!(*lock(&OWNER), Some(4711));
        assert_eq!(lock(&DESCRIPTION).as_deref(), Some("Enter\n\"John\""));
        *lock(&OWNER) = None;
    }

    #[test]
    fn keeps_the_os_keyring_out_of_the_dialog() {
        let _serial = serial();
        let body =
            "printf 'OK ready\\n'\nwhile read -r line; do printf 'ERR 1 forwarded\\n'; done\n";
        session("assuan-keyring", body, |output| {
            assert!(handle("OPTION allow-external-password-cache\n", output));
            assert!(String::from_utf8_lossy(output).ends_with("ready\nOK\n"));
            assert!(handle("OPTION grab\n", output));
            assert!(String::from_utf8_lossy(output).ends_with("ERR 1 forwarded\n"));
        });
    }

    #[test]
    fn a_wrong_passphrase_is_not_sent_twice() {
        let _serial = serial();
        reset_child();
        let mut output = Vec::new();
        for (sent, refused) in [(false, false), (true, true)] {
            assert!(handle("SETKEYINFO --clear\n", &mut output));
            *lock(&SENT) = sent;
            assert!(handle("SETERROR Bad passphrase\n", &mut output));
            assert_eq!(*lock(&REFUSED), refused);
        }
        *lock(&KEYGRIP) = Some("ABC".to_string());
        // Without a child the dialog cannot open; a lookup would have blocked.
        assert_eq!(getpin("GETPIN\n"), CANCELLED);
        assert!(handle("SETKEYINFO --clear\n", &mut output));
        assert!(!*lock(&REFUSED), "a new key starts over");
    }

    #[test]
    fn bye_ends_the_session_and_waits_for_the_child() {
        let _serial = serial();
        session("assuan-bye", ECHO, |output| {
            assert!(!handle("BYE\n", output));
        });
        assert!(lock(&CHILD).is_none());
    }

    #[test]
    fn getpin_falls_back_to_the_dialog_passphrase() {
        let _serial = serial();
        *lock(&KEYGRIP) = None;
        // A dialog that answers an escaped passphrase, as gpg-agent would see it.
        let body =
            "printf 'OK ready\\n'\nwhile read -r line; do printf 'D sec%%0Aret\\nOK\\n'; done\n";
        session("assuan-getpin", body, |output| {
            assert!(handle("GETPIN\n", output));
            assert!(String::from_utf8_lossy(output).ends_with("D sec%0Aret\nOK\n"));
        });
    }

    #[test]
    fn getpin_without_a_child_reports_a_cancelled_dialog() {
        let _serial = serial();
        reset_child();
        *lock(&KEYGRIP) = None;
        let mut output = Vec::new();
        assert!(handle("GETPIN\n", &mut output));
        assert_eq!(String::from_utf8_lossy(&output), "ERR 83886179 cancelled\n");
    }

    #[test]
    fn getpin_with_a_dead_child_reports_the_io_error() {
        let _serial = serial();
        *lock(&KEYGRIP) = None;
        session("assuan-dead", ECHO, |output| {
            let mut child = lock(&CHILD).take().expect("a child");
            let _ = child.child.kill();
            let _ = child.child.wait();
            *lock(&CHILD) = Some(child);
            assert!(handle("GETPIN\n", output));
            assert!(String::from_utf8_lossy(output).contains("ERR 83886179 io error"));
        });
    }

    #[test]
    fn forwards_every_other_command() {
        let _serial = serial();
        session("assuan-forward", ECHO, |output| {
            assert!(handle("GETINFO flavor\n", output));
            assert!(String::from_utf8_lossy(output).ends_with("OK\n"));
        });
    }

    #[test]
    fn stops_reading_a_dialog_that_never_confirms() {
        let mut reader = std::io::Cursor::new(b"INQUIRE NEEDPIN\n".to_vec());
        assert_eq!(read_reply(&mut reader), "INQUIRE NEEDPIN\n");
    }

    #[test]
    fn escapes_percent_and_newlines() {
        assert_eq!(escape_data("100%"), "100%25");
        assert_eq!(escape_data("a\nb"), "a%0Ab");
        assert_eq!(escape_data("a\r\nb"), "a%0D%0Ab");
    }

    #[test]
    fn leaves_plain_text_untouched() {
        assert_eq!(
            escape_data("correct horse battery staple"),
            "correct horse battery staple"
        );
    }

    #[test]
    fn round_trips_escaped_data() {
        let secret = "pa%ss\r\nword\nümlaut";
        assert_eq!(unescape_data(&escape_data(secret)), secret);
        assert_eq!(unescape_data("100%"), "100%");
    }

    #[test]
    fn takes_the_passphrase_out_of_a_confirmed_dialog_answer() {
        assert_eq!(
            dialog_passphrase("D secret\nOK\n"),
            Some("secret".to_string())
        );
        assert_eq!(
            dialog_passphrase("D a%0Ab\r\nOK ready\r\n"),
            Some("a\nb".to_string())
        );
    }

    #[test]
    fn ignores_a_cancelled_or_empty_dialog_answer() {
        assert_eq!(dialog_passphrase("ERR 83886179 cancelled\n"), None);
        assert_eq!(dialog_passphrase("OK\n"), None);
        assert_eq!(dialog_passphrase("D secret\n"), None);
    }
}
