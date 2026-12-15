//! Who is asking: gpg-agent names the client process, `/proc` names its parents.
//! A program can rename itself, so this is a label for the user and not a
//! security boundary.

use std::path::Path;

const PROC: &str = "/proc";
const MAX_DEPTH: usize = 64;
/// DNS allows 63 characters, and the label shares the host with a keygrip.
const MAX_LABEL: usize = 32;

/// Above these sits the session, not a program that asked for anything.
const SESSION: &[&str] = &[
    "systemd",
    "init",
    "conmon",
    "gnome-shell",
    "plasmashell",
    "sshd",
    "sshd-session",
    "login",
];
/// Programs that run other programs and say nothing about who asked.
const CARRIERS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "env",
    "timeout",
    "xargs",
    "sudo",
    "bwrap",
    "podman",
    "flatpak-spawn",
    "distrobox-enter",
    "distrobox-host-",
    "host-spawn",
    "gpg",
    "gpg2",
    "gpgsm",
    "ghostty",
    "ptyxis",
    "ptyxis-agent",
    "gnome-terminal-",
    "kgx",
    "konsole",
    "kitty",
    "alacritty",
    "foot",
    "xterm",
    "tmux",
    "tmux: server",
    "screen",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Requester {
    pid: u32,
    parent: u32,
    started: String,
    /// One or two host labels, nearest program first: `git.claude`.
    pub label: String,
    /// The same chain for a human: `claude → bash → git → gpg`.
    pub chain: String,
    pub directory: Option<String>,
}

/// The process id in `owner=<pid>/<uid> <host>`.
pub fn parse_owner(option: &str) -> Option<u32> {
    option
        .strip_prefix("owner=")?
        .split(['/', ' '])
        .next()?
        .parse()
        .ok()
}

/// Parent process, state and start time. The name may contain spaces and
/// parentheses, so the fields are counted from the last `)`.
fn stat(proc: &Path, pid: u32) -> Option<(u32, String, String)> {
    let text = std::fs::read_to_string(proc.join(pid.to_string()).join("stat")).ok()?;
    let fields: Vec<&str> = text.rsplit_once(')')?.1.split_whitespace().collect();
    Some((
        fields.get(1)?.parse().ok()?,
        (*fields.first()?).to_string(),
        (*fields.get(19)?).to_string(),
    ))
}

/// Program names only: a command line can carry a secret.
fn names(proc: &Path, pid: u32) -> Vec<String> {
    let mut names = Vec::new();
    let mut current = pid;
    while current > 1 && names.len() < MAX_DEPTH {
        let Ok(name) = std::fs::read_to_string(proc.join(current.to_string()).join("comm")) else {
            break;
        };
        let name = name.trim().to_string();
        if SESSION.contains(&name.as_str()) {
            break;
        }
        names.push(name);
        let Some((parent, _, _)) = stat(proc, current) else {
            break;
        };
        current = parent;
    }
    names
}

fn host_label(name: &str) -> String {
    let mut label = String::new();
    for character in name.to_lowercase().chars() {
        if character.is_ascii_alphanumeric() {
            label.push(character);
        } else if !label.is_empty() && !label.ends_with('-') {
            label.push('-');
        }
    }
    label.truncate(MAX_LABEL);
    label.trim_end_matches('-').to_string()
}

/// The program next to gpg and the one that started it all. What lies between
/// is left out, or a helper script would hide the agent that runs it.
fn label(names: &[String]) -> String {
    let programs: Vec<String> = names
        .iter()
        .filter(|name| !CARRIERS.contains(&name.as_str()))
        .map(|name| host_label(name))
        .filter(|name| !name.is_empty())
        .collect();
    match (programs.first(), programs.last()) {
        (Some(near), Some(far)) if near != far => format!("{near}.{far}"),
        (Some(only), _) => only.clone(),
        _ => "terminal".to_string(),
    }
}

impl Requester {
    pub fn of(pid: u32) -> Option<Self> {
        Self::read(Path::new(PROC), pid)
    }

    fn read(proc: &Path, pid: u32) -> Option<Self> {
        let (parent, _, started) = stat(proc, pid)?;
        let names = names(proc, pid);
        let mut chain = names.clone();
        chain.reverse();
        Some(Self {
            pid,
            parent,
            started,
            label: label(&names),
            chain: chain.join(" → "),
            directory: std::fs::read_link(proc.join(pid.to_string()).join("cwd"))
                .ok()
                .map(|path| path.display().to_string()),
        })
    }

    /// False once the process is gone, also when its pid was handed out again.
    /// gpg outlives a killed git and then waits for a passphrase nobody needs,
    /// so a new parent counts as gone too.
    pub fn is_alive(&self) -> bool {
        self.is_alive_in(Path::new(PROC))
    }

    fn is_alive_in(&self, proc: &Path) -> bool {
        stat(proc, self.pid).is_some_and(|(parent, state, started)| {
            state != "Z" && started == self.started && parent == self.parent
        })
    }

    pub fn describe(&self) -> String {
        let place = self
            .directory
            .as_ref()
            .map(|directory| format!("\nin {directory}"))
            .unwrap_or_default();
        format!("{} (pid {}){place}", self.chain, self.pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::TempDir;

    fn process(proc: &Path, pid: u32, parent: u32, name: &str, state: &str, started: u32) {
        let dir = proc.join(pid.to_string());
        std::fs::create_dir_all(&dir).expect("a process directory");
        std::fs::write(dir.join("comm"), format!("{name}\n")).expect("comm");
        let padding = "0 ".repeat(17);
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({name}) {state} {parent} {padding}{started} 0"),
        )
        .expect("stat");
    }

    /// Each program is the parent of the next; the last one is the gpg client.
    fn chain(proc: &Path, programs: &[&str]) -> u32 {
        for (index, name) in programs.iter().enumerate() {
            let pid = 100 + index as u32;
            process(proc, pid, pid - 1, name, "S", 7);
        }
        99 + programs.len() as u32
    }

    fn label_of(test: &str, programs: &[&str]) -> String {
        let proc = TempDir::new(test);
        let pid = chain(proc.path(), programs);
        Requester::read(proc.path(), pid)
            .expect("a requester")
            .label
    }

    #[test]
    fn reads_the_owner_gpg_agent_sends() {
        assert_eq!(parse_owner("owner=4711/1000 host"), Some(4711));
        assert_eq!(parse_owner("owner=x/1000 host"), None);
        assert_eq!(parse_owner("ttyname=/dev/pts/1"), None);
    }

    #[test]
    fn names_the_nearest_and_the_outermost_program() {
        let agent = ["systemd", "conmon", "bash", "claude", "bash", "git", "gpg"];
        assert_eq!(label_of("label-agent", &agent), "git.claude");
        let script = ["systemd", "opencode", "make", "sh", "sops", "gpg"];
        assert_eq!(label_of("label-script", &script), "sops.opencode");
        let person = ["systemd", "ghostty", "bash", "git", "gpg"];
        assert_eq!(label_of("label-person", &person), "git");
        assert_eq!(
            label_of("label-bare", &["ghostty", "bash", "gpg"]),
            "terminal"
        );
    }

    #[test]
    fn makes_a_host_label_out_of_any_name() {
        assert_eq!(host_label("My Tool (x86_64)"), "my-tool-x86-64");
        assert_eq!(host_label("../../.key"), "key");
        assert_eq!(host_label("→"), "");
        assert_eq!(host_label(&"a".repeat(80)).len(), MAX_LABEL);
    }

    #[test]
    fn describes_the_chain_without_the_session() {
        let proc = TempDir::new("describe");
        let pid = chain(proc.path(), &["systemd", "claude", "odd) name", "gpg"]);
        std::os::unix::fs::symlink("/srv/repo", proc.path().join(pid.to_string()).join("cwd"))
            .expect("cwd");
        let requester = Requester::read(proc.path(), pid).expect("a requester");
        assert_eq!(
            requester.describe(),
            "claude → odd) name → gpg (pid 103)\nin /srv/repo"
        );
    }

    #[test]
    fn notices_an_exit_a_zombie_and_a_reused_pid() {
        let proc = TempDir::new("alive");
        let pid = chain(proc.path(), &["git", "gpg"]);
        let requester = Requester::read(proc.path(), pid).expect("a requester");
        assert!(requester.is_alive_in(proc.path()));
        process(proc.path(), pid, 100, "gpg", "Z", 7);
        assert!(!requester.is_alive_in(proc.path()));
        // git was killed and left gpg behind.
        process(proc.path(), pid, 1, "gpg", "S", 7);
        assert!(!requester.is_alive_in(proc.path()));
        process(proc.path(), pid, 100, "other", "S", 8);
        assert!(!requester.is_alive_in(proc.path()));
        std::fs::remove_dir_all(proc.path().join(pid.to_string())).expect("exit");
        assert!(!requester.is_alive_in(proc.path()));
        assert_eq!(Requester::read(proc.path(), pid), None);
    }

    #[test]
    fn finds_the_running_test_itself() {
        let requester = Requester::of(std::process::id()).expect("this process");
        assert!(requester.is_alive());
        assert!(requester.directory.is_some());
    }
}
