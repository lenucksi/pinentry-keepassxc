//! Which GPG key a keygrip belongs to. gpg-agent names the subkey it needs, but
//! the passphrase is the same for the whole key, so one entry serves them all.

use std::process::{Command, Stdio};

#[derive(Debug, PartialEq)]
pub struct Key {
    /// The keygrip of the primary key.
    pub keygrip: String,
    pub fingerprint: String,
    pub user: String,
}

impl Key {
    /// The mail address, or the whole user id when it has none.
    pub fn name(&self) -> &str {
        self.user
            .rsplit_once('<')
            .and_then(|(_, rest)| rest.split_once('>'))
            .map_or(self.user.as_str(), |(mail, _)| mail)
    }
}

/// User ids come with `:` and control characters written as `\x3a`.
fn unescape(field: &str) -> String {
    let mut parts = field.split("\\x");
    let mut text = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let code = part
            .get(..2)
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code.filter(u8::is_ascii) {
            Some(code) => {
                text.push(char::from(code));
                text.push_str(&part[2..]);
            }
            None => {
                text.push_str("\\x");
                text.push_str(part);
            }
        }
    }
    text
}

fn find(listing: &str, keygrip: &str) -> Option<Key> {
    let (mut primary, mut fingerprint, mut user) = (None, None, None);
    let mut found = false;
    for line in listing.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let value = fields.get(9).copied().unwrap_or_default();
        match fields[0] {
            "pub" if found => break,
            "pub" => (primary, fingerprint, user) = (None, None, None),
            "fpr" => {
                fingerprint.get_or_insert(value);
            }
            "grp" => {
                primary.get_or_insert(value);
                found |= value == keygrip;
            }
            // A revoked name may be an old one.
            "uid" if user.is_none() && fields.get(1) != Some(&"r") => user = Some(unescape(value)),
            _ => {}
        }
    }
    Some(Key {
        keygrip: primary.filter(|_| found)?.to_string(),
        fingerprint: fingerprint.unwrap_or_default().to_string(),
        user: user.unwrap_or_default(),
    })
}

/// Public keys only, and nothing that starts a daemon or writes: this runs while
/// gpg waits for the agent, which waits for us.
pub fn key_of(keygrip: &str) -> Option<Key> {
    let output = Command::new("gpg")
        .args(["--batch", "--no-autostart", "--trust-model", "always"])
        .args(["--list-keys", "--with-colons", "--with-keygrip"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    find(&String::from_utf8_lossy(&output.stdout), keygrip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::{executable, serial, EnvGuard, TempDir};

    /// Printed by gpg 2 for two throwaway keys.
    const LISTING: &str = include_str!("../tests/fixtures/keys.txt");
    const JOHN: &str = "45E5F2382166773779DC3385E50FC75888802196";
    const JOHN_DECRYPT: &str = "DBF173EA25854972C467E4E97D0A61E79E11AD00";
    const BOB: &str = "EBA769AD52AF8FA100A428C97E465394B7473EE7";

    fn john() -> Option<Key> {
        Some(Key {
            keygrip: JOHN.to_string(),
            fingerprint: "43486EE9BD94F25337E37213C4821091774BFD37".to_string(),
            user: "John: Test <john@example.org>".to_string(),
        })
    }

    #[test]
    fn every_keygrip_of_a_key_leads_to_the_primary_one() {
        assert_eq!(find(LISTING, JOHN), john());
        assert_eq!(find(LISTING, JOHN_DECRYPT), john());
        let bob = find(LISTING, BOB).expect("the second key");
        assert_eq!((bob.keygrip.as_str(), bob.name()), (BOB, "bob@example.org"));
        assert_eq!(bob.fingerprint, "9DB78A996D0DA2050129D674A99259596302DD7D");
    }

    #[test]
    fn an_unknown_keygrip_has_no_key() {
        assert_eq!(find(LISTING, "ABC"), None);
        assert_eq!(find("", "ABC"), None);
    }

    #[test]
    fn skips_a_revoked_name() {
        let listing = "pub:\ngrp:::::::::A:\nuid:r::::::::Old:\nuid:-::::::::New:\n";
        assert_eq!(find(listing, "A").expect("a key").name(), "New");
    }

    #[test]
    fn leaves_an_escape_it_does_not_know() {
        assert_eq!(unescape("a\\x3ab\\xzz\\xff\\x"), "a:b\\xzz\\xff\\x");
    }

    #[test]
    fn asks_gpg_and_does_without_it() {
        let _serial = serial();
        let dir = TempDir::new("gpg");
        executable(&dir.path().join("gpg"), &format!("echo '{LISTING}'"));
        let path = dir.path().to_str().expect("utf-8").to_string();
        {
            let _env = EnvGuard::new(&[("PATH", Some(&path))]);
            assert_eq!(key_of(JOHN_DECRYPT), john());
        }
        let _env = EnvGuard::new(&[("PATH", Some("/nonexistent"))]);
        assert_eq!(key_of(JOHN_DECRYPT), None);
    }
}
