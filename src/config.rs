use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::state::{ensure_id_key, lock, ID, ID_KEY};

const CONFIG_NAME: &str = "pinentry-keepassxcrc";

/// The directory in an XDG variable. The specification says to ignore a
/// relative one.
pub fn xdg_dir(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn config_path() -> Option<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME")
        .or_else(|| Some(std::env::home_dir()?.join(".config")))
        .map(|dir| dir.join(CONFIG_NAME))
}

/// The association with the KeePassXC database. Other keys, such as those of
/// older versions, are ignored.
#[derive(Debug, PartialEq)]
pub struct Config {
    pub id: String,
    pub id_key: String,
}

fn parse(contents: &str) -> Option<Config> {
    let value: Value = serde_json::from_str(contents).ok()?;
    Some(Config {
        id: value.get("id")?.as_str()?.to_string(),
        id_key: value.get("idKey")?.as_str()?.to_string(),
    })
}

pub fn load() {
    let Some(path) = config_path() else { return };
    let mut contents = String::new();
    if File::open(&path)
        .and_then(|mut file| file.read_to_string(&mut contents))
        .is_err()
    {
        return;
    }
    if let Some(config) = parse(&contents) {
        *lock(&ID) = Some(config.id);
        *lock(&ID_KEY) = Some(config.id_key);
    }
}

pub fn store() {
    ensure_id_key();
    let (Some(id), Some(id_key)) = (lock(&ID).clone(), lock(&ID_KEY).clone()) else {
        return;
    };
    let Some(path) = config_path() else { return };
    let payload = json!({ "id": id, "idKey": id_key }).to_string();
    let result = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(payload.as_bytes()));
    if let Err(error) = result {
        eprintln!(
            "pinentry-keepassxc: cannot write {}: {error}",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::{config_path, load, parse, store, Config, CONFIG_NAME};
    use crate::harness::{serial, EnvGuard, TempDir};
    use crate::state::{lock, ID, ID_KEY};

    const SECRET: &str = "c2VjcmV0";

    fn sample() -> Config {
        Config {
            id: "gpg".to_string(),
            id_key: SECRET.to_string(),
        }
    }

    /// A private config directory, with the environment pointed at it.
    fn with_config(name: &str, body: impl FnOnce(&Path)) {
        let dir = TempDir::new(name);
        let _home = EnvGuard::new(&[(
            "XDG_CONFIG_HOME",
            Some(dir.path().to_str().expect("a utf-8 path")),
        )]);
        body(dir.path());
    }

    fn reset() {
        *lock(&ID) = None;
        *lock(&ID_KEY) = None;
    }

    /// The association `store` writes and `load` reads back.
    fn seed_association() {
        reset();
        *lock(&ID) = Some("gpg".to_string());
        *lock(&ID_KEY) = Some(SECRET.to_string());
    }

    #[test]
    fn finds_the_config_directory() {
        let _serial = serial();
        for (xdg, home, expected) in [
            (Some("/xdg"), Some("/home/john"), "/xdg"),
            (None, Some("/home/john"), "/home/john/.config"),
            (Some("relative"), Some("/home/john"), "/home/john/.config"),
            (Some(""), Some("/home/john"), "/home/john/.config"),
        ] {
            let _env = EnvGuard::new(&[("XDG_CONFIG_HOME", xdg), ("HOME", home)]);
            assert_eq!(config_path(), Some(Path::new(expected).join(CONFIG_NAME)));
        }
        // gpg-agent can start this without HOME: the user database knows it.
        for home in [None, Some("")] {
            let _env = EnvGuard::new(&[("XDG_CONFIG_HOME", None), ("HOME", home)]);
            let path = config_path().expect("a home directory");
            assert!(path.is_absolute(), "{path:?}");
        }
    }

    #[test]
    fn accepts_complete_config() {
        assert_eq!(parse(r#"{"id":"gpg","idKey":"c2VjcmV0"}"#), Some(sample()));
    }

    #[test]
    fn rejects_broken_json() {
        assert_eq!(parse("{"), None);
    }

    #[test]
    fn rejects_missing_key() {
        assert_eq!(parse(r#"{"id":"gpg"}"#), None);
    }

    #[test]
    fn reads_a_file_of_an_older_version() {
        let parsed =
            parse(r#"{"id":"gpg","idKey":"c2VjcmV0","store_typed":true,"push_group":"GPG"}"#);
        assert_eq!(parsed, Some(sample()));
    }

    #[test]
    fn store_then_load_round_trips_every_key() {
        let _serial = serial();
        with_config("config-round-trip", |path| {
            seed_association();
            store();

            let file = path.join(super::CONFIG_NAME);
            let mode = std::fs::metadata(&file)
                .expect("the config file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the association is private");
            let written = std::fs::read_to_string(&file).expect("read the config file");
            assert_eq!(parse(&written), Some(sample()));

            reset();
            load();
            assert_eq!(lock(&ID).as_deref(), Some("gpg"));
            assert_eq!(lock(&ID_KEY).as_deref(), Some(SECRET));
        });
        reset();
    }

    #[test]
    fn load_without_a_file_keeps_the_defaults() {
        let _serial = serial();
        with_config("config-missing", |_| {
            reset();
            *lock(&ID_KEY) = Some(SECRET.to_string());
            load();
            assert_eq!(lock(&ID).as_deref(), None);
            assert_eq!(lock(&ID_KEY).as_deref(), Some(SECRET));
        });
    }

    #[test]
    fn load_ignores_a_malformed_file() {
        let _serial = serial();
        with_config("config-malformed", |path| {
            std::fs::write(path.join(super::CONFIG_NAME), "{").expect("write broken json");
            reset();
            load();
            assert_eq!(lock(&ID).as_deref(), None);
            assert_eq!(lock(&ID_KEY).as_deref(), None);
        });
        reset();
    }

    #[test]
    fn store_without_an_association_writes_nothing() {
        let _serial = serial();
        with_config("config-no-association", |path| {
            reset();
            store();
            assert!(!path.join(super::CONFIG_NAME).exists());
        });
    }

    #[test]
    fn store_reports_a_directory_it_cannot_write() {
        let _serial = serial();
        with_config("config-unwritable", |path| {
            let nested = path.join("absent");
            let _home =
                EnvGuard::new(&[("XDG_CONFIG_HOME", Some(nested.to_str().expect("utf-8")))]);
            seed_association();
            store();
            assert!(!nested.join(super::CONFIG_NAME).exists());
        });
        reset();
    }
}
