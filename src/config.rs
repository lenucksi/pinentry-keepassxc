use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::state::{ensure_id_key, lock, ID, ID_KEY, PUSH_GROUP, STORE_TYPED};

const CONFIG_NAME: &str = "pinentry-keepassxcrc";

fn config_path() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.config_dir().join(CONFIG_NAME))
}

/// The association plus the two opt-in levers. `store_typed` is off unless the
/// file says otherwise, because storing a typed passphrase writes to the
/// database.
#[derive(Debug, PartialEq)]
pub struct Config {
    pub id: String,
    pub id_key: String,
    pub store_typed: bool,
    pub push_group: String,
}

fn parse(contents: &str) -> Option<Config> {
    let value: Value = serde_json::from_str(contents).ok()?;
    Some(Config {
        id: value.get("id")?.as_str()?.to_string(),
        id_key: value.get("idKey")?.as_str()?.to_string(),
        store_typed: value
            .get("store_typed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        push_group: value
            .get("push_group")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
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
        *lock(&STORE_TYPED) = config.store_typed;
        *lock(&PUSH_GROUP) = Some(config.push_group).filter(|group| !group.is_empty());
    }
}

pub fn store() {
    ensure_id_key();
    let (Some(id), Some(id_key)) = (lock(&ID).clone(), lock(&ID_KEY).clone()) else {
        return;
    };
    let Some(path) = config_path() else { return };
    // Every key load() reads is written back, or the file would lose the two
    // opt-in levers on the first exit.
    let payload = json!({
        "id": id,
        "idKey": id_key,
        "store_typed": *lock(&STORE_TYPED),
        "push_group": lock(&PUSH_GROUP).clone().unwrap_or_default(),
    })
    .to_string();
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

    use super::{load, parse, store, Config};
    use crate::harness::{serial, EnvGuard, TempDir};
    use crate::state::{lock, ID, ID_KEY, PUSH_GROUP, STORE_TYPED};

    const SECRET: &str = "c2VjcmV0";

    fn sample() -> Config {
        Config {
            id: "gpg".to_string(),
            id_key: SECRET.to_string(),
            store_typed: false,
            push_group: String::new(),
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
        *lock(&STORE_TYPED) = false;
        *lock(&PUSH_GROUP) = None;
    }

    /// The association `store` writes and `load` reads back.
    fn seed_association() {
        reset();
        *lock(&ID) = Some("gpg".to_string());
        *lock(&ID_KEY) = Some(SECRET.to_string());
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
    fn reads_the_opt_in_levers() {
        let parsed =
            parse(r#"{"id":"gpg","idKey":"c2VjcmV0","store_typed":true,"push_group":"GPG"}"#);
        assert_eq!(
            parsed,
            Some(Config {
                store_typed: true,
                push_group: "GPG".to_string(),
                ..sample()
            })
        );
    }

    #[test]
    fn ignores_a_non_boolean_store_typed() {
        let parsed = parse(r#"{"id":"gpg","idKey":"c2VjcmV0","store_typed":"yes"}"#);
        assert_eq!(parsed, Some(sample()));
    }

    #[test]
    fn store_then_load_round_trips_every_key() {
        let _serial = serial();
        with_config("config-round-trip", |path| {
            seed_association();
            *lock(&STORE_TYPED) = true;
            *lock(&PUSH_GROUP) = Some("GPG".to_string());
            store();

            let file = path.join(super::CONFIG_NAME);
            let mode = std::fs::metadata(&file)
                .expect("the config file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the association is private");
            let written = std::fs::read_to_string(&file).expect("read the config file");
            assert_eq!(
                parse(&written),
                Some(Config {
                    store_typed: true,
                    push_group: "GPG".to_string(),
                    ..sample()
                })
            );

            reset();
            load();
            assert_eq!(lock(&ID).as_deref(), Some("gpg"));
            assert_eq!(lock(&ID_KEY).as_deref(), Some(SECRET));
            assert!(*lock(&STORE_TYPED));
            assert_eq!(lock(&PUSH_GROUP).as_deref(), Some("GPG"));
        });
        reset();
    }

    #[test]
    fn an_empty_push_group_comes_back_as_none() {
        let _serial = serial();
        with_config("config-empty-group", |_| {
            seed_association();
            store();
            load();
            assert_eq!(lock(&PUSH_GROUP).as_deref(), None);
            assert!(!*lock(&STORE_TYPED), "storing stays opt-in");
        });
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
