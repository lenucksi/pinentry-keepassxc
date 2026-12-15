use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use serde_json::{json, Value};

use crate::state::{lock, ID, ID_KEY, KEYGRIP, PUSH_GROUP, STORE_TYPED};

const SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";
const APP_SOCKET_DIR: &str = "app/org.keepassxc.KeePassXC";
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// A reply can wait for a human in front of a KeePassXC dialog, so reads have no
/// limit of their own; this is how often the wait checks whether to go on.
const READ_TICK: Duration = Duration::from_millis(500);
/// KeePassXC answers "no entries" both after a click on Deny and, immediately,
/// while another access dialog is open. Nobody clicks this fast.
const FASTEST_CLICK: Duration = Duration::from_millis(300);
const MAX_REPLY: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// No socket, or nobody behind it.
    Unreachable(String),
    Locked,
    /// No entry, or one that is expired or denied for good: KeePassXC does not
    /// tell them apart.
    Missing(String),
    Denied,
    Busy,
    /// The caller stopped waiting.
    Abandoned,
    Other(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unreachable(text) | Self::Missing(text) | Self::Other(text) => text,
            Self::Locked => "the database is locked",
            Self::Denied => "denied in KeePassXC",
            Self::Busy => "KeePassXC is busy with another dialog",
            Self::Abandoned => "nobody is waiting for the answer",
        })
    }
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

/// What one lookup needs to know.
pub struct Query<'a> {
    /// The host KeePassXC shows and remembers: `<requester>.<key host>`.
    pub host: &'a str,
    pub client_id: &'a str,
    pub unlock: Unlock,
    pub abandoned: &'a dyn Fn() -> bool,
}

/// KeePassXC matches a subdomain only below a registrable name, so a bare
/// keygrip would not do: it needs the suffix.
pub fn key_host(keygrip: &str) -> String {
    format!("{keygrip}.key")
}

pub fn new_client_id() -> String {
    STANDARD.encode(SalsaBox::generate_nonce(&mut OsRng).as_slice())
}

/// KeePassXC keeps its browser socket in a version- and packaging-dependent
/// place. Order: 2.7.2+ app dir, 2.6–2.7.1 legacy name, pre-2.6 name, snap.
fn socket_candidates_in(runtime_dir: &Path, home_dir: &Path) -> Vec<PathBuf> {
    vec![
        runtime_dir.join(APP_SOCKET_DIR).join(SOCKET_NAME),
        runtime_dir.join(SOCKET_NAME),
        runtime_dir.join("kpxc_server"),
        home_dir.join("snap/keepassxc/common").join(SOCKET_NAME),
    ]
}

/// gpg-agent passes on only part of the environment, and the runtime directory
/// is not in it.
fn runtime_dir(dirs: &directories::BaseDirs) -> Option<PathBuf> {
    dirs.runtime_dir().map(Path::to_path_buf).or_else(|| {
        let uid = std::fs::metadata("/proc/self").ok()?.uid();
        Some(PathBuf::from(format!("/run/user/{uid}")))
    })
}

fn socket_candidates() -> Vec<PathBuf> {
    if let Ok(explicit) = std::env::var("KEEPASSXC_BROWSER_SOCKET_PATH") {
        return vec![PathBuf::from(explicit)];
    }
    directories::BaseDirs::new()
        .and_then(|dirs| Some(socket_candidates_in(&runtime_dir(&dirs)?, dirs.home_dir())))
        .unwrap_or_default()
}

fn first_existing(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find(|path| path.exists()).cloned()
}

fn socket_path() -> Result<PathBuf> {
    let candidates = socket_candidates();
    first_existing(&candidates).ok_or_else(|| {
        let tried = candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Failure::Unreachable(format!("cannot find KeePassXC socket (tried: {tried})"))
    })
}

fn write_message(stream: &mut UnixStream, value: &Value) -> Result<()> {
    // No line ending: KeePassXC logs two warnings for each one.
    stream
        .write_all(value.to_string().as_bytes())
        .map_err(|error| Failure::Other(format!("write error: {error}")))
}

/// Blocks until KeePassXC starts to answer or the caller gives up.
fn wait_for_reply(reader: &mut impl BufRead, abandoned: &dyn Fn() -> bool) -> Result<()> {
    loop {
        match reader.fill_buf() {
            Ok(_) => return Ok(()),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if abandoned() {
                    return Err(Failure::Abandoned);
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(Failure::Other(format!("read error: {error}"))),
        }
    }
}

/// KeePassXC sends bare JSON objects with nothing between them, so the end of
/// the object is the only end of the message. It also announces lock changes to
/// every client unasked; those are not the reply and are skipped.
fn read_message(reader: &mut impl BufRead, abandoned: &dyn Fn() -> bool) -> Result<Value> {
    loop {
        wait_for_reply(reader, abandoned)?;
        let mut limited = reader.by_ref().take(MAX_REPLY);
        let value = serde_json::Deserializer::from_reader(&mut limited)
            .into_iter::<Value>()
            .next()
            .ok_or_else(|| "connection closed".to_string())?
            .map_err(|error| {
                if error.is_io() {
                    format!("read error: {error}")
                } else {
                    format!("invalid reply: {error}")
                }
            })?;
        match value.get("action").and_then(Value::as_str) {
            Some("database-locked" | "database-unlocked") => {}
            _ => return Ok(value),
        }
    }
}

fn is_true(response: &Value) -> bool {
    match response.get("success") {
        Some(Value::Bool(true)) => true,
        Some(Value::String(text)) => text == "true",
        _ => false,
    }
}

/// The errors every action can come back with; anything else is the caller's.
fn refusal(response: &Value) -> Option<Failure> {
    let code = response.get("errorCode")?;
    let code = code
        .as_str()
        .map_or_else(|| code.to_string(), str::to_string);
    Some(match code.as_str() {
        "1" => Failure::Locked,
        "6" => Failure::Denied,
        "15" => Failure::Missing("No logins found".to_string()),
        _ => Failure::Other(format!("KeePassXC refused: {response}")),
    })
}

struct Session<'a> {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    keybox: SalsaBox,
    client_id: &'a str,
    public_key: [u8; 32],
    unlock: Unlock,
    abandoned: &'a dyn Fn() -> bool,
}

/// Whether KeePassXC may raise its unlock dialog for a locked database. Closing
/// that dialog re-arms it, so a retry must not ask again.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Unlock {
    Ask,
    Wait,
}

impl<'a> Session<'a> {
    fn open(query: &Query<'a>) -> Result<Self> {
        let path = socket_path()?;
        let mut stream = UnixStream::connect(&path).map_err(|error| {
            Failure::Unreachable(format!("cannot connect to {}: {error}", path.display()))
        })?;
        stream
            .set_read_timeout(Some(READ_TICK))
            .map_err(|error| format!("cannot set read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(|error| format!("cannot set write timeout: {error}"))?;
        let mut reader = BufReader::new(
            stream
                .try_clone()
                .map_err(|error| format!("cannot clone socket: {error}"))?,
        );

        let secret = SecretKey::generate(&mut OsRng);
        let public_key = secret.public_key();

        let request = json!({
            "action": "change-public-keys",
            "publicKey": STANDARD.encode(public_key.as_bytes()),
            "nonce": STANDARD.encode(SalsaBox::generate_nonce(&mut OsRng).as_slice()),
            "clientID": query.client_id,
        });
        write_message(&mut stream, &request)?;
        let response = read_message(&mut reader, query.abandoned)?;
        let host_key = response
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("key exchange failed: {response}"))?;
        let host_key: [u8; 32] = STANDARD
            .decode(host_key)
            .map_err(|error| format!("invalid host key: {error}"))?
            .try_into()
            .map_err(|_| "invalid host key length".to_string())?;

        Ok(Self {
            stream,
            reader,
            keybox: SalsaBox::new(&PublicKey::from(host_key), &secret),
            client_id: query.client_id,
            public_key: *public_key.as_bytes(),
            unlock: query.unlock,
            abandoned: query.abandoned,
        })
    }

    fn send(&mut self, action: &str, body: &Value) -> Result<Value> {
        let nonce = SalsaBox::generate_nonce(&mut OsRng);
        let ciphertext = self
            .keybox
            .encrypt(&nonce, body.to_string().as_bytes())
            .map_err(|_| "encryption failed".to_string())?;
        let envelope = json!({
            "action": action,
            "message": STANDARD.encode(&ciphertext),
            "nonce": STANDARD.encode(nonce.as_slice()),
            "clientID": self.client_id,
            "triggerUnlock": if self.unlock == Unlock::Ask { "true" } else { "false" },
        });
        write_message(&mut self.stream, &envelope)?;
        let response = read_message(&mut self.reader, self.abandoned)?;

        let (Some(message), Some(response_nonce)) = (
            response.get("message").and_then(Value::as_str),
            response.get("nonce").and_then(Value::as_str),
        ) else {
            return Ok(response);
        };
        let response_nonce = STANDARD
            .decode(response_nonce)
            .map_err(|error| format!("invalid nonce: {error}"))?;
        if response_nonce.len() != 24 {
            return Err("invalid nonce length".to_string().into());
        }
        let ciphertext = STANDARD
            .decode(message)
            .map_err(|error| format!("invalid message: {error}"))?;
        let plaintext = self
            .keybox
            .decrypt(Nonce::from_slice(&response_nonce), ciphertext.as_slice())
            .map_err(|_| "decryption failed".to_string())?;
        serde_json::from_slice(&plaintext)
            .map_err(|error| Failure::Other(format!("invalid reply: {error}")))
    }

    fn ensure_association(&mut self) -> Result<(String, String)> {
        let id_key = lock(&ID_KEY)
            .clone()
            .ok_or_else(|| "missing association key".to_string())?;

        // The lock is taken and released before the body: holding the guard
        // across the reset below would deadlock on the same mutex.
        let stored = lock(&ID).clone();
        if let Some(id) = stored {
            let response = self.send("test-associate", &json!({ "id": id, "key": id_key }))?;
            if is_true(&response) || response.get("id").is_some() {
                return Ok((id, id_key));
            }
            // A locked database rejects everything and says nothing about the
            // association.
            if refusal(&response) == Some(Failure::Locked) {
                return Err(Failure::Locked);
            }
            *lock(&ID) = None;
        }

        // The keypair is per process. KeePassXC stores it at association time
        // but only checks id/idKey afterwards.
        let response = self.send(
            "associate",
            &json!({
                "key": STANDARD.encode(self.public_key),
                "idKey": id_key,
            }),
        )?;
        let id = response
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| match refusal(&response) {
                Some(failure @ (Failure::Locked | Failure::Denied)) => failure,
                _ => Failure::Other(format!("association failed: {response}")),
            })?
            .to_string();
        *lock(&ID) = Some(id.clone());
        // Not left to the clean exit: losing it means asking the user again.
        crate::config::store();
        Ok((id, id_key))
    }
}

fn program_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

fn flatpak_has(app_id: &str) -> bool {
    Command::new("flatpak")
        .args(["info", app_id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Native installs first, then the packagings that can exist on this machine.
/// `PINENTRY_KEEPASSXC_LAUNCH` overrides the whole list.
fn launch_candidates() -> Vec<Vec<String>> {
    if let Ok(command) = std::env::var("PINENTRY_KEEPASSXC_LAUNCH") {
        let parts: Vec<String> = command.split_whitespace().map(str::to_string).collect();
        if !parts.is_empty() {
            return vec![parts];
        }
    }
    let mut candidates = Vec::new();
    if program_exists("keepassxc") {
        candidates.push(vec!["keepassxc".to_string()]);
    }
    if program_exists("flatpak") && flatpak_has("org.keepassxc.KeePassXC") {
        candidates.push(vec![
            "flatpak".to_string(),
            "run".to_string(),
            "org.keepassxc.KeePassXC".to_string(),
        ]);
    }
    if program_exists("snap") {
        candidates.push(vec![
            "snap".to_string(),
            "run".to_string(),
            "keepassxc".to_string(),
        ]);
    }
    candidates
}

pub fn launch() -> bool {
    for candidate in launch_candidates() {
        if Command::new(&candidate[0])
            .args(&candidate[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
        {
            return true;
        }
    }
    false
}

/// One attempt. KeePassXC may keep it waiting for as long as a dialog is open.
pub fn lookup(query: &Query) -> Result<String> {
    let mut session = Session::open(query)?;
    let (id, id_key) = session.ensure_association()?;
    let asked = Instant::now();
    let response = session.send(
        "get-logins",
        &json!({
            "url": format!("gpg://{}", query.host),
            "keys": [{ "id": id, "key": id_key }],
        }),
    )?;
    if let Some(failure) = refusal(&response) {
        return Err(failure);
    }
    let entries = response
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("no logins: {response}"))?;
    if entries.is_empty() {
        return Err(if asked.elapsed() < FASTEST_CLICK {
            Failure::Busy
        } else {
            Failure::Denied
        });
    }
    entries
        .iter()
        .find_map(|entry| entry.get("password").and_then(Value::as_str))
        .filter(|password| !password.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Failure::Missing("The entry has no password".to_string()))
}

/// Stores a passphrase the user typed into the dialog, into `push_group`.
/// The trigger is a request without a keygrip: with a keygrip the wrapper looks
/// the passphrase up in the database, so a typed one means the dialog was used.
pub fn store_typed(passphrase: &str) {
    if !*lock(&STORE_TYPED) {
        return;
    }
    let keygrip = lock(&KEYGRIP).clone().unwrap_or_default();
    if !keygrip.is_empty() && !keygrip.starts_with("--") {
        return;
    }
    let Some(group) = lock(&PUSH_GROUP).clone() else {
        eprintln!("pinentry-keepassxc: store_typed is on but push_group is not set");
        return;
    };
    match store_in_group(&group, passphrase) {
        Ok(()) => eprintln!("pinentry-keepassxc: stored the typed passphrase in group {group}"),
        Err(error) => eprintln!("pinentry-keepassxc: cannot store the typed passphrase: {error}"),
    }
}

/// The browser action's body. KeePassXC resolves `group` by name, so no
/// `groupUuid` is sent: a name in that field would fail the uuid parse.
fn set_login_request(group: &str, keygrip: &str, passphrase: &str) -> Value {
    json!({
        "url": format!("gpg://{keygrip}"),
        "submitUrl": "",
        "login": "gpg",
        "password": passphrase,
        "group": group,
    })
}

/// A new entry in `group`, under the wrapper's own URL scheme. Without a
/// keygrip there is nothing to name the entry after, so its URL is `gpg://`
/// until the user points it at a key (`gpg://<keygrip>.key`) in KeePassXC.
fn store_in_group(group: &str, passphrase: &str) -> Result<()> {
    let keygrip = lock(&KEYGRIP).clone().unwrap_or_default();
    let client_id = new_client_id();
    let mut session = Session::open(&Query {
        host: "",
        client_id: &client_id,
        unlock: Unlock::Wait,
        abandoned: &|| false,
    })?;
    session.ensure_association()?;
    let response = session.send("set-login", &set_login_request(group, &keygrip, passphrase))?;
    if is_true(&response) {
        Ok(())
    } else {
        Err(Failure::Other(format!("set-login failed: {response}")))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::thread::{sleep, JoinHandle};

    use super::*;
    use crate::harness::{serial, EnvGuard, TempDir};

    /// The host is the bare grip: what the label adds is tested elsewhere.
    fn try_lookup() -> Result<String> {
        lookup(&Query {
            host: GRIP,
            client_id: "client",
            unlock: Unlock::Ask,
            abandoned: &|| false,
        })
    }

    const SOCKET_VAR: &str = "KEEPASSXC_BROWSER_SOCKET_PATH";
    const LAUNCH_VAR: &str = "PINENTRY_KEEPASSXC_LAUNCH";
    const SECRET: &str = "c2VjcmV0";
    const GRIP: &str = "ABC";

    /// What the fake server saw, so a test can prove which actions the client
    /// sent and with which body.
    struct Seen {
        actions: Vec<String>,
        bodies: Vec<Value>,
    }

    fn json_line(reader: &mut impl BufRead) -> Value {
        json_line_opt(reader).expect("a request line")
    }

    fn json_line_opt(reader: &mut impl BufRead) -> Option<Value> {
        serde_json::Deserializer::from_reader(reader)
            .into_iter()
            .next()?
            .ok()
    }

    /// KeePassXC writes compact JSON with no line ending, so neither does this.
    fn write_json(writer: &mut impl Write, value: &Value) {
        write!(writer, "{value}").expect("write a reply");
    }

    /// Binds the socket, so the client can connect as soon as this returns, then
    /// hands one accepted connection to `handler`.
    fn serve<T: Send + 'static>(
        socket: &Path,
        handler: impl FnOnce(BufReader<UnixStream>, UnixStream) -> T + Send + 'static,
    ) -> JoinHandle<T> {
        let listener = UnixListener::bind(socket).expect("bind the fake keepassxc socket");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept the client");
            let writer = stream.try_clone().expect("clone the client stream");
            handler(BufReader::new(stream), writer)
        })
    }

    /// The key exchange every session starts with; the returned box is the
    /// server's side of the encrypted channel.
    fn handshake(reader: &mut impl BufRead, writer: &mut impl Write) -> SalsaBox {
        let request = json_line(reader);
        let client_key = STANDARD
            .decode(request["publicKey"].as_str().expect("a client key"))
            .expect("decode the client key");
        let secret = SecretKey::generate(&mut OsRng);
        let keybox = SalsaBox::new(
            &PublicKey::from(<[u8; 32]>::try_from(client_key).expect("a 32-byte client key")),
            &secret,
        );
        write_json(
            writer,
            &json!({
                "action": "change-public-keys",
                "publicKey": STANDARD.encode(secret.public_key().as_bytes()),
                "nonce": STANDARD.encode(SalsaBox::generate_nonce(&mut OsRng).as_slice()),
                "success": "true",
            }),
        );
        keybox
    }

    /// A KeePassXC stand-in: key exchange, then one encrypted reply per action
    /// name.
    fn fake_server(socket: &Path, replies: &[(&str, Value)]) -> JoinHandle<Seen> {
        let replies: Vec<(String, Value)> = replies
            .iter()
            .map(|(action, reply)| ((*action).to_string(), reply.clone()))
            .collect();
        serve(socket, move |mut reader, mut writer| {
            let keybox = handshake(&mut reader, &mut writer);
            let mut seen = Seen {
                actions: Vec::new(),
                bodies: Vec::new(),
            };
            while let Some(envelope) = json_line_opt(&mut reader) {
                let action = envelope["action"].as_str().unwrap_or_default().to_string();
                let nonce: [u8; 24] = STANDARD
                    .decode(envelope["nonce"].as_str().expect("a nonce"))
                    .expect("decode the nonce")
                    .try_into()
                    .expect("a 24-byte nonce");
                let ciphertext = STANDARD
                    .decode(envelope["message"].as_str().expect("a message"))
                    .expect("decode the message");
                let plaintext = keybox
                    .decrypt(Nonce::from_slice(&nonce), ciphertext.as_slice())
                    .expect("decrypt the request");
                seen.bodies
                    .push(serde_json::from_slice(&plaintext).expect("parse the request body"));
                let reply = replies
                    .iter()
                    .find(|(name, _)| *name == action)
                    .map(|(_, reply)| reply.clone())
                    .unwrap_or_else(|| json!({ "success": true }));
                sleep(Duration::from_millis(reply["_delay"].as_u64().unwrap_or(0)));
                let nonce = SalsaBox::generate_nonce(&mut OsRng);
                let ciphertext = keybox
                    .encrypt(&nonce, reply.to_string().as_bytes())
                    .expect("encrypt the reply");
                write_json(
                    &mut writer,
                    &json!({
                        "action": action,
                        "message": STANDARD.encode(&ciphertext),
                        "nonce": STANDARD.encode(nonce.as_slice()),
                    }),
                );
                seen.actions.push(action);
            }
            seen
        })
    }

    /// A server that speaks only as far as a test needs: it answers the key
    /// exchange with `host_key` and then writes `replies` verbatim.
    fn raw_server(socket: &Path, host_key: &[u8; 32], replies: Vec<Value>) -> JoinHandle<()> {
        let host_key = *host_key;
        serve(socket, move |mut reader, mut writer| {
            json_line(&mut reader);
            write_json(
                &mut writer,
                &json!({ "action": "change-public-keys", "publicKey": STANDARD.encode(host_key) }),
            );
            for reply in replies {
                json_line(&mut reader);
                write_json(&mut writer, &reply);
            }
        })
    }

    /// Serves exactly one line, for the key-exchange failures that never reach
    /// an encrypted message.
    fn handshake_server(socket: &Path, reply: &str) -> JoinHandle<()> {
        let reply = reply.to_string();
        serve(socket, move |mut reader, mut writer| {
            json_line(&mut reader);
            write!(writer, "{reply}").expect("write the greeting");
        })
    }

    fn socket_env(socket: &Path) -> EnvGuard {
        EnvGuard::new(&[
            (
                SOCKET_VAR,
                Some(socket.to_str().expect("a utf-8 socket path")),
            ),
            ("XDG_CONFIG_HOME", socket.parent().and_then(Path::to_str)),
        ])
    }

    /// One fake KeePassXC, one scripted session: `body` drives the client and
    /// the server's log comes back.
    fn session(name: &str, replies: &[(&str, Value)], body: impl FnOnce()) -> Seen {
        let dir = TempDir::new(name);
        let socket_path = dir.path().join(name);
        let _env = socket_env(&socket_path);
        let server = fake_server(&socket_path, replies);
        body();
        server.join().expect("the fake server")
    }

    /// The state a GETPIN arrives in: a fresh association key and a keygrip.
    fn ready(keygrip: Option<&str>) {
        reset_state();
        *lock(&ID_KEY) = Some(SECRET.to_string());
        *lock(&KEYGRIP) = keygrip.map(str::to_string);
    }

    /// A GETPIN in the state a lookup starts in, against a scripted server.
    fn with_replies(name: &str, replies: &[(&str, Value)], body: impl FnOnce()) -> Seen {
        session(name, replies, || {
            ready(Some(GRIP));
            body();
        })
    }

    /// The state in which the wrapper would store a typed passphrase.
    fn ready_to_store() {
        ready(None);
        *lock(&STORE_TYPED) = true;
        *lock(&PUSH_GROUP) = Some("GPG".to_string());
    }

    /// One client call against a server that has only a key exchange and a
    /// scripted answer.
    fn call_with_server(
        name: &str,
        start: impl FnOnce(&Path) -> JoinHandle<()>,
        body: impl FnOnce(),
    ) {
        let dir = TempDir::new(name);
        let socket_path = dir.path().join("socket");
        let _env = socket_env(&socket_path);
        let server = start(&socket_path);
        ready(Some(GRIP));
        body();
        let _ = server.join();
    }

    /// A client call whose server answers the first encrypted message with
    /// `reply`, verbatim, after a real key exchange.
    fn raw_client(name: &str, reply: Value, body: impl FnOnce()) {
        call_with_server(
            name,
            move |socket| {
                let host_key = SecretKey::generate(&mut OsRng).public_key();
                raw_server(socket, host_key.as_bytes(), vec![reply])
            },
            body,
        );
    }

    fn reset_state() {
        *lock(&ID) = None;
        *lock(&ID_KEY) = None;
        *lock(&KEYGRIP) = None;
        *lock(&PUSH_GROUP) = None;
        *lock(&STORE_TYPED) = false;
    }

    #[test]
    fn covers_native_flatpak_and_snap_socket_layouts() {
        let runtime = Path::new("/run/user/1000");
        let home = Path::new("/home/user");
        let candidates = socket_candidates_in(runtime, home);
        assert_eq!(
            candidates[0],
            runtime.join("app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer")
        );
        assert_eq!(
            candidates[1],
            runtime.join("org.keepassxc.KeePassXC.BrowserServer")
        );
        assert_eq!(candidates[2], runtime.join("kpxc_server"));
        assert_eq!(
            candidates[3],
            home.join("snap/keepassxc/common/org.keepassxc.KeePassXC.BrowserServer")
        );
    }

    #[test]
    fn first_existing_prefers_the_app_socket() {
        let dir = TempDir::new("pick");
        let app = dir.path().join("app/org.keepassxc.KeePassXC");
        std::fs::create_dir_all(&app).expect("create app socket dir");
        std::fs::write(app.join("org.keepassxc.KeePassXC.BrowserServer"), "")
            .expect("create socket file");
        let candidates = socket_candidates_in(dir.path(), dir.path());
        assert_eq!(first_existing(&candidates), Some(candidates[0].clone()));
    }

    #[test]
    fn first_existing_is_none_without_sockets() {
        let dir = TempDir::new("none");
        let candidates = socket_candidates_in(dir.path(), dir.path());
        assert_eq!(first_existing(&candidates), None);
    }

    /// Produced by libsodium's `crypto_box_easy`, the call KeePassXC makes, so a
    /// crate that moves the Poly1305 tag fails here and not in front of a user.
    #[test]
    fn speaks_the_libsodium_box_format() {
        const PLAINTEXT: &[u8] = br#"{"action":"associate"}"#;
        const BOXED: &str = "Byi2KVLduNF10oZJNHmfwLhavMEoCMOM4p3xHw3Pc6xz2kGpYTY=";
        let client_secret = SecretKey::from([
            92, 232, 110, 251, 117, 250, 78, 44, 65, 15, 70, 225, 109, 233, 246, 172, 174, 26, 23,
            3, 82, 134, 81, 182, 155, 193, 118, 192, 136, 190, 243, 238,
        ]);
        let host_key = PublicKey::from([
            96, 52, 110, 124, 145, 26, 95, 107, 161, 84, 18, 145, 116, 202, 254, 117, 178, 148,
            172, 59, 189, 85, 73, 99, 47, 72, 206, 198, 38, 111, 132, 16,
        ]);
        let nonce: [u8; 24] = std::array::from_fn(|index| index as u8);
        let nonce = Nonce::from_slice(&nonce);
        let keybox = SalsaBox::new(&host_key, &client_secret);

        let boxed = keybox.encrypt(nonce, PLAINTEXT).expect("encrypt");
        assert_eq!(STANDARD.encode(&boxed), BOXED);
        assert_eq!(keybox.decrypt(nonce, &boxed[..]).expect("open"), PLAINTEXT);
    }

    #[test]
    fn reads_a_reply_that_has_no_line_ending_and_arrives_in_pieces() {
        let (mut server, client) = UnixStream::pair().expect("a socket pair");
        let writer = std::thread::spawn(move || {
            server.write_all(b"{\"a\":{\"b\"").expect("first half");
            sleep(Duration::from_millis(50));
            server.write_all(b":1}}").expect("second half");
            server
        });
        let reply = read_message(&mut BufReader::new(client), &|| false).expect("a reply");
        assert_eq!(reply, json!({"a": {"b": 1}}));
        drop(writer.join().expect("the writer"));
    }

    /// KeePassXC announces lock changes to every client, at any time.
    #[test]
    fn skips_broadcasts_that_are_glued_to_the_reply() {
        let mut cursor = Cursor::new(
            br#"{"action":"database-unlocked"}{"action":"database-locked"}{"a":1}{"b":2}"#.to_vec(),
        );
        assert_eq!(read_message(&mut cursor, &|| false), Ok(json!({"a": 1})));
        assert_eq!(read_message(&mut cursor, &|| false), Ok(json!({"b": 2})));
    }

    #[test]
    fn rejects_replies_that_are_oversized_broken_or_missing() {
        let mut huge = vec![b'"'];
        huge.resize(MAX_REPLY as usize + 2, b'x');
        huge.push(b'"');
        for (bytes, expected) in [
            (huge, "invalid reply"),
            (vec![b'{', 0xff, 0xfe], "invalid reply"),
            (b"not json".to_vec(), "invalid reply"),
            (Vec::new(), "connection closed"),
        ] {
            let error = read_message(&mut Cursor::new(bytes), &|| false).expect_err("a bad reply");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn builds_a_set_login_body_for_the_group() {
        let body = set_login_request("GPG", "ABC123", "s3cret");
        assert_eq!(body["url"], "gpg://ABC123");
        assert_eq!(body["login"], "gpg");
        assert_eq!(body["password"], "s3cret");
        assert_eq!(body["group"], "GPG");
        assert!(body.get("groupUuid").is_none());
    }

    #[test]
    fn reads_a_passphrase_through_a_new_association() {
        let _serial = serial();
        let seen = with_replies(
            "associate",
            &[
                ("associate", json!({"success": "true", "id": "assoc-id"})),
                (
                    "get-logins",
                    json!({"success": true, "entries": [{"password": "s3cret"}]}),
                ),
            ],
            || {
                assert_eq!(try_lookup(), Ok("s3cret".to_string()));
                assert_eq!(lock(&ID).as_deref(), Some("assoc-id"));
            },
        );
        assert_eq!(seen.actions, ["associate", "get-logins"]);
        assert_eq!(seen.bodies[0]["idKey"], SECRET);
        assert_eq!(seen.bodies[1]["url"], format!("gpg://{GRIP}"));
        assert_eq!(seen.bodies[1]["keys"][0]["id"], "assoc-id");
    }

    #[test]
    fn reuses_a_stored_association() {
        let _serial = serial();
        let seen = with_replies(
            "stored",
            &[
                ("test-associate", json!({"success": true})),
                ("get-logins", json!({"entries": [{"password": "stored"}]})),
            ],
            || {
                *lock(&ID) = Some("assoc-id".to_string());
                assert_eq!(try_lookup(), Ok("stored".to_string()));
            },
        );
        assert_eq!(seen.actions, ["test-associate", "get-logins"]);
        assert_eq!(seen.bodies[0]["id"], "assoc-id");
    }

    #[test]
    fn associates_again_when_the_stored_id_is_rejected() {
        let _serial = serial();
        let seen = with_replies(
            "rejected",
            &[
                ("test-associate", json!({"success": false})),
                ("associate", json!({"success": true, "id": "new-id"})),
                ("get-logins", json!({"entries": [{"password": "fresh"}]})),
            ],
            || {
                *lock(&ID) = Some("stale-id".to_string());
                assert_eq!(try_lookup(), Ok("fresh".to_string()));
                assert_eq!(lock(&ID).as_deref(), Some("new-id"));
            },
        );
        assert_eq!(seen.actions, ["test-associate", "associate", "get-logins"]);
    }

    /// A locked database rejects every request, which says nothing about the
    /// association: dropping it would ask the user to pair again on unlock.
    #[test]
    fn keeps_the_stored_association_while_the_database_is_locked() {
        let _serial = serial();
        let seen = with_replies(
            "locked-stored",
            &[(
                "test-associate",
                json!({"errorCode": "1", "error": "Database not opened"}),
            )],
            || {
                *lock(&ID) = Some("assoc-id".to_string());
                let error = try_lookup().expect_err("a locked database");
                assert_eq!(error, Failure::Locked);
                assert_eq!(lock(&ID).as_deref(), Some("assoc-id"));
            },
        );
        assert_eq!(seen.actions, ["test-associate"]);
    }

    #[test]
    fn stores_an_association_that_returns_an_id_without_success() {
        let _serial = serial();
        let seen = with_replies(
            "id-only",
            &[
                ("test-associate", json!({"id": "assoc-id"})),
                ("get-logins", json!({"entries": [{"password": "kept"}]})),
            ],
            || {
                *lock(&ID) = Some("assoc-id".to_string());
                assert_eq!(try_lookup(), Ok("kept".to_string()));
            },
        );
        assert_eq!(seen.actions, ["test-associate", "get-logins"]);
    }

    /// The same reply means two things, and only its speed tells them apart.
    #[test]
    fn tells_a_denial_from_a_busy_keepassxc_by_the_time_it_took() {
        let _serial = serial();
        for (name, delay, expected) in
            [("busy", 0, Failure::Busy), ("denied", 400, Failure::Denied)]
        {
            with_replies(
                name,
                &[
                    ("associate", json!({"id": "assoc-id"})),
                    ("get-logins", json!({"entries": [], "_delay": delay})),
                ],
                || assert_eq!(try_lookup(), Err(expected)),
            );
        }
    }

    #[test]
    fn maps_the_error_codes_keepassxc_documents() {
        assert_eq!(refusal(&json!({"errorCode": "1"})), Some(Failure::Locked));
        assert_eq!(refusal(&json!({"errorCode": 6})), Some(Failure::Denied));
        assert!(matches!(
            refusal(&json!({"errorCode": "15"})),
            Some(Failure::Missing(_))
        ));
        assert!(matches!(
            refusal(&json!({"errorCode": "4"})),
            Some(Failure::Other(_))
        ));
        assert_eq!(refusal(&json!({"entries": []})), None);
    }

    #[test]
    fn a_refused_association_is_a_denial() {
        let _serial = serial();
        let refused = json!({"errorCode": "6", "error": "Action cancelled or denied"});
        with_replies("refused", &[("associate", refused)], || {
            assert_eq!(try_lookup(), Err(Failure::Denied));
        });
    }

    #[test]
    fn saves_a_new_association_before_the_lookup_is_over() {
        let _serial = serial();
        let dir = TempDir::new("saved");
        let socket = dir.path().join("socket");
        let _env = socket_env(&socket);
        let server = fake_server(&socket, &[("associate", json!({"id": "assoc-id"}))]);
        ready(Some(GRIP));
        try_lookup().expect_err("no entries in the reply");
        let saved = std::fs::read_to_string(dir.path().join("pinentry-keepassxcrc"));
        assert!(saved.expect("the association").contains("assoc-id"));
        server.join().expect("the fake server");
    }

    #[test]
    fn stops_waiting_for_a_dialog_when_nobody_asks_any_more() {
        let (_server, client) = UnixStream::pair().expect("a socket pair");
        client
            .set_read_timeout(Some(Duration::from_millis(5)))
            .expect("set the tick");
        let ticks = std::cell::Cell::new(0);
        let abandoned = || {
            ticks.set(ticks.get() + 1);
            ticks.get() == 3
        };
        let reply = read_message(&mut BufReader::new(client), &abandoned);
        assert_eq!(reply, Err(Failure::Abandoned));
        assert_eq!(ticks.get(), 3);
    }

    #[test]
    fn finds_the_runtime_directory_without_the_environment() {
        let _serial = serial();
        let _env = EnvGuard::new(&[("XDG_RUNTIME_DIR", None), (SOCKET_VAR, None)]);
        assert!(socket_candidates()[0].starts_with("/run/user"));
    }

    #[test]
    fn ignores_entries_without_a_passphrase() {
        let _serial = serial();
        let seen = with_replies(
            "empty-entries",
            &[
                ("associate", json!({"id": "assoc-id"})),
                (
                    "get-logins",
                    json!({"entries": [{"password": ""}, {"user": "gpg"}]}),
                ),
            ],
            || {
                assert_eq!(
                    try_lookup(),
                    Err(Failure::Missing("The entry has no password".to_string()))
                );
            },
        );
        assert_eq!(seen.bodies[1]["url"], format!("gpg://{GRIP}"));
    }

    #[test]
    fn fails_the_association_when_keepassxc_sends_no_id() {
        let _serial = serial();
        let seen = with_replies("no-id", &[("associate", json!({"success": true}))], || {
            let error = try_lookup().expect_err("a failed association");
            assert!(
                error.to_string().starts_with("association failed:"),
                "{error}"
            );
        });
        assert_eq!(seen.actions.len(), 1);
    }

    #[test]
    fn socket_candidates_honour_the_override() {
        let _serial = serial();
        let _env = EnvGuard::new(&[(SOCKET_VAR, Some("/tmp/explicit.sock"))]);
        assert_eq!(socket_candidates(), [PathBuf::from("/tmp/explicit.sock")]);
    }

    #[test]
    fn socket_path_reports_every_candidate_it_tried() {
        let _serial = serial();
        let dir = TempDir::new("no-socket");
        let _env = EnvGuard::new(&[
            (SOCKET_VAR, None),
            ("XDG_RUNTIME_DIR", Some(dir.path().to_str().expect("utf-8"))),
            ("HOME", Some(dir.path().to_str().expect("utf-8"))),
        ]);
        let error = socket_path().expect_err("no socket");
        assert!(error
            .to_string()
            .starts_with("cannot find KeePassXC socket (tried: "));
        assert!(matches!(error, Failure::Unreachable(_)));
    }

    #[test]
    fn rejects_a_key_exchange_without_a_host_key() {
        let _serial = serial();
        call_with_server(
            "no-host-key",
            |socket| handshake_server(socket, "{\"action\":\"change-public-keys\"}"),
            || {
                let error = try_lookup().expect_err("a broken key exchange");
                assert!(
                    error.to_string().starts_with("key exchange failed:"),
                    "{error}"
                );
            },
        );
    }

    #[test]
    fn rejects_a_host_key_that_is_not_32_bytes() {
        let _serial = serial();
        let short = STANDARD.encode([0u8; 16]);
        call_with_server(
            "short-key",
            |socket| handshake_server(socket, &json!({ "publicKey": short }).to_string()),
            || {
                let error = try_lookup().expect_err("a short host key");
                assert_eq!(error.to_string(), "invalid host key length");
            },
        );
    }

    #[test]
    fn rejects_a_host_key_that_is_not_base64() {
        let _serial = serial();
        call_with_server(
            "bad-key",
            |socket| handshake_server(socket, "{\"publicKey\":\"!!!\"}"),
            || {
                let error = try_lookup().expect_err("an undecodable host key");
                assert!(
                    error.to_string().starts_with("invalid host key:"),
                    "{error}"
                );
            },
        );
    }

    #[test]
    fn rejects_a_nonce_that_is_not_24_bytes() {
        let _serial = serial();
        raw_client(
            "short-nonce",
            json!({ "message": "AAAA", "nonce": "AAAA" }),
            || {
                let error = try_lookup().expect_err("a short nonce");
                assert_eq!(error.to_string(), "invalid nonce length");
            },
        );
    }

    #[test]
    fn rejects_a_reply_it_cannot_decrypt() {
        let _serial = serial();
        let nonce = STANDARD.encode(SalsaBox::generate_nonce(&mut OsRng).as_slice());
        raw_client(
            "bad-ciphertext",
            json!({ "message": "AAAA", "nonce": nonce }),
            || {
                let error = try_lookup().expect_err("undecryptable reply");
                assert_eq!(error.to_string(), "decryption failed");
            },
        );
    }

    #[test]
    fn returns_a_reply_without_an_encrypted_message_untouched() {
        let _serial = serial();
        let reply = json!({ "success": "false", "errorCode": "1" });
        raw_client("plain-reply", reply, || {
            let error = try_lookup().expect_err("a plain error reply");
            assert_eq!(error, Failure::Locked);
        });
    }

    #[test]
    fn stores_a_typed_passphrase_in_the_push_group() {
        let _serial = serial();
        let seen = session(
            "store",
            &[
                ("associate", json!({"id": "assoc-id"})),
                ("set-login", json!({"success": true})),
            ],
            || {
                ready_to_store();
                store_typed("typed-secret");
            },
        );
        assert_eq!(seen.actions, ["associate", "set-login"]);
        assert_eq!(seen.bodies[1]["group"], "GPG");
        assert_eq!(seen.bodies[1]["password"], "typed-secret");
        assert_eq!(seen.bodies[1]["url"], "gpg://");
    }

    #[test]
    fn reports_an_entry_that_keepassxc_refuses_to_store() {
        let _serial = serial();
        let seen = session(
            "store-refused",
            &[
                ("associate", json!({"id": "assoc-id"})),
                ("set-login", json!({"success": false})),
            ],
            || {
                ready_to_store();
                store_typed("typed-secret");
            },
        );
        assert_eq!(seen.bodies[1]["submitUrl"], "");
    }

    #[test]
    fn stores_nothing_while_the_levers_are_off() {
        let _serial = serial();
        ready(None);
        // Opt-in off: no socket needed, so a connection attempt would fail loudly.
        let _env = EnvGuard::new(&[(SOCKET_VAR, Some("/nonexistent/keepassxc.sock"))]);
        store_typed("ignored");

        *lock(&STORE_TYPED) = true;
        store_typed("ignored");

        *lock(&KEYGRIP) = Some(GRIP.to_string());
        store_typed("ignored");

        *lock(&KEYGRIP) = None;
        *lock(&PUSH_GROUP) = Some("GPG".to_string());
        store_typed("ignored");
    }

    #[test]
    fn launch_candidates_prefer_the_override() {
        let _serial = serial();
        let _env = EnvGuard::new(&[(LAUNCH_VAR, Some("keepassxc --minimized"))]);
        assert_eq!(
            launch_candidates(),
            [vec!["keepassxc".to_string(), "--minimized".to_string()]]
        );
    }

    fn write_launcher(dir: &Path, name: &str, exit_code: u8) {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nexit {exit_code}\n")).expect("write a launcher");
        let mut permissions = std::fs::metadata(&path)
            .expect("stat the launcher")
            .permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&path, permissions).expect("make it executable");
    }

    #[test]
    fn launch_candidates_walk_path_and_wrappers() {
        let _serial = serial();
        let dir = TempDir::new("launchers");
        for name in ["keepassxc", "flatpak", "snap"] {
            write_launcher(dir.path(), name, 0);
        }
        let _env = EnvGuard::new(&[
            (LAUNCH_VAR, None),
            ("PATH", Some(dir.path().to_str().expect("utf-8"))),
        ]);
        assert_eq!(
            launch_candidates(),
            [
                vec!["keepassxc".to_string()],
                vec![
                    "flatpak".to_string(),
                    "run".to_string(),
                    "org.keepassxc.KeePassXC".to_string()
                ],
                vec![
                    "snap".to_string(),
                    "run".to_string(),
                    "keepassxc".to_string()
                ],
            ]
        );
        assert!(launch());
    }

    #[test]
    fn a_failing_wrapper_is_not_a_launcher() {
        let _serial = serial();
        let dir = TempDir::new("no-launcher");
        write_launcher(dir.path(), "flatpak", 1);
        let empty = TempDir::new("empty-path");
        let _env = EnvGuard::new(&[
            (LAUNCH_VAR, None),
            ("PATH", Some(dir.path().to_str().expect("utf-8"))),
        ]);
        assert!(launch_candidates().is_empty());
        assert!(!launch());

        let _empty_path = EnvGuard::new(&[("PATH", Some(empty.path().to_str().expect("utf-8")))]);
        assert!(!program_exists("keepassxc"));
        assert!(!flatpak_has("org.keepassxc.KeePassXC"));
    }
}
