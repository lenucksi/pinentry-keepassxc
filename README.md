# pinentry-keepassxc

A pinentry program that reads the GPG passphrase from a KeePassXC database.

It wraps the system `pinentry` and only intercepts `SETKEYINFO` and `GETPIN`:
if an entry with the URL `gpg://<keygrip>` exists, its password goes back to
`gpg-agent`; otherwise the request is forwarded to the real pinentry, so a
locked database or a missing entry still prompts normally.

## Build

```sh
cargo build --release
```

## Setup

1. Install the binary, e.g. to `~/.local/bin/pinentry-keepassxc`.
2. Point gpg-agent at it:

   ```sh
   echo "pinentry-program $HOME/.local/bin/pinentry-keepassxc" >> ~/.gnupg/gpg-agent.conf
   gpgconf --reload gpg-agent
   ```

3. Start KeePassXC, unlock the database and trigger a signing request.
   KeePassXC asks for a connection name. The association is written to
   `~/.config/pinentry-keepassxcrc` (mode 0600) when the pinentry exits cleanly.
4. Add one entry per key: the URL is `gpg://<keygrip>`, the password is the GPG
   passphrase. `gpg --list-secret-keys --with-keygrip` prints the keygrips
   (signing uses the primary key, decryption the encryption subkey).

## Security

* No passphrase is logged or written to disk.
* The association file is created with mode 0600.
* A locked database, a missing entry or a stopped KeePassXC falls back to the
  normal pinentry dialog. The agent's own cache TTLs still apply, so shorten
  `default-cache-ttl`/`max-cache-ttl` if the database lock should gate more.
* A stopped KeePassXC or a locked database is not an error: the wrapper starts
  KeePassXC and holds the request until the database is unlocked, so you have
  time to type the master password. `PINENTRY_KEEPASSXC_WAIT_SECS` caps the wait
  (default 120, `0` gives up immediately).
* A missing entry is reported as a desktop notification that names the exact
  URL to add (`gpg://<keygrip>`); the request waits while you create it.
  Notifications use `org.freedesktop.Notifications`, so they appear natively.
* Packaging is discovered, not assumed: the launcher tries `keepassxc` (native),
  `flatpak run org.keepassxc.KeePassXC`, then `snap run keepassxc`, and the
  socket is looked up in the 2.7.2 app directory, the legacy names and the snap
  data directory. `PINENTRY_KEEPASSXC_LAUNCH` and
  `KEEPASSXC_BROWSER_SOCKET_PATH` override both.

## Storing a typed passphrase

Two keys in `~/.config/pinentry-keepassxcrc` are opt-in and off by default:

```json
{
  "id": "…",
  "idKey": "…",
  "store_typed": true,
  "push_group": "GPG"
}
```

With `store_typed`, a passphrase the user types into the pinentry dialog is
written back into the database through the browser action `set-login`, into the
group named by `push_group`. It only fires for a request without a keygrip,
where there is no entry the wrapper could have read instead. Such an entry is
created with the URL `gpg://` and the username `gpg`; give it the
`gpg://<keygrip>` URL in KeePassXC afterwards so the next request finds it.

## Notes

* The KeePassXC browser protocol is used, so browser integration must be
  enabled in KeePassXC.
* KeePassXC 2.7.2+ keeps its socket in
  `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/`; the legacy path is used as a
  fallback.
