# pinentry-keepassxc

A pinentry program that reads the GPG passphrase from a KeePassXC database.

Every use of a key becomes a request in KeePassXC, like a password request from
the browser: allow it once, deny it, or remember the decision. The program that
asked stays blocked until then.

| KeePassXC | What happens |
|---|---|
| open, access remembered | the passphrase is returned, nothing is shown |
| open, not remembered | KeePassXC asks; a notification names the requester |
| locked or not running | a notification with **Unlock KeePassXC** and **Reject** |
| another access dialog still open | a notification that says so, with **Reject** |
| no usable entry | a notification with the URL to add, **Type passphrase** and **Reject** |

A denial cancels the request. The system `pinentry` only handles what has no key
in KeePassXC: smartcard PINs, new passphrases, **Type passphrase**, and a stored
passphrase that turned out to be wrong.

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

3. Let the agent ask every time instead of caching, in `~/.gnupg/gpg-agent.conf`:

   ```
   default-cache-ttl 0
   max-cache-ttl 0
   ```

4. Add one entry per key: the URL is `gpg://<keygrip>.key`, the password is the
   GPG passphrase. `gpg --list-secret-keys --with-keygrip` prints the keygrips
   (signing uses the primary key, decryption the encryption subkey).
5. Try it with `scripts/try.sh <keygrip>`. KeePassXC first asks for a connection
   name. The association is written to `~/.config/pinentry-keepassxcrc`
   (mode 0600).

## Who asks

gpg-agent names the client process and the wrapper reads its parents from
`/proc`. The program next to gpg and the outermost one become part of the URL,
so KeePassXC shows `gpg://git.claude.<keygrip>.key` and remembers the decision
for that pair only. Shells, terminals and container tools are left out;
`terminal` means that nothing else was found.

A program can choose its own name. The label helps to tell requests apart, it
does not protect the key from a program that lies.

## Security

* No passphrase is logged or written to disk.
* The association file is created with mode 0600.
* Process names are read, command lines are not: they can contain secrets.
* The dialog never reads the passphrase from the OS keyring; gpg-agent's
  `allow-external-password-cache` is not passed on.
* There is no time limit. A request ends when it is answered or when the
  requesting program exits. `PINENTRY_KEEPASSXC_WAIT_SECS` sets a limit.
* Without a notification service KeePassXC raises its own unlock window, and a
  missing entry goes straight to the dialog.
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
`gpg://<keygrip>.key` URL in KeePassXC afterwards so the next request finds it.

## Notes

* The KeePassXC browser protocol is used, so browser integration must be
  enabled in KeePassXC.
* KeePassXC 2.7.2+ keeps its socket in
  `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/`; the legacy path is used as a
  fallback.
