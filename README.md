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
| another access request still open | a notification that says so, with **Reject** |
| no usable entry | a notification with **Create entry**, **Type passphrase** and **Reject** |
| entry without a password | a notification with **Continue** and **Reject** |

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

4. Try it with `scripts/try.sh`. KeePassXC first asks for a connection name. The
   association is written to `~/.config/pinentry-keepassxcrc` (mode 0600).
5. Click **Create entry** in the notification, enter the GPG passphrase as the
   password of the new entry, save it, and click **Continue**.

## One entry per key

An entry belongs to a whole GPG key. Its URL is `gpg://<keygrip>.key` with the
keygrip of the primary key; the wrapper asks `gpg` which key a subkey belongs to.
A key that gpg does not list, such as an SSH key, is looked up under its own
keygrip. A remembered decision therefore covers signing and decrypting.

**Create entry** adds an entry without a password to the group
"KeePassXC-Browser Passwords". Its user name is the mail address and the
fingerprint of the key. KeePassXC always takes the title from the URL, so the
notification suggests a better one. Title, user name and group can be changed,
the URL must stay.
To add one by hand, take the first keygrip of the key from
`gpg --list-secret-keys --with-keygrip`.

KeePassXC does not tell a missing entry from one that is expired or was denied
for good. Check for an existing entry before creating one.

## Who asks

gpg-agent names the client process and the wrapper reads its parents from
`/proc`. The program next to gpg and the outermost one become part of the URL,
so KeePassXC shows `gpg://git.claude.<keygrip>.key` and remembers the decision
for that pair only. Shells, terminals and container tools are left out;
`terminal` means that nothing else was found.

A program can choose its own name. The label helps to tell requests apart, it
does not protect the key from a program that lies.

## Scripts and waiting

Only the command that needs the key waits. There is no time limit of our own:

| Event | Result |
|---|---|
| **Reject**, or **Deny All** in KeePassXC | gpg fails, and with it e.g. `git commit` |
| the script times out and stops gpg | the request ends and its notification goes away |
| only the program above gpg is stopped | the same: a gpg without its parent counts as gone |
| nobody answers and nothing times out | it waits; `PINENTRY_KEEPASSXC_WAIT_SECS` sets a limit |

* gpg-agent handles one passphrase request at a time. While one waits, any other
  fails after 60 seconds, even with a remembered decision.
* KeePassXC does not close an access request when the program behind it is gone.
  A notification then says where it came from; close it with **Deny All**, without
  **Remember**. Allowing it hands the passphrase to nobody.
* KeePassXC shows one access request at a time. If another one is open, a
  notification says so, and KeePassXC asks about the new one as soon as the open
  one is answered. That answer does not decide the new request.
* With the database open and the decision remembered, gpg works while the screen
  is locked. By default KeePassXC locks the database together with the screen
  and after 15 minutes without input; then a request waits.
* **Type passphrase** opens a dialog that blocks the GNOME desktop. It cannot
  open for a request that began while the screen was locked: reject that one and
  run the command again.

## Security

* No passphrase is logged or written to disk.
* The process cannot be dumped: no core dump, and no other program of the same
  user can attach to it or read its memory.
* Passphrase buffers are overwritten after use. This is best effort: copies can
  remain in the JSON parser and in the buffers of pipes and sockets.
* **Type passphrase** starts the system `pinentry`. What is typed there passes
  through this process on its way to gpg-agent.
* The association file is created with mode 0600.
* Process names are read, command lines are not: they can contain secrets.
* The dialog never reads the passphrase from the OS keyring; gpg-agent's
  `allow-external-password-cache` is not passed on.
* Without a notification service KeePassXC raises its own unlock window, and a
  missing entry goes straight to the dialog.
* Packaging is discovered, not assumed: the launcher tries `keepassxc` (native),
  `flatpak run org.keepassxc.KeePassXC`, then `snap run keepassxc`, and the
  socket is looked up in the 2.7.2 app directory, the legacy names and the snap
  data directory. `PINENTRY_KEEPASSXC_LAUNCH` and
  `KEEPASSXC_BROWSER_SOCKET_PATH` override both.

## Notes

* The KeePassXC browser protocol is used, so browser integration must be
  enabled in KeePassXC.
* KeePassXC 2.7.2+ keeps its socket in
  `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/`; the legacy path is used as a
  fallback.
