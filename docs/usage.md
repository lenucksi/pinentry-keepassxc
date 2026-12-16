# Use

Each use of a key is a request. The program that made it waits until you decide.

## What you see

| KeePassXC | What happens |
|---|---|
| open, decision remembered | gpg gets the passphrase, nothing is shown |
| open, no decision yet | KeePassXC asks, a notification names the requester |
| locked or closed | [unlock](#unlock-keepassxc) |
| busy with another access request | [another request is open](#another-access-request-is-open) |
| no entry for the key | [no usable entry](#no-usable-keepassxc-entry) |
| an entry without a password | [enter the passphrase](#enter-the-passphrase) |

### Answer in KeePassXC

![Access request in KeePassXC and the notification that explains it](images/access-request.png)

KeePassXC shows a URL such as `gpg://git.<keygrip>.key`. The notification says
what it stands for: the programs, the directory and the key.

* **Allow Selected** hands out the passphrase once.
* **Deny All** cancels the request. gpg fails, and so does `git commit`.
* With **Remember**, the answer holds for this key and this program. You can take
  it back in the entry, under *Browser Integration*.

### Unlock KeePassXC

![Notification with the buttons Unlock KeePassXC and Reject](images/unlock.png)

**Unlock KeePassXC** opens the unlock dialog, and starts KeePassXC if necessary.
You can also unlock the database in any other way; the request notices.

### No usable KeePassXC entry

![Notification with the buttons Create entry, Type passphrase and Reject](images/create-entry.png)

* **Create entry** adds one. Then you [enter the passphrase](#enter-the-passphrase).
* **Type passphrase** opens the ordinary pinentry dialog, for this request only.

KeePassXC gives the same answer for an entry that is missing, expired, or denied
with *Remember*. Look for an existing entry before you create one.

### Enter the passphrase

![Notification with the buttons Continue and Reject](images/enter-passphrase.png)

The entry exists, but its password is empty. Enter the passphrase, save the entry,
and click **Continue**.

### Another access request is open

![Notification: another access request is open in KeePassXC](images/other-request.png)

KeePassXC shows one access request at a time. Answer the open one first. KeePassXC
then asks about the new one. The first answer does not decide the second request.

### The access request is still open

![Notification: the GPG request ended, its access request is still open in KeePassXC](images/left-open.png)

The command was stopped while KeePassXC was asking, and KeePassXC cannot close its
dialog for that. Click **Deny All**, without **Remember**. If you click
**Allow Selected**, nobody receives the passphrase.

## One entry for each key

The URL of an entry is `gpg://<keygrip>.key`, with the keygrip of the primary key.
The program asks gpg which primary key a subkey belongs to, so one entry covers
signing and decrypting. A key that gpg does not list, such as an SSH key in
gpg-agent, has an entry with its own keygrip.

To create an entry by hand, take the first keygrip that this prints for the key:

```sh
gpg --list-secret-keys --with-keygrip
```

## Who is asking

gpg-agent names the process that asked. The program looks up its parents and
leaves out shells, terminals and container tools. The program next to gpg and the
outermost one become part of the URL: `git.claude.<keygrip>.key` is a `git` that
`claude` started. A remembered decision holds for exactly that pair. `terminal`
means that there was no other program.

A program can choose its own name. Do not use the name as protection, see
[Security](security.md#the-name-of-the-requester).

## Scripts and timeouts

Only the command that needs the key waits. There is no time limit.

| Event | Result |
|---|---|
| **Reject**, or **Deny All** in KeePassXC | gpg fails, and the command that called it |
| a script stops gpg after its own timeout | the request ends and its notification closes |
| only the parent of gpg is stopped | the same |
| nobody answers | the request waits |

* gpg-agent handles one passphrase request at a time. While one waits, every other
  request fails after 60 seconds, also one with a remembered decision.
* A remembered decision works while the screen is locked, as long as the database
  is open. By default KeePassXC locks the database with the screen, and after
  15 minutes without input.
* **Type passphrase** opens a dialog that blocks the GNOME desktop. It cannot open
  for a request that began while the screen was locked. Reject that request and
  run the command again.

## Settings

gpg-agent passes its own environment to the program. Set these variables where
your session starts, for example in `~/.config/environment.d/`, and log in again.

| Variable | Meaning |
|---|---|
| `PINENTRY_KEEPASSXC_WAIT_SECS` | end a request after this many seconds |
| `PINENTRY_KEEPASSXC_LAUNCH` | command that starts KeePassXC |
| `PINENTRY_KEEPASSXC_PINENTRY` | the ordinary pinentry to use, instead of `pinentry` |
| `KEEPASSXC_BROWSER_SOCKET_PATH` | socket of KeePassXC, if it is not found |
