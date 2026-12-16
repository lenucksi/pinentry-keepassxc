# Troubleshooting

The program writes what it waits for to the log of gpg-agent:

```sh
journalctl --user --unit gpg-agent --since today | grep pinentry-keepassxc
```

| Symptom | Cause | What to do |
|---|---|---|
| The old passphrase dialog still appears | gpg-agent still runs with the old file | `gpgconf --kill gpg-agent` |
| The same, after a restart | another `pinentry-program` line | `grep pinentry-program ~/.gnupg/gpg-agent.conf` must print one line |
| gpg never asks | gpg-agent has the passphrase in its cache | set both `ttl` values to 0, see [Setup](setup.md#3-configure-gpg-agent) |
| `No pinentry` | wrong path in `pinentry-program`; `~` and `$HOME` do not work there | use the full path |
| `cannot find KeePassXC socket` although KeePassXC runs | browser integration is off | *Settings → Browser Integration* |
| **Unlock KeePassXC** seems to do nothing | KeePassXC is minimized, and its dialog with it | open its window. *Settings → General → Hide window to system tray when minimized* avoids it |
| *No usable entry*, but there is one | it is expired, its URL differs, or it was denied with *Remember* | compare the URL in the notification; check *Browser Integration* in the entry |
| gpg fails after 60 seconds | gpg-agent was still busy with another request | answer or reject that one |
| `Bad passphrase`, then the ordinary dialog | the password of the entry is wrong | correct the entry |
| No notification, but KeePassXC opens its unlock window | the desktop has no notification service | install one, for example `mako` or `dunst` |

## Test one request without gpg

`scripts/try.sh` in the repository sends a request as gpg-agent does. It prints
`received` or `refused`, never the passphrase.

```sh
scripts/try.sh "" ~/.local/bin/pinentry-keepassxc
```

## Report a problem

Open an [issue](https://github.com/Lenucksi/pinentry-keepassxc/issues) with the
versions of KeePassXC, GnuPG and your desktop, and the log lines from above. They
contain no passphrase. Remove keygrips, mail addresses and directory names if you
want to keep them private.
