# Upgrade

## From 0.5 or later

Install the new binary over the old one, see [Install](../README.md#install).
gpg-agent starts it for each request, so nothing needs a restart. Read the
[changelog](../CHANGELOG.md) first.

## From 0.3 or 0.4

This covers `amnore/pinentry-keepassxc` and its forks from before version 0.5.

1. **Delete the old log.** With logging switched on, as the old setup guide asked
   for, the passphrase was written to it in plain text:

   ```sh
   grep -c . ~/.cache/pinentry-keepassxc.log
   rm -f ~/.cache/pinentry-keepassxc.log
   ```

   If the file was there and is in a backup, change the passphrase of the key with
   `gpg --change-passphrase <key>`.
2. Install the new version. `~/.config/pinentry-keepassxcrc` stays valid; the
   program now creates it by itself.
3. Change the URL of each entry. The old one was `gpg://<keygrip>`. The new one
   ends in `.key` and has the keygrip of the **primary** key:

   ```
   gpg://0123456789ABCDEF0123456789ABCDEF01234567.key
   ```

   `gpg --list-secret-keys --with-keygrip` prints it first for each key. If you had
   one entry for each subkey, keep one of them.
4. Set both `ttl` values, see [Setup](setup.md#3-configure-gpg-agent). Without
   them gpg-agent keeps the passphrase and not every use is a request.

Other differences: a locked or closed KeePassXC no longer makes the request fail,
it waits. The requesting program is part of the URL that KeePassXC shows, so
decisions that you remembered earlier do not apply any more.
