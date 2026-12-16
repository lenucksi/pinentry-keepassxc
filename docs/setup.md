# Setup

## Before you start

| You need | Check |
|---|---|
| GnuPG 2.2 or later | `gpg --version` |
| a secret key with a passphrase | `gpg --list-secret-keys` |
| KeePassXC 2.7.2 or later (package, Flatpak or Snap) | *Help → About* |
| the ordinary `pinentry` of your distribution | `command -v pinentry` |
| a desktop that shows notifications | |

The ordinary `pinentry` stays in use for smartcard PINs and new passphrases.

## 1. Install the program

Follow [Install](../README.md#install), then check:

```console
$ echo BYE | ~/.local/bin/pinentry-keepassxc
OK Pleased to meet you
OK closing connection
```

## 2. Switch on browser integration

In KeePassXC, open *Settings → Browser Integration* and switch on
*Enable browser integration*. No browser needs to be selected. The program uses
the same interface as the browser extension.

## 3. Configure gpg-agent

Keep a copy of the old file, if there is one:

```sh
cp ~/.gnupg/gpg-agent.conf ~/.gnupg/gpg-agent.conf.before-keepassxc
```

Open `~/.gnupg/gpg-agent.conf`. Remove an existing `pinentry-program` line and
add these three, with your own home directory:

```
pinentry-program /home/john/.local/bin/pinentry-keepassxc
default-cache-ttl 0
max-cache-ttl 0
```

With the two `ttl` lines gpg-agent does not keep the passphrase, so each use of
the key is a request. Without them, a use within the cache time asks nobody.

Restart the agent. It starts by itself when it is needed:

```sh
gpgconf --kill gpg-agent
```

## 4. Make the first request

```sh
echo test | gpg --clearsign
```

If the database is locked, unlock it through the notification:

![Notification: GPG key requested, unlock KeePassXC, with the buttons Unlock KeePassXC and Reject](images/unlock.png)

KeePassXC then shows a *New key association request*. Enter any name and click
**Save and allow access**. The
program stores it with its key in `~/.config/pinentry-keepassxcrc`, readable only
by you.

## 5. Create the entry

There is no entry for the key yet:

![Notification: no usable KeePassXC entry, with the buttons Create entry, Type passphrase and Reject](images/create-entry.png)

1. Click **Create entry**. KeePassXC adds an entry without a password to the group
   *KeePassXC-Browser Passwords*.
2. Open the entry in KeePassXC and enter the passphrase of the key as its
   password. You can change the title and the group. **Do not change the URL.**
3. Save the entry and click **Continue** in the notification.

![Notification: enter the passphrase in KeePassXC, with the buttons Continue and Reject](images/enter-passphrase.png)

## 6. Allow the access

![The access request of KeePassXC, with the buttons Allow Selected and Deny All](images/access-request.png)

**Allow Selected** answers this one request. With **Remember**, KeePassXC does not
ask again for the same key and the same program. gpg prints the signed text.

Repeat steps 4 and 5 for each key. One entry covers all subkeys of a key.

## Remove it

```sh
mv ~/.gnupg/gpg-agent.conf.before-keepassxc ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
rm ~/.local/bin/pinentry-keepassxc ~/.config/pinentry-keepassxcrc
```

Without a copy from step 3, delete the three lines by hand. The entries in the
database stay. To remove the connection, open *Database → Database Settings →
Browser Integration* in KeePassXC.
