# pinentry-keepassxc

Approve every GPG key use in KeePassXC, like a browser password request.

![A signed git commit: the notification, the unlock dialog, the access request in KeePassXC, the signature](docs/images/sign.gif)

gpg-agent asks a *pinentry* program for the passphrase of a key. This one gets it
from your KeePassXC database. The program that wants the key waits until you
allow or deny the request, and you see which program that is.

* **Allow once, remember, or deny**, per key and program.
* **The requester is named**: `git → gpg` in a terminal looks different from
  `claude → git → gpg`.
* **A locked database is no error.** A notification offers to unlock it, and the
  command goes on afterwards.

**Status:** version 0.5, in daily use by its maintainer on Fedora with GNOME.
Tested on every change against a real KeePassXC 2.8. No external security review
yet. Linux on x86_64 only.

## Install

You need GnuPG 2, KeePassXC 2.7.2 or later, and a desktop with notifications.

```sh
curl -fLO https://github.com/Lenucksi/pinentry-keepassxc/releases/latest/download/pinentry-keepassxc-x86_64-linux
curl -fLO https://github.com/Lenucksi/pinentry-keepassxc/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify pinentry-keepassxc-x86_64-linux --repo Lenucksi/pinentry-keepassxc
install -D -m 755 pinentry-keepassxc-x86_64-linux ~/.local/bin/pinentry-keepassxc
```

The last check needs the [GitHub CLI](https://cli.github.com) and proves that this
repository built the file; [with cosign](docs/security.md#updates) it works too.
The binary is static, for x86_64. To build one yourself, see
[CONTRIBUTING.md](CONTRIBUTING.md#build).

## Quick start

1. In KeePassXC, open *Settings → Browser Integration* and switch on
   *Enable browser integration*.
2. Tell gpg-agent to use the program and to ask every time:

   ```sh
   cat >> ~/.gnupg/gpg-agent.conf <<END
   pinentry-program $HOME/.local/bin/pinentry-keepassxc
   default-cache-ttl 0
   max-cache-ttl 0
   END
   gpgconf --kill gpg-agent
   ```

   The file may contain only one `pinentry-program` line.
3. Use a key:

   ```sh
   echo test | gpg --clearsign
   ```

4. KeePassXC shows a *New key association request*. Enter any name and click
   **Save and allow access**.
5. A notification says that there is no entry for the key. Click
   **Create entry**, put the passphrase of the key into the new entry, save it,
   and click **Continue**.
6. KeePassXC asks for access. Click **Allow Selected**.

[docs/setup.md](docs/setup.md) has the same steps with pictures, and the way back.

## Documentation

| | |
|---|---|
| [Setup](docs/setup.md) | step by step, checks, uninstall |
| [Use](docs/usage.md) | every notification, scripts, timeouts, settings |
| [Troubleshooting](docs/troubleshooting.md) | symptom, cause, command |
| [Security](docs/security.md) | what it protects and what it does not |
| [Upgrade](docs/upgrade.md) | from 0.3 or 0.4 |
| [Changelog](CHANGELOG.md) | what changed in each version |

## When to use something else

* **You want no question for each use.** KeePassXC can act as the desktop keyring
  (*Settings → Secret Service Integration*). `pinentry-gnome3` and `pinentry-qt`
  store passphrases there. KeePassXC then does not know which key or program a
  request is for.
* **You want access without any dialog, or a NixOS module.**
  [haennes/pinentry-keepassxc](https://github.com/haennes/pinentry-keepassxc)
  develops the original program in that direction.
* **Your key is on a smartcard.** The card asks for its PIN through the ordinary
  pinentry. This program passes that on and adds nothing.
* **You sign on a server.** KeePassXC and the notifications need your desktop.

Related: [git-credential-keepassxc](https://github.com/Frederick888/git-credential-keepassxc)
does the same for git passwords.

## Origin and license

This is a fork of [amnore/pinentry-keepassxc](https://github.com/amnore/pinentry-keepassxc)
by Chen Zhenge, with the Nix packaging by haennes. The idea and the format of the
configuration file are theirs; the code is almost completely rewritten.

[MIT](LICENSE). Report security problems as described in [SECURITY.md](SECURITY.md).
