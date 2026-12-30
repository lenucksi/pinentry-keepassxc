# Security

## What it protects

* No program uses a key without your consent, as long as gpg-agent does not cache
  the passphrase (`default-cache-ttl 0` and `max-cache-ttl 0`).
* The passphrase is in the encrypted database only, not in the desktop keyring.
* You see which program asks, before it gets anything.

## What it does not protect

### Other programs of your user

A malicious program that runs as your user can read your files, change
`gpg-agent.conf`, or watch your input. Against that you need a smartcard, or a
separate user account.

### The name of the requester

The names come from `/proc`, and a program can choose its own. A malicious program
can call itself `git`. If you remembered the decision for `git`, it can then use
the key. Use **Remember** only for keys where you accept that.

### The memory of other programs

KeePassXC, gpg-agent and gpg each hold the passphrase for a moment.

## How the program handles the passphrase

* It does not log the passphrase and does not write it to disk.
* It forbids core dumps of itself, and other programs of your user cannot attach to
  it or read its memory.
* It overwrites its buffers after use. Copies can remain in the JSON parser and in
  the buffers of pipes and sockets.
* With **Type passphrase**, what you type passes through it on the way from the
  ordinary pinentry to gpg-agent.
* It does not let that dialog read the passphrase from, or store it in, the
  desktop keyring.
* It reads the names of processes, not their command lines: those can contain
  secrets.

## The association file

`~/.config/pinentry-keepassxcrc` (mode 0600) identifies the program to KeePassXC.
Who has the file can send access requests. They still need an open database and
your consent, or a remembered decision. Remove a connection in KeePassXC under
*Database → Database Settings → Browser Integration*.

## Updates

Dependencies with a known vulnerability are updated automatically: a bot opens a
pull request, and if all tests pass, it is merged and released without a human
looking at it. Nothing updates the program on your computer; you decide when you
install a release.

Each release after 0.5.1 is immutable: nobody can replace its files or move its
tag. All its files have a signed attestation that this repository built them:

```sh
gh attestation verify pinentry-keepassxc-x86_64-linux --repo Lenucksi/pinentry-keepassxc
```

The same with cosign, without a GitHub account:

```sh
cosign verify-blob-attestation --bundle pinentry-keepassxc.sigstore.json \
  --type slsaprovenance1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/lenucksi/pinentry-keepassxc/.github/workflows/release.yml@refs/heads/main \
  pinentry-keepassxc-x86_64-linux
```

`pinentry-keepassxc-x86_64-linux.cdx.json` lists the crates in the binary
(CycloneDX). It is attested too.
