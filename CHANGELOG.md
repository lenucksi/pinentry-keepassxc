# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Versions
before 0.5.0 were made by the original project.

## [Unreleased]

### Added

- Each release has a list of the crates in the binary (SBOM, CycloneDX) and a
  signature that cosign can check. Nobody can change a release afterwards.

## [0.5.0] - 2026-12-16

The first release of this fork. Read [docs/upgrade.md](docs/upgrade.md) before you
upgrade: entries need a new URL.

### Added

- Every use of a key is an access request in KeePassXC, per key and program.
- Notifications name the requesting programs, the directory and the key.
- A locked or closed KeePassXC can be unlocked or started from the notification.
- **Create entry** adds an entry for a key. One entry covers all its subkeys.
- A request ends when the program that made it is gone, and a notification says so
  if its access request stays open in KeePassXC.
- `PINENTRY_KEEPASSXC_WAIT_SECS`, `PINENTRY_KEEPASSXC_LAUNCH`,
  `PINENTRY_KEEPASSXC_PINENTRY` and `KEEPASSXC_BROWSER_SOCKET_PATH`.

### Changed

- **Breaking:** the URL of an entry is `gpg://<keygrip>.key`, with the keygrip of
  the primary key.
- The program waits for KeePassXC instead of failing.
- The association with KeePassXC is created on first use, not by hand.

### Removed

- The log file. It could contain the passphrase in plain text.

### Security

- The process cannot be dumped or read by other programs of the same user.
- Passphrase buffers are overwritten after use.

[Unreleased]: https://github.com/Lenucksi/pinentry-keepassxc/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/Lenucksi/pinentry-keepassxc/releases/tag/v0.5.0
