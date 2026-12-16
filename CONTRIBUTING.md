# Contributing

## Set up a checkout

You need [podman](https://podman.io/) and [prek](https://prek.j178.dev/). All
other tools are in containers.

```sh
git clone https://github.com/Lenucksi/pinentry-keepassxc.git
cd pinentry-keepassxc
scripts/setup-dev.sh
```

The script builds the images (about 5 GB, 15 minutes) and switches on the git
hooks. Run it again when a file in `containers/` changed.

## Build

```sh
scripts/dev.sh cargo build --release
```

The binary is `~/.cache/pinentry-keepassxc/target/release/pinentry-keepassxc`. It
needs the glibc of the container. `scripts/build-static.sh <file>` builds one that
runs everywhere, as in a release.

With your own Rust toolchain, `cargo build --release` works too.

## Gates

Each commit and each push runs the gates in `prek.toml`; a push also looks for
secrets in every commit since the fork. CI runs the same hooks in the same images,
so `--no-verify` only moves the failure.

```sh
.githooks/gate                      # everything
prek run cargo-test --all-files     # one hook
```

Change `src/keepassxc.rs` and the flow in `src/approval.rs` only with
`scripts/e2e-keepassxc.sh` green. It runs against a real KeePassXC; the server in
the unit tests shares the assumptions of the client.

Tools have a minimum version (`>=`), never an exact one. The hook `tool-versions`
prints what the image contains.

## Pictures and video

```sh
scripts/record-demo.sh /tmp/demo          # all scenes
scripts/record-demo.sh /tmp/demo create   # one scene
```

This plays `scripts/demo/drive.py` on a GNOME desktop without a screen and fails
if the desktop does not do what the scene expects. Run it when you change a
notification: GNOME behaves differently from the stand-in of the other tests.
`scripts/update-images.sh /tmp/demo` copies the result to `docs/images`.

## Pull requests

* The title is a [Conventional Commit](https://www.conventionalcommits.org/). It
  becomes the commit.
* A change that users notice gets a line under *Unreleased* in `CHANGELOG.md`.

## Releases

* **By hand:** rename *Unreleased* in `CHANGELOG.md` to the new version, set it
  with `scripts/set-version.sh <version>`, and merge. CI builds, tests, tags and
  publishes it.
* **By itself:** if the last release contains a dependency with a known
  vulnerability and `main` does not, the next patch version is released. That
  version is not in `Cargo.toml` on `main`, so look at the last release before you
  choose a version.
