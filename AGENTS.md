# AGENTS.md — pinentry-keepassxc

Gate table for this repository. `prek run --all-files` is the entry point
(`.githooks/gate`), and every command runs inside the Wolfi image through
`scripts/dev.sh` — the host has no C compiler.

| Gate | Command |
|---|---|
| format | `bash scripts/dev.sh cargo fmt --check` |
| lint | `bash scripts/dev.sh cargo clippy --all-targets -- -D warnings` |
| typecheck | `bash scripts/dev.sh cargo check --locked` |
| test | `bash scripts/dev.sh cargo test --locked` |
| coverage | `bash scripts/dev.sh cargo llvm-cov --fail-under-file-lines 85` |
| security | `bash scripts/dev.sh cargo audit` |
| secrets-scan | `bash scripts/dev.sh gitleaks detect --source . --no-git --redact --config .gitleaks.toml` |
| freshness | `bash scripts/dev.sh bash scripts/check-freshness.sh` |
| architecture | `bash scripts/dev.sh bash scripts/check-architecture.sh` |
| duplication | `bash scripts/dev.sh jscpd --format rust --min-tokens 30 --min-lines 6 --exit-code 1 --fail-on-empty --reporters console src` |
| aggregate | `prek run --all-files` |
| e2e | `bash scripts/dev.sh bash -c 'cargo build --release && bash tests/e2e.sh "${CARGO_TARGET_DIR:-target}/release/pinentry-keepassxc"'` |
| e2e (KeePassXC) | `bash scripts/e2e-keepassxc.sh` |

`prek.toml` has more hooks than this table: linters for shell, Python, Docker and
workflows, the secret scan of every commit (push only), the release decision. Set
a checkout up with `scripts/setup-dev.sh`.

Control runs (plant a violation, observe the red) are recorded in
`.gates/control-runs.jsonl`, with the captured output under `.gates/evidence/`. A
new hook gets one.

## Which test proves what

| Changed | Proof |
|---|---|
| `src/keepassxc.rs`, the flow in `src/approval.rs` | `scripts/e2e-keepassxc.sh`: the fake server in the unit tests shares the client's assumptions |
| notifications (`src/prompt.rs`, card texts) | `scripts/record-demo.sh <dir>` on a real GNOME: it closes a card in the same moment as it reports the click, and lets only the connection that showed a card close it |
| `scripts/release-version.sh` | `tests/release.sh` |

## Decisions

* **MIT**, unlike the maintainer's other projects (AGPL): the fork keeps the
  license of the original.
* The 27 commits up to `6de6a8f` belong to the original project and keep their
  hashes.
* Tool versions are floors (`>=`). Base images and actions are pinned by digest,
  and Renovate moves them.
* Security fixes are merged and released without a human. This departs from the
  global rule on purpose; `docs/security.md` tells the users.
* Renovate has no time window (`schedule`), and `lockFileMaintenance` says `at any
  time` because the preset brings a window. Mend picks the hour a job runs, so a
  window is missed and no pull request ever comes.
* Renovate merges minor and patch updates 36 hours after their release. The
  freshness gate fails only on a new major version of a direct dependency.
* The 36 hours stand in `renovate.json` for direct crates and in
  `.cargo/config.toml` for all crates in the lock file. `lockFileMaintenance`, the
  only way to update indirect crates, has no waiting time of its own: Renovate
  would wait forever.
* The test person is John.
