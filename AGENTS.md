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
| freshness | `bash scripts/dev.sh cargo outdated --exit-code 1` |
| architecture | `bash scripts/dev.sh bash scripts/check-architecture.sh` |
| duplication | `bash scripts/dev.sh jscpd --format rust --min-tokens 30 --min-lines 5 --exit-code 1 --fail-on-empty --reporters console src` |
| aggregate | `prek run --all-files` |
| e2e | `bash scripts/dev.sh bash -c 'cargo build --release && bash tests/e2e.sh "${CARGO_TARGET_DIR:-target}/release/pinentry-keepassxc"'` |
| e2e (KeePassXC) | `bash scripts/e2e-keepassxc.sh` |

The second e2e row runs the wrapper against a real KeePassXC in
`containers/e2e.Containerfile`. Build that image once:
`podman build -t pinentry-keepassxc-e2e:1 -f containers/e2e.Containerfile .`
Its database is imported from `tests/fixtures/database.xml` on every run. Change
the protocol client only with this test green: the fake server in the unit tests
shares the client's assumptions.

Control runs (plant a violation, observe the red) are recorded in
`.gates/control-runs.jsonl`, with the captured output under `.gates/evidence/`.
