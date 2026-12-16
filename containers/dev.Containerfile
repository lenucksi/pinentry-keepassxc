# Gate runner. Wolfi (glibc), no rustup. The base is pinned by digest and Renovate
# moves it; tools have a minimum version and come in their latest release. The
# hook `tool-versions` prints what is installed.
FROM cgr.dev/chainguard/wolfi-base@sha256:b2263385f8ed41865929eb215339cb5671babc4a2517d27230a08a7031f9742f

# bash: the hooks are shell scripts, and wolfi-base ships no bash.
# openssl-dev: cargo-outdated links openssl-sys.
RUN apk add --no-cache \
      'rust>=1.100' build-base pkgconf git bash openssl-dev cargo-audit jq \
      gitleaks trufflehog shfmt ruff actionlint zizmor 'nodejs>=24' 'npm>=12' uv

# The coverage tools must be of the LLVM that rustc links against.
RUN rustc -vV >/tmp/rustc \
    && apk add --no-cache "llvm-$(sed -n 's/^LLVM version: \([0-9]*\).*/\1/p' /tmp/rustc)" \
    && rm /tmp/rustc

# Wolfi packages neither of these two.
RUN UV_TOOL_DIR=/opt/uv UV_TOOL_BIN_DIR=/usr/local/bin UV_PYTHON_INSTALL_DIR=/opt/python \
      sh -c 'uv tool install "shellcheck-py>=0.11" && uv tool install "hadolint-py>=2.16"'

RUN npm install -g 'jscpd@>=5.4'

# CARGO_HOME must belong to the user that runs `cargo install`, or the install
# fails with "Permission denied" on /home/dev/.cargo/registry.
RUN adduser -D -u 1000 dev && chown -R 1000:1000 /home/dev
USER 1000
ENV CARGO_HOME=/home/dev/.cargo
ENV PATH=/home/dev/.cargo/bin:$PATH
WORKDIR /work

# One layer per engine: a change rebuilds one tool, not all three.
RUN cargo install --locked cargo-outdated --version '>=0.20'
RUN cargo install --locked cargo-llvm-cov --version '>=0.9'
RUN cargo install --locked prek --version '>=0.5.11'
