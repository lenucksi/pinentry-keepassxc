# Gate runner. Wolfi (glibc), digest-pinned, no rustup: rust-1.100 from apk.
FROM cgr.dev/chainguard/wolfi-base@sha256:b2263385f8ed41865929eb215339cb5671babc4a2517d27230a08a7031f9742f

# llvm-22 is the LLVM rustc 1.100 links against (rustc -vV reports 22.1.8), so the
# compiler and its coverage tools cannot drift apart. bash: the hooks are shell
# scripts, and wolfi-base ships no bash. openssl-dev: cargo-outdated links openssl-sys.
RUN apk add --no-cache \
      rust-1.100 build-base pkgconf git bash openssl-dev \
      llvm-22 cargo-audit gitleaks nodejs-24 npm-12

# CARGO_HOME must belong to the user that runs `cargo install`, or the install
# fails with "Permission denied" on /home/dev/.cargo/registry.
RUN adduser -D -u 1000 dev && chown -R 1000:1000 /home/dev
USER 1000
ENV CARGO_HOME=/home/dev/.cargo
ENV PATH=/home/dev/.cargo/bin:$PATH
WORKDIR /work

# One layer per engine: a version bump rebuilds one tool, not all three.
RUN cargo install --locked cargo-outdated@0.20.0
RUN cargo install --locked cargo-llvm-cov@0.9.4
# prek is pinned to the version the hooks were installed with, so the aggregate
# probe and the dispatcher agree.
RUN cargo install --locked prek@0.5.11

USER root
RUN npm install -g jscpd@5.4.3
USER 1000
