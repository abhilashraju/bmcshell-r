# Build from the Rust/bmcshell directory (registry.redhat.io needs `podman login registry.redhat.io`):
#   docker build -f docker/Dockerfile -t bmcshell:latest .
# Without a Red Hat login, the same image is available anonymously:
#   --build-arg BASE_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal:latest

ARG BASE_IMAGE=registry.redhat.io/ubi9/ubi-minimal:latest

FROM ${BASE_IMAGE} AS build

RUN microdnf install -y rust-toolset gcc make && microdnf clean all

WORKDIR /src

# Dependencies are built in their own layer, which is reused (not rebuilt) until Cargo.toml or
# Cargo.lock change, so a rebuild after editing the sources compiles only bmcshell itself.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src

COPY src ./src
COPY resources ./resources
# The sources may be older than the placeholder build above: make cargo rebuild bmcshell
RUN touch src/main.rs && cargo build --release --locked


FROM ${BASE_IMAGE}

ENV LANG=C.UTF-8

# Tools used by bmcshell commands (tar, vi, openssl) and handy for debugging
RUN microdnf install -y tar gzip findutils vim-minimal openssl procps-ng iproute iputils shadow-utils && \
    microdnf clean all

COPY --from=build /src/target/release/bmcshell /usr/local/bin/bmcshell

# Non-root user. Its home is /home/root so that the ~/.ssh mounted by the extension and bmcshell.sh
# (-v $HOME/.ssh/:/home/root/.ssh/) is the one bmcshell reads.
RUN useradd -m -u 1001 -d /home/root bmcshell && \
    mkdir -p /bmcshellhome /bmcshellstate && chown bmcshell:bmcshell /bmcshellhome /bmcshellstate

# Saved machine/user/settings and history live in a volume (-v bmcshellstate:/bmcshellstate), so they
# survive the container (it runs with --rm and its home is discarded)
ENV BMCSHELL_STATE_DIR=/bmcshellstate

COPY docker/start.sh /start.sh
RUN chmod 755 /start.sh

USER 1001
ENV HOME=/home/root
ENTRYPOINT ["/start.sh"]
