# The toolchain version is the one in rust-toolchain.toml.
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY third-party third-party
ARG VERSION=dev
# For volumes: they get the owner of the folder.
RUN mkdir /data
RUN ROUTEDNS_RS_VERSION="$VERSION" cargo build --release --locked --package routedns-rs

# Has CA certificates and time zones, but no shell.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
ARG VERSION=dev
LABEL org.opencontainers.image.title="routedns-rs" \
    org.opencontainers.image.description="DNS resolver" \
    org.opencontainers.image.source="https://github.com/rtlbd/routedns-rs" \
    org.opencontainers.image.version="$VERSION"
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
COPY --from=builder /build/target/release/routedns-rs /routedns-rs
COPY --from=builder --chown=1000:1000 /data /data
# Works without any options. Mount another file over it for everything else.
COPY examples/public-dns.toml /etc/routedns-rs/config.toml
# Who may use it: addresses and networks with commas between them
ENV ALLOWED_NET=0.0.0.0/0,::/0
# Not root. Certificates have to be readable for this user. Docker lets it use
# port 53, without any capabilities.
USER 1000:1000
EXPOSE 53/udp 53/tcp
# With a configuration that has no TCP port 53, set another --health-cmd.
HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --start-interval=1s --retries=5 \
    CMD ["/routedns-rs", "--probe", "127.0.0.1:53"]
ENTRYPOINT ["/routedns-rs"]
CMD ["/etc/routedns-rs/config.toml"]
