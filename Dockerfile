# The toolchain version is the one in rust-toolchain.toml.
FROM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY third-party third-party
ARG VERSION=dev
RUN ROUTEDNS_RS_VERSION="$VERSION" cargo build --release --locked --package routedns-rs

# Has CA certificates and time zones, but no shell.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
COPY LICENSE THIRD_PARTY_NOTICES /licenses/
COPY --from=builder /build/target/release/routedns-rs /routedns-rs
# The user of the RouteDNS image, which the certificates are readable for.
USER 1000:1000
EXPOSE 5301/tcp 5302/tcp 443/tcp
HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --start-interval=1s --retries=5 \
    CMD ["/routedns-rs", "--probe", "127.0.0.1:5301"]
ENTRYPOINT ["/routedns-rs"]
CMD ["/etc/routedns-rs/config.toml"]
