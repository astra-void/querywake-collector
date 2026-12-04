FROM rust:1.98-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p querywake-collector \
    && mkdir -p /out/spool \
    && cp target/release/querywake /out/querywake

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/querywake /usr/local/bin/querywake
COPY --from=build --chown=65532:65532 /out/spool /var/lib/querywake/spool
COPY LICENSE NOTICE /usr/share/doc/querywake/
USER 65532:65532
VOLUME ["/var/lib/querywake/spool"]
ENTRYPOINT ["/usr/local/bin/querywake"]
CMD ["collect", "-c", "/etc/querywake/collector.toml"]
