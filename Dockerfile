# share-edge container image.
#
# Stage 1 compiles the binary with the official Rust image (Debian 12).
# Stage 2 is distroless "cc": glibc and libgcc only, no shell, runs as the
# unprivileged user 65532. No certificate bundle is needed: share-edge
# carries the public CA list inside the binary.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin share-edge \
 && mkdir -p /out/data \
 && cp target/release/share-edge /out/share-edge

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/share-edge /usr/local/bin/share-edge
# The state directory (certificate, ACME account, sign-ins, usage), owned by
# the image's user so a named volume mounted here starts out writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV SHARE_EDGE_CONFIG=/etc/share-edge/share-edge.toml
VOLUME ["/data"]
EXPOSE 80 443
ENTRYPOINT ["/usr/local/bin/share-edge"]
CMD ["serve"]
