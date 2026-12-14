# Builds the Rust egress proxy (crates/proxy, binary `hermit-proxy`).
# Build context is the repository root (see infra/lib/stack.ts), Dockerfile path:
#   examples/screenshot-tenant/proxy/Dockerfile
# The proxy has no runtime dependencies beyond libc.
FROM rust:1.93-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
# The fuzz crate is a separate workspace and is not part of the image.
RUN rm -rf crates/proxy/fuzz
RUN cargo build --release --locked -p hermit-proxy

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/hermit-proxy /usr/local/bin/hermit-proxy
USER nonroot
EXPOSE 3128
ENTRYPOINT ["/usr/local/bin/hermit-proxy"]
