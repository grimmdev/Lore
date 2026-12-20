FROM rust:1-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "" > src/lib.rs && cargo build --release && rm -rf src

COPY src/ ./src/
COPY build.rs ./
COPY assets/ ./assets/
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot

ENV LORE_BIND=0.0.0.0 \
    LORE_PORT=8080 \
    LORE_RESOURCES=/resources \
    LORE_MODE=auto

COPY --from=builder /build/target/release/lore /usr/local/bin/lore

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/lore", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/lore"]
CMD ["serve"]
