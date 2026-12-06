FROM rust:1.100-alpine AS builder
RUN apk add --no-cache build-base
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src
COPY src ./src
RUN find src -exec touch {} + \
    && cargo build --release --locked

FROM alpine:3.22
RUN addgroup -g 10001 -S bot \
    && adduser -u 10001 -S -G bot bot \
    && mkdir -p /data \
    && chown bot:bot /data
COPY --from=builder /app/target/release/geekdomainbot /usr/local/bin/geekdomainbot
USER bot
WORKDIR /data
ENV DATA_DIR=/data \
    RUST_LOG=info \
    SQLITE_TMPDIR=/tmp
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/geekdomainbot", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/geekdomainbot"]
