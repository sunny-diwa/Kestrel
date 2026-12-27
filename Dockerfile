# syntax=docker/dockerfile:1

# ---- Stage 1: Build & run Rust unit/integration tests ----
FROM rust:1.83-slim-bookworm AS test
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY tests ./tests
COPY config ./config
RUN cargo test --no-fail-fast

# ---- Stage 2: Build optimized stripped release binary ----
FROM rust:1.83-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY config ./config
RUN cargo build --release

# ---- Stage 3: Build lightweight React web UI bundle ----
FROM node:22-alpine AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/index.html web/vite.config.js ./
COPY web/src ./src
RUN npm run build

# ---- Stage 4: Minimal runtime container ----
FROM debian:bookworm-slim AS runtime
WORKDIR /app
RUN mkdir -p /data
ENV FIXAI_STORAGE_DIR=/data
COPY --from=builder /app/target/release/fixai /usr/local/bin/fixai
COPY --from=builder /app/config /app/config
COPY --from=web-builder /web/dist /app/web-dist

EXPOSE 8765
ENTRYPOINT ["fixai"]
CMD ["--server", "--port", "8765"]
