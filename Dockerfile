FROM rust:1.83-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -s /bin/false qshrift
WORKDIR /app
COPY --from=builder /app/target/release/qshrift-core /usr/local/bin/qshrift-core
USER qshrift
EXPOSE 8080
CMD ["qshrift-core"]
