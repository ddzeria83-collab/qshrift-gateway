FROM rust:latest AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/target/release/qshrift-core /usr/local/bin/qshrift-core

EXPOSE 8080
CMD ["qshrift-core"]
