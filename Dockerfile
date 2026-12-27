FROM docker.io/library/rust@sha256:38bc5a86d998772d4aec2348656ed21438d20fcdce2795b56ca434cf21430d89 AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM docker.io/library/debian@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b
RUN useradd -r -s /bin/false qshrift
WORKDIR /app
COPY --from=builder /app/target/release/qshrift-core /usr/local/bin/qshrift-core
USER qshrift
EXPOSE 8080
CMD ["qshrift-core"]
