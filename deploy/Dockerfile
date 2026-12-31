FROM rust:latest AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p tib-node -p tib-miner -p tib-wallet --bins

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/tibcoin
COPY --from=builder /src/target/release/tib-node /usr/local/bin/tib-node
COPY --from=builder /src/target/release/tib-miner /usr/local/bin/tib-miner
COPY --from=builder /src/target/release/tib-wallet /usr/local/bin/tib-wallet
ENTRYPOINT ["tib-node"]
