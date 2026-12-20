FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY schema ./schema
COPY docs ./docs
COPY fixtures ./fixtures
RUN cargo build --release --offline || cargo build --release
FROM debian:bookworm-slim
COPY --from=build /src/target/release/forgeharvest /usr/local/bin/forgeharvest
COPY fixtures /opt/forgeharvest/fixtures
WORKDIR /opt/forgeharvest
EXPOSE 8790
ENTRYPOINT ["forgeharvest"]
CMD ["serve", "--bind", "127.0.0.1:8790", "--users", "/data/users.json", "--state-dir", "/data/state"]
