# xradiusd for the lab: built in the Rust image, run on Debian with freeradius-common
# so the FreeRADIUS dictionaries are loaded too ("auto").
FROM rust:1.98.0-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang pkg-config make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release -p xradiusd && cp target/release/xradiusd /xradiusd

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends freeradius-common ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /xradiusd /usr/bin/xradiusd
ENTRYPOINT ["/usr/bin/xradiusd"]
CMD ["-c", "/etc/xradius/xradius.toml", "run"]
