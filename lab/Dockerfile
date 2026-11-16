# xradiusd for the lab: built in the Rust image, run on Debian with freeradius-common
# so the FreeRADIUS dictionaries are loaded too ("auto").
FROM rust:1.98.0-slim AS build
# Lets the lab and bench scripts remove only their own leftover images (build stages,
# and previous builds that lost their tag).
LABEL xradius.build-stage=1
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang pkg-config make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release -p xradiusd -p radbench && cp target/release/xradiusd target/release/radbench /

FROM debian:trixie-slim
LABEL xradius.build-stage=1
RUN apt-get update && apt-get install -y --no-install-recommends freeradius-common ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /xradiusd /radbench /usr/bin/
ENTRYPOINT ["/usr/bin/xradiusd"]
CMD ["-c", "/etc/xradius/xradius.toml", "run"]
