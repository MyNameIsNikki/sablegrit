# Build a small runtime image for the MCP server / CLI.
#   docker build -t sablegrit .
#   docker run --rm -v sablegrit-data:/data -i sablegrit mcp --db /data/sablegrit.db
FROM rust:1-slim-bullseye AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN cargo build --release --locked

FROM debian:bookworm-slim
LABEL io.modelcontextprotocol.server.name="io.github.MyNameIsNikki/sablegrit"
LABEL org.opencontainers.image.source="https://github.com/MyNameIsNikki/sablegrit"
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates ffmpeg \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/sablegrit /usr/local/bin/sablegrit
RUN useradd --create-home --uid 10001 analyst
USER analyst
WORKDIR /home/analyst
VOLUME ["/data"]
ENTRYPOINT ["sablegrit"]
CMD ["stats", "--db", "/data/sablegrit.db"]
