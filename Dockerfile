# --- build: static musl binary ---
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

# --- runtime: just the binary (~1 MB image) ---
FROM scratch
COPY --from=build /src/target/release/relay-server /relay-server
ENV WEB_URL=0.0.0.0
EXPOSE 8080/tcp 64123/udp 40000/udp
USER 65534:65534
ENTRYPOINT ["/relay-server"]
