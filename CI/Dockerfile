# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -tags with_utls -trimpath -ldflags="-s -w" -o /out/relay .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 relay \
    && adduser -S -D -H -u 10001 -G relay relay \
    && mkdir -p /data \
    && chown relay:relay /data

WORKDIR /data
COPY --from=build /out/relay /usr/local/bin/relay

USER relay
ENV RELAY_BIND_IP=127.0.0.1 \
    RELAY_WEB_PORT=29000 \
    RELAY_DB=/data/relay.db

VOLUME ["/data"]
EXPOSE 29000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- "http://${RELAY_BIND_IP}:${RELAY_WEB_PORT}/api/state" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/relay"]
