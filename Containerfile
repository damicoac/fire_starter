FROM docker.io/library/golang:1.26.2-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Pure Go build (PostgreSQL via lib/pq, SQLite via modernc.org/sqlite): no CGO needed.
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/fire_starter ./cmd/fire_starter

FROM docker.io/library/alpine:3.22
LABEL org.opencontainers.image.title="fire_starter" \
      org.opencontainers.image.description="Autonomous security assessment agent (Server + Web UI)" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/damicoac/fire_starter"

RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 -H -s /sbin/nologin firestarter \
 && mkdir -p /app /data \
 && chown -R 10001:10001 /app /data

COPY --from=build --chown=10001:10001 /out/fire_starter /app/fire_starter

WORKDIR /data
USER 10001:10001

# Container mode defaults to headless Server + Web UI backed by PostgreSQL.
# PORT defaults to 8765 and can be overridden via -e PORT=... or -e FIRE_STARTER_ADDR=...
# Override FIRE_STARTER_DB_BACKEND / FIRE_STARTER_DB_URI to use another backend.
ENV FIRE_STARTER_DB_BACKEND=postgres \
    PORT=8765

EXPOSE 8765

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/app/fire_starter", "-healthcheck"]

ENTRYPOINT ["/app/fire_starter"]
CMD ["-serve"]
