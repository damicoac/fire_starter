FROM docker.io/library/golang:1.26.2-alpine AS build
WORKDIR /src
RUN apk add --no-cache build-base
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -o /out/fire_starter ./cmd/fire_starter

FROM docker.io/library/alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /out/fire_starter /app/fire_starter
WORKDIR /data
ENTRYPOINT ["/app/fire_starter"]
