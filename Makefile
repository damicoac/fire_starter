BINARY        := fire_starter
IMAGE         := fire-starter:latest
CONTAINER_BIN ?= docker
COMPOSE       ?= $(CONTAINER_BIN) compose

.PHONY: build run test vet clean build-image up up-tls up-external-db down logs

## Native Go binary (local Web UI server + local SQLite database, zero Docker required)
build:
	CGO_ENABLED=0 go build -trimpath -o $(BINARY) ./cmd/fire_starter

run: build
	./$(BINARY)

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY)

## Containerized Server + Web UI + PostgreSQL (cloud-agnostic)
build-image:
	$(CONTAINER_BIN) build -f Containerfile -t $(IMAGE) .

up:
	$(COMPOSE) up -d --build

up-tls:
	$(COMPOSE) --profile tls up -d --build

up-external-db:
	$(COMPOSE) -f compose.yaml -f compose.external-db.yaml up -d --build

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f fire_starter
