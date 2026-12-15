GOFLAGS := -tags with_utls

.PHONY: build run test race vet docker-build docker-up docker-down docker-logs
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -trimpath -o bin/relay .

run: build
	./bin/relay

test:
	go test $(GOFLAGS) ./...

# Vision uses uintptr offsets into TLS state (sing-vmess/vless/vision.go:90).
# Keep race instrumentation everywhere; exempt only that package from checkptr.
race:
	go test $(GOFLAGS) -race -gcflags=github.com/sagernet/sing-vmess/vless=-d=checkptr=0 ./...

vet:
	go vet $(GOFLAGS) ./...

docker-build:
	docker build -f CI/Dockerfile -t relay:local .

docker-up:
	docker compose -f CI/compose.yaml up -d --build

docker-down:
	docker compose -f CI/compose.yaml down

docker-logs:
	docker compose -f CI/compose.yaml logs -f relay
