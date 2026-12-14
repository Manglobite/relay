GOFLAGS := -tags with_utls

.PHONY: build run test race vet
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
