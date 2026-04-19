BIN_DIR   := bin
SERVER    := $(BIN_DIR)/gvpn-server
CLIENT    := $(BIN_DIR)/gvpn-client

.PHONY: all build server client test bench clean run-server run-client

all: build

build: server client

server:
	go build -o $(SERVER) ./cmd/server

client:
	go build -o $(CLIENT) ./cmd/client

test:
	go test ./... -v

race:
	go test ./... -race

bench:
	go test ./internal/crypto/... -bench=. -benchmem

vet:
	go vet ./...

clean:
	rm -rf $(BIN_DIR)

run-server: server
	sudo $(SERVER) --listen :51820 --local 10.0.0.1 --peer 10.0.0.2

run-client: client
	sudo $(CLIENT) --server 127.0.0.1:51820 --local 10.0.0.2 --peer 10.0.0.1
