default:
    @just --list

# Build the lab binary.
build:
    @echo '{{ BOLD + CYAN }}Building lab{{ NORMAL }}'
    go build -o lab ./cmd/lab

# Update the dependencies.
update:
    go get -u ./...
    go mod tidy

# Run the unit tests (no namespaces, no root).
test:
    go test -race -v ./... -covermode=atomic -coverprofile=coverage.out

# Run golangci-lint.
lint:
    golangci-lint run -c .golangci.yml

# Tidy go.mod and go.sum.
tidy:
    go mod tidy

# Run a short smoke test of the zitel profile inside the unprivileged sandbox.
smoke: build
    ./lab run --profile zitel --scenario direct --scenario hy2-gecko
