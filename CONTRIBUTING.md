# Contributing

Submit only work you can license under the [project license](LICENSE). By submitting, you offer your contribution under those terms. Identify third-party code and its license explicitly.

Use the Go version declared in `go.mod`. Before submitting changes, run `go fmt ./...`, `go vet ./...`, `go test ./...`, `go test -race ./...`, and `govulncheck ./...` where available. On a Linux test runner with kernel WireGuard support, run `make build` and `make e2e` for the root-only namespace test. Keep documentation in English. Include platform and verification details for networking changes. Report vulnerabilities through [SECURITY.md](SECURITY.md).
