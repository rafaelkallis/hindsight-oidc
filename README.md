# hindsight-oidc

Stateless Go reverse proxy that authenticates requests with Pocket-ID OIDC
JWTs and enforces `memory:read` / `memory:write` scopes in front of a
Hindsight memory API. See [specification.md](specification.md) for the
normative design and [tests.md](tests.md) for the acceptance suite.

## Build & run

```sh
make build                  # bin/hindsight-oidc
HINDSIGHT_API_KEY=... ./bin/hindsight-oidc -config config.example.yaml
```

Container build (distroless, non-root):

```sh
make docker-build
docker run --rm -p 8080:8080 \
  -e HINDSIGHT_API_KEY=... \
  -v "$PWD/config.example.yaml:/etc/hindsight-oidc/config.yaml:ro" \
  hindsight-oidc:local
```

Configuration is YAML (`config.example.yaml`) with
`HINDSIGHT_OIDC_<SECTION>_<FIELD>` environment overrides and atomic `SIGHUP`
reload. Health: `GET /healthz`, `GET /readyz`, metrics: `GET /metrics`.

## Test

```sh
make test        # or: go test -race -count=1 ./...
make docker-test # run inside golang:1.26-alpine
bash e2e/run.sh  # compose sweep; pass --skip-loadgen for PR runs
```
