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

## License

This project is licensed under the [GNU Affero General Public License v3.0
only](LICENSE) (SPDX: `AGPL-3.0-only`).

Source repository: <https://github.com/rafaelkallis/hindsight-oidc>.

Because hindsight-oidc is a network service, the AGPL network-use provision
(Section 13) applies: if you run a modified version and let other users
interact with it over a network, you must offer them the Corresponding Source
of your modified version. Third-party notices are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
