# Third-party notices

hindsight-oidc is licensed under `AGPL-3.0-only` (see `LICENSE`). This file
lists third-party components shipped in the built binary and runtime image,
with their licenses, based on `go.mod` / `go.sum` as of 2026-12-31.

Regenerate this list whenever `go.mod` changes.

## Shipped Go dependencies

| Module | Version | License |
| --- | --- | --- |
| github.com/golang-jwt/jwt/v5 | v5.4.0 | MIT |
| github.com/prometheus/client_golang | v1.25.0 | Apache-2.0 |
| gopkg.in/yaml.v3 | v3.0.1 | MIT / Apache-2.0 (dual) |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause |
| github.com/beorn7/perks | v1.0.1 | MIT |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause |
| github.com/prometheus/client_model | v0.6.3 | Apache-2.0 |
| github.com/prometheus/common | v0.72.0 | Apache-2.0 |
| github.com/prometheus/procfs | v0.22.0 | Apache-2.0 |
| golang.org/x/sys | v0.48.0 | BSD-3-Clause |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause |

## Runtime base image

| Image | License |
| --- | --- |
| gcr.io/distroless/static-debian12:nonroot | Apache-2.0 (distroless); includes Debian base files (UNKNOWN — verify per-image) |

## Not redistributed

- `golang:1.26-alpine` is a build-stage image only and is not shipped.
- The `e2e/` module (`e2e/go.mod`) is test-only tooling and is not part of the
  shipped binary or runtime image.
- `github.com/golang-jwt/jwt/v5` appears in both `go.mod` and `e2e/go.mod`;
  it is listed above because the companion binary also depends on it.

## Notes

- License identifiers above are collected from module metadata and the
  upstream repositories; re-verify against the upstream `LICENSE` files before
  redistribution. Where unsure, entries are marked `UNKNOWN` rather than
  guessed.
- Full license texts for each dependency are available from the upstream
  module sources (e.g. via `go mod download -json <module>`).
