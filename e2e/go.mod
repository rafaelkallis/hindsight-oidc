// The e2e helper programs (mockoidc, mockhindsight, loadgen) form their own
// module: they intentionally have no dependency on the companion's internal
// packages, and their only third-party need is the JWT library used for
// RS256 minting.
module github.com/rafaelkallis/hindsight-oidc/e2e

go 1.26.0

require github.com/golang-jwt/jwt/v5 v5.4.0
