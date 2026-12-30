package oidc

import "errors"

// Sentinel errors returned by Validator.ParseAndValidate. They are
// distinguishable so callers (and tests) can map each to the right HTTP
// status/log reason, and they never carry the token or key material.
var (
	// ErrMissingToken means no token was supplied (empty string).
	ErrMissingToken = errors.New("oidc: missing bearer token")
	// ErrMalformed means the token is not three dot-separated base64url
	// segments, or the header/claims do not parse, or the alg header is
	// missing.
	ErrMalformed = errors.New("oidc: malformed token")
	// ErrAlgorithmRejected means the JOSE alg header is well-formed but not
	// RS256. RS256 is the only accepted algorithm (FR-1.2); a token-supplied
	// algorithm never selects a key type.
	ErrAlgorithmRejected = errors.New("oidc: algorithm rejected")
	// ErrInvalidSignature means the signature does not verify against any
	// cached key (including an unknown kid).
	ErrInvalidSignature = errors.New("oidc: invalid token signature")
	// ErrExpired means exp is in the past beyond the allowed clock skew.
	ErrExpired = errors.New("oidc: token expired")
	// ErrNotYetValid means nbf is in the future beyond the allowed clock
	// skew.
	ErrNotYetValid = errors.New("oidc: token not yet valid")
	// ErrIssuerMismatch means iss does not match the configured issuer.
	ErrIssuerMismatch = errors.New("oidc: token issuer mismatch")
	// ErrAudienceMismatch means aud does not contain any configured
	// audience.
	ErrAudienceMismatch = errors.New("oidc: token audience mismatch")
	// ErrNotReady means the initial JWKS load has not succeeded yet, so no
	// key can be trusted.
	ErrNotReady = errors.New("oidc: jwks not yet loaded")
	// ErrNoKeyForKid means a refresh for the unknown kid did not produce a
	// usable key. It is a refinement of ErrInvalidSignature.
	ErrNoKeyForKid = errors.New("oidc: no signing key for token kid")
)
