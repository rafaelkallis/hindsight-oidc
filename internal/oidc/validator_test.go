package oidc

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/rafaelkallis/hindsight-oidc/internal/testutil"
)

const (
	testAudience = "https://memory.int.logarithmus.ch"
	testSubject  = "user-1"
)

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newTestValidator(t *testing.T, mock *testutil.MockOIDCServer, mutate func(*Options)) *Validator {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	opts := Options{
		IssuerURL:              mock.URL(),
		JWKSURL:                mock.JWKSURL(),
		Audiences:              []string{testAudience},
		JWKSRefreshInterval:    15 * time.Minute,
		JWKSMinRefreshCooldown: 10 * time.Second,
		ClockSkew:              30 * time.Second,
	}
	if mutate != nil {
		mutate(&opts)
	}
	v := New(ctx, opts, slog.New(testutil.Discard()))
	t.Cleanup(func() {
		cancel()
		v.Close()
	})
	return v
}

func waitReady(t *testing.T, v *Validator) {
	t.Helper()
	if !waitFor(t, 3*time.Second, v.Ready) {
		t.Fatal("validator never became ready (initial JWKS load failed)")
	}
}

func mintValid(t *testing.T, mock *testutil.MockOIDCServer, mutate func(*testutil.TokenOptions)) string {
	t.Helper()
	opts := testutil.TokenOptions{
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	}
	if mutate != nil {
		mutate(&opts)
	}
	return mock.MustMintTokenFor("", opts)
}

func TestValidTokenAccepted(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	tok := mintValid(t, mock, func(o *testutil.TokenOptions) {
		o.Extra = map[string]any{"scope": "openid memory:read"}
	})
	claims, err := v.ParseAndValidate(tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if claims.Subject != testSubject {
		t.Errorf("Subject = %q, want %q", claims.Subject, testSubject)
	}
	if claims.Issuer != mock.URL() {
		t.Errorf("Issuer = %q, want %q", claims.Issuer, mock.URL())
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != testAudience {
		t.Errorf("Audience = %v", claims.Audience)
	}
	if claims.Raw["scope"] != "openid memory:read" {
		t.Errorf("Raw scope = %v", claims.Raw["scope"])
	}
	if claims.ExpiresAt.IsZero() || claims.IssuedAt.IsZero() {
		t.Errorf("time claims not parsed: exp=%v iat=%v", claims.ExpiresAt, claims.IssuedAt)
	}
}

func TestNonStringSubjectPassesValidation(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	tok := mintValid(t, mock, func(o *testutil.TokenOptions) {
		o.Extra = map[string]any{"sub": float64(123)}
	})
	claims, err := v.ParseAndValidate(tok)
	if err != nil {
		t.Fatalf("numeric sub must still validate at the oidc layer: %v", err)
	}
	if claims.Subject != "" {
		t.Errorf("Subject = %q, want empty for non-string sub", claims.Subject)
	}
	if _, ok := claims.Raw["sub"].(float64); !ok {
		t.Errorf("Raw[sub] = %T %v, want float64 preserved", claims.Raw["sub"], claims.Raw["sub"])
	}
}

func TestMalformedTokens(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	noAlgHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"x"}`))
	emptyPayload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	cases := []struct {
		name  string
		token string
	}{
		{"garbage", "not-a-jwt"},
		{"two segments", "aaa.bbb"},
		{"four segments", "a.b.c.d"},
		{"bad base64 header", "!!!.eyJzdWIiOiJ4In0.sig"},
		{"header not json", base64.RawURLEncoding.EncodeToString([]byte("not json")) + "." + emptyPayload + ".sig"},
		{"missing alg", noAlgHeader + "." + emptyPayload + ".sig"},
		{"payload not json", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + ".!!!.sig"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.ParseAndValidate(tc.token)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseAndValidate(%q) err = %v, want ErrMalformed", tc.token, err)
			}
		})
	}
}

func TestMissingToken(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)
	if _, err := v.ParseAndValidate(""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("empty token err = %v, want ErrMissingToken", err)
	}
}

// TestAlgorithmConfusionRejected covers TC-AUTH-10.
func TestAlgorithmConfusionRejected(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	key, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := key.PublicDER()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		opts testutil.TokenOptions
	}{
		{
			"HS256 with RSA public key bytes",
			testutil.TokenOptions{
				Key:        key,
				Algorithm:  "HS256",
				HMACSecret: pubDER,
				Issuer:     mock.URL(),
				Audience:   []string{testAudience},
				Subject:    testSubject,
			},
		},
		{
			"HS256 with kid of real key and kid-derived secret",
			testutil.TokenOptions{
				Key:       key,
				Algorithm: "HS256",
				Issuer:    mock.URL(),
				Audience:  []string{testAudience},
				Subject:   testSubject,
			},
		},
		{
			"alg none",
			testutil.TokenOptions{
				Key:       nil,
				Algorithm: "none",
				Issuer:    mock.URL(),
				Audience:  []string{testAudience},
				Subject:   testSubject,
			},
		},
		{
			"alg none with real kid",
			testutil.TokenOptions{
				Key:       key,
				Algorithm: "none",
				Issuer:    mock.URL(),
				Audience:  []string{testAudience},
				Subject:   testSubject,
			},
		},
		{
			"RS512",
			testutil.TokenOptions{
				Key:       key,
				Algorithm: "RS512",
				Issuer:    mock.URL(),
				Audience:  []string{testAudience},
				Subject:   testSubject,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := testutil.MustMintToken(tc.opts)
			_, err := v.ParseAndValidate(tok)
			if !errors.Is(err, ErrAlgorithmRejected) {
				t.Fatalf("err = %v, want ErrAlgorithmRejected", err)
			}
		})
	}
}

// TestInvalidSignature covers TC-AUTH-04: untrusted key whose kid is unknown
// AND untrusted key reusing a real kid.
func TestInvalidSignature(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSMinRefreshCooldown = 50 * time.Millisecond
	})
	waitReady(t, v)

	realKey, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	untrusted := testutil.MustNewRSAKeyPair()

	t.Run("unknown kid", func(t *testing.T) {
		tok := testutil.MustMintToken(testutil.TokenOptions{
			Key:      untrusted,
			Issuer:   mock.URL(),
			Audience: []string{testAudience},
			Subject:  testSubject,
		})
		_, err := v.ParseAndValidate(tok)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("real kid with wrong key", func(t *testing.T) {
		tok := testutil.MustMintToken(testutil.TokenOptions{
			Key:      untrusted,
			KeyID:    realKey.KID,
			Issuer:   mock.URL(),
			Audience: []string{testAudience},
			Subject:  testSubject,
		})
		_, err := v.ParseAndValidate(tok)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("err = %v, want ErrInvalidSignature", err)
		}
	})
}

// TestTimeClaimBoundaries covers TC-AUTH-05, TC-AUTH-06, TC-AUTH-07.
func TestTimeClaimBoundaries(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	fixed := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return fixed }

	v := newTestValidator(t, mock, func(o *Options) {
		o.Clock = clock
		o.ClockSkew = 30 * time.Second
	})
	waitReady(t, v)

	mint := func(mutate func(*testutil.TokenOptions)) string {
		return mintValid(t, mock, func(o *testutil.TokenOptions) {
			o.Clock = clock
			if mutate != nil {
				mutate(o)
			}
		})
	}

	cases := []struct {
		name    string
		opts    func(*testutil.TokenOptions)
		wantErr error
	}{
		{"expired by 60s", func(o *testutil.TokenOptions) { o.ExpiresIn = -60 * time.Second }, ErrExpired},
		{"expired by 40s", func(o *testutil.TokenOptions) { o.ExpiresIn = -40 * time.Second }, ErrExpired},
		{"expired by 20s inside skew", func(o *testutil.TokenOptions) { o.ExpiresIn = -20 * time.Second }, nil},
		{"nbf 60s ahead", func(o *testutil.TokenOptions) { o.NotBeforeIn = 60 * time.Second }, ErrNotYetValid},
		{"nbf 40s ahead", func(o *testutil.TokenOptions) { o.NotBeforeIn = 40 * time.Second }, ErrNotYetValid},
		{"nbf 20s ahead inside skew", func(o *testutil.TokenOptions) { o.NotBeforeIn = 20 * time.Second }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := mint(tc.opts)
			_, err := v.ParseAndValidate(tok)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected acceptance, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("missing exp is rejected as expired", func(t *testing.T) {
		key, err := mock.SigningKey("")
		if err != nil {
			t.Fatal(err)
		}
		claims := jwt.MapClaims{
			"iss": mock.URL(),
			"aud": testAudience,
			"sub": testSubject,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = key.KID
		signed, err := token.SignedString(key.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.ParseAndValidate(signed)
		if !errors.Is(err, ErrExpired) {
			t.Fatalf("missing exp err = %v, want ErrExpired", err)
		}
	})
}

// TestIssuerValidation covers TC-AUTH-08.
func TestIssuerValidation(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	t.Run("mismatch", func(t *testing.T) {
		tok := mintValid(t, mock, func(o *testutil.TokenOptions) {
			o.Issuer = "https://id.example.invalid"
		})
		_, err := v.ParseAndValidate(tok)
		if !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("err = %v, want ErrIssuerMismatch", err)
		}
	})

	t.Run("configured issuer trailing slash normalized", func(t *testing.T) {
		v2 := newTestValidator(t, mock, func(o *Options) {
			o.IssuerURL = mock.URL() + "/"
		})
		waitReady(t, v2)
		tok := mintValid(t, mock, nil)
		if _, err := v2.ParseAndValidate(tok); err != nil {
			t.Fatalf("token with iss without trailing slash rejected: %v", err)
		}
	})
}

// TestAudienceValidation covers TC-AUTH-09.
func TestAudienceValidation(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, nil)
	waitReady(t, v)

	cases := []struct {
		name     string
		aud      any
		wantErr  error
		accepted bool
	}{
		{"wrong audience", "https://inference.logarithmus.ch", ErrAudienceMismatch, false},
		{"missing audience", nil, ErrAudienceMismatch, false},
		{"wrong array", []string{"https://inference.logarithmus.ch"}, ErrAudienceMismatch, false},
		{"array containing configured audience", []string{testAudience, "https://other.example"}, nil, true},
		{"single matching audience", testAudience, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testutil.TokenOptions{
				Issuer:  mock.URL(),
				Subject: testSubject,
			}
			if tc.aud != nil {
				switch a := tc.aud.(type) {
				case string:
					opts.Audience = []string{a}
				case []string:
					opts.Audience = a
				}
				// For the missing-audience case set no Audience; MintToken
				// then omits aud.
			}
			if tc.name == "missing audience" {
				opts.Audience = nil
			}
			tok := mock.MustMintTokenFor("", opts)
			_, err := v.ParseAndValidate(tok)
			if tc.accepted {
				if err != nil {
					t.Fatalf("expected acceptance, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestJWKSCaching covers TC-AUTH-11.
func TestJWKSCaching(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
	})
	waitReady(t, v)
	before := mock.Requests.Count()

	tok := mintValid(t, mock, nil)
	for i := 0; i < 20; i++ {
		if _, err := v.ParseAndValidate(tok); err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
	}
	if got := mock.Requests.Count() - before; got != 0 {
		t.Fatalf("JWKS fetched %d extra times for cached-key requests, want 0", got)
	}
	if before != 1 {
		t.Fatalf("initial JWKS fetch count = %d, want 1", before)
	}
}

// TestUnknownKidRefresh covers TC-AUTH-12.
func TestUnknownKidRefresh(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
		o.JWKSMinRefreshCooldown = 40 * time.Millisecond
	})
	waitReady(t, v)
	before := mock.Requests.Count()

	oldKey, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	newKey := testutil.MustNewRSAKeyPair()
	mock.Keys().Rotate(oldKey.KID, newKey)

	// Wait past the cooldown so the on-demand refresh is allowed.
	time.Sleep(80 * time.Millisecond)

	tok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      newKey,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})
	claims, err := v.ParseAndValidate(tok)
	if err != nil {
		t.Fatalf("rotated key token rejected: %v", err)
	}
	if claims.Subject != testSubject {
		t.Errorf("Subject = %q", claims.Subject)
	}
	if got := mock.Requests.Count() - before; got != 1 {
		t.Fatalf("on-demand refresh fetches = %d, want 1", got)
	}
}

// TestRefreshCooldownStorm covers TC-AUTH-13: concurrent unknown-kid requests
// coalesce via singleflight, and repeated requests inside the cooldown do not
// trigger further fetches.
func TestRefreshCooldownStorm(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
		o.JWKSMinRefreshCooldown = 150 * time.Millisecond
	})
	waitReady(t, v)
	initial := mock.Requests.Count()

	// Wait until the initial-load cooldown has elapsed so the first storm
	// attempt is permitted to refresh once.
	time.Sleep(200 * time.Millisecond)

	bogus := testutil.MustNewRSAKeyPair()
	tok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      bogus,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})

	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = v.ParseAndValidate(tok)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("concurrent request %d err = %v, want ErrInvalidSignature", i, err)
		}
	}
	afterConcurrent := mock.Requests.Count()
	if delta := afterConcurrent - initial; delta != 1 {
		t.Fatalf("concurrent unknown-kid requests triggered %d refreshes, want 1 (singleflight)", delta)
	}

	// Subsequent requests inside the cooldown must not fetch again.
	for i := 0; i < 20; i++ {
		if _, err := v.ParseAndValidate(tok); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("request %d err = %v, want ErrInvalidSignature", i, err)
		}
	}
	if delta := mock.Requests.Count() - afterConcurrent; delta != 0 {
		t.Fatalf("requests inside cooldown triggered %d extra refreshes, want 0", delta)
	}
}

// TestUnknownKidAfterRefreshStillUnknown verifies a refresh that returns no
// matching key still rejects the token and respects the cooldown.
func TestUnknownKidAfterRefreshStillUnknown(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
		o.JWKSMinRefreshCooldown = 200 * time.Millisecond
	})
	waitReady(t, v)
	initial := mock.Requests.Count()
	time.Sleep(250 * time.Millisecond)

	bogus := testutil.MustNewRSAKeyPair()
	tok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      bogus,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})
	for i := 0; i < 5; i++ {
		if _, err := v.ParseAndValidate(tok); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("attempt %d err = %v, want ErrInvalidSignature", i, err)
		}
	}
	if delta := mock.Requests.Count() - initial; delta != 1 {
		t.Fatalf("refresh fetches = %d, want 1", delta)
	}
}

// TestJWKSOutageAtStartup covers TC-AUTH-14 at the validator layer.
func TestJWKSOutageAtStartup(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	mock.SetFault(testutil.FaultJWKS500)

	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = 40 * time.Millisecond
	})
	// Wait for at least one failed fetch attempt to be observed.
	if !waitFor(t, 2*time.Second, func() bool { return mock.Requests.Count() >= 1 }) {
		t.Fatal("no JWKS fetch attempted during startup outage")
	}
	if v.Ready() {
		t.Fatal("validator must not be ready while the initial JWKS load fails")
	}

	tok := mintValid(t, mock, nil)
	if _, err := v.ParseAndValidate(tok); !errors.Is(err, ErrNotReady) {
		t.Fatalf("during startup outage err = %v, want ErrNotReady", err)
	}

	mock.SetFault(testutil.FaultNone)
	waitReady(t, v)
	if _, err := v.ParseAndValidate(tok); err != nil {
		t.Fatalf("after recovery token rejected: %v", err)
	}
}

// TestStartupOutageVariants table-tests malformed/no-key JWKS and discovery
// faults, each of which must leave the validator not-ready until recovered.
func TestStartupOutageVariants(t *testing.T) {
	cases := []struct {
		name   string
		fault  testutil.FaultMode
		useURL bool // leave JWKSURL empty to force discovery
	}{
		{"JWKS 500", testutil.FaultJWKS500, false},
		{"JWKS no keys", testutil.FaultJWKSNoKey, false},
		{"JWKS malformed", testutil.FaultJWKSMalformed, false},
		{"discovery 500", testutil.FaultDiscovery500, true},
		{"discovery malformed", testutil.FaultDiscoveryMalformed, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := testutil.MustNewMockOIDCServer(nil)
			defer mock.Close()
			mock.SetFault(tc.fault)
			v := newTestValidator(t, mock, func(o *Options) {
				if tc.useURL {
					o.JWKSURL = ""
				}
				o.JWKSRefreshInterval = 40 * time.Millisecond
			})
			if tc.useURL {
				// Discovery faults never reach the JWKS endpoint; give the
				// retry loop a bounded grace period before asserting readiness.
				time.Sleep(200 * time.Millisecond)
			} else if !waitFor(t, 2*time.Second, func() bool {
				return mock.Requests.Count() >= 1
			}) {
				t.Fatal("no JWKS fetch attempted")
			}
			if v.Ready() {
				t.Fatal("validator became ready despite fault")
			}
			mock.SetFault(testutil.FaultNone)
			waitReady(t, v)
			tok := mintValid(t, mock, nil)
			if _, err := v.ParseAndValidate(tok); err != nil {
				t.Fatalf("after recovery token rejected: %v", err)
			}
		})
	}
}

// TestFetchTimeoutMarksNotReady ensures a slow JWKS endpoint times out and
// leaves the validator not-ready until it responds fast enough.
func TestFetchTimeoutMarksNotReady(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	mock.SetJWKSDelay(500 * time.Millisecond)

	v := newTestValidator(t, mock, func(o *Options) {
		o.FetchTimeout = 40 * time.Millisecond
		o.JWKSRefreshInterval = 40 * time.Millisecond
	})
	if !waitFor(t, 2*time.Second, func() bool { return mock.Requests.Count() >= 1 }) {
		t.Fatal("no JWKS fetch attempted")
	}
	if v.Ready() {
		t.Fatal("validator must not become ready when fetches time out")
	}
	mock.SetJWKSDelay(0)
	waitReady(t, v)
	tok := mintValid(t, mock, nil)
	if _, err := v.ParseAndValidate(tok); err != nil {
		t.Fatalf("after endpoint recovers token rejected: %v", err)
	}
}

// TestRuntimeOutageRetainsCacheAndRecovers covers TC-AUTH-15.
func TestRuntimeOutageRetainsCacheAndRecovers(t *testing.T) {
	oldRetry, oldStale := failureRetryDelay, staleRetryThreshold
	failureRetryDelay, staleRetryThreshold = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() {
		failureRetryDelay, staleRetryThreshold = oldRetry, oldStale
	})

	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = 80 * time.Millisecond
		o.JWKSMinRefreshCooldown = 20 * time.Millisecond
	})
	waitReady(t, v)
	baseline := mock.Requests.Count()

	oldKey, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	oldToken := mintValid(t, mock, nil)
	if _, err := v.ParseAndValidate(oldToken); err != nil {
		t.Fatalf("pre-outage token rejected: %v", err)
	}

	// Outage: background refreshes start failing while the cached keys stay.
	mock.SetFault(testutil.FaultJWKS500)
	if !waitFor(t, 3*time.Second, func() bool {
		return mock.Requests.Count() >= baseline+2
	}) {
		t.Fatal("background refresh attempts did not fail during simulated outage")
	}
	if !v.Ready() {
		t.Fatal("service must remain ready during JWKS outage (cached keys)")
	}
	if _, err := v.ParseAndValidate(oldToken); err != nil {
		t.Fatalf("cached-key token rejected during outage: %v", err)
	}
	bogus := testutil.MustNewRSAKeyPair()
	unknownTok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      bogus,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})
	if _, err := v.ParseAndValidate(unknownTok); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unknown kid during outage err = %v, want ErrInvalidSignature", err)
	}

	// Recovery with key rotation.
	mock.SetFault(testutil.FaultNone)
	newKey := testutil.MustNewRSAKeyPair()
	mock.Keys().Rotate(oldKey.KID, newKey)
	newTok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      newKey,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})

	var lastErr error
	accepted := waitFor(t, 3*time.Second, func() bool {
		_, lastErr = v.ParseAndValidate(newTok)
		return lastErr == nil
	})
	if !accepted {
		t.Fatalf("new-kid token not accepted after recovery: %v", lastErr)
	}
	if _, err := v.ParseAndValidate(oldToken); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("rotated-out key token err = %v, want ErrInvalidSignature", err)
	}
}

// TestDiscoveryFallback verifies JWKS discovery via issuer_url when
// jwks_url is omitted.
func TestDiscoveryFallback(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSURL = ""
	})
	waitReady(t, v)
	tok := mintValid(t, mock, nil)
	if _, err := v.ParseAndValidate(tok); err != nil {
		t.Fatalf("token rejected with discovered JWKS: %v", err)
	}
	if mock.Requests.Count() != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", mock.Requests.Count())
	}
}

// TestStaleKidSameKIDRotatedKey verifies signature-failure-triggered refresh:
// same kid, new key material. The cache keeps the old key until a refresh
// succeeds; after the stale retry threshold allows a refresh, the new key is
// accepted.
func TestStaleKidSameKIDRotatedKey(t *testing.T) {
	oldStale := staleRetryThreshold
	staleRetryThreshold = 20 * time.Millisecond
	t.Cleanup(func() { staleRetryThreshold = oldStale })

	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	v := newTestValidator(t, mock, func(o *Options) {
		o.JWKSRefreshInterval = time.Hour
		o.JWKSMinRefreshCooldown = 10 * time.Second
	})
	waitReady(t, v)

	oldKey, err := mock.SigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	// Same kid, different key material.
	replacement := testutil.MustNewRSAKeyPair()
	sameKIDKey := &testutil.RSAKeyPair{
		PrivateKey: replacement.PrivateKey,
		PublicKey:  replacement.PublicKey,
		KID:        oldKey.KID,
	}
	mock.Keys().AddKey(sameKIDKey)

	tok := testutil.MustMintToken(testutil.TokenOptions{
		Key:      sameKIDKey,
		Issuer:   mock.URL(),
		Audience: []string{testAudience},
		Subject:  testSubject,
	})
	// Wait past the stale-retry threshold so the signature failure waives the
	// 10s cooldown and triggers a refresh.
	time.Sleep(40 * time.Millisecond)
	if _, err := v.ParseAndValidate(tok); err != nil {
		t.Fatalf("re-provisioned same-kid key token rejected: %v", err)
	}
}

func TestCloseIdempotent(t *testing.T) {
	mock := testutil.MustNewMockOIDCServer(nil)
	defer mock.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v := New(ctx, Options{
		IssuerURL: mock.URL(),
		JWKSURL:   mock.JWKSURL(),
		Audiences: []string{testAudience},
	}, slog.New(testutil.Discard()))
	waitReady(t, v)
	v.Close()
	v.Close()
}
