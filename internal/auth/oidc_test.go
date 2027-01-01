package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func signES256JWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": kid})
	payJSON, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign() error = %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCProvider_PKCEAndUserInfo(t *testing.T) {
	signingKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	var srv *httptest.Server
	var lastNonce string
	userInfoStatus := http.StatusOK
	var overrideToken func(nonce string) string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DiscoveryDoc{
			Issuer:                srv.URL,
			AuthorizationEndpoint: srv.URL + "/authorize",
			TokenEndpoint:         srv.URL + "/token",
			UserInfoEndpoint:      srv.URL + "/userinfo",
			JWKSURI:               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		x, y := make([]byte, 32), make([]byte, 32)
		signingKey.PublicKey.X.FillBytes(x)
		signingKey.PublicKey.Y.FillBytes(y)
		_ = json.NewEncoder(w).Encode(jwksDoc{Keys: []jwk{{
			Kty: "EC", Kid: "k1", Use: "sig", Crv: "P-256",
			X: base64.RawURLEncoding.EncodeToString(x),
			Y: base64.RawURLEncoding.EncodeToString(y),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "gatekeeper" || pass != "test-secret" {
			http.Error(w, "invalid client auth", http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("code_verifier") != "" {
			http.Error(w, "unexpected PKCE verifier for confidential client", http.StatusBadRequest)
			return
		}
		tok := ""
		if overrideToken != nil {
			tok = overrideToken(lastNonce)
		} else {
			tok = signES256JWT(t, signingKey, "k1", map[string]any{
				"iss": srv.URL, "sub": "u1", "aud": "gatekeeper",
				"exp": time.Now().Add(time.Hour).Unix(), "nonce": lastNonce,
				"email": "eespinoza@example.org", "groups": []string{"ops"},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token":     tok,
			"access_token": "tok-valid",
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-valid" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if userInfoStatus != http.StatusOK {
			w.WriteHeader(userInfoStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": "u1", "email": "eespinoza@example.org", "groups": []string{"ops"},
		})
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	p, err := NewOIDCProvider(context.Background(), OIDCConfig{
		IssuerURL: srv.URL, ClientID: "gatekeeper", ClientSecret: "test-secret", RedirectURI: "https://relay/oidc/callback", HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCProvider() error = %v", err)
	}
	start := func(ret string) string {
		raw, err := p.StartAuth(ret, "")
		if err != nil {
			t.Fatalf("StartAuth() error = %v", err)
		}
		u, _ := url.Parse(raw)
		if u.Query().Get("code_challenge") != "" {
			t.Fatalf("unexpected code_challenge for confidential client")
		}
		lastNonce = u.Query().Get("nonce")
		return u.Query().Get("state")
	}

	st := start("/v4/connect")
	ident, ret, err := p.HandleCallback(context.Background(), "code1", st)
	if err != nil || ident.Email != "eespinoza@example.org" || ident.AccessToken != "tok-valid" || ret != "/v4/connect" {
		t.Fatalf("HandleCallback() = (%+v, %q, %v)", ident, ret, err)
	}
	if _, _, err := p.HandleCallback(context.Background(), "code1", st); !errors.Is(err, ErrInvalidState) {
		t.Errorf("replay state err = %v, want ErrInvalidState", err)
	}

	// VerifyUserInfo succeeds while upstream is valid, fails when revoked.
	if ui, err := p.VerifyUserInfo(context.Background(), ident.AccessToken); err != nil || ui.Subject != "u1" {
		t.Fatalf("VerifyUserInfo(valid) = (%+v, %v)", ui, err)
	}
	userInfoStatus = http.StatusUnauthorized
	if _, err := p.VerifyUserInfo(context.Background(), ident.AccessToken); !errors.Is(err, ErrUserInfoRejected) {
		t.Errorf("VerifyUserInfo(revoked) err = %v, want ErrUserInfoRejected", err)
	}

	// Untrusted JWT signature rejected.
	overrideToken = func(nonce string) string {
		return signES256JWT(t, wrongKey, "k1", map[string]any{
			"iss": srv.URL, "sub": "u1", "aud": "gatekeeper",
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		})
	}
	if _, _, err := p.HandleCallback(context.Background(), "c", start("/")); !errors.Is(err, ErrInvalidIDToken) {
		t.Errorf("untrusted sig err = %v, want ErrInvalidIDToken", err)
	}

	// Mismatched azp rejected.
	overrideToken = func(nonce string) string {
		return signES256JWT(t, signingKey, "k1", map[string]any{
			"iss": srv.URL, "sub": "u1", "aud": "gatekeeper", "azp": "other-client",
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		})
	}
	if _, _, err := p.HandleCallback(context.Background(), "c", start("/")); !errors.Is(err, ErrInvalidIDToken) {
		t.Errorf("mismatched azp err = %v, want ErrInvalidIDToken", err)
	}

	// Multi-audience token without azp rejected.
	overrideToken = func(nonce string) string {
		return signES256JWT(t, signingKey, "k1", map[string]any{
			"iss": srv.URL, "sub": "u1", "aud": []string{"gatekeeper", "other"},
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		})
	}
	if _, _, err := p.HandleCallback(context.Background(), "c", start("/")); !errors.Is(err, ErrInvalidIDToken) {
		t.Errorf("multi-aud missing azp err = %v, want ErrInvalidIDToken", err)
	}

	// Multi-audience token with matching azp accepted.
	overrideToken = func(nonce string) string {
		return signES256JWT(t, signingKey, "k1", map[string]any{
			"iss": srv.URL, "sub": "u1", "aud": []string{"gatekeeper", "other"}, "azp": "gatekeeper",
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		})
	}
	if _, _, err := p.HandleCallback(context.Background(), "c", start("/")); err != nil {
		t.Errorf("multi-aud matching azp err = %v, want nil", err)
	}

	// Token with iat > 5m in the future rejected.
	overrideToken = func(nonce string) string {
		return signES256JWT(t, signingKey, "k1", map[string]any{
			"iss": srv.URL, "sub": "u1", "aud": "gatekeeper",
			"iat": time.Now().Add(10 * time.Minute).Unix(),
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
		})
	}
	if _, _, err := p.HandleCallback(context.Background(), "c", start("/")); !errors.Is(err, ErrInvalidIDToken) {
		t.Errorf("future iat err = %v, want ErrInvalidIDToken", err)
	}

	for _, bad := range []string{"", "//evil.com", `/\evil.com`, "/foo\r\nbar", "/ok\x00bad", "https://evil.com"} {
		if got := SanitizeReturnTo(bad); got != "/" {
			t.Errorf("SanitizeReturnTo(%q) = %q, want /", bad, got)
		}
	}
	if got := SanitizeReturnTo("/cookie?ext=abc&path=html/nassh.html"); got != "/cookie?ext=abc&path=html/nassh.html" {
		t.Errorf("SanitizeReturnTo(valid) = %q", got)
	}

	// HTTP 503 on userinfo returns ErrUserInfoTransient, distinct from ErrUserInfoRejected.
	userInfoStatus = http.StatusServiceUnavailable
	if _, err := p.VerifyUserInfo(context.Background(), ident.AccessToken); !errors.Is(err, ErrUserInfoTransient) {
		t.Errorf("VerifyUserInfo(503) err = %v, want ErrUserInfoTransient", err)
	}
}

func TestNewOIDCProvider_RejectsNonHTTPSEndpoints(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(DiscoveryDoc{
			Issuer:                srv.URL,
			AuthorizationEndpoint: "http://insecure.example/auth",
			TokenEndpoint:         srv.URL + "/token",
			UserInfoEndpoint:      srv.URL + "/userinfo",
			JWKSURI:               srv.URL + "/jwks",
		})
	}))
	defer srv.Close()

	_, err := NewOIDCProvider(context.Background(), OIDCConfig{
		IssuerURL:  srv.URL,
		ClientID:   "gatekeeper",
		HTTPClient: srv.Client(),
	})
	if err == nil {
		t.Fatal("expected error for non-HTTPS authorization_endpoint, got nil")
	}
}
