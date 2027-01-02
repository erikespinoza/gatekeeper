package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/erikespinoza/gatekeeper/internal/tlsx"
)

const (
	oidcStateTTL       = 10 * time.Minute
	maxPendingAuths    = 1024
	defaultOIDCTimeout = 10 * time.Second
)

var (
	DefaultOIDCScopes = []string{"openid", "email", "profile", "groups"}

	ErrInvalidState      = errors.New("invalid or expired OIDC state")
	ErrInvalidIDToken    = errors.New("invalid OIDC ID token")
	ErrUnknownKey        = errors.New("signing key not found in JWKS")
	ErrUserInfoRejected  = errors.New("OIDC userinfo validation failed")
	ErrUserInfoTransient = errors.New("OIDC userinfo temporarily unavailable")
)

// OIDCConfig configures an OIDCProvider compatible with any standard OIDC IdP.
type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string
	CACertFile   string
	Timeout      time.Duration
	HTTPClient   *http.Client
}

// DiscoveryDoc holds standard OIDC discovery metadata.
type DiscoveryDoc struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// OIDCIdentity holds verified identity claims from an ID token or userinfo call.
type OIDCIdentity struct {
	Subject     string
	Email       string
	Groups      []string
	AccessToken string
	ExpiresAt   time.Time
}

type pendingAuth struct {
	nonce        string
	codeVerifier string
	returnTo     string
	redirectURI  string
	expiresAt    time.Time
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// OIDCProvider implements standard OIDC Auth Code + PKCE (S256), JWKS
// signature verification, and userinfo verification on connect.
type OIDCProvider struct {
	cfg        OIDCConfig
	httpClient *http.Client
	disc       DiscoveryDoc
	now        func() time.Time

	mu      sync.Mutex
	pending map[string]pendingAuth
	keys    map[string]crypto.PublicKey
}

// SanitizeReturnTo permits only relative paths beginning with a single '/'.
// It rejects backslashes, control characters, protocol-relative URLs, and
// any absolute URL with a scheme or host.
func SanitizeReturnTo(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	if strings.ContainsRune(raw, '\\') {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return raw
}

// NewOIDCProvider performs OIDC discovery and fetches the initial JWKS.
func NewOIDCProvider(ctx context.Context, cfg OIDCConfig) (*OIDCProvider, error) {
	if cfg.IssuerURL == "" || cfg.ClientID == "" {
		return nil, errors.New("issuer_url and client_id are required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = append([]string(nil), DefaultOIDCScopes...)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultOIDCTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		pool, err := tlsx.LoadCertPool(nonEmptySlice(cfg.CACertFile))
		if err != nil {
			return nil, err
		}
		client = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: tlsx.NewClientConfig(pool),
			},
			CheckRedirect: tlsx.CheckHTTPSRedirect,
			Timeout:       cfg.Timeout,
		}
	}
	discURL := strings.TrimRight(cfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery %q: %w", discURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned status %d", resp.StatusCode)
	}
	var disc DiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&disc); err != nil {
		return nil, fmt.Errorf("decode discovery doc: %w", err)
	}
	if disc.Issuer == "" || disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		return nil, errors.New("OIDC discovery doc missing required endpoints")
	}
	if strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(cfg.IssuerURL, "/") {
		return nil, fmt.Errorf("OIDC discovery issuer %q does not match configured issuer_url %q", disc.Issuer, cfg.IssuerURL)
	}
	for name, endpoint := range map[string]string{
		"authorization_endpoint": disc.AuthorizationEndpoint,
		"token_endpoint":         disc.TokenEndpoint,
		"jwks_uri":               disc.JWKSURI,
		"userinfo_endpoint":      disc.UserInfoEndpoint,
	} {
		if endpoint == "" && name == "userinfo_endpoint" {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(endpoint)), "https://") {
			return nil, fmt.Errorf("OIDC discovery %s %q must use https://", name, endpoint)
		}
	}
	p := &OIDCProvider{
		cfg:        cfg,
		httpClient: client,
		disc:       disc,
		now:        time.Now,
		pending:    make(map[string]pendingAuth),
		keys:       make(map[string]crypto.PublicKey),
	}
	if err := p.refreshJWKS(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// StartAuth generates CSPRNG state and nonce. For public clients (no
// ClientSecret), it also generates an S256 PKCE challenge; confidential clients
// with a ClientSecret omit PKCE for compatibility with IdPs such as Keymaster.
func (p *OIDCProvider) StartAuth(returnTo, redirectURI string) (string, error) {
	if redirectURI == "" {
		redirectURI = p.cfg.RedirectURI
	}
	state, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	var verifier, challenge string
	if p.cfg.ClientSecret == "" {
		verifier, err = randomURLToken(32)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(verifier))
		challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	now := p.now().UTC()
	p.mu.Lock()
	for k, v := range p.pending {
		if !v.expiresAt.After(now) {
			delete(p.pending, k)
		}
	}
	if len(p.pending) >= maxPendingAuths {
		p.mu.Unlock()
		return "", errors.New("too many pending OIDC logins")
	}
	p.pending[state] = pendingAuth{
		nonce:        nonce,
		codeVerifier: verifier,
		returnTo:     SanitizeReturnTo(returnTo),
		redirectURI:  redirectURI,
		expiresAt:    now.Add(oidcStateTTL),
	}
	p.mu.Unlock()

	authURL, err := url.Parse(p.disc.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	if challenge != "" {
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

// HandleCallback consumes state once, exchanges code with PKCE code_verifier,
// verifies the ID token against JWKS, and returns identity + sanitized returnTo.
func (p *OIDCProvider) HandleCallback(ctx context.Context, code, state string) (*OIDCIdentity, string, error) {
	if code == "" || state == "" {
		return nil, "", ErrInvalidState
	}
	now := p.now().UTC()
	p.mu.Lock()
	pa, ok := p.pending[state]
	if ok {
		delete(p.pending, state)
	}
	p.mu.Unlock()
	if !ok || !pa.expiresAt.After(now) {
		return nil, "", ErrInvalidState
	}

	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {pa.redirectURI},
	}
	if pa.codeVerifier != "" {
		form.Set("code_verifier", pa.codeVerifier)
	}
	useBasic := p.cfg.ClientSecret != "" && !p.prefersClientSecretPost()
	if !useBasic {
		form.Set("client_id", p.cfg.ClientID)
		if p.cfg.ClientSecret != "" {
			form.Set("client_secret", p.cfg.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if useBasic {
		req.SetBasicAuth(p.cfg.ClientID, p.cfg.ClientSecret)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		msg := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(body), "\r", " "), "\n", " "))
		if msg != "" {
			return nil, "", fmt.Errorf("token endpoint returned status %d: %s", resp.StatusCode, msg)
		}
		return nil, "", fmt.Errorf("token endpoint returned status %d", resp.StatusCode)
	}
	var tokenResp struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResp); err != nil {
		return nil, "", fmt.Errorf("decode token response: %w", err)
	}
	if tokenResp.IDToken == "" {
		return nil, "", ErrInvalidIDToken
	}

	ident, err := p.verifyIDToken(ctx, tokenResp.IDToken, pa.nonce, now)
	if err != nil {
		return nil, "", err
	}
	ident.AccessToken = tokenResp.AccessToken
	return ident, pa.returnTo, nil
}

func (p *OIDCProvider) prefersClientSecretPost() bool {
	if len(p.disc.TokenEndpointAuthMethodsSupported) == 0 {
		return false
	}
	hasPost := false
	for _, m := range p.disc.TokenEndpointAuthMethodsSupported {
		if m == "client_secret_basic" {
			return false
		}
		if m == "client_secret_post" {
			hasPost = true
		}
	}
	return hasPost
}

// VerifyUserInfo validates an OIDC access token against the issuer's userinfo
// endpoint. Called once per new /v4/connect when verify_userinfo_on_connect is true.
func (p *OIDCProvider) VerifyUserInfo(ctx context.Context, accessToken string) (*OIDCIdentity, error) {
	if p.disc.UserInfoEndpoint == "" {
		return nil, fmt.Errorf("%w: issuer discovery missing userinfo_endpoint", ErrUserInfoRejected)
	}
	if accessToken == "" {
		return nil, fmt.Errorf("%w: empty access token", ErrUserInfoRejected)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.disc.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUserInfoTransient, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, fmt.Errorf("%w: status %d", ErrUserInfoTransient, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrUserInfoRejected, resp.StatusCode)
	}
	var info struct {
		Sub    string   `json:"sub"`
		Email  string   `json:"email"`
		Groups []string `json:"groups"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, fmt.Errorf("%w: decode error: %v", ErrUserInfoRejected, err)
	}
	if info.Sub == "" {
		return nil, fmt.Errorf("%w: missing sub claim", ErrUserInfoRejected)
	}
	return &OIDCIdentity{
		Subject: info.Sub,
		Email:   info.Email,
		Groups:  info.Groups,
	}, nil
}

func (p *OIDCProvider) verifyIDToken(ctx context.Context, rawJWT, expectedNonce string, now time.Time) (*OIDCIdentity, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed JWT", ErrInvalidIDToken)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: bad header encoding", ErrInvalidIDToken)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("%w: bad header JSON", ErrInvalidIDToken)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature encoding", ErrInvalidIDToken)
	}
	pub, err := p.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	if err := verifyJWTSig(hdr.Alg, pub, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIDToken, err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: bad payload encoding", ErrInvalidIDToken)
	}
	var claims struct {
		Iss    string          `json:"iss"`
		Sub    string          `json:"sub"`
		Aud    json.RawMessage `json:"aud"`
		Azp    string          `json:"azp"`
		Iat    int64           `json:"iat"`
		Exp    int64           `json:"exp"`
		Nonce  string          `json:"nonce"`
		Email  string          `json:"email"`
		Groups []string        `json:"groups"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("%w: bad payload JSON", ErrInvalidIDToken)
	}
	if claims.Iss != p.disc.Issuer {
		return nil, fmt.Errorf("%w: issuer mismatch", ErrInvalidIDToken)
	}
	audOK, audCount := audContains(claims.Aud, p.cfg.ClientID)
	if !audOK {
		return nil, fmt.Errorf("%w: audience mismatch", ErrInvalidIDToken)
	}
	if claims.Azp != "" && claims.Azp != p.cfg.ClientID {
		return nil, fmt.Errorf("%w: authorized party mismatch", ErrInvalidIDToken)
	}
	if audCount > 1 && claims.Azp == "" {
		return nil, fmt.Errorf("%w: missing azp for multi-audience token", ErrInvalidIDToken)
	}
	if claims.Iat > 0 && time.Unix(claims.Iat, 0).UTC().After(now.Add(5*time.Minute)) {
		return nil, fmt.Errorf("%w: token issued in the future", ErrInvalidIDToken)
	}
	exp := time.Unix(claims.Exp, 0).UTC()
	if !exp.After(now) {
		return nil, fmt.Errorf("%w: token expired", ErrInvalidIDToken)
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrInvalidIDToken)
	}
	if claims.Sub == "" {
		return nil, fmt.Errorf("%w: empty subject", ErrInvalidIDToken)
	}
	return &OIDCIdentity{
		Subject:   claims.Sub,
		Email:     claims.Email,
		Groups:    claims.Groups,
		ExpiresAt: exp,
	}, nil
}

func (p *OIDCProvider) lookupKey(ctx context.Context, kid string) (crypto.PublicKey, error) {
	p.mu.Lock()
	pub, ok := p.keys[kid]
	if !ok && kid == "" && len(p.keys) == 1 {
		for _, k := range p.keys {
			pub, ok = k, true
		}
	}
	p.mu.Unlock()
	if ok {
		return pub, nil
	}
	if err := p.refreshJWKS(ctx); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pub, ok = p.keys[kid]
	if !ok && kid == "" && len(p.keys) == 1 {
		for _, k := range p.keys {
			return k, nil
		}
	}
	if !ok {
		return nil, ErrUnknownKey
	}
	return pub, nil
}

func (p *OIDCProvider) refreshJWKS(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.disc.JWKSURI, nil)
	if err != nil {
		return err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("JWKS fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS returned status %d", resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return fmt.Errorf("decode JWKS: %w", err)
	}
	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pub, err := parseJWK(k); err == nil {
			parsed[k.Kid] = pub
		}
	}
	if len(parsed) == 0 {
		return errors.New("JWKS contained no usable signing keys")
	}
	p.mu.Lock()
	p.keys = parsed
	p.mu.Unlock()
	return nil
}

func parseJWK(k jwk) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		var e int
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}, nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func verifyJWTSig(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA")
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig)
	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P256() || len(sig) != 64 {
			return errors.New("invalid ES256 key or signature length")
		}
		h := sha256.Sum256(signingInput)
		if !ecdsa.Verify(ecPub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("ES256 signature verification failed")
		}
		return nil
	case "ES384":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub.Curve != elliptic.P384() || len(sig) != 96 {
			return errors.New("invalid ES384 key or signature length")
		}
		h := sha512.Sum384(signingInput)
		if !ecdsa.Verify(ecPub, h[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			return errors.New("ES384 signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT alg %q", alg)
	}
}

func audContains(raw json.RawMessage, clientID string) (bool, int) {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == clientID, 1
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		for _, a := range multi {
			if a == clientID {
				return true, len(multi)
			}
		}
		return false, len(multi)
	}
	return false, 0
}

func randomURLToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}
