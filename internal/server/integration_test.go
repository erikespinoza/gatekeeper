package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/erikespinoza/gatekeeper/internal/audit"
	"github.com/erikespinoza/gatekeeper/internal/auth"
	"github.com/erikespinoza/gatekeeper/internal/authz"
	"github.com/erikespinoza/gatekeeper/internal/config"
	"github.com/erikespinoza/gatekeeper/internal/httpx"
	"github.com/erikespinoza/gatekeeper/internal/relayv4"
	"github.com/erikespinoza/gatekeeper/internal/tlsx"
)

func testCerts(t *testing.T) (caPool *x509.CertPool, serverCert, clientCert tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, ips []net.IP) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			IPAddresses:  ips,
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(2 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	serverCert = makeLeaf(2, "127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	clientCert = makeLeaf(3, "alice", x509.ExtKeyUsageClientAuth, nil)
	return caPool, serverCert, clientCert
}

func TestEndToEnd_MTLS_RBAC_RelayV4(t *testing.T) {
	caPool, serverCert, clientCert := testCerts(t)

	// Start loopback TCP echo server (simulating sshd).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	pol, err := authz.ParsePolicy([]byte(`
allowed_ports: [` + echoPortStr + `]
users:
  alice:
    groups: ["dev"]
rules:
  - subjects: ["@dev"]
    targets: ["127.0.0.1"]
`))
	if err != nil {
		t.Fatal(err)
	}
	az, err := authz.NewAuthorizer(pol, nil)
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf bytes.Buffer
	metrics := &httpx.Metrics{}
	cfg := config.Defaults()
	allowlist, _ := httpx.ParseAllowlist(nil)

	srv := &Server{
		Config:     cfg,
		Sessions:   auth.NewSessionStore(),
		Authorizer: az,
		Relay:      relayv4.NewManager(10, time.Minute, 5*time.Second),
		Audit:      audit.New(&auditBuf),
		Metrics:    metrics,
		Allowlist:  allowlist,
		Ready:      func() bool { return true },
	}

	mainSrv := httptest.NewUnstartedServer(srv.MainHandler())
	mainTLS := tlsx.NewServerConfig(tls.NoClientCert, nil)
	mainTLS.Certificates = []tls.Certificate{serverCert}
	mainSrv.TLS = mainTLS
	mainSrv.StartTLS()
	defer mainSrv.Close()
	cfg.Server.RelayEndpoint = mainSrv.URL

	mtlsSrv := httptest.NewUnstartedServer(srv.MTLSHandler())
	mtlsTLS := tlsx.NewServerConfig(tls.RequireAndVerifyClientCert, caPool)
	mtlsTLS.Certificates = []tls.Certificate{serverCert}
	mtlsSrv.TLS = mtlsTLS
	mtlsSrv.StartTLS()
	defer mtlsSrv.Close()

	// 1. Obtain session via mTLS /cookie.
	clientTLS := tlsx.NewClientConfig(caPool)
	clientTLS.Certificates = []tls.Certificate{clientCert}
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}
	resp, err := httpClient.Get(mtlsSrv.URL + "/cookie")
	if err != nil {
		t.Fatalf("mTLS /cookie failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/cookie status = %d, want 200", resp.StatusCode)
	}
	var cr cookieResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		t.Fatalf("decode /cookie: %v", err)
	}
	if cr.Identity != "alice" || cr.SessionID == "" {
		t.Fatalf("unexpected cookie response: %+v", cr)
	}

	// 2. Verify RBAC denies disallowed host.
	u, _ := url.Parse(mainSrv.URL)
	u.Scheme = "wss"
	u.Path = "/v4/connect"
	u.RawQuery = "host=forbidden.example.org&port=" + echoPortStr
	dialer := websocket.Dialer{
		TLSClientConfig:  clientTLS,
		HandshakeTimeout: 5 * time.Second,
		Subprotocols:     []string{"ssh"},
	}
	hdr := http.Header{"X-Gatekeeper-Session": {cr.SessionID}}
	if _, wsResp, err := dialer.Dial(u.String(), hdr); err == nil || wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed host, got err=%v resp=%v", err, wsResp)
	}

	// 3. Verify RBAC allows loopback echo and round-trips payload over corp-relay-v4.
	u.RawQuery = "host=" + echoHost + "&port=" + strconv.Itoa(echoPort)
	ws, _, err := dialer.Dial(u.String(), hdr)
	if err != nil {
		t.Fatalf("allowed /v4/connect dial failed: %v", err)
	}
	defer ws.Close()

	// Read CONNECT_SUCCESS, send DATA, read echoed DATA.
	_, raw, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read CONNECT_SUCCESS: %v", err)
	}
	cmd, err := relayv4.Unmarshal(raw)
	if err != nil {
		t.Fatalf("unmarshal CONNECT_SUCCESS: %v", err)
	}
	if cmd.Tag() != relayv4.TagConnectSuccess {
		t.Fatalf("got tag %v, want CONNECT_SUCCESS", cmd.Tag())
	}

	var buf bytes.Buffer
	if err := relayv4.Data([]byte("hello-gatekeeper")).Write(&buf); err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	var echoCmd relayv4.Command
	for {
		_, raw, err = ws.ReadMessage()
		if err != nil {
			t.Fatalf("read echoed DATA: %v", err)
		}
		echoCmd, err = relayv4.Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if echoCmd.Tag() == relayv4.TagAck {
			continue
		}
		break
	}
	dataCmd, ok := echoCmd.(relayv4.Data)
	if !ok || string(dataCmd) != "hello-gatekeeper" {
		t.Fatalf("unexpected echo: %#v", echoCmd)
	}

	if metrics.AuthSuccessMTLS.Load() != 1 || metrics.AuthzAllow.Load() != 1 || metrics.AuthzDeny.Load() != 1 {
		t.Fatalf("unexpected metrics: mtls=%d allow=%d deny=%d",
			metrics.AuthSuccessMTLS.Load(), metrics.AuthzAllow.Load(), metrics.AuthzDeny.Load())
	}
}

func TestIsAllowedOrigin(t *testing.T) {
	cfg := config.Defaults()
	cfg.Server.RelayEndpoint = "https://relay.example.org"
	cfg.Server.AllowedExtensionIDs = []string{"goodext"}
	s := &Server{Config: cfg}

	cases := []struct {
		name       string
		origin     string
		allowEmpty bool
		want       bool
	}{
		{"exact relay origin", "https://relay.example.org", false, true},
		{"explicit default https port", "https://relay.example.org:443", false, true},
		{"subdomain suffix spoof", "https://relay.example.org.attacker.net", false, false},
		{"query spoof", "https://attacker.net/?relay.example.org", false, false},
		{"scheme downgrade", "http://relay.example.org", false, false},
		{"allowed chrome extension", "chrome-extension://goodext", false, true},
		{"unlisted chrome extension", "chrome-extension://evil", false, false},
		{"empty origin browser denied", "", false, false},
		{"empty origin mtls header allowed", "", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://relay.example.org/v4/connect", nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if got := s.isAllowedOrigin(req, tc.allowEmpty); got != tc.want {
				t.Fatalf("isAllowedOrigin(%q, allowEmpty=%v) = %v, want %v", tc.origin, tc.allowEmpty, got, tc.want)
			}
		})
	}
}

func TestHandleMainCookie_NasshContract(t *testing.T) {
	cfg := config.Defaults()
	cfg.Server.RelayEndpoint = "https://relay.example.org:443"
	cfg.Server.AllowedExtensionIDs = []string{"goodext"}
	sessions := auth.NewSessionStore()
	sess, err := sessions.Create(auth.Session{
		Identity:   "alice",
		AuthMethod: "oidc",
		ExpiresAt:  time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Config:   cfg,
		Sessions: sessions,
	}

	// Unlisted extension ID rejected.
	reqBadExt := httptest.NewRequest(http.MethodGet, "/cookie?ext=badext&path=html/nassh_google_relay.html", nil)
	reqBadExt.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	recBadExt := httptest.NewRecorder()
	s.handleMainCookie(recBadExt, reqBadExt)
	if recBadExt.Code != http.StatusForbidden {
		t.Fatalf("unlisted ext status = %d, want 403", recBadExt.Code)
	}

	// Path traversal rejected.
	reqBadPath := httptest.NewRequest(http.MethodGet, "/cookie?ext=goodext&path=../evil.html", nil)
	reqBadPath.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	recBadPath := httptest.NewRecorder()
	s.handleMainCookie(recBadPath, reqBadPath)
	if recBadPath.Code != http.StatusBadRequest {
		t.Fatalf("traversal path status = %d, want 400", recBadPath.Code)
	}

	// v2 direct returns XSSI prefix + JSON endpoint.
	reqDirect := httptest.NewRequest(http.MethodGet, "/cookie?ext=goodext&path=html/nassh_google_relay.html&version=2&method=direct", nil)
	reqDirect.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	recDirect := httptest.NewRecorder()
	s.handleMainCookie(recDirect, reqDirect)
	if recDirect.Code != http.StatusOK || !bytes.HasPrefix(recDirect.Body.Bytes(), []byte(")]}'\n")) {
		t.Fatalf("v2 direct got status=%d body=%q", recDirect.Code, recDirect.Body.String())
	}

	// v2 js-redirect returns HTML redirecting back to allowed chrome-extension:// origin.
	reqJS := httptest.NewRequest(http.MethodGet, "/cookie?ext=goodext&path=html/nassh_google_relay.html&version=2&method=js-redirect", nil)
	reqJS.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	recJS := httptest.NewRecorder()
	s.handleMainCookie(recJS, reqJS)
	if recJS.Code != http.StatusOK || !bytes.Contains(recJS.Body.Bytes(), []byte("chrome-extension://goodext/html/nassh_google_relay.html#")) {
		t.Fatalf("v2 js-redirect got status=%d body=%q", recJS.Code, recJS.Body.String())
	}

	// v1 redirect returns 302 Location to chrome-extension:// with user@endpoint fragment.
	reqV1 := httptest.NewRequest(http.MethodGet, "/cookie?ext=goodext&path=html/nassh_google_relay.html", nil)
	reqV1.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	recV1 := httptest.NewRecorder()
	s.handleMainCookie(recV1, reqV1)
	if loc := recV1.Header().Get("Location"); recV1.Code != http.StatusFound || loc != "chrome-extension://goodext/html/nassh_google_relay.html#alice@relay.example.org:443" {
		t.Fatalf("v1 redirect got status=%d location=%q", recV1.Code, loc)
	}
}

func TestHandleMTLSCookie_Renew(t *testing.T) {
	now := time.Now().UTC()
	caPool, serverCert, aliceCert := testCerts(t)
	aliceLeaf, err := x509.ParseCertificate(aliceCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	// Build a second client cert for bob.
	bobKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bobTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "bob"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	bobDER, _ := x509.CreateCertificate(rand.Reader, bobTmpl, bobTmpl, &bobKey.PublicKey, bobKey)
	bobLeaf, _ := x509.ParseCertificate(bobDER)

	_ = caPool
	_ = serverCert

	cfg := config.Defaults()
	cfg.Server.RelayEndpoint = "https://relay.example.org"
	cfg.Server.MaxSessionAge = 16 * time.Hour
	sessions := auth.NewSessionStore()
	orig, err := sessions.Create(auth.Session{
		Identity:   "alice",
		AuthMethod: "mtls",
		CreatedAt:  now,
		ExpiresAt:  now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Config:   cfg,
		Sessions: sessions,
		now:      func() time.Time { return now },
	}

	// Matching CN extends expiry in place.
	reqOK := httptest.NewRequest(http.MethodGet, "/cookie", nil)
	reqOK.Header.Set("X-Gatekeeper-Session", orig.ID)
	reqOK.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{aliceLeaf}}}
	recOK := httptest.NewRecorder()
	s.handleMTLSCookie(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("renew status = %d, want 200", recOK.Code)
	}
	got, err := sessions.Get(orig.ID)
	if err != nil {
		t.Fatalf("session missing after renew: %v", err)
	}
	if !got.ExpiresAt.Equal(aliceLeaf.NotAfter.UTC()) {
		t.Fatalf("renewed ExpiresAt = %v, want %v", got.ExpiresAt, aliceLeaf.NotAfter.UTC())
	}

	// Mismatched CN is rejected.
	reqBadCN := httptest.NewRequest(http.MethodGet, "/cookie", nil)
	reqBadCN.Header.Set("X-Gatekeeper-Session", orig.ID)
	reqBadCN.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{bobLeaf}}}
	recBadCN := httptest.NewRecorder()
	s.handleMTLSCookie(recBadCN, reqBadCN)
	if recBadCN.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched CN renew status = %d, want 401", recBadCN.Code)
	}

	// Unknown session ID is rejected.
	reqUnknown := httptest.NewRequest(http.MethodGet, "/cookie", nil)
	reqUnknown.Header.Set("X-Gatekeeper-Session", "does-not-exist")
	reqUnknown.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{aliceLeaf}}}
	recUnknown := httptest.NewRecorder()
	s.handleMTLSCookie(recUnknown, reqUnknown)
	if recUnknown.Code != http.StatusUnauthorized {
		t.Fatalf("unknown session renew status = %d, want 401", recUnknown.Code)
	}
}

func TestOIDC_GroupRemovalAndCookieRevocation(t *testing.T) {
	// Mock IdP whose userinfo response can switch groups or return 401.
	groups := []string{"ops"}
	uiStatus := http.StatusOK
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(auth.DiscoveryDoc{
				Issuer:                idp.URL,
				AuthorizationEndpoint: idp.URL + "/auth",
				TokenEndpoint:         idp.URL + "/token",
				UserInfoEndpoint:      idp.URL + "/userinfo",
				JWKSURI:               idp.URL + "/jwks",
			})
		case "/jwks":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"keys":[{"kty":"EC","kid":"k1","use":"sig","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
		case "/userinfo":
			if uiStatus != http.StatusOK {
				w.WriteHeader(uiStatus)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":    "alice",
				"groups": groups,
			})
		}
	}))
	defer idp.Close()

	oidcProv, err := auth.NewOIDCProvider(context.Background(), auth.OIDCConfig{
		IssuerURL:  idp.URL,
		ClientID:   "gatekeeper",
		HTTPClient: idp.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.Server.RelayEndpoint = "https://relay.example.org"
	cfg.Server.AllowedExtensionIDs = []string{"goodext"}
	cfg.OIDC.VerifyUserInfoOnConnect = true
	sessions := auth.NewSessionStore()
	sess, err := sessions.Create(auth.Session{
		Identity:    "alice",
		AuthMethod:  "oidc",
		Groups:      []string{"ops"},
		AccessToken: "tok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start a fake SSH target and active relay session owned by alice.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	echoHost, echoPortStr, _ := net.SplitHostPort(ln.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)
	pol, err := authz.ParsePolicy([]byte(`
allowed_ports: [` + echoPortStr + `]
rules:
  - subjects: ["@oidc-ops"]
    targets: ["` + echoHost + `"]
`))
	if err != nil {
		t.Fatal(err)
	}
	az, err := authz.NewAuthorizer(pol, nil)
	if err != nil {
		t.Fatal(err)
	}

	relayMgr := relayv4.NewManager(10, time.Minute, 2*time.Second)
	relayMgr.ReconnectGrace = 2 * time.Second
	s := &Server{
		Config:     cfg,
		Sessions:   sessions,
		OIDC:       oidcProv,
		Authorizer: az,
		Relay:      relayMgr,
	}

	connectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v4/connect" {
			_ = relayMgr.ServeConnectOwned(w, r, "alice", echoHost, echoPort, func(*http.Request) bool { return true })
			return
		}
		s.handleV4Reconnect(w, r)
	}))
	defer connectSrv.Close()

	ws1, _, err := websocket.DefaultDialer.Dial("ws"+connectSrv.URL[len("http"):]+"/v4/connect", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws1.Close()
	_, raw, err := ws1.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := relayv4.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	sid := cmd.(relayv4.ConnectSuccess).SID()

	// Remove alice's ops group at the IdP; reconnect must return 403.
	groups = nil
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v4/reconnect?sid="+sid+"&ack=0", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	s.handleV4Reconnect(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reconnect after group removal status = %d, want 403", rec.Code)
	}

	// Revoke token at the IdP; /cookie?ext=... must bounce cleanly to /auth/login.
	uiStatus = http.StatusUnauthorized
	cookieRec := httptest.NewRecorder()
	cookieReq := httptest.NewRequest(http.MethodGet, "/cookie?ext=goodext&path=html/nassh_google_relay.html", nil)
	cookieReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.ID})
	s.handleMainCookie(cookieRec, cookieReq)
	if cookieRec.Code != http.StatusFound || !bytes.HasPrefix([]byte(cookieRec.Header().Get("Location")), []byte("/auth/login?next=")) {
		t.Fatalf("revoked /cookie got status=%d location=%q", cookieRec.Code, cookieRec.Header().Get("Location"))
	}

	// Unlisted ext on unauthenticated /cookie must return 403, not redirect to /auth/login.
	unauthBadExtRec := httptest.NewRecorder()
	unauthBadExtReq := httptest.NewRequest(http.MethodGet, "/cookie?ext=evil&path=html/nassh_google_relay.html", nil)
	s.handleMainCookie(unauthBadExtRec, unauthBadExtReq)
	if unauthBadExtRec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated unlisted ext status = %d, want 403", unauthBadExtRec.Code)
	}

	// Query and fragment characters must be rejected in sanitizeExtensionPath.
	for _, bad := range []string{"html/nassh.html#inj", "html/nassh.html?x=1"} {
		if _, ok := sanitizeExtensionPath(bad); ok {
			t.Errorf("sanitizeExtensionPath(%q) succeeded, want rejected", bad)
		}
	}

	// Verify-mode OIDC cookie omits Expires (browser session cookie).
	cRec := httptest.NewRecorder()
	setSessionCookie(cRec, auth.Session{ID: "s1", ExpiresAt: time.Now().Add(time.Hour)}, true)
	cookies := cRec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Expires.IsZero() {
		t.Fatalf("verify-mode cookie expected zero Expires, got %+v", cookies)
	}

	// Watcher cancels if the OIDC session was evicted/deleted from SessionStore.
	uiStatus = http.StatusOK
	groups = []string{"ops"}
	cfg.OIDC.UserInfoReverifyInterval = 15 * time.Millisecond
	evictSess, err := sessions.Create(auth.Session{
		Identity:    "alice",
		AuthMethod:  "oidc",
		Groups:      []string{"ops"},
		AccessToken: "tok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	sessions.Delete(evictSess.ID)
	wCtx, wCancel := context.WithCancel(context.Background())
	defer wCancel()
	s.startRelayAuthWatcher(wCtx, wCancel, evictSess, "127.0.0.1", echoHost, echoPort)
	select {
	case <-wCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("expected startRelayAuthWatcher to cancel after session eviction")
	}
}

func TestSecurityHeaders(t *testing.T) {
	s := &Server{Config: config.Defaults()}
	want := map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"X-Frame-Options":           "DENY",
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
	}
	for name, h := range map[string]http.Handler{
		"main": s.MainHandler(),
		"mtls": s.MTLSHandler(),
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cookie", nil))
		for k, v := range want {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s header %s = %q, want %q", name, k, got, v)
			}
		}
	}
}
