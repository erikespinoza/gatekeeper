// Package server wires gatekeeper's HTTP, mTLS, OIDC, RBAC, audit,
// observability, and corp-relay-v4 WebSocket handlers into a single daemon.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/erikespinoza/gatekeeper/internal/audit"
	"github.com/erikespinoza/gatekeeper/internal/auth"
	"github.com/erikespinoza/gatekeeper/internal/authz"
	"github.com/erikespinoza/gatekeeper/internal/config"
	"github.com/erikespinoza/gatekeeper/internal/httpx"
	"github.com/erikespinoza/gatekeeper/internal/relayv4"
)

// Server serves both the main HTTPS listener (:8443) and dedicated mTLS
// listener (:8022) in-process.
type Server struct {
	Config             *config.Config
	Sessions           *auth.SessionStore
	OIDC               *auth.OIDCProvider
	Authorizer         *authz.Authorizer
	Relay              *relayv4.Manager
	Audit              *audit.Logger
	Metrics            *httpx.Metrics
	Proxy              *httpx.ProxyConfig
	Allowlist          []netip.Prefix
	Ready              func() bool
	now                func() time.Time
	mtlsCheckInterval  time.Duration
	reverifyRetryDelay time.Duration
}

type cookieResponse struct {
	Endpoint  string `json:"endpoint"`
	SessionID string `json:"session_id"`
	Identity  string `json:"identity"`
}

func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Proxy != nil {
		return s.Proxy.ClientIP(r)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) oidcIdleTTL() time.Duration {
	if s.Config != nil && s.Config.Server.MaxSessionAge > 0 {
		return s.Config.Server.MaxSessionAge
	}
	return auth.DefaultMTLSMaxTTL
}

func (s *Server) slideOIDCSession(sess auth.Session) bool {
	if sess.AuthMethod != "oidc" || s.Config == nil || !s.Config.OIDC.VerifyUserInfoOnConnect || s.Sessions == nil {
		return true
	}
	_, ok := s.Sessions.UpdateExpiry(sess.ID, s.currentTime().UTC().Add(s.oidcIdleTTL()))
	return ok
}

func (s *Server) relayEndpoint(r *http.Request) string {
	if s.Config != nil && s.Config.Server.RelayEndpoint != "" {
		ep := strings.TrimRight(s.Config.Server.RelayEndpoint, "/")
		if !strings.Contains(ep, "://") {
			ep = "https://" + ep
		}
		return ep
	}
	host := r.Host
	if s.Proxy != nil {
		host = s.Proxy.Host(r)
	}
	return "https://" + host
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// MainHandler builds the HTTP handler for the main HTTPS listener (:8443).
func (s *Server) MainHandler() http.Handler {
	mux := http.NewServeMux()
	httpx.RegisterObservability(mux, s.Allowlist, s.Ready, s.Metrics)
	rl := httpx.NewRateLimiter(httpx.DefaultRateLimitPerSec, httpx.DefaultRateLimitBurst)

	mux.HandleFunc("/auth/login", rl.Wrap(s.clientIP, s.handleOIDCLogin))
	mux.HandleFunc("/auth/callback", rl.Wrap(s.clientIP, s.handleOIDCCallback))
	mux.HandleFunc("/cookie", rl.Wrap(s.clientIP, s.handleMainCookie))
	mux.HandleFunc("/v4/connect", rl.Wrap(s.clientIP, s.handleV4Connect))
	mux.HandleFunc("/v4/reconnect", rl.Wrap(s.clientIP, s.handleV4Reconnect))
	return withSecurityHeaders(mux)
}

// MTLSHandler builds the HTTP handler for the dedicated X.509 mTLS listener (:8022).
func (s *Server) MTLSHandler() http.Handler {
	mux := http.NewServeMux()
	rl := httpx.NewRateLimiter(httpx.DefaultRateLimitPerSec, httpx.DefaultRateLimitBurst)
	mux.HandleFunc("/cookie", rl.Wrap(s.clientIP, s.handleMTLSCookie))
	return withSecurityHeaders(mux)
}

const oidcStateCookieName = "gatekeeper_oidc_state"

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	if s.OIDC == nil {
		http.Error(w, "oidc not configured", http.StatusNotFound)
		return
	}
	returnTo := auth.SanitizeReturnTo(r.URL.Query().Get("next"))
	var redirectURI string
	if s.Config != nil {
		redirectURI = s.Config.OIDC.RedirectURI
	}
	if redirectURI == "" {
		redirectURI = s.relayEndpoint(r) + "/auth/callback"
	}
	authURL, err := s.OIDC.StartAuth(returnTo, redirectURI)
	if err != nil {
		if s.Metrics != nil {
			s.Metrics.AuthFailureOIDC.Add(1)
		}
		http.Error(w, "failed to start oidc login", http.StatusInternalServerError)
		return
	}
	if u, err := url.Parse(authURL); err == nil {
		if state := u.Query().Get("state"); state != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     oidcStateCookieName,
				Value:    state,
				Path:     "/auth/callback",
				MaxAge:   600,
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			})
		}
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	if s.OIDC == nil {
		http.Error(w, "oidc not configured", http.StatusNotFound)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	stateCookie, err := r.Cookie(oidcStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/auth/callback",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
		if s.Metrics != nil {
			s.Metrics.AuthFailureOIDC.Add(1)
		}
		s.logAudit(audit.Event{
			AuthMethod: "oidc",
			SourceIP:   s.clientIP(r),
			Outcome:    "failure",
			Detail:     "missing or mismatched OIDC state cookie",
		})
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}
	id, returnTo, err := s.OIDC.HandleCallback(r.Context(), code, state)
	if err != nil {
		if s.Metrics != nil {
			s.Metrics.AuthFailureOIDC.Add(1)
		}
		s.logAudit(audit.Event{
			AuthMethod: "oidc",
			SourceIP:   s.clientIP(r),
			Outcome:    "failure",
			Detail:     err.Error(),
		})
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}

	now := s.currentTime().UTC()
	sess := auth.Session{
		Identity:   id.Subject,
		AuthMethod: "oidc",
		Email:      id.Email,
		Groups:     id.Groups,
		CreatedAt:  now,
	}
	if s.Config != nil && s.Config.OIDC.VerifyUserInfoOnConnect {
		// Validate against userinfo on connect/reconnect; slide idle TTL on activity.
		sess.AccessToken = id.AccessToken
		sess.ExpiresAt = now.Add(s.oidcIdleTTL())
	} else {
		ttl := auth.DefaultOIDCSessionTTL
		if s.Config != nil && s.Config.OIDC.SessionTTL > 0 {
			ttl = s.Config.OIDC.SessionTTL
		}
		exp := now.Add(ttl)
		if !id.ExpiresAt.IsZero() && id.ExpiresAt.Before(exp) {
			exp = id.ExpiresAt
		}
		sess.ExpiresAt = exp
	}

	created, err := s.Sessions.Create(sess)
	if err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	if s.Metrics != nil {
		s.Metrics.AuthSuccessOIDC.Add(1)
		s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
	}
	s.logAudit(audit.Event{
		Identity:   created.Identity,
		AuthMethod: "oidc",
		SourceIP:   s.clientIP(r),
		Outcome:    "success",
	})
	setSessionCookie(w, created, s.Config != nil && s.Config.OIDC.VerifyUserInfoOnConnect)
	http.Redirect(w, r, auth.SanitizeReturnTo(returnTo), http.StatusFound)
}

func (s *Server) handleMTLSCookie(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	now := s.currentTime().UTC()
	ident, err := auth.ValidateClientCert(r.TLS, now)
	if err != nil {
		if s.Metrics != nil {
			s.Metrics.AuthFailureMTLS.Add(1)
		}
		s.logAudit(audit.Event{
			AuthMethod: "mtls",
			SourceIP:   s.clientIP(r),
			Outcome:    "failure",
			Detail:     err.Error(),
		})
		http.Error(w, "client certificate rejected", http.StatusUnauthorized)
		return
	}

	maxTTL := auth.DefaultMTLSMaxTTL
	if s.Config != nil && s.Config.Server.MaxSessionAge > 0 {
		maxTTL = s.Config.Server.MaxSessionAge
	}

	if renewID := strings.TrimSpace(r.Header.Get("X-Gatekeeper-Session")); renewID != "" {
		existing, err := s.Sessions.Get(renewID)
		if err != nil || existing.AuthMethod != "mtls" || existing.Identity != ident.Username {
			if s.Metrics != nil {
				s.Metrics.AuthFailureMTLS.Add(1)
			}
			s.logAudit(audit.Event{
				Identity:   ident.Username,
				AuthMethod: "mtls",
				SourceIP:   s.clientIP(r),
				Outcome:    "failure",
				Detail:     "mtls session renewal rejected",
			})
			http.Error(w, "session renewal rejected", http.StatusUnauthorized)
			return
		}
		hardCap := existing.CreatedAt.Add(maxTTL)
		newExp := ident.NotAfter.UTC()
		if hardCap.Before(newExp) {
			newExp = hardCap
		}
		if !newExp.After(now) {
			http.Error(w, "session max age reached", http.StatusUnauthorized)
			return
		}
		updated, ok := s.Sessions.UpdateExpiry(existing.ID, newExp)
		if !ok {
			http.Error(w, "session renewal rejected", http.StatusUnauthorized)
			return
		}
		s.logAudit(audit.Event{
			Identity:   updated.Identity,
			AuthMethod: "mtls",
			SourceIP:   s.clientIP(r),
			Outcome:    "mtls_renew",
		})
		setSessionCookie(w, updated, false)
		writeJSON(w, http.StatusOK, cookieResponse{
			Endpoint:  s.relayEndpoint(r),
			SessionID: updated.ID,
			Identity:  updated.Identity,
		})
		return
	}

	ttl := auth.MTLSTTL(maxTTL, ident.NotAfter, now)
	if ttl <= 0 {
		http.Error(w, "client certificate expired", http.StatusUnauthorized)
		return
	}
	created, err := s.Sessions.Create(auth.Session{
		Identity:   ident.Username,
		AuthMethod: "mtls",
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	})
	if err != nil {
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}
	if s.Metrics != nil {
		s.Metrics.AuthSuccessMTLS.Add(1)
		s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
	}
	s.logAudit(audit.Event{
		Identity:   created.Identity,
		AuthMethod: "mtls",
		SourceIP:   s.clientIP(r),
		Outcome:    "success",
	})
	setSessionCookie(w, created, false)
	writeJSON(w, http.StatusOK, cookieResponse{
		Endpoint:  s.relayEndpoint(r),
		SessionID: created.ID,
		Identity:  created.Identity,
	})
}

func (s *Server) handleMainCookie(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	ext := strings.TrimSpace(r.URL.Query().Get("ext"))
	if ext != "" && (s.Config == nil || !slices.Contains(s.Config.Server.AllowedExtensionIDs, ext)) {
		http.Error(w, "extension not allowed", http.StatusForbidden)
		return
	}
	sess, err := s.lookupSession(r)
	if err != nil {
		if s.OIDC != nil && ext != "" {
			http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if sess.AuthMethod == "oidc" && s.Config != nil && s.Config.OIDC.VerifyUserInfoOnConnect && s.OIDC != nil {
		refreshed, err := s.OIDC.VerifyUserInfo(r.Context(), sess.AccessToken)
		if err != nil {
			if errors.Is(err, auth.ErrUserInfoTransient) {
				http.Error(w, "identity provider temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Outcome:    "failure",
				Detail:     "cookie userinfo rejected: " + err.Error(),
			})
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			if ext != "" {
				http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			http.Error(w, "session revoked or expired", http.StatusUnauthorized)
			return
		}
		if refreshed != nil && refreshed.Subject != "" && refreshed.Subject != sess.Identity {
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Outcome:    "failure",
				Detail:     "cookie userinfo subject mismatch",
			})
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			if ext != "" {
				http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
				return
			}
			http.Error(w, "session subject mismatch", http.StatusUnauthorized)
			return
		}
		s.slideOIDCSession(sess)
	}
	if ext != "" {
		s.handleNasshCookieResponse(w, r, ext, sess)
		return
	}
	writeJSON(w, http.StatusOK, cookieResponse{
		Endpoint:  s.relayEndpoint(r),
		SessionID: sess.ID,
		Identity:  sess.Identity,
	})
}

func (s *Server) handleNasshCookieResponse(w http.ResponseWriter, r *http.Request, ext string, sess auth.Session) {
	if s.Config == nil || !slices.Contains(s.Config.Server.AllowedExtensionIDs, ext) {
		http.Error(w, "extension not allowed", http.StatusForbidden)
		return
	}
	extPath, ok := sanitizeExtensionPath(r.URL.Query().Get("path"))
	if !ok {
		http.Error(w, "invalid extension path", http.StatusBadRequest)
		return
	}
	epURL, err := url.Parse(s.relayEndpoint(r))
	if err != nil || epURL.Host == "" {
		http.Error(w, "invalid relay endpoint", http.StatusInternalServerError)
		return
	}
	endpoint := epURL.Host
	version := strings.TrimSpace(r.URL.Query().Get("version"))
	method := strings.TrimSpace(r.URL.Query().Get("method"))

	if version == "2" {
		payload, err := json.Marshal(struct {
			Endpoint string `json:"endpoint"`
		}{Endpoint: endpoint})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if method == "direct" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(")]}'\n"))
			_, _ = w.Write(payload)
			return
		}
		target := fmt.Sprintf("chrome-extension://%s/%s#%s", ext, extPath, base64.RawURLEncoding.EncodeToString(payload))
		targetJSON, _ := json.Marshal(target)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "<!doctype html><script>window.location.replace(%s);</script>", targetJSON)
		return
	}

	// v1 nassh redirect format expects #<user>@<relay-host>[:<relay-port>].
	target := fmt.Sprintf("chrome-extension://%s/%s#%s@%s", ext, extPath, url.PathEscape(sess.Identity), endpoint)
	http.Redirect(w, r, target, http.StatusFound)
}

func sanitizeExtensionPath(raw string) (string, bool) {
	p := strings.TrimPrefix(strings.TrimSpace(raw), "/")
	if p == "" || strings.Contains(p, "..") || strings.ContainsRune(p, '\\') || strings.ContainsAny(p, "?#") {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "", false
	}
	return p, true
}

func (s *Server) handleV4Connect(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	sess, err := s.lookupSession(r)
	if err != nil {
		s.logAudit(audit.Event{
			SourceIP: s.clientIP(r),
			Target:   r.URL.Query().Get("host"),
			Outcome:  "failure",
			Detail:   "v4/connect missing or expired session",
		})
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	if sess.AuthMethod == "oidc" && s.Config != nil && s.Config.OIDC.VerifyUserInfoOnConnect {
		if s.OIDC == nil {
			http.Error(w, "oidc verifier unavailable", http.StatusUnauthorized)
			return
		}
		refreshed, err := s.OIDC.VerifyUserInfo(r.Context(), sess.AccessToken)
		if err != nil {
			if errors.Is(err, auth.ErrUserInfoTransient) {
				s.logAudit(audit.Event{
					Identity:   sess.Identity,
					AuthMethod: sess.AuthMethod,
					SourceIP:   s.clientIP(r),
					Outcome:    "failure",
					Detail:     "userinfo transient error: " + err.Error(),
				})
				http.Error(w, "identity provider temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Outcome:    "failure",
				Detail:     "userinfo rejected: " + err.Error(),
			})
			http.Error(w, "session revoked or expired", http.StatusUnauthorized)
			return
		}
		if refreshed != nil && refreshed.Subject != "" && refreshed.Subject != sess.Identity {
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Outcome:    "failure",
				Detail:     "userinfo subject mismatch",
			})
			http.Error(w, "session subject mismatch", http.StatusUnauthorized)
			return
		}
		s.slideOIDCSession(sess)
		// Always replace groups with what userinfo returned so removed groups
		// never linger from the login-time ID token.
		if refreshed != nil {
			sess.Groups = refreshed.Groups
		} else {
			sess.Groups = nil
		}
	}

	host := strings.TrimSpace(r.URL.Query().Get("host"))
	portStr := strings.TrimSpace(r.URL.Query().Get("port"))
	port, err := strconv.Atoi(portStr)
	if host == "" || err != nil || port < 1 || port > 65535 {
		http.Error(w, "invalid host or port", http.StatusBadRequest)
		return
	}
	target := fmt.Sprintf("%s:%d", host, port)

	if s.Authorizer == nil {
		http.Error(w, "authorizer unavailable", http.StatusForbidden)
		return
	}
	dec, err := s.Authorizer.Authorize(r.Context(), authz.Request{
		Identity:        sess.Identity,
		OIDCGroupClaims: sess.Groups,
		TargetHost:      host,
		TargetPort:      port,
	})
	if err != nil || !dec.Allowed {
		if s.Metrics != nil {
			s.Metrics.AuthzDeny.Add(1)
		}
		detail := dec.Reason
		if err != nil {
			detail = err.Error()
		}
		s.logAudit(audit.Event{
			Identity:   sess.Identity,
			AuthMethod: sess.AuthMethod,
			SourceIP:   s.clientIP(r),
			Target:     target,
			Outcome:    "deny",
			Detail:     detail,
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if s.Metrics != nil {
		s.Metrics.AuthzAllow.Add(1)
	}
	s.logAudit(audit.Event{
		Identity:   sess.Identity,
		AuthMethod: sess.AuthMethod,
		SourceIP:   s.clientIP(r),
		Target:     target,
		Outcome:    "allow",
	})

	relayCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	s.startRelayAuthWatcher(relayCtx, cancel, sess, s.clientIP(r), host, port)
	req := r.WithContext(relayCtx)

	start := s.currentTime()
	allowEmptyOrigin := sess.AuthMethod == "mtls" && strings.TrimSpace(r.Header.Get("X-Gatekeeper-Session")) != ""
	err = s.Relay.ServeConnectOwned(w, req, sess.Identity, host, port, func(r *http.Request) bool {
		return s.isAllowedOrigin(r, allowEmptyOrigin)
	})
	detail := fmt.Sprintf("duration_ms=%d", s.currentTime().Sub(start).Milliseconds())
	outcome := "close"
	if err != nil {
		detail = fmt.Sprintf("%s error=%s", detail, err.Error())
		if errors.Is(err, relayv4.ErrMaxSessions) || strings.HasPrefix(err.Error(), "websocket upgrade:") || strings.HasPrefix(err.Error(), "dial ") {
			outcome = "connect_error"
		}
	}
	s.logAudit(audit.Event{
		Identity:   sess.Identity,
		AuthMethod: sess.AuthMethod,
		SourceIP:   s.clientIP(r),
		Target:     target,
		Outcome:    outcome,
		Detail:     detail,
	})
}

func (s *Server) startRelayAuthWatcher(ctx context.Context, cancel context.CancelFunc, sess auth.Session, sourceIP, targetHost string, targetPort int) {
	switch sess.AuthMethod {
	case "mtls":
		interval := s.mtlsCheckInterval
		if interval <= 0 {
			interval = 30 * time.Second
		}
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := s.Sessions.Get(sess.ID); err != nil {
						if s.Metrics != nil {
							s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
						}
						s.logAudit(audit.Event{
							Identity:   sess.Identity,
							AuthMethod: sess.AuthMethod,
							SourceIP:   sourceIP,
							Outcome:    "session_revoked",
							Detail:     "mtls session expired or removed",
						})
						cancel()
						return
					}
				}
			}
		}()
	case "oidc":
		enforceExpiry := func() {
			if sess.ExpiresAt.IsZero() {
				return
			}
			d := sess.ExpiresAt.Sub(s.currentTime().UTC())
			if d <= 0 {
				s.Sessions.Delete(sess.ID)
				if s.Metrics != nil {
					s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
				}
				s.logAudit(audit.Event{
					Identity:   sess.Identity,
					AuthMethod: sess.AuthMethod,
					SourceIP:   sourceIP,
					Outcome:    "session_revoked",
					Detail:     "oidc session expired",
				})
				cancel()
				return
			}
			go func() {
				timer := time.NewTimer(d)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
					s.Sessions.Delete(sess.ID)
					if s.Metrics != nil {
						s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
					}
					s.logAudit(audit.Event{
						Identity:   sess.Identity,
						AuthMethod: sess.AuthMethod,
						SourceIP:   sourceIP,
						Outcome:    "session_revoked",
						Detail:     "oidc session expired",
					})
					cancel()
				}
			}()
		}
		if s.Config == nil || !s.Config.OIDC.VerifyUserInfoOnConnect || s.OIDC == nil {
			enforceExpiry()
			return
		}
		interval := s.Config.OIDC.UserInfoReverifyInterval
		if interval <= 0 {
			enforceExpiry()
			return
		}
		retryDelay := s.reverifyRetryDelay
		if retryDelay <= 0 {
			retryDelay = 15 * time.Second
		}
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					refreshed, err := s.OIDC.VerifyUserInfo(ctx, sess.AccessToken)
					if errors.Is(err, auth.ErrUserInfoTransient) {
						timer := time.NewTimer(retryDelay)
						select {
						case <-ctx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
						refreshed, err = s.OIDC.VerifyUserInfo(ctx, sess.AccessToken)
						if errors.Is(err, auth.ErrUserInfoTransient) {
							s.logAudit(audit.Event{
								Identity:   sess.Identity,
								AuthMethod: sess.AuthMethod,
								SourceIP:   sourceIP,
								Outcome:    "session_revoked",
								Detail:     "userinfo transient error after retry: " + err.Error(),
							})
							cancel()
							return
						}
					}
					if err != nil || (refreshed != nil && refreshed.Subject != "" && refreshed.Subject != sess.Identity) {
						s.Sessions.Delete(sess.ID)
						if s.Metrics != nil {
							s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
						}
						detail := "userinfo subject mismatch"
						if err != nil {
							detail = "userinfo rejected: " + err.Error()
						}
						s.logAudit(audit.Event{
							Identity:   sess.Identity,
							AuthMethod: sess.AuthMethod,
							SourceIP:   sourceIP,
							Outcome:    "session_revoked",
							Detail:     detail,
						})
						cancel()
						return
					}
					if !s.slideOIDCSession(sess) {
						if s.Metrics != nil {
							s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
						}
						s.logAudit(audit.Event{
							Identity:   sess.Identity,
							AuthMethod: sess.AuthMethod,
							SourceIP:   sourceIP,
							Outcome:    "session_revoked",
							Detail:     "oidc session expired or evicted",
						})
						cancel()
						return
					}
					if s.Authorizer != nil {
						var groups []string
						if refreshed != nil {
							groups = refreshed.Groups
						}
						dec, aerr := s.Authorizer.Authorize(ctx, authz.Request{
							Identity:        sess.Identity,
							OIDCGroupClaims: groups,
							TargetHost:      targetHost,
							TargetPort:      targetPort,
						})
						if aerr != nil || !dec.Allowed {
							detail := "authorization revoked after userinfo refresh"
							if aerr != nil {
								detail = detail + ": " + aerr.Error()
							}
							s.logAudit(audit.Event{
								Identity:   sess.Identity,
								AuthMethod: sess.AuthMethod,
								SourceIP:   sourceIP,
								Target:     fmt.Sprintf("%s:%d", targetHost, targetPort),
								Outcome:    "session_revoked",
								Detail:     detail,
							})
							cancel()
							return
						}
					}
				}
			}
		}()
	}
}

func (s *Server) handleV4Reconnect(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.RequestsTotal.Add(1)
	}
	sess, err := s.lookupSession(r)
	if err != nil {
		s.logAudit(audit.Event{
			SourceIP: s.clientIP(r),
			Target:   strings.TrimSpace(r.URL.Query().Get("sid")),
			Outcome:  "reconnect_deny",
			Detail:   "v4/reconnect missing or expired session",
		})
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	ackStr := strings.TrimSpace(r.URL.Query().Get("ack"))
	var ack uint64
	if ackStr != "" {
		ack, err = strconv.ParseUint(ackStr, 10, 64)
		if err != nil {
			http.Error(w, "invalid ack", http.StatusBadRequest)
			return
		}
	}

	if sess.AuthMethod == "oidc" && s.Config != nil && s.Config.OIDC.VerifyUserInfoOnConnect {
		if s.OIDC == nil {
			http.Error(w, "oidc verifier unavailable", http.StatusUnauthorized)
			return
		}
		refreshed, err := s.OIDC.VerifyUserInfo(r.Context(), sess.AccessToken)
		if err != nil {
			if errors.Is(err, auth.ErrUserInfoTransient) {
				s.logAudit(audit.Event{
					Identity:   sess.Identity,
					AuthMethod: sess.AuthMethod,
					SourceIP:   s.clientIP(r),
					Target:     sid,
					Outcome:    "reconnect_deny",
					Detail:     "userinfo transient error: " + err.Error(),
				})
				http.Error(w, "identity provider temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Target:     sid,
				Outcome:    "reconnect_deny",
				Detail:     "userinfo rejected: " + err.Error(),
			})
			http.Error(w, "session revoked or expired", http.StatusUnauthorized)
			return
		}
		if refreshed != nil && refreshed.Subject != "" && refreshed.Subject != sess.Identity {
			s.Sessions.Delete(sess.ID)
			if s.Metrics != nil {
				s.Metrics.ActiveSessions.Store(int64(s.Sessions.Count()))
			}
			s.logAudit(audit.Event{
				Identity:   sess.Identity,
				AuthMethod: sess.AuthMethod,
				SourceIP:   s.clientIP(r),
				Target:     sid,
				Outcome:    "reconnect_deny",
				Detail:     "userinfo subject mismatch",
			})
			http.Error(w, "session revoked or expired", http.StatusUnauthorized)
			return
		}
		s.slideOIDCSession(sess)
		if s.Authorizer != nil && s.Relay != nil {
			if host, port, ok := s.Relay.SessionTarget(sid); ok {
				var groups []string
				if refreshed != nil {
					groups = refreshed.Groups
				}
				dec, aerr := s.Authorizer.Authorize(r.Context(), authz.Request{
					Identity:        sess.Identity,
					OIDCGroupClaims: groups,
					TargetHost:      host,
					TargetPort:      port,
				})
				if aerr != nil || !dec.Allowed {
					detail := "authorization revoked"
					if aerr != nil {
						detail = detail + ": " + aerr.Error()
					}
					s.logAudit(audit.Event{
						Identity:   sess.Identity,
						AuthMethod: sess.AuthMethod,
						SourceIP:   s.clientIP(r),
						Target:     sid,
						Outcome:    "reconnect_deny",
						Detail:     detail,
					})
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
		}
	}

	allowEmptyOrigin := sess.AuthMethod == "mtls" && strings.TrimSpace(r.Header.Get("X-Gatekeeper-Session")) != ""
	err = s.Relay.ServeReconnect(w, r, sess.Identity, sid, ack, func(r *http.Request) bool {
		return s.isAllowedOrigin(r, allowEmptyOrigin)
	})
	if err != nil {
		s.logAudit(audit.Event{
			Identity:   sess.Identity,
			AuthMethod: sess.AuthMethod,
			SourceIP:   s.clientIP(r),
			Target:     sid,
			Outcome:    "reconnect_deny",
			Detail:     err.Error(),
		})
		return
	}
	s.logAudit(audit.Event{
		Identity:   sess.Identity,
		AuthMethod: sess.AuthMethod,
		SourceIP:   s.clientIP(r),
		Target:     sid,
		Outcome:    "reconnect_allow",
	})
}

func normalizeOriginHost(scheme, host string) string {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return host
	}
	if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		return h
	}
	return host
}

func (s *Server) isAllowedOrigin(req *http.Request, allowEmpty bool) bool {
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if origin == "" {
		return allowEmpty
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host := normalizeOriginHost(scheme, strings.ToLower(u.Host))
	if scheme == "chrome-extension" {
		return s.Config != nil && slices.Contains(s.Config.Server.AllowedExtensionIDs, host)
	}
	expected := strings.ToLower(s.relayEndpoint(req))
	if expURL, err := url.Parse(expected); err == nil && expURL.Scheme != "" && expURL.Host != "" {
		expScheme := strings.ToLower(expURL.Scheme)
		expHost := normalizeOriginHost(expScheme, strings.ToLower(expURL.Host))
		return scheme == expScheme && host == expHost
	}
	return false
}

func (s *Server) lookupSession(r *http.Request) (auth.Session, error) {
	if s.Sessions == nil {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	if c, err := r.Cookie(auth.SessionCookieName); err == nil && c.Value != "" {
		return s.Sessions.Get(c.Value)
	}
	if hdr := strings.TrimSpace(r.Header.Get("X-Gatekeeper-Session")); hdr != "" {
		return s.Sessions.Get(hdr)
	}
	return auth.Session{}, auth.ErrSessionNotFound
}

func (s *Server) logAudit(ev audit.Event) {
	if s.Audit != nil {
		s.Audit.Log(ev)
	}
}

func setSessionCookie(w http.ResponseWriter, sess auth.Session, sessionOnly bool) {
	// SameSite=None; Secure is required so Chrome's chrome-extension:// origin
	// sends the session cookie on wss://.../v4/connect upgrades. Cross-site
	// WebSocket hijacking is prevented by the exact Origin + allowed_extension_ids
	// check in isAllowedOrigin.
	c := &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	}
	if !sessionOnly && !sess.ExpiresAt.IsZero() {
		c.Expires = sess.ExpiresAt
	}
	http.SetCookie(w, c)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
