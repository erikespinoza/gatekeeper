# ChangeLog

All notable changes to `gatekeeper` are documented in this file.

## Unreleased

### Added
- Repository documentation (`README.md` with Chrome `hterm` usage, reverse-proxy guidance, and OpenSSH setup), Apache License 2.0 (`LICENSE`), CI workflow (`.github/workflows/ci.yml`), and `Makefile` enforcing `CGO_ENABLED=0 -trimpath`.
- Deploy-typed example configurations and how-tos under `configs/` (`standalone/`, `proxy/`, `client/` including active/standby, `rbac/` covering allow-all, pure YAML, LDAP groups + host globs, and LDAP hybrid, plus `configs/README.md`).
- `internal/config`: strict YAML configuration loader and validator rejecting unknown keys, plaintext secret fields (`*_env` required), non-HTTPS issuer/CA URLs, and missing certs when ACME is disabled.
- `internal/tlsx`: TLS 1.3-only configuration with post-quantum hybrid key exchange preferences (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `CurveP384`, `CurveP521`), thread-safe `CertReloader` (`GetCertificate` hot-reload with last-known-good preservation), and dynamic `CAStore` (static files + HTTPS/TLS 1.3 remote URLs with bounded timeouts, size cap, and periodic refresh).
- `internal/httpx`, `internal/audit`: fail-closed trusted reverse-proxy header resolution (standalone ignores `X-Forwarded-*`; configured CIDRs walk `X-Forwarded-For` right-to-left), localhost-only `/healthz`/`/readyz`/Prometheus `/metrics` endpoints checked against direct peer `RemoteAddr`, and stdlib `log/slog` structured JSON audit logger.
- `internal/relayv4`: clean-room `corp-relay-v4@google.com` wire framing (`CONNECT_SUCCESS`, `RECONNECT_SUCCESS`, `DATA`, `ACK`), bounded-frame WebSocket-to-SSH session bridging with overflow-safe ACK checks, `max_sessions` / `max_session_age` / `dial_timeout` enforcement, and loopback echo tests.
- `internal/auth`: thread-safe in-memory `SessionStore` (32-byte CSPRNG IDs), X.509 mTLS validation (`Subject.CN`, validity window, `ExtKeyUsageClientAuth`, TTL capped at `min(max_ttl, cert.NotAfter)`), and standard OIDC Authorization Code + PKCE (`S256`) with JWKS verification (`RS256`/`ES256`/`ES384`) and `VerifyUserInfo` support for `verify_userinfo_on_connect: true` (default).
- `internal/authz`: allow-only, default-deny YAML RBAC policy engine banning `oidc-`/`ldap-` in static definitions and rejecting `deny`/`action` keys, per-rule `ports` overrides, and live `ldaps://` resolver (`github.com/go-ldap/ldap/v3`, TLS 1.3 + `SecureKEX`, bounded timeouts) supporting regular LDAP user groups (`posixGroup`, `groupOfNames`, `groupOfUniqueNames`) and cycle-safe RFC 2307 `nisNetgroup` lookups.
- `internal/acme`: built-in RFC 8555 ACME manager via `github.com/go-acme/lego/v4` (ZeroSSL default with EAB env vars, multi-provider `DNS-01` with configurable cancellable propagation delay, in-process unprivileged `HTTP-01` responder for `:8080`, atomic `0600` persistence in `0700` storage, and 12h renewal loop feeding `tlsx.CertReloader`).
