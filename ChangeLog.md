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
