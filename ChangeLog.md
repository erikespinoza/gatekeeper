# ChangeLog

All notable changes to `gatekeeper` are documented in this file.

## [0.1.5] - 2027-01-01

### Fixed
- `internal/server`: omit `Expires` on verify-mode OIDC `gatekeeper_session` cookies so Chrome keeps them as browser session cookies while `SessionStore` enforces the sliding `max_session_age` idle TTL; reject `?` and `#` in `sanitizeExtensionPath`; enforce `AllowedExtensionIDs` before `/auth/login` redirects on `/cookie`; audit-log `VerifyUserInfo` rejections on `/cookie`; and cancel live OIDC relays when `slideOIDCSession` reports the session was expired or evicted.
- `internal/relayv4`: trigger immediate reconnect on `stdin` WebSocket write failures in `RunClientWithReconnect` (instead of waiting up to 90s for idle timeout), and guard `s.closed.Load()` + `s.ws.Store(ws)` under `s.wmu` in `Run`/`RunManaged`.
- `internal/httpx`: fail closed to direct peer IP in `ProxyConfig.ClientIP` when `X-Forwarded-For` contains an empty or malformed hop.
- `internal/config`: reject empty `server.listen_addr` in `Validate()` instead of letting `http.Server` bind `:443`.
- `internal/acme`: close idle transport connections via `defer tr.CloseIdleConnections()` after `issueAndStore`.
- `internal/tlsx`, `internal/auth`, `cmd/gatekeeper-client`: enforce `https://`-only redirects (max 5 hops) via `tlsx.CheckHTTPSRedirect` on `CAStore` and `OIDCProvider`, and reject all redirects in `gatekeeper-client`.
- `cmd/gatekeeper`: add `ReadTimeout`/`WriteTimeout`/`IdleTimeout` on `:8080` (`15s`/`15s`/`30s`) and `:8022` (`15s`/`15s`/`60s`), and `IdleTimeout: 120s` on `:8443`.
- `internal/server`: add baseline security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`) to `MainHandler()` and `MTLSHandler()`.

## [0.1.4] - 2027-01-01

### Fixed
- `internal/relayv4`: fixed server `/v4/reconnect` races (`s.wCount` data race, `s.rmu` now covers `ssh.Write` + actual-byte `rCount`, `writeCmdForGen` prevents stale-gen `Ack` writes, `Close()` and `AttachAndReplay()` synchronized under `s.wmu`, `runSSHManaged` terminates immediately if initial `ConnectSuccess` fails), fixed `wsConn` leak on post-upgrade `MaxSessions` rejection, and added `Manager.SessionTarget`.
- `internal/relayv4`: in `RunClientWithReconnect`, exit immediately on `stdio.Write` errors instead of retrying 60s, always close the active/latest WebSocket via `defer`, close `ws` before acquiring `wmu` to unblock stuck writes, and enforce monotonic `Ack` checks.
- `internal/server`, `internal/auth`: re-run RBAC `Authorize` with refreshed userinfo groups on live OIDC relays and `/v4/reconnect` (closing/denying on group removal); distinguish `ErrUserInfoTransient` (5xx/429/network) from `ErrUserInfoRejected` (fail closed on connect/reconnect without deleting auth session on transient errors; retry once after `15s` on live relays before closing); add sliding `max_session_age` idle TTL to verify-mode OIDC sessions; validate OIDC sessions in `/cookie` (bouncing revoked sessions cleanly to `/auth/login`); enforce `https://` on all discovered OIDC endpoints; normalize default `:443`/`:80` in `isAllowedOrigin`; nil-check `s.Config` in `handleOIDCLogin`; strip port in `Server.clientIP` fallback; update `gatekeeper_active_sessions` on mTLS expiry; log `connect_error` on pre-upgrade/dial failures.
- `internal/auth`: cap `SessionStore` at `DefaultMaxAuthSessions` (`16384`), pruning expired sessions first and evicting oldest `CreatedAt` when full.
- `internal/httpx`: evict the oldest bucket instead of globally denying new IPs when `RateLimiter` reaches `maxTrackedClients`, and strip ephemeral port in `RateLimiter.Wrap`'s `r.RemoteAddr` fallback.
- `internal/authz`: fail closed on empty `nisNetgroupTriple` fields (no empty-string wildcards), clamp LDAP search `timeLimit` to `>= 1s`, support flexible `users:` indentation, and support block-style lists under `rules` (`subjects`/`targets`/`ports`).
- `internal/config`: reject empty scalar values (e.g., `acme.enabled: ""`, `server.max_sessions: ""`) instead of silently keeping defaults.
- `cmd/gatekeeper`: bind the ACME `http-01` listener synchronously with `net.Listen` before serving to avoid startup bind races and swallowed errors.
- `cmd/gatekeeper-client`: call `CloseIdleConnections()` on the per-renewal HTTP transport in `watchAndRenewClientCert`.

## [0.1.3] - 2027-01-01

### Fixed
- `internal/relayv4`: fixed client `/v4/reconnect` byte-reordering race by serializing `replay.Append`, `SliceFrom`, `curWS` swaps, and WebSocket writes under `wmu` and publishing the reconnected socket only after `ReconnectSuccess` replay completes.
- `internal/relayv4`: added a `SetPingHandler` in `RunClientWithReconnect` that refreshes the 90s read deadline and sends the pong reply (preventing idle SSH sessions from dropping every 90s).
- `internal/relayv4`: close the active WebSocket immediately on `stdin` EOF/error and stop retrying immediately on `ErrAckOutOfWindow`.

## [0.1.2] - 2026-12-30

### Changed
- `cmd/gatekeeper-client`: exit with a `-reconfigure` hint when `~/.gatekeeper/config.yml` already exists during setup (instead of prompting to overwrite), and automatically append `:8022` when a server host is provided without a port.
- `internal/audit`: strip `\r`/`\n` from audit event string fields as defense-in-depth against log injection (CodeQL `go/log-injection`).
- `internal/authz`: removed unused `inRuleListKey` variable in `ParsePolicy` (CodeQL `go/useless-assignment-to-local`).

## [0.1.1] - 2026-12-28

### Added
- `internal/relayv4`, `cmd/gatekeeper-client`: bounded client-side `/v4/reconnect?sid=<sid>&ack=<ack>` retry with 1 MiB replay buffer, exponential backoff (up to 60s), and fail-fast on HTTP `401`/`403`/`404` or expired client certificates.
- `internal/httpx`, `internal/server`: per-IP token-bucket rate limiter (`30 req/s`, burst `60`, bounded map with idle eviction) on `/auth/login`, `/cookie`, `/v4/connect`, and `/v4/reconnect` returning `429` with `Retry-After: 1`.
- `internal/server`: structured JSON `"close"` audit event on `/v4/connect` termination recording `duration_ms` and close reason.
- `.github/dependabot.yml`: weekly Dependabot updates for `gomod`, `docker`, and `github-actions`.

### Fixed
- `cmd/gatekeeper`: load `caStore.Refresh(ctx)` synchronously at startup before listening on `:8022` (previously waited for the first 6h refresh tick), remove redundant `go` around `StartRefreshLoop`, and wire `acmeMgr.SetReloader(reloader)` after first-time ACME issuance.
- `internal/tlsx`: fail closed in `CAStore.GetConfigForClient` if the CA pool is `nil`.
- `internal/auth`: use HTTP Basic Auth (`client_secret_basic`) on the OIDC token endpoint by default when `ClientSecret` is set (falling back to `client_secret_post` only if discovery advertises `client_secret_post` without `client_secret_basic`), fixing `401` rejections from IdPs like Keymaster.
- `internal/auth`: hardened `SanitizeReturnTo` to reject backslashes, control characters, and non-single-slash paths (fixes `/\evil.com` open redirect).
- `internal/server`: replaced substring/wildcard WebSocket `Origin` check with exact `relay_endpoint` origin matching plus `server.allowed_extension_ids` allowlist (empty `Origin` allowed only for `mtls` sessions presenting `X-Gatekeeper-Session`).
- `internal/server`: always replace session groups from OIDC `userinfo` responses on connect (including empty lists) so removed groups do not linger from the login-time ID token.
- `internal/config`: strict boolean parsing (`"true"`/`"false"` only), required `https://` `server.relay_endpoint` when `mtls_listen_addr` is enabled, required `https://` `acme.directory_url`, and `gofmt` check in CI.
- `internal/server`: implemented `nassh` `/cookie?ext=<id>&path=<path>` redirect contract (`version=2` `js-redirect`/`direct` with `)]}'` XSSI prefix, v1 `302` redirect), strict `ext` allowlist + path sanitization, and URL-encoded `/auth/login?next=...` redirects.
- `internal/auth`, `internal/server`: bound OIDC `state` to a short-lived `HttpOnly; Secure; SameSite=Lax` browser cookie (`gatekeeper_oidc_state`) verified in constant time on `/auth/callback` (prevents Login CSRF / session fixation) and capped pending OIDC logins at `1024`.
- `internal/config`, `cmd/gatekeeper`: added `server.max_sessions` (default `256`) wired to `relayv4.Manager`, and added a 15m `SessionStore.PruneExpired()` loop updating `gatekeeper_active_sessions`.
- `internal/relayv4`, `internal/server`: upgraded WebSocket and validated `Origin` **before** dialing target SSH, replaced `Session.ws` with `atomic.Pointer` (fixes `Close`/`Run` race), added 30s ping / 90s idle timeout, and bounded live relay contexts to `sess.ExpiresAt`.
- `cmd/gatekeeper`: keep serving a valid existing ACME certificate on disk when startup renewal cannot reach the CA (instead of blocking startup).
- `internal/config`: allow explicit `mtls_listen_addr: ""` to disable `:8022`, and replace default `oidc.scopes` on block-style lists instead of appending duplicates.
- `cmd/gatekeeper-client`: randomized round-robin starting offset across active servers (still trying all active before any backup), local client cert `NotBefore`/`NotAfter` check before dialing, quote-aware `#` comment stripping, overwrite confirmation prompt, and explicit `0700`/`0600` `chmod` on existing config paths.
- `internal/auth`, `internal/server`: enforced OIDC Discovery §4.3 (`discovery.issuer == issuer_url`) and OIDC Core §5.3.2 (`userinfo.sub == session.Identity`), and updated `gatekeeper_active_sessions` on session deletion.
- `internal/authz`: restricted `findUserDN` LDAP filter with `objectClass` (`person`/`posixAccount`/`user`).
- `cmd/gatekeeper`: wired `/readyz` to real readiness checks (TLS reloader and mTLS CA pool loaded).
- `internal/acme`: write `key.pem` before `cert.pem` and `fsync` parent directory after atomic rename.
- `internal/config`: default `server.allowed_extension_ids` to the official Chrome Web Store Secure Shell extension ID (`iodihamcpbpeioajjeobimgagajmlibd`) and uncommented it in both default example configs.
- `internal/server`: set `SameSite=None; Secure; HttpOnly` on `gatekeeper_session` so Chrome's `chrome-extension://` origin sends the cookie on `/v4/connect` and `/v4/reconnect` WebSocket upgrades (protected by exact `Origin` + `allowed_extension_ids` checks), and audit-log unauthenticated `/v4/connect` attempts.
- `internal/relayv4`, `internal/server`, `internal/config`, `cmd/gatekeeper`: implemented bounded `/v4/reconnect?sid=<sid>&ack=<ack>` session resumption with a 1 MiB per-session replay buffer, configurable `server.reconnect_grace` (default `2m`), owner identity enforcement, `Origin` + `VerifyUserInfo` checks on reconnect, and `reconnect_allow`/`reconnect_deny` audit events.
- `internal/server`: fixed `nassh` v1 `/cookie` redirect fragment to include `<user>@<endpoint>` (previously omitted `<user>@`, causing `hterm` to hang on the relay redirect page).
- `internal/auth`: omit PKCE (`code_challenge`/`code_verifier`) when `OIDC_CLIENT_SECRET` is set (keeping PKCE `S256` for public clients) so confidential clients work with IdPs like Keymaster that forbid combining both, and include a truncated token-endpoint error body (up to 256 bytes) in audit details on non-200 responses.
- Aligned `README.md`, `configs/README.md`, `configs/standalone/config.yaml.example`, `configs/proxy/config.yaml.example`, `configs/standalone/config.yaml.zerossl.example`, and `docker-compose.yml.proxy` with current behavior (`allowed_extension_ids`, `max_sessions`, `ldap.ca_cert_file` location, `trusted_proxy_cidrs` guidance, ZeroSSL comment, and Traefik labels note).
- `internal/relayv4`: serialized `replay.Append` + `writeCmdLocked` in `runSSHManaged` and `replay.SliceFrom` + `ws.Swap` + replay in `AttachAndReplay` under `s.wmu` to eliminate dropped/duplicated bytes across `/v4/reconnect`.
- `internal/config`: switched `server.max_sessions` parsing from `fmt.Sscanf` to `strconv.Atoi` (rejecting trailing non-digits) and raised `DefaultMaxSessions` from `256` to `1024` (updated example configs to match).
- `internal/auth`, `internal/config`, `internal/server`, `cmd/gatekeeper-client`: added live session enforcement — periodic OIDC `userinfo` re-verification on active relays (`oidc.userinfo_reverify_interval`, default `15m`, `0` disables) and client-driven mTLS cert-renewal polling (`os.Stat` every `30s`) that extends matching-CN sessions via `/cookie` with `X-Gatekeeper-Session` up to `min(CreatedAt + max_session_age, cert.NotAfter)` while failing closed on mismatch.
- Documented in `README.md`, `configs/client/config.yaml.example`, and `configs/client/config.active-standby.yaml.example` that sessions are in-memory per daemon (each server must advertise a unique `server.relay_endpoint` or use sticky LB) and that active server selection uses randomized round-robin order.
- `internal/server`, `cmd/gatekeeper-client`: enforce `sess.ExpiresAt` deadline on live OIDC relays when `verify_userinfo_on_connect: false` (or `userinfo_reverify_interval: 0`), stop `watchAndRenewClientCert` on terminal `401`/`403` renewal rejections, and fix `handleV4Reconnect`'s 401 audit log (`Target: sid`, `Outcome: "reconnect_deny"`, `Detail: "v4/reconnect missing or expired session"`).
- `internal/authz`: allow TLS 1.2 (AEAD/ECDHE cipher suites only) and `X25519`/`P-256` key-exchange fallback strictly on outbound `ldaps://` connections for older LDAP/AD compatibility; TLS 1.3 + post-quantum hybrid groups (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `P-384`, `P-521`) remain preferred first, all other connections stay TLS 1.3-only, and custom CA support via `ldap.ca_cert_file` is unchanged.
- `internal/auth`: validate OIDC ID token `azp` claim (must match `client_id` when present, required when `aud` has multiple entries per OIDC Core §3.1.3.7) and reject `iat` values more than `5m` in the future.
- `internal/authz`, `internal/server`: fail `Policy.Validate()` on undefined static `@group` references in rules (dynamic `@oidc-`/`@ldap-` groups excluded), remove unused `authz.Request.Email` plumbing, and add optional bounded TTL caching for LDAP lookups (`ldap.cache_ttl`, default `0s` / disabled, errors never cached).

## [0.1.0] - 2026-12-25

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
- `internal/server`, `cmd/gatekeeper`: single-daemon wiring of HTTPS `:8443` (OIDC, `/cookie`, session-gated + `VerifyUserInfo`-on-connect + RBAC-gated `/v4/connect`, localhost-only observability), dedicated mTLS `:8022` (`/cookie` with `CAStore` + `CertReloader`), and conditional plain-HTTP ACME `HTTP-01` `:8080` (started only when `acme.challenge_type` is `http-01`), with graceful `SIGTERM`/`SIGINT` shutdown and end-to-end loopback integration tests.
- `cmd/gatekeeper-client`: pure-Go `corp-relay-v4@google.com` SSH `ProxyCommand` helper (`-host %h -port %p`), interactive first-run setup writing `~/.gatekeeper/config.yml` (`0600` in `0700` dir, defaulting to `~/.ssl/keymaster.{cert,key}`), and active/backup round-robin failover (`5s` default timeout, fail-fast on HTTP `401`/`403` and expired client certificates).
- `Dockerfile` (`CGO_ENABLED=0 -trimpath` static build on `gcr.io/distroless/static-debian13:nonroot`, `65532:65532`), `docker-compose.yml` (standalone `HTTP-01` mapped `80:8080`, `443:8443`, `8022:8022`), and `docker-compose.yml.proxy` (Traefik `scheme=https` on `:8443`, direct `:8022`, Cloudflare `DNS-01`).
- Aligned `relay_endpoint` (`https://relay.example.org`), OIDC callback path comment (`/auth/login`, `/auth/callback`), and Traefik host rule across example configs and `docker-compose.yml.proxy`; `server.relayEndpoint` now prepends `https://` when omitted.

### Changed
- Default ACME directory URL switched from ZeroSSL to Let's Encrypt production (`https://acme-v02.api.letsencrypt.org/directory`). Default example configs omit `directory_url` and EAB settings; previous ZeroSSL examples moved to `configs/standalone/config.yaml.zerossl.example` and `configs/proxy/config.yaml.zerossl.example`. Optional EAB env var support remains in code for ZeroSSL.
- Replaced redundant `*_env` keys (`client_secret_env`, `eab_kid_env`, `eab_hmac_key_env`, `bind_password_env`) across all example YAML configs with explicit comments stating the env var must be set at startup (e.g. via `docker-compose`), and added [configs/acme-providers.md](configs/acme-providers.md) documenting `go-acme/lego` providers and config vs env var placement.
