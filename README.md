# gatekeeper

Security-first, single-daemon SSH-over-WebSocket relay written in pure Go (`CGO_ENABLED=0`), implementing **`corp-relay-v4@google.com` only**.

## Chrome Secure Shell (`hterm`) Usage

Configure the **SSH relay server options** in the Secure Shell Chrome extension:

```text
--proxy-host=relay.example.org --proxy-port=443 --use-ssl --proxy-mode=corp-relay-v4@google.com
```

If using a hardware security key (e.g., Titan/YubiKey), append `--ssh-agent=gnubby` as needed.

By default, `gatekeeper` allows the official Chrome Web Store Secure Shell extension ID (`iodihamcpbpeioajjeobimgagajmlibd`); override `server.allowed_extension_ids` in `config.yaml` only if you use a different build/fork. Dropped WebSockets can resume via `/v4/reconnect` within `server.reconnect_grace` (default `2m`).

Works with **any standard OIDC provider** (Keymaster, Keycloak, Authentik, Okta, Google, Entra ID, etc.) using `/.well-known/openid-configuration` and JWKS verification (`RS256`, `ES256`, `ES384`). Public clients (no `OIDC_CLIENT_SECRET`) use Authorization Code + PKCE (`S256`); confidential clients (with `OIDC_CLIENT_SECRET`) use HTTP Basic Auth without PKCE for compatibility with IdPs like Keymaster. By default (`verify_userinfo_on_connect: true`), `gatekeeper` validates the OIDC session against `userinfo` on every new `/v4/connect` connection and periodically on live relays (`oidc.userinfo_reverify_interval`, default `15m`).

## OpenSSH Client Usage (`~/.ssh/config`)

First run `gatekeeper-client` with no flags to generate `~/.gatekeeper/config.yml` (`0600` inside `0700` `~/.gatekeeper/`), defaulting to Keymaster's `~/.ssl/keymaster.cert` and `~/.ssl/keymaster.key` (and port `:8022` if omitted). Pass `-reconfigure` to recreate an existing config.

Then add to `~/.ssh/config`:

```sshconfig
Host *.example.org
  ProxyCommand gatekeeper-client -host %h -port %p
```

## Configuration Examples

Deploy-typed examples and how-tos live under [configs/](configs/README.md):
- `configs/standalone/` — Direct `gatekeeper` deployment (Let's Encrypt default, ZeroSSL `.zerossl.example`, ACME `http-01` / `dns-01`, or provided certs)
- `configs/proxy/` — Traefik/nginx proxy-mode reference examples (discouraged)
- `configs/client/` — `gatekeeper-client` standard and active/standby examples
- `configs/rbac/` — Allow-all on auth (port `22`), pure YAML, LDAP groups + host globs, and LDAP hybrid examples
- [configs/acme-providers.md](configs/acme-providers.md) — `go-acme/lego` ACME CAs, DNS-01 providers, and config vs env vars

Plaintext secrets are **banned** in YAML and must be passed via environment variables at startup (e.g., via `docker-compose`).

## Reverse Proxy Guidance

**Reverse proxies (Traefik, nginx, etc.) are discouraged.** Placing a proxy in front of `gatekeeper` adds another TLS termination layer and expands the header-trust blast radius. Prefer running `gatekeeper` directly with built-in ACME (`DNS-01` or `HTTP-01`) or provided TLS certificates.

If your environment requires a reverse proxy, reference examples are provided under `configs/proxy/`.

## Architecture Overview

- **`gatekeeper` (server):**
  - `:8443` — HTTPS browser/OIDC endpoint (`/cookie`, `/auth/login`, `/auth/callback`), session- and RBAC-gated `/v4/connect` WebSocket relay, and localhost-only observability (`/healthz`, `/readyz`, `/metrics`).
  - `:8022` — Dedicated X.509 mTLS listener (`/cookie`) requiring `RequireAndVerifyClientCert`, validity window, `ExtKeyUsageClientAuth`, and `Subject.CN`.
  - `:8080` — Plain-HTTP ACME `HTTP-01` listener (started **only** when ACME `http-01` is enabled; map host `80 -> 8080`).
- **`gatekeeper-client` (CLI `ProxyCommand`):**
  - Supports multi-server active/backup failover (randomized round-robin across active servers, trying every active before any backup) with bounded per-attempt timeouts (`5s` default), failing fast on HTTP `401`/`403` and expired client certificates. Because sessions are in-memory per daemon, each server must advertise its own unique `server.relay_endpoint` (or use sticky load balancing).

## Design Goals

- **Priority hierarchy:** Security > Durability > Availability > Performance.
- **Limit blast radius:** Minimal code surface, non-root distroless runtime (`gcr.io/distroless/static-debian13:nonroot`), read-only rootfs friendly, scoped env-var secrets, default-deny RBAC, and no unused listeners (port `80` / `:8080` is not started unless ACME `http-01` is enabled).
- **Single daemon:** One `gatekeeper` binary handles authentication, session management, RBAC, ACME, and WebSocket-to-SSH relaying in-process. No separate `cookie-server`/`relay` daemons, no gRPC backend, and no pre-v4 legacy protocol.
- **Every connect has a timeout:** Outbound SSH, LDAPS, OIDC, CA fetches, ACME/DNS, and `gatekeeper-client` connections all enforce bounded timeouts.
- **Pure Go (`CGO_ENABLED=0`):** Standard `go build`, YAML configuration, zero secrets in config files.

## Building

```bash
make build
```

All binaries are built with `CGO_ENABLED=0 -trimpath`.
