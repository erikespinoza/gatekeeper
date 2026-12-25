# gatekeeper

Security-first, single-daemon SSH-over-WebSocket relay written in pure Go (`CGO_ENABLED=0`), implementing **`corp-relay-v4@google.com` only**.

## Design Goals

- **Priority hierarchy:** Security > Durability > Availability > Performance.
- **Limit blast radius:** Minimal code surface, non-root distroless runtime (`gcr.io/distroless/static-debian13:nonroot`), read-only rootfs friendly, scoped env-var secrets, default-deny RBAC, and no unused listeners (port `80` / `:8080` is not started unless ACME `http-01` is enabled).
- **Single daemon:** One `gatekeeper` binary handles authentication, session management, RBAC, ACME, and WebSocket-to-SSH relaying in-process. No separate `cookie-server`/`relay` daemons, no gRPC backend, and no pre-v4 legacy protocol.
- **Every connect has a timeout:** Outbound SSH, LDAPS, OIDC, CA fetches, ACME/DNS, and `gatekeeper-client` connections all enforce bounded timeouts.
- **Pure Go (`CGO_ENABLED=0`):** Standard `go build`, YAML configuration, zero secrets in config files.

## Architecture Overview

- **`gatekeeper` (server):**
  - `:8443` — HTTPS browser/OIDC endpoint (`/cookie`, `/oidc/callback`), session- and RBAC-gated `/v4/connect` WebSocket relay, and localhost-only observability (`/healthz`, `/readyz`, `/metrics`).
  - `:8022` — Dedicated X.509 mTLS listener (`/cookie`) requiring `RequireAndVerifyClientCert`, validity window, `ExtKeyUsageClientAuth`, and `Subject.CN`.
  - `:8080` — Plain-HTTP ACME `HTTP-01` listener (started **only** when ACME `http-01` is enabled; map host `80 -> 8080`).
- **`gatekeeper-client` (CLI `ProxyCommand`):**
  - Running `gatekeeper-client` by itself interactively prompts for server host, client cert path, and client key path (defaulting to Keymaster's `~/.ssl/keymaster.cert` and `~/.ssl/keymaster.key`), writing `~/.gatekeeper/config.yml` (`0600` in `0700` `~/.gatekeeper/`).
  - Active/backup round-robin failover with bounded per-attempt timeouts.

## Chrome Secure Shell (`hterm`) Usage

Configure the **SSH relay server options** in the Secure Shell Chrome extension:

```text
--proxy-host=relay.example.org --proxy-port=443 --use-ssl --proxy-mode=corp-relay-v4@google.com
```

If using a hardware security key (e.g., Titan/YubiKey), append `--ssh-agent=gnubby` as needed.

Works with **any standard OIDC provider** (Keymaster, Keycloak, Authentik, Okta, Google, Entra ID, etc.) using `/.well-known/openid-configuration`, Authorization Code + PKCE (`S256`), and JWKS verification (`RS256`, `ES256`, `ES384`). By default (`verify_userinfo_on_connect: true`), `gatekeeper` validates the OIDC session against `userinfo` once per new `/v4/connect` connection.

## OpenSSH Client Usage (`~/.ssh/config`)

```sshconfig
Host *.example.org
  ProxyCommand gatekeeper-client -host %h -port %p
  IdentityFile ~/.ssh/keymaster
  CertificateFile ~/.ssh/keymaster-cert.pub
```

## Reverse Proxy Guidance

**Reverse proxies (Traefik, nginx, etc.) are discouraged.** Placing a proxy in front of `gatekeeper` adds another TLS termination layer and expands the header-trust blast radius. Prefer running `gatekeeper` directly with built-in ACME (`DNS-01` or `HTTP-01`) or provided TLS certificates.

If your environment requires a reverse proxy, reference examples are provided under `configs/proxy/`.

## Configuration Examples

Deploy-typed examples and how-tos live under `configs/`:
- `configs/standalone/` — Direct `gatekeeper` deployment (ACME `http-01` / `dns-01` or provided certs)
- `configs/proxy/` — Traefik/nginx proxy-mode reference examples (discouraged)
- `configs/client/` — `gatekeeper-client` standard and active/standby examples
- `configs/rbac/` — Allow-all on auth (port `22`), pure YAML, LDAP groups + host globs, and LDAP hybrid examples

## Building

```bash
make build
```

All binaries are built with `CGO_ENABLED=0 -trimpath`.
