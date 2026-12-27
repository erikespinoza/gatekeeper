# gatekeeper Configuration & How-To Guide

Deploy-typed example configs live in subdirectories below. Copy the example you need and remove the `.example` suffix before running.

> **Reverse proxies (Traefik, nginx, etc.) are discouraged.** Running a proxy in front of `gatekeeper` adds another TLS termination layer and expands the header-trust blast radius. Use `configs/standalone/` unless your environment requires a proxy.

## Directory Map

| Path | Purpose |
| :--- | :--- |
| [acme-providers.md](acme-providers.md) | How-to for `go-acme/lego` ACME CAs, DNS-01 providers, and config vs env vars |
| [standalone/config.yaml.example](standalone/config.yaml.example) | Direct `gatekeeper` server (Let's Encrypt default, ACME `http-01` / `dns-01`, or provided `cert_file`/`key_file`) |
| [standalone/config.yaml.zerossl.example](standalone/config.yaml.zerossl.example) | Direct `gatekeeper` server using ZeroSSL with External Account Binding (`EAB`) |
| [proxy/config.yaml.example](proxy/config.yaml.example) | Reference config behind Traefik/nginx using Let's Encrypt default (discouraged) |
| [proxy/config.yaml.zerossl.example](proxy/config.yaml.zerossl.example) | Reference config behind Traefik/nginx using ZeroSSL with EAB (discouraged) |
| [client/config.yaml.example](client/config.yaml.example) | `gatekeeper-client` standard single/round-robin config (`~/.gatekeeper/config.yml`) |
| [client/config.active-standby.yaml.example](client/config.active-standby.yaml.example) | `gatekeeper-client` active/standby failover config |
| [rbac/allow-all.yaml.example](rbac/allow-all.yaml.example) | Allow any authenticated user to any host on port `22` |
| [rbac/yaml-only.yaml.example](rbac/yaml-only.yaml.example) | Static users/groups/targets + `oidc-` claims + per-rule `ports` override |
| [rbac/ldap-groups.yaml.example](rbac/ldap-groups.yaml.example) | Regular LDAP user groups (`posixGroup`/`groupOfNames`/`groupOfUniqueNames`) + host globs |
| [rbac/ldap-hybrid.yaml.example](rbac/ldap-hybrid.yaml.example) | Static + `oidc-` + `ldap-` groups and RFC 2307 netgroups |

## Using a Custom Private CA for `ldaps://`

`gatekeeper` enforces `ldaps://` (TLS 1.2+ with AEAD cipher suites; TLS 1.3 preferred) and rejects plaintext `ldap://`. By default, `gcr.io/distroless/static-debian13:nonroot` ships the standard system CA bundle (`/etc/ssl/certs/ca-certificates.crt`), which Go loads automatically.

If your LDAP server uses a private/internal CA:
1. Mount the CA PEM file read-only into the container (e.g., `/etc/gatekeeper/certs/ldap-ca.pem`).
2. Set `ldap.ca_cert_file: "/etc/gatekeeper/certs/ldap-ca.pem"` in your RBAC policy file.
3. Ensure the certificate includes the server hostname in SANs (CN-only certs are rejected by Go TLS).

## Secrets Policy

Plaintext secrets are **banned** in YAML config files and rejected by the validator (`oidc.client_secret`, `ldap.bind_password`, `acme.eab_kid`, `acme.eab_hmac_key`). They **must** be passed as environment variables at startup (e.g., via `docker-compose.yml` or `.env`):
- `OIDC_CLIENT_SECRET` (optional for PKCE-only public clients)
- `ACME_EAB_KID` / `ACME_EAB_HMAC_KEY` (optional, only for CAs requiring EAB such as ZeroSSL)
- `CF_DNS_API_TOKEN` (Cloudflare `DNS-01`, scope to `Zone:DNS:Edit`; see [acme-providers.md](acme-providers.md) for other providers)
- `LDAP_BIND_PASSWORD` (for `ldaps://` `auth_bind_user`)

## Proxy Mode Caveat

When using `configs/proxy/`, narrow `server.trusted_proxy_cidrs` to the exact IP/CIDR of your reverse proxy on shared networks so other internal hosts cannot spoof `X-Forwarded-For` in audit logs.
