# ACME Providers How-To (`go-acme/lego`)

`gatekeeper` uses [`go-acme/lego`](https://go-acme.github.io/lego/dns/) for built-in ACME certificate issuance and renewal.

## Rule of Thumb: Config File vs Environment Variables

- **In `config.yaml`:** provider selection, domains, challenge mode, propagation delay, and optional CA directory URL.
- **In environment variables (e.g. `docker-compose.yml` or `.env`):** **all credentials, API tokens, and secrets.** Never put secrets in YAML config files.

## What Goes in `config.yaml`

### Default CA (Let's Encrypt)
Omit `directory_url` — `gatekeeper` defaults to Let's Encrypt production (`https://acme-v02.api.letsencrypt.org/directory`):

```yaml
acme:
  enabled: true
  domains:
    - "relay.example.org"
  storage_dir: "/var/lib/gatekeeper/acme"
  challenge_type: "dns-01"          # or "http-01"
  dns_provider: "cloudflare"        # lego provider code name
  dns_propagation_delay: "60s"      # wait after TXT record creation before validation
```

### Other RFC 8555 CAs (e.g. ZeroSSL)
Set `directory_url` explicitly in `config.yaml` (see `standalone/config.yaml.zerossl.example` or `proxy/config.yaml.zerossl.example`):

```yaml
acme:
  directory_url: "https://acme.zerossl.com/v2/DV90"
```

If the CA requires External Account Binding (EAB), pass these as **environment variables** at startup (not in YAML):
- `ACME_EAB_KID`
- `ACME_EAB_HMAC_KEY`

## Common `dns_provider` Values & Required Env Vars

Set `acme.dns_provider` in `config.yaml` to the `lego` provider code, and pass that provider's upstream env vars via `docker-compose.yml` / `.env`:

| `acme.dns_provider` | Environment Variables |
| :--- | :--- |
| `cloudflare` | `CF_DNS_API_TOKEN` (scoped to `Zone:DNS:Edit`) |
| `route53` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` |
| `gcloud` | `GCE_PROJECT`, `GCE_SERVICE_ACCOUNT_FILE` (or default workload identity) |
| `digitalocean` | `DO_AUTH_TOKEN` |
| `linode` | `LINODE_TOKEN` |
| `rfc2136` | `RFC2136_NAMESERVER`, `RFC2136_TSIG_ALGORITHM`, `RFC2136_TSIG_KEY`, `RFC2136_TSIG_SECRET` |

For the full list of supported `lego` DNS-01 providers and their exact env var names, see the upstream documentation: <https://go-acme.github.io/lego/dns/>.

## Example `docker-compose.yml` Snippet

```yaml
services:
  gatekeeper:
    environment:
      - OIDC_CLIENT_SECRET=${OIDC_CLIENT_SECRET:-}
      - LDAP_BIND_PASSWORD=${LDAP_BIND_PASSWORD:-}
      # Replace with your chosen dns_provider's env vars:
      - CF_DNS_API_TOKEN=${CF_DNS_API_TOKEN:-}
```

## Required Env Vars (Banned in YAML)

Secret values **must** be passed as environment variables at startup (e.g., via `docker-compose.yml` or `.env`). Plaintext secret fields (`oidc.client_secret`, `ldap.bind_password`, `acme.eab_kid`, `acme.eab_hmac_key`) are **banned** in YAML and rejected by the validator:

- `OIDC_CLIENT_SECRET` (optional for PKCE-only public clients; rename the env var with `oidc.client_secret_env`)
- `LDAP_BIND_PASSWORD` (required for `ldaps://`; rename the env var with `ldap.bind_password_env`)
- `ACME_EAB_KID` / `ACME_EAB_HMAC_KEY` (required only for CAs like ZeroSSL; rename the env vars with `acme.eab_kid_env` / `acme.eab_hmac_key_env`)
