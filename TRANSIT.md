# Long-running services and one-use jobs

Keep the existing issue command and its directories intact. For a separate
pilot use the same binary and the service subcommand. No HTTP listener
or cache proxy. No Vault KV requests in this mode. See vault-infra
GITHUB_TRANSIT.md for the authorized import, delivery and rollback steps.

Supply GITHUB_APP_ID and
GITHUB_INSTALLATION_ID (public decimal identifiers) via trusted configuration.
Use a private tmpfs OUTPUT (0700), one writer, consumer mount read-only.
INPUT is the dedicated Vault Proxy Unix socket directory, mounted read-only.

    github-app service metrics-collector "$INPUT" "$OUTPUT" "$APPROVED_REPO"
    github-app service ai-nestor "$INPUT" "$OUTPUT" production-lab

These are separate examples. Append approved repository names for metrics.
The collector requires an explicit list in Transit mode. Its grants stay
read-only. Nestor stays restricted to production-lab. Existing Git helper
and installation.json schema are unchanged. Never log the lease or send
it to stdout. Validate role and expiry independently on every consumer read.

The exact keys are github-metrics-collector and github-ai-nestor. The issuer
submits the standard-base64 JWT signing input to Transit SHA-256 with RSA
PKCS#1 v1.5, then encodes the returned signature as unpadded base64url.
Synchronize clocks. The App JWT expires 120 seconds after issuance with
iat backdated 60 seconds. Vault lifetime is independent of the GitHub installation grant,
normally about one hour. The Vault policy cannot validate JWT claims.

## Service mode

Use Vault Proxy 2.2.1 with AppRole Auto-Auth, force mode and no sink.
The service opens INPUT/vault.sock directly. No VAULT_ADDR or VAULT_TOKEN,
no fallback login. Keep each socket and proxy isolated per identity. See
Metrics TRANSIT.md for bootstrap and Vault configuration. GitHub HTTPS uses
a separate transport. Never give the socket to the consumer.

Native renewal alone may be too late for nightly sleep. The existing loop
also posts renew-self via the socket every ten minutes, decoding only the
lease lifetime. It checks wall time every five seconds when idle. Retrying
a failure waits 15 seconds, with a two-minute pause after three errors.
A 403 cannot trigger login here. Restore the proxy with a fresh bootstrap.
The 1h period is bounded by explicit max TTL (24h proposed). A stolen
renewable token can last until that deadline. The proxy exits on auth
failure, avoiding retries with a spent SecretID. No automatic re-bootstrap.

Refresh GitHub with 40 minutes remaining to bridge a 30–35 minute sleep.
Consumers must check expiry independently. Long outages, missed renewals
or a hard cap during sleep can still interrupt collection. Verify the
remaining cap before sleep and schedule manual replacement well ahead.
File replacement and Vault revocation do not cancel outstanding GitHub grants.

## Ephemeral profile

Set VAULT_ADDR to the trusted HTTPS origin. The separate transit command retains the original github-transit-<profile>
role_id and secret_id file flow. Its Vault token authorizes one signature
for at most 120s. Stop that loop after the job or supply a fresh SecretID
before each issuance. Never mix credential directories or role families.
