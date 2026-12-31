# Optional Transit CLI

Keep the existing issue command and its directories intact. For a separate
pilot use the same binary and the new transit subcommand. No HTTP listener
or cache proxy. No Vault KV requests in this mode. See vault-infra
GITHUB_TRANSIT.md for the authorized import, delivery and rollback steps.

Supply VAULT_ADDR (trusted HTTPS origin), GITHUB_APP_ID and
GITHUB_INSTALLATION_ID (public decimal identifiers) via trusted configuration.
Use distinct private tmpfs directories per issuer, mode 0700, files 0600,
one writer per lease directory. Only the issuer sees role_id and secret_id
in INPUT. Consumers receive OUTPUT read-only. Do not mount legacy credentials.

    github-app transit metrics-collector "$INPUT" "$OUTPUT" "$APPROVED_REPO"
    github-app transit ai-nestor "$INPUT" "$OUTPUT" production-lab

These are separate examples. Append approved repository names for metrics.
The collector requires an explicit list in Transit mode. Its grants stay
read-only. Nestor stays restricted to production-lab. Existing Git helper
and installation.json schema are unchanged. Never log the lease or send
it to stdout. Validate role and expiry independently on every consumer read.

The exact keys are github-metrics-collector and github-ai-nestor. The issuer
submits the standard-base64 JWT signing input to Transit SHA-256 with RSA
PKCS#1 v1.5, then encodes the returned signature as unpadded base64url.
Synchronize clocks. The App JWT expires 120 seconds after issuance with
iat backdated 60 seconds. A Vault token is good for one signature and at
most 120 seconds. Neither limit shortens the GitHub installation grant,
normally about one hour. The Vault policy cannot validate JWT claims.

## Manual renewal is mandatory until delivery is approved

Each login consumes a new 10-minute SecretID. Deliver shortly before startup
and before each renewal at expires_at minus five minutes, for example at
expires_at minus seven minutes. The issuer does not generate credentials.
It remembers the last attempted SecretID hash in memory to avoid retrying
it in the current process. On an ambiguous failure or restart deliver a
fresh one. Replace secret_id atomically in the mounted directory. Failure
retries every minute without extending the previous grant. An expired file
is removed on failed renewal, but a stopped process cannot clean it up.
Alert on missed renewal and refuse expired grants even during an outage.

Before production, test at least two successive grants with the independent
distributor, cross-profile denial, expiration during loss of delivery and
rollback. Do not run unattended until this operational decision is made.
