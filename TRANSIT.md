# Long-running services and one-use jobs

Keep the existing issue command and its directories intact. For a separate
pilot use the same binary and the service subcommand. No HTTP listener
or cache proxy. No Vault KV requests in this mode. See vault-infra
GITHUB_TRANSIT.md for the authorized import, delivery and rollback steps.

Supply VAULT_ADDR (trusted HTTPS origin), GITHUB_APP_ID and
GITHUB_INSTALLATION_ID (public decimal identifiers) via trusted configuration.
Use distinct private tmpfs directories per issuer, mode 0700, files 0600,
one writer per lease directory. The issuer sees a private vault_token file in INPUT. Consumers receive OUTPUT read-only. Do not mount legacy credentials.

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

Deliver the new github-service-<profile> token to INPUT/vault_token (0600)
by same-directory atomic rename. Mount the directory read-only. Never pass a
token in environment variables or arguments. The trusted external receiver
unwraps a 60s response and exchanges a 600s single-use SecretID once. See
vault-infra GITHUB_TRANSIT.md. No administrator or issuance rights here.

Every five seconds the loop compares wall time and file generation. Each
Vault operation reopens the file. On first sight or replacement it checks
lookup-self for the exact policy and bounded period, calls renew-self, then
issues a new installation lease. Renewal every ten minutes preserves the same
Vault token. The hour period is capped by explicit max TTL (default 24h).
A stolen token can be kept alive until that cap. Replace before the final
hour and before the nightly suspension if the cap falls overnight. Revoke
the old accessor separately. Changing a file does not revoke a credential.

For a 23:45–00:15 sleep the next wall-clock poll checks overdue work within
about five seconds after resume when idle. Requests have 15s timeouts.
Refresh GitHub when 40 minutes remain (about every 20 minutes) to bridge
the sleep. An overlong pause or outage can still interrupt collection.
Transient errors retry at 15s intervals, then pause two minutes after three
failures. A local expiry or Vault 403 stops calls with that generation until
replacement. Installation leases already granted remain independently valid.
On compromise revoke them separately. No fresh bootstrap without an external
trusted identity, including after reboot or loss of tmpfs.

## Ephemeral profile

The separate transit command retains the original github-transit-<profile>
role_id and secret_id file flow. Its Vault token authorizes one signature
for at most 120s. Stop that loop after the job or supply a fresh SecretID
before each issuance. Never mix credential directories or role families.
