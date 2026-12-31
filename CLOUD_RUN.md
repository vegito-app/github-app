# On-demand issuer (v0.0.2)

The existing issue, credential and gh commands still work locally. Only the
OCI entrypoint selects serve. Never expose this listener outside an IAM-checked
Cloud Run service. It trusts the platform to authenticate the caller. Do not
disable the invoker check, deploy behind an anonymous proxy or grant public
access. Each deployment has one fixed role and 1–500 approved repository
names as startup arguments. ai-nestor accepts production-lab only.

Send an empty POST to /token with a Google ID token for the exact service
origin in Authorization: Bearer. No request parameters. Success is JSON with
role, token and expires_at and Cache-Control: no-store. Keep the token only
in consumer memory, refresh shortly before expiry and never log HTTP bodies,
headers or bearer tokens. Errors are empty 400 or 502. Do not retry in a
tight loop. A single call has a 20 second upstream deadline.

The runtime fetches its own metadata ID token for the per-role Vault audience,
exchanges it at auth/github-cloud-run/login and reads one KV record. The
private key is used in memory only. No AppRole files, shared cache or volume.
Vault must be reachable over trusted HTTPS from Cloud Run. No redirect or
forward proxy is used. Do not enable body tracing or heap dumps.

## Promote after the source release

Use a clean checkout of the reviewed v0.0.2 tag. The existing Go release
publishes source only. Use an approved short-lived operator session with
GAR writer on the dedicated repository only and the Docker credential helper
configured for the registry. Never pass credentials as build args. Set PROJECT
and REGION from the production foundation. Record the linux/amd64 digest.

    IMAGE="$REGION-docker.pkg.dev/$PROJECT/github-issuer/github-app"
    docker buildx build --platform linux/amd64 --push -t "$IMAGE:v0.0.2" .
    docker buildx imagetools inspect "$IMAGE:v0.0.2"

Promote by digest only. No build runs in infrastructure CI. A future automated
publisher requires a dedicated WIF binding restricted to this repository
and protected release refs, not an organization-wide principal.
