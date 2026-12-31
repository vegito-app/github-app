# github-app

Linux GitHub App installation token issuer, Git credential helper and restricted
GitHub CLI wrapper. Extracted unchanged from [ai-nestor #9](https://github.com/vegito-app/ai-nestor/pull/9)
at `f26862ed7b79ee34ec12554a8c53174fe5406c4f`. The built-in usage text
still calls the program `nestor-github`.

## Build and test

Requires Go 1.26.3 or later and Git. No external Go modules are required.

```sh
go test ./...
go vet ./...
go install .
```

## Usage

Set `VAULT_ADDR` to the trusted HTTPS origin. Run each issuer separately.
Replace the directory paths with private, separate tmpfs directories (0700)
on a host without swap. Provision AppRole files `role_id` and `secret_id`
(0600) through a trusted operator. Keep secrets out of source control,
command lines, logs and persistent storage. The signing key stays in Vault
and issuer memory.

```sh
github-app issue ai-nestor /run/ai-input /run/ai-output production-lab
github-app issue metrics-collector /run/metrics-input /run/metrics-output
```

The developer profile is limited to `vegito-app/production-lab`. The read-only
collector covers its installation unless repository names are supplied.
Mount only the matching output directory read-only in each consumer.
The developer helper reads `/run/ai-nestor-github/installation.json`.
With the installed binary on PATH, use Git over HTTPS or the wrapper
(requires `/usr/bin/gh`).

```sh
git -c credential.helper= -c 'credential.helper=!github-app credential' \
  -c credential.useHttpPath=true ls-remote https://github.com/vegito-app/production-lab.git HEAD
github-app gh pr list
github-app gh run list
```
