# Docker deployment (R10a)

Deploy one Gateway on a Linux x86-64 Docker host with Compose v2 or later. Its Ubuntu 24.04 runtime
contains the statically bundled DuckDB/SQLite executable; no Rust toolchain or
database server is needed at runtime. Persistent state must use a local filesystem,
not a shared network filesystem. The Agent is independently deployed and upgraded.

## Build and verify

```sh
docker build --platform linux/amd64 -t coldctl-gateway:r10a-local .
python3 scripts/test_docker.py coldctl-gateway:r10a-local
```

The **Docker qualification and publication** workflow builds and tests manually,
and can publish on `main` with `publish=true` through the `release` environment.
Configure reviewers and require normal CI success before publication. Generate a
dedicated Ed25519 key on a trusted machine:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out gateway-release.key
openssl pkey -in gateway-release.key -pubout -out gateway-release.pub
```

Store the private PEM in the `release` environment secret
`GATEWAY_RELEASE_SIGNING_KEY`. Distribute the public key to deployment operators
through a trusted channel. Keep the private key out of the repository.

The workflow pushes `ghcr.io/coldctl/archive-gateway:sha-COMMIT` and uploads the
signed provenance as a private workflow artifact. Retain both artifact files with
the release records for verification after Actions artifact retention expires.
Download them from the successful publication run and verify them before pulling
the reviewed image:

```sh
set -eu
openssl pkeyutl -verify -pubin -inkey gateway-release.pub -rawin \
  -in gateway-provenance.json -sigfile gateway-provenance.sig
image="ghcr.io/coldctl/archive-gateway@sha256:RELEASE_DIGEST"
jq -e --arg image "$image" --arg commit REVIEWED_COMMIT_SHA '
  .schema == 1 and .image == $image and .commit == $commit and
  .repository == "https://github.com/coldctl/archive-gateway" and
  .ref == "refs/heads/main" and
  .workflow == "coldctl/archive-gateway/.github/workflows/container.yml@refs/heads/main"
' gateway-provenance.json
docker pull "$image"
```

Authenticate to GHCR for private images. Deploy by verified digest. Local builds
have no release provenance.

## Install and enroll

Provision a dedicated 10 GiB state filesystem or an enforced project quota as an
initial budget. Docker bind mounts do not cap disk use. The state cap must be
enforced on the host; metadata, audit history and completed exports can accumulate.
Retain at least 1 GiB free and alert on growth. The archive mount has its own
retention-sized quota and is read-only to the Gateway.

```sh
sudo install -d -o 10001 -g 10001 -m 0700 /srv/coldctl/gateway
sudo install -d -o 10001 -g 10001 -m 0750 /srv/coldctl/archives
sudo install -d -o root -g 10001 -m 0750 /srv/coldctl/config
sudo install -d -o 10001 -g 10001 -m 0700 /srv/coldctl/secrets/gateway
sudo install -o root -g 10001 -m 0640 deploy/docker/gateway.example.toml /srv/coldctl/config/gateway.toml
cd deploy/docker
cp .env.example .env
```

Set absolute host paths and the verified image digest in `.env`. Replace all TOML
placeholders with the administrator-owned binding, enrolled public key, tenant,
Keycloak issuer/client, subject IDs and exact dataset/column grants. The example
intentionally fails until configured. Generate a signing key with `docker run --rm
IMAGE signing-key` in a secure terminal; the output contains a secret seed. Put the
seed only in the Agent secret manager; enroll its public key in Gateway config.

Place the OIDC client secret in a file named `COLDCTL_GATEWAY_OIDC_SECRET` under
the Gateway secret directory, owned by UID 10001 and mode 0400. Add only the
read/list-only storage credentials the Gateway needs. The entrypoint loads literal
file contents into the named environment variable, up to 64 KiB per file. Embedded
newlines are preserved; trailing newlines are stripped. Files override matching
environment variables. Never mount the Agent signing seed or source DB password.

For S3/Azure, replace the local `storage` setting with the appropriate `[remote]`
configuration from the repository examples, retaining `trust`, grants and OIDC.
Use one administrator-owned namespace per process and separate state when changing
namespaces. Keep read-only cloud identity permissions. For web identity, additionally
mount the projected token file read-only and configure the documented AWS variables;
the compose file does not automatically grant cloud roles or metadata access.

```sh
docker compose config --quiet
docker compose run --rm gateway config check
docker compose run --rm gateway catalog refresh
docker compose up -d
docker compose ps
docker compose logs --tail=100 gateway
curl --fail http://127.0.0.1:8080/health
curl --fail http://127.0.0.1:8080/ready
```

Configuration checks contact the issuer in OIDC mode. The service listens on
0.0.0.0 **inside** the container, published only on host loopback. Put an HTTPS
reverse proxy on the host in front of it. Preserve the public Host/Origin and
callback URL, use the exact registered HTTPS redirect URI, and restrict host access.
Do not expose port 8080 publicly or change OIDC to HTTP to work around setup errors.
An SSH tunnel can reach the loopback listener for diagnostics; production OIDC still
uses the configured HTTPS origin. Docker health checks test process liveness;
`/ready`, refresh failures and actual authenticated queries must also be monitored.
Docker restart policy does not restart a merely unhealthy process.

## Resource envelope and operations

Compose enforces 2 CPUs, 2 GiB RAM with no extra swap, 128 PIDs, 256 MiB `/tmp`,
read-only root, dropped capabilities and UID 10001. Logs rotate at 10 MiB x 3.
The sample query configuration permits one query/export at a time, 512 MB DuckDB
memory, two query threads, 60-second timeout, and 128 MiB per export/spill budget.
DuckDB memory limits do not cover every allocation; the container memory cap is the
outer bound. Signed local reads stage under `state/tmp`, with a 2 GiB selected-input
limit; remote staging defaults to 2 GiB on state disk, not RAM. Set
`[remote.limits] max_staging_bytes` to fit the quota when using remote storage.
Persistent exports, metadata and audit history still require the host disk cap.
After an unclean shutdown, inspect `state/tmp` for abandoned temporary files while
the service is stopped; include that space in quota monitoring and maintenance.

SIGTERM drains HTTP service work; Compose allows two minutes before a forced stop.
After restart, browser sessions and temporary download tickets are invalid; users
log in again. Catalog data persists. Treat OOM, full disk and refresh failures as
operational failures to investigate, not proof an archive is unavailable forever.
Do not run two Gateway services against the same state directory.

## Upgrade and rollback

1. Stop the Gateway and any catalog CLI jobs. Back up the complete state directory,
   TOML, image digest and secret-manager version references with original ownership.
   Preserve the archived objects; Gateway state is not an archive backup.
2. Verify/pull the new digest and edit `.env`. Run `config check` and `catalog
   refresh`, then start the service. Check `/ready`, log in with an enrolled user,
   query one known archive and verify unauthorized access is refused.
3. If validation fails, stop the new service, preserve its state for investigation,
   restore the matching pre-upgrade state/config snapshot into a prepared directory,
   and restart the old digest. Never point an old executable at upgraded SQLite state.
   Users must log in again. Restore signing-key enrollment needed by existing archives.

Keep the Agent stopped too when taking a coordinated local archive/state snapshot.
Test backups on an isolated host. Do not delete volumes or state during upgrades.

## Acceptance scope

The Agent repository's `scripts/test_docker_e2e.py` provides the coordinated
deployment trial with a signed PostgreSQL connector, local signed archives and a
disposable Keycloak realm. Supply this checkout with `--gateway-repo` and preserve
both baseline images for the backup/rollback assertions. See the Agent's Docker
acceptance instructions for the complete command. This fixture uses the configured
2 GiB memory, 2 CPU and 128 PID limits; production load and filesystem quota
qualification still require the deployment host.

The Docker test uses generated signing enrollment, a synthetic file-mounted bearer
secret and an empty archive. It verifies non-root/read-only operation, read-only
archive access, authenticated versus unauthorized API calls, health, durable
catalog, and two clean SIGTERM/restart cycles. Keycloak login, real signed archive
queries, load and version-to-version rollback still need deployment qualification;
the existing provider/data tests remain in `VERIFICATION.md`.

Local qualification passed on 2026-10-28 with Docker Desktop's Linux engine
29.9.2 and Compose 5.6.1: the bundled DuckDB release image built; Compose limits,
health/readiness, file-secret authentication, unauthorized refusal and all lifecycle
assertions above passed against the final image. Rust formatting and Python/YAML
syntax checks also passed. The image is retained as `coldctl-gateway:r10a-local`;
test containers and their disposable state volumes were removed. Publication and
Linux VM production qualification have not been performed by this local run.
