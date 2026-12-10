# coldctl Archive Gateway

**Find and download archived database rows without restoring them.**

The Archive Gateway is the self-hosted retrieval side of
[coldctl](https://github.com/coldctl/coldctl). coldctl moves old rows out of
PostgreSQL, MySQL and MongoDB into Parquet in your own storage; the Gateway lets
authorized people browse those archives in a browser: pick a dataset, filter
typed fields, open a record, and export CSV, JSONL or Parquet. Queries run with
an embedded DuckDB on your own infrastructure. Nothing is sent to a vendor.

- Archives on local disk, Amazon S3, Azure Blob or Google Cloud Storage, each
  object verified against its recorded SHA-256 before use.
- Signed manifests: archives from an enrolled agent appear automatically, scoped
  to the tenant an administrator bound to that storage namespace.
- OIDC sign-in, tenant and dataset grants, column allowlists on every data
  path, and an audit log of searches, record views and exports.
- One binary (`coldctl-archive`) or a non-root container image.

Not included: SQL or BI access, PII masking, legal holds, and search on
arbitrary nested MongoDB fields.

## Install

```sh
docker pull ghcr.io/coldctl/archive-gateway:latest
```

See [DOCKER.md](DOCKER.md) for a Compose deployment with resource limits,
file-mounted secrets and upgrades. Linux x64 and Windows x64 binaries are on the
[releases page](https://github.com/coldctl/archive-gateway/releases); verify them
with `gh attestation verify SHA256SUMS --repo coldctl/archive-gateway`.

The architecture is described in [DESIGN.md](DESIGN.md). Security reports:
[SECURITY.md](SECURITY.md). License: [Apache-2.0](LICENSE).

## Trusted archive access

Trusted mode is opt-in so existing manual-layout installations can migrate deliberately. Configure one unique binding per local root or remote bucket/container plus prefix. Never reuse a binding identifier across storage namespaces. In this mode, `layout_file` is forbidden and manifests cannot choose their tenant. Unsigned, incorrectly signed, misplaced and unavailable archives are excluded from the next catalog snapshot. Global listing/resource failures retain the previous snapshot and are reported as refresh failures.

Run `coldctl-archive signing-key` in a secure terminal to generate a base64 Ed25519 seed and public key. Its output contains a secret: store the seed in the agent's secret manager and enroll only the public key in the Gateway. Set `COLDCTL_ARCHIVE_SIGNING_SEED` and `COLDCTL_ARCHIVE_BINDING` in the agent worker environment. Newly completed manifests are signed automatically. Keep the same binding/key available when resuming an interrupted job; a changed signature cannot replace an already checkpointed manifest. Existing unsigned jobs are not silently upgraded or modified.

```toml
storage = "archive"
state_dir = ".coldctl-gateway-trusted"

[trust]
binding = "production-postgres-archive-1"
tenant = "acme"
public_keys = ["<base64-public-key>"]

[oidc]
issuer = "https://identity.example.com/realms/acme"
client_id = "coldctl-gateway"
client_secret_env = "COLDCTL_GATEWAY_OIDC_SECRET"
redirect_uri = "https://archive.example.com/auth/callback"
session_seconds = 3600

[[oidc.subjects]]
subject = "<provider-subject-id>"
admin = false
[[oidc.subjects.grants]]
tenant = "acme"
dataset = "<agent-policy-UUID>"
columns = ["id", "created_at", "status"]
```

Use a confidential Keycloak client with standard authorization-code flow, exact redirect URI and S256 PKCE. Disable direct access grants. The Gateway validates discovery issuer, RS256 signatures against the configured issuer's JWKS, audience, authorized party, nonce and expiry. Identity-provider subject IDs are enrolled explicitly; token claims do not grant tenants or datasets. Endpoint origins must match the issuer. HTTPS is required except loopback development. Other providers are not yet qualified.

Sessions use HttpOnly, SameSite=Lax cookies (Secure on HTTPS), expire at the earlier of ID-token expiry and the configured limit, and disappear on Gateway restart. Cookie-authenticated writes require a matching Origin. Logout revokes the session and its outstanding download tickets. There are no browser refresh tokens. Grant changes require restart and fresh login. Optional bearer users must also specify explicit `grants` in trusted mode; legacy `tenants` alone cannot authorize trusted data.

Serving refreshes the signed catalog at startup and every 60 seconds when a worker permit is available. A policy UUID is the stable dataset identity. Schema versions have separate catalog IDs but retain grants by policy UUID. Columns are exact allowlists: new fields stay hidden. Search/filter validation, schema metadata, records, CSV/JSONL/Parquet exports and downloads use those grants. Original Parquet downloads require every column in that file. Export artifacts are bound to the authorization schema and are refused after a grant change. Administrators do not bypass data grants.

Each object's provenance includes job ID, binding, signed manifest digest and export-start time. These are archived versions, not current source state. Invalid signed archives are excluded on refresh; a metadata failure excludes the affected dataset, while healthy datasets remain available. Local signed reads verify a private copied object against its receipt; remote reads retain the existing bounded SHA-256 materialization. When a signed manifest records an object version (S3 version ID, Azure blob version or GCS generation), remote reads fetch exactly that version, so an overwrite at the same key is never served; on versioned S3 buckets grant the Gateway `s3:GetObjectVersion`. Older Gateways ignore the version field and keep reading by key. Keep old public keys enrolled while their archives must remain readable; removing a key excludes those archives on the next refresh.

For the disposable provider test, import `tests/keycloak-realm.json` into Keycloak 26.4.7 on loopback port 18881, set `COLDCTL_TEST_KEYCLOAK=http://127.0.0.1:18881/realms/coldctl-test` and `COLDCTL_TEST_OIDC_SECRET=disposable-keycloak-test-secret`, then run `cargo test --locked keycloak_authorization_code -- --ignored`. The realm's credentials are test fixtures only.

## Legacy local setup

Building requires Rust and a C++ compiler for bundled DuckDB/SQLite (MSVC build
tools on Windows). Build dependencies need registry access; deployed servers
need only the executable and their archive/configuration/state directories.

```powershell
cargo fetch --locked
./scripts/build-release.ps1
Copy-Item coldctl.example.toml coldctl.toml
# Configure a secret of at least 32 bytes through your secret manager.
$env:COLDCTL_ARCHIVE_TOKEN = '<your-long-random-secret>'
# Generate a local 1M-row demo, or point storage at your existing archive.
./target/release/examples/benchmark.exe --rows 1000000 --output archive
./target/release/coldctl-archive --config coldctl.toml config check
./target/release/coldctl-archive --config coldctl.toml catalog refresh
./target/release/coldctl-archive --config coldctl.toml serve
```

Open `http://127.0.0.1:8080`, connect with the configured credential, open a
dataset, add filters and search. Click View for a full record and JSON download.
Create an export, refresh Downloads until READY, then download. The browser
receives a 60-second, single-use ticket and streams the file through its download
manager; large downloads are not buffered by frontend JavaScript.

The embedded UI has a searchable dataset catalog, a responsive explorer, and
checkbox column selection shared by previews and exports. Filters are combined
with AND; list and range values use JSON arrays. Ctrl/Cmd+Enter runs a preview.
Schema details are collapsible, and original files render on demand in pages
of 50 to keep large archives responsive. Locking the session cancels outstanding
browser requests and clears displayed archive data. The UI uses no external
scripts, fonts, or frontend framework.

For browser regression checks, install Playwright in your development tooling
and run `node scripts/ui-test.cjs` with Chrome installed. `NODE_PATH` can point
to an existing shared Playwright installation. The check uses fixture API
responses and writes desktop/mobile screenshots into `.verification/`; it does
not connect to an archive or measure backend query performance.

The Windows build script uses four build workers by default and statically
links the MSVC runtime. Pass `-Jobs 2` on a machine with limited build memory.
On Linux, build with `cargo build --release --locked --all-targets`; the same
CLI is available without the Windows `.exe` suffix.

The CLI also provides `catalog list`, `verify`, and `version`. `verify` validates
Parquet footers for local archives. Remote objects are also checked against their
manifest SHA-256 and length; this does not authenticate the manifest itself.
`--storage`, `--state-dir`, `--config` are global options; `serve --listen` can
override the TOML listen address. Relative paths resolve from the working
directory. Catalog refresh is explicit and administrator-only in the UI/API.

## Customer-owned S3 and Azure Blob

Choose one local root or remote namespace per gateway process. Local configuration
continues to work unchanged. For remote storage, start with
`coldctl.s3.example.toml` or `coldctl.azure.example.toml`. Configure the same
bucket/container and prefix as the agent destination, plus a separate gateway
state directory. The gateway remains independent of the agent database and can
run on a different customer VM. These are read-only adapters: the gateway never
uploads, overwrites or deletes archive objects.

S3 defaults to access/secret environment references, with an optional session-token
reference. Set `role_auth = true` in `[remote.provider]` for EC2 instance-role
credentials (IMDSv2), or AWS web identity using `AWS_WEB_IDENTITY_TOKEN_FILE` and
`AWS_ROLE_ARN`. Azure defaults to an account-key environment reference; set
`managed_identity = true` for Azure VM identity, optionally with
`managed_identity_client_id = "<user-assigned-client-UUID>"`. Cloud identity
credentials refresh automatically; static key environment variables are ignored
in these modes. Key reference fields may be omitted to use the standard names.
Custom endpoints and HTTP are rejected for cloud identity modes. These modes do
not use local AWS profiles, AWS SSO, ECS task credentials, Azure CLI login, App
Service identity endpoints, or sovereign-cloud endpoint overrides. Azure SAS is
not exposed. Use a read/list-only role for the gateway. See the agent's
`CLOUD_AUTH.md` for permissions and an end-to-end checklist.

Key values are resolved on storage access, never saved to TOML/catalog or sent to
DuckDB/browser. HTTP remains restricted to explicit loopback emulators using
static environment credentials. Never put credentials or SAS tokens in endpoints.

The gateway discovers completed agent manifests (formats 2–4) under the configured
prefix. Unfinished uploads and unlisted Parquet objects are ignored. Unsupported,
malformed or inconsistent manifests fail refresh atomically, preserving the old
catalog. Every object used for new metadata, queries, record retrieval, exports or
original downloads is read completely and compared with its manifest SHA-256 and
length before it can be used. Footer row counts must also agree with the manifest.
Manifest checksums establish consistency, not signed provenance: a storage writer
could replace both manifest and data. Protect the namespace and local gateway state.
An unchanged catalog may reuse metadata; subsequent data access still rechecks bytes.

`layout_file` is a trusted **local** JSON file and is required for remote storage.
Keys are relative to the configured remote prefix. Map each job UUID to a tenant
and dataset, or use an empty prefix to assign the entire configured namespace:

```json
[
  {"prefix":"","tenant":"demo","name":"audit_events","source":"PostgreSQL / public.audit_events"}
]
```

Use that broad mapping only when the namespace belongs to one tenant/dataset.
More specific job mappings win. Missing mappings fail refresh. Archive contents
cannot assign tenant grants or redirect the gateway to another endpoint. Keep the
mapping file writable only by the gateway administrator. Schema drift still requires
separate dataset mappings. For several source tables under a shared sink prefix,
map their job UUIDs explicitly; tenant access remains enforced by the existing API.

```powershell
$env:COLDCTL_ARCHIVE_TOKEN = '<at-least-32-byte-gateway-token>'
# Also set the storage credentials referenced in your chosen TOML file.
coldctl-archive --config coldctl.s3.toml config check
coldctl-archive --config coldctl.s3.toml catalog refresh
coldctl-archive --config coldctl.s3.toml serve
```

Replace the config path with your Azure configuration for Azure. The same browser
UI, search/filter/record endpoints, all three export formats and single-use original
archive download tickets work with either provider. `config check` validates storage
syntax offline; `catalog refresh` checks access and data. Changing the configured
namespace requires a separate state directory so old catalog rows cannot cross roots.
`--storage` cannot override a remote configuration.

### Temporary storage and limits

DuckDB receives verified local temporary paths, never remote URLs or credentials.
File-level pruning occurs before downloads. Cache misses download selected objects
in full; this version does not offer HTTP range queries or a persistent remote cache.
Unfiltered pages use verified footer row counts to select only the object prefix
needed for the page and look-ahead row. Continuations skip fully consumed objects.
Filtered queries never assume that unfiltered row counts predict matching rows.
Exact, short UTF-8 footer bounds support conservative equality/IN pruning, including
text-encoded MySQL keys. Missing, inexact, invalid, nested or oversized string bounds
fall back to scanning. Text bounds are lexical, never numeric coercions.
Search responses include `bytes_selected` and `files_pruned`; selected bytes are
logical input bytes, not a measurement of network transfer on cache hits.
Existing catalogs rebuild metadata once on their first refresh after this upgrade;
that refresh re-reads objects and invalidates previously issued snapshot cursors.
Large broad searches can therefore incur significant I/O and transfer cost. Narrow
filters or provision the staging budget to fit all selected files.

Defaults are 128 MiB per object, 2 GiB total live remote staging per process,
8 MiB per manifest, 10,000 manifests and 100,000 objects. Downloads reserve the same
shared staging budget as queries; concurrent work fails safely when it is exhausted.
Selected objects are prepared with up to four workers per query by default. Set
`[remote.limits] download_concurrency = 1` for serial preparation, or choose 1–8.
This covers downloads, remote version checks and local checksum verification;
integrity checks are unchanged. Query concurrency multiplies these worker counts,
while all requests still share the same process-wide staging-byte budget.
Verified files are reused in a process-local LRU cache of at most 256 objects,
within the same staging-byte budget. Each cache hit checks the remote ETag and
size and streams a local SHA-256 check before use. Changed or deleted objects
cannot fall back to stale cached data; objects without ETags are not cached.
Concurrent reads of the same object share its download. Idle files are evicted
under budget pressure; active readers keep their file and byte reservation alive.
The cache is removed on clean shutdown and never survives a process restart.
Storage clients and their HTTP connection pools are reused; restart after rotating
static environment credentials. SDK-managed identity credentials refresh normally.
Original download streams retain a worker slot until completion
or disconnect. No full-bucket mirror is created. Failed reads remove their partial
files. The budget covers remote input files, not existing DuckDB/export disk limits.
Keep enough free disk for all three and protect the state directory with OS access
controls; verified downloads still contain customer data. A crash can leave an old
`remote-*` directory: remove it only after confirming its owning process is stopped.
Do not share one gateway state directory between processes.

Each remote request and discovery pass has a bounded timeout (default 120 seconds)
and bounded SDK retries. Query input preparation also has a time budget and stops
between downloads when exhausted. A timed-out query can leave its blocking worker finishing
a current remote read; it retains its worker slot and staging reservation until exit.
The emulator tests do not establish production cloud IAM, network, retention or
large-archive performance. Those require real-cloud qualification.

### Local sink integration tests

Reuse the agent's existing Moto (`127.0.0.1:19000`) and Azurite
(`127.0.0.1:11000`) containers and their `coldctl-test` bucket/container. If neither
is running, initialize the fixtures from this repository:

```powershell
docker compose -f scripts/compose.sinks.yml up -d
docker compose -f scripts/compose.sinks.yml exec -T s3 python -c "import boto3; boto3.client('s3',endpoint_url='http://localhost:5000',region_name='us-east-1',aws_access_key_id='coldctl_fixture',aws_secret_access_key='coldctl_fixture_only').create_bucket(Bucket='coldctl-test')"
python scripts/init-azurite.py
```

Do not start another container on occupied ports. The fixtures use public test keys:

```powershell
$env:AWS_ACCESS_KEY_ID = 'coldctl_fixture'
$env:AWS_SECRET_ACCESS_KEY = 'coldctl_fixture_only'
$env:COLDCTL_TEST_S3_ENDPOINT = 'http://127.0.0.1:19000'
$env:AZURE_STORAGE_ACCOUNT_KEY = 'Y29sZGN0bC1henVyaXRlLWZpeHR1cmUta2V5LW9ubHk='
$env:COLDCTL_TEST_AZURE_ENDPOINT = 'http://127.0.0.1:11000/coldctltest'
cargo test --locked --lib gateway_end_to_end -- --ignored
```

The tests upload isolated synthetic fixtures, exercise the authorized API, then
intentionally corrupt a fixture to verify rejection. They do not modify customer
source databases. GitHub CI runs the same emulator tests with pinned images.

## Archive layout and provenance

Default discovery is `{tenant}/{dataset}/**/*.parquet`. Directory partition
values are recorded, but do not establish a date relationship by themselves.
Exact supported footer statistics drive conservative file exclusion; DuckDB
does column and row-group pruning within selected files. Missing statistics
never exclude data. V1 supports integer/date/timestamp file ranges; decimal,
floating and nested ranges are left to DuckDB. Timestamp filter values are
ISO dates or local/UTC timestamps without numeric timezone offsets, with at
most microsecond precision. Complete supported statistics populate a dataset's
date range; missing bounds show Unknown.

For existing agent job folders or other layouts, create `gateway-layout.json`
at the storage root with trusted mappings, e.g.:

```json
[
  {"prefix":"jobs/job-123","tenant":"demo","name":"audit_events","source":"PostgreSQL / public.audit_events"}
]
```

The longest matching prefix wins; unmapped paths use the default layout.
Provenance is shown as unknown if no mapping supplies it. Schema drift rejects
the entire refresh while preserving the previous catalog. Schemas must match
within a dataset. Columns named `filename` or `file_row_number` are reserved.
Nested fields are returned as JSON; V1 filters support null checks on them.

## API

Except `/`, `/health`, `/ready`, and single-use `/download/{ticket}`, requests
require `Authorization: Bearer <credential>`. Each credential belongs to an
explicitly configured user with exact tenant grants. Administrator permission
allows refresh; it does not grant access to all tenants.

```text
GET  /api/datasets
GET  /api/datasets/{id}
GET  /api/datasets/{id}/schema
POST /api/datasets/{id}/search
GET  /api/datasets/{id}/records/{object_id}/{row_number}
GET  /api/datasets/{id}/archives/{object_id}/download
POST /api/admin/catalog/refresh
POST /api/exports
GET  /api/exports
GET  /api/exports/{id}
GET  /api/exports/{id}/download
POST /api/downloads
```

Example search body:

```json
{"columns":["id","severity"],"limit":100,"filters":[
  {"column":"org_id","op":"=","values":[183]},
  {"column":"created_at","op":"BETWEEN","values":["2024-02-01","2024-02-28"]}
]}
```

Operators: `=`, `!=`, `>`, `>=`, `<`, `<=`, `BETWEEN`, `IN`, `IS NULL`,
`IS NOT NULL`, plus `contains` and `starts with` for text. Values are typed JSON
numbers, booleans or strings; null operators take no values. IN takes 1–100
values. Unknown request fields, columns and operators are rejected. SQL values
are bound; identifiers and operations come only from validated schema/allowlists.
No SQL console, user source paths or user export destinations exist.

Export bodies contain `dataset_id`, `format` (`csv`, `parquet`, `jsonl`), and
`search` with the same filters/projection. Exports use the configured row cap,
independent of the interactive limit. READY jobs report `rows`, `truncated`,
`next_cursor`, and `snapshot` alongside `row_limit`. A capped result is an export
part: create the next export with the same filters/columns and `search.cursor`
set to `next_cursor`. Continue until `truncated` is false. Each part is a complete
CSV (with its own header), JSONL, or Parquet file; do not concatenate Parquet bytes.
The UI offers Export next part for queries created in the current unlocked browser
session. API clients should retain their original query and continuation cursor.
Download-ticket
bodies are `{"kind":"export","id":"..."}` or
`{"kind":"archive","dataset_id":"...","object_id":"..."}`.

## Limits and deployment

Use a dedicated OS account, protected state directory, immutable trusted
archives, and TLS at the ingress for remote access. OS writers must not be
untrusted: canonical path checks cannot eliminate filesystem replacement races.
Metadata fingerprints detect size/mtime changes, not malicious same-size,
same-mtime replacements. A catalog is bound to one canonical storage root.

Concurrency and per-connection DuckDB memory/thread limits bound active work;
budget host RAM for concurrency × memory limit plus native/application overhead.
Timeout/drop watchdogs repeatedly interrupt native work. Resource limits are
best-effort, not hard OS isolation. Export disk checks poll every 100ms and can
temporarily overshoot; use a filesystem quota if a hard disk ceiling is needed.
Row counts do not bound the size of a single wide/nested record.

Export jobs are persisted in `exports.sqlite`, capped at 64 unexpired jobs. Completed
artifacts live under `state_dir/exports/UUID/` and survive restart until the configured
TTL expires. Startup verifies their checksum and length. Interrupted PREPARING jobs
become INTERRUPTED and require explicit resubmission; filters are not persisted or
silently replayed. Missing/corrupt READY files become FAILED. Downloads still require
the owner and current tenant grants. Short-lived download tickets are intentionally
invalidated by restart; request a new ticket for a retained READY job.

Only known files in recorded export directories are cleaned up. Unexpected files or
links block cleanup instead of triggering recursive deletion. A per-state-directory
lock prevents two servers from recovering the same jobs concurrently. Stop the gateway
before backing up catalog.sqlite, exports.sqlite and the exports directory together.
Completed exports support single HTTP byte ranges on the authenticated download
endpoint, including open-ended and suffix ranges. Responses advertise
`Accept-Ranges: bytes` and a strong checksum `ETag`. Use `Range: bytes=<offset>-`
and `If-Range: <saved-etag>` to resume after a disconnect or Gateway restart.
Matching ranges return 206; invalid/unsatisfiable ranges return 416 with
`Content-Range: bytes */<size>`. A mismatched If-Range returns the full 200 response;
clients must replace, rather than append to, their partial file. Multi-ranges are
not supported. Fresh single-use download tickets also accept a Range header.
Resume requires an unexpired READY artifact and current ownership/tenant grants.
Restart recovery verifies its checksum. A PREPARING part interrupted by restart
still requires resubmission with the original query/cursor; generation does not
checkpoint midway through an individual part. Already completed parts need not
be regenerated. Older persisted jobs have unknown (`null`) completeness metadata.

Audit events store user, tenant, dataset, operation, fingerprint and result
counts in `catalog.sqlite`. Structured tracing reports selected files, durations,
rows and failures without returned records. Set `RUST_LOG=info` to see these.
Search uses stable keyset pagination ordered by catalog object ID and file row
number. Responses include `effective_limit`, `truncated`, `next_cursor`, and
`snapshot`. Submit `next_cursor` as `cursor` with the same filters and columns
to fetch the next page; the page size may change. Cursors are opaque client
continuations, not credentials: every request checks current tenant access.
They survive restart and unchanged catalog refresh. A changed dataset snapshot,
query, or malformed cursor returns HTTP 409 with instructions to restart;
there is no silent continuation across archive additions/removals/schema changes.
No total matching count is computed. The UI provides a Next page control.
S3/Azure storage, durable export recovery and authenticated metrics are implemented.
Dataset-level grant overrides remain future work.

## Validation and benchmarks

```powershell
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
./target/release/examples/benchmark.exe --rows 1000000 --output archive-1m
./target/release/examples/benchmark.exe --rows 10000000 --output archive-10m
./target/release/examples/benchmark.exe --rows 100000000 --output archive-100m
```

The benchmark refuses to overwrite files. It emits JSON for refresh, ID/org/date
lookups, combined filters, projection, first page and Parquet export. It reports
latency, selected files, returned rows, and DuckDB profiling CPU/buffer/bytes
metrics when available. Buffer memory is not process RSS; bytes read can be
zero because of caches. Measure host process peak RSS/CPU separately. Generation
and benchmark runs are local trusted tooling and do not use the HTTP timeout.

Windows compilation, integration tests, strict Clippy checks, embedded
JavaScript syntax, and the executable HTTP smoke test have passed. The Windows
release bundles DuckDB, SQLite and the MSVC runtime; its external DLL dependencies
are Windows system libraries. See [VERIFICATION.md](VERIFICATION.md) for measured
benchmark results and platform coverage.

`scripts/benchmark-suite.ps1` runs all three data sizes and records sampled host
CPU and peak working set as well as query profiles. `scripts/smoke-test.ps1`
checks the running executable against the generated 1M-row archive, including
authentication, footer pruning, record retrieval, exports, single-use tickets,
and a SHA-256 comparison of an original download.

### MongoDB archive envelopes

Agent format-4 Parquet files marked `coldctl.document_encoding=bson-hex-v1`
are exposed with their original `_id` and `_coldctl_bson` hex columns. Search
records additionally include `document: {encoding: "bson-hex-v1", extended_json: ...}`.
MongoDB record-detail responses use `{data, document}`; relational record-detail
responses keep their existing shape. Canonical Extended JSON retains BSON type
information, but original BSON hex is authoritative for exact restoration.

Filter MongoDB datasets by canonical lowercase ObjectId `_id`. Nested document
filters and raw-payload predicates are unsupported. An `_id`-only projection
omits the document preview; projections including the payload must include `_id`.
Exports retain the raw envelope columns. Existing authentication and tenant access
rules apply to these datasets and to their BSON previews.


## Operational monitoring

Administrator bearer credentials protect `GET /metrics` (Prometheus text) and
`GET /api/admin/monitoring/failures` (latest 100 durable incident transitions).
The gateway keeps HTTP outcome counters, active failures and an alert delivery
outbox in `state_dir/monitoring.sqlite`, independently of its in-memory exports.
Failures are aggregated by operation; the next successful operation resolves that
incident. Query execution rejections include validation/resource/storage failures.
Streaming errors after headers are not included in response outcome counters.

Optional generic JSON alert hooks use environment references:

```toml
[alerts]
webhook_url_env = "COLDCTL_ALERT_URL"
webhook_token_env = "COLDCTL_ALERT_TOKEN"
```

URLs require HTTPS; `allow_loopback_http = true` permits numeric loopback test
receivers. Only 2xx acknowledges delivery. Redirects are disabled. Retries start at
30 seconds and cap at one hour; pending deliveries survive restart. Deduplicate
by the `Idempotency-Key` header/event UUID. Recovery follows firing for each
incident. Payloads contain service/event UUIDs, component, operation kind, entity
ID, state and Unix timestamp; they exclude raw errors, filter values and credentials.
Changing the receiver redirects pending deliveries to the new configured URL.
The dispatcher runs during `serve`; CLI catalog refresh also records transitions.

Delivered/disabled history expires after 30 days; pending alerts and active
incidents remain. Stop the gateway before backing up the monitoring SQLite
sidecar. Protect local disk capacity and use external process/scrape alerts for
service outages. Provider-specific alert formats require a receiver adapter.


## Google Cloud Storage

Use `coldctl.gcs.example.toml`, set the bucket and outer `[remote]` prefix to the
agent destination namespace, and supply a trusted local tenant layout as for S3/Azure.
The Gateway consumes the same completed manifests, verifies selected objects, and
supports search, pagination, exports and resumable export downloads. The read-only
Gateway needs object get/list permissions (for example, bucket-scoped
`roles/storage.objectViewer` with a separate identity).

`credentials_env` optionally names a variable holding an **absolute ADC JSON file
path**, not raw JSON. Otherwise the adapter checks `GOOGLE_APPLICATION_CREDENTIALS`,
local gcloud ADC and attached instance identity. The pinned SDK supports service-account
and authorized-user files, but not external-account workload identity federation.
Explicitly missing credentials fail without falling back. Credential references are
excluded from catalog namespace identity. Restart after changing credential files;
SDK access-token refresh is automatic.

For local tests only, set provider `endpoint = "http://127.0.0.1:14443"` and
`allow_http = true`, and omit `credentials_env`. This anonymous mode rejects
non-loopback endpoints. Use the agent's `scripts/compose.gcs.yml` and `coldctl-test`
bucket, then run:

```powershell
$env:COLDCTL_TEST_GCS_ENDPOINT = 'http://127.0.0.1:14443'
cargo test --locked --lib gcs_gateway_end_to_end -- --ignored
```

Emulator validation does not qualify real GCP IAM, identity, retention or production
throughput. See [Google authentication](https://cloud.google.com/storage/docs/authentication).
