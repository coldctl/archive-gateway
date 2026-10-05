# ColdCTL Archive Gateway

An independent Rust project producing `coldctl-archive`: embedded Axum UI/API,
bundled DuckDB for direct Parquet queries, and a small bundled SQLite metadata
catalog. It has no dependency on the agent's workspace or operational database.
The architecture and implementation sequence are in [DESIGN.md](DESIGN.md).

## Run locally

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

The Windows build script uses four build workers by default and statically
links the MSVC runtime. Pass `-Jobs 2` on a machine with limited build memory.
On Linux, build with `cargo build --release --locked --all-targets`; the same
CLI is available without the Windows `.exe` suffix.

The CLI also provides `catalog list`, `verify`, and `version`. `verify` validates
Parquet footers, not cryptographic checksums or every encoded page.
`--storage`, `--state-dir`, `--config` are global options; `serve --listen` can
override the TOML listen address. Relative paths resolve from the working
directory. Catalog refresh is explicit and administrator-only in the UI/API.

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
independent of the interactive limit. Every job reports `row_limit`; exports
are bounded extracts, not a promise of the full result set. Download-ticket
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

Jobs are ephemeral, capped at 64, and expire after completion. They do not
survive a restart. Temporary files normally clean up on expiry/failure; an
abrupt process/host termination can leave files in the state directory. No
automatic startup deletion of arbitrary existing files is performed. Downloads
are limited by job capacity; no range/resume protocol is implemented in V1.

Audit events store user, tenant, dataset, operation, fingerprint and result
counts in `catalog.sqlite`. Structured tracing reports selected files, durations,
rows and failures without returned records. Set `RUST_LOG=info` to see these.
V1 provides a bounded first page, not deep pagination or a total matching count.
Remote object stores, dataset-level grant overrides, keyset pagination, durable
export queues, and a metrics endpoint are future work.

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
