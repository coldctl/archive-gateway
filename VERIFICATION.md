# Verification

## Trusted access — 2026-10-26

The agent workspace compile check passed. Its core test executable passed 96
tests (9 environment-dependent tests ignored), including the independent Ed25519
protocol vector shared with the Gateway. Gateway `cargo check` passed. Browser
regressions passed for bearer and OIDC-session startup, logout, projection,
records, exports, hidden original-download controls, provenance and mobile layout.
The browser OIDC responses in that suite are fixtures; the real provider test is
separate.

All 42 standard Gateway tests passed (4 external-service tests ignored). These
include signed local and remote-memory discovery, tamper/wrong-namespace rejection,
schema versions, cross-tenant and cross-dataset grants, hidden columns on search,
records and all export formats, original download/ticket denial, and identity-claim
validation. The separately invoked Keycloak 26.4.7 integration test passed against
a disposable Docker realm: authorization-code login with PKCE/nonce, callback
browser binding, replay rejection, session expiry and logout. No real user account
or production identity provider was used.

The initial Windows sandbox build failed while replacing DuckDB's generated static
library; the passing suite used normal Windows permissions. Strict Clippy passed
for all Gateway targets and agent core targets, as did Rust formatting and diff
checks. Agent Clippy emitted sandbox hard-link fallback warnings for dependency
cache files but completed successfully. Real AWS/Azure permissions and other OIDC
providers remain outside this qualification.

Validated on Windows x64 with Rust/MSVC on 2026-10-05. This is the independent
archive gateway project; no agent code was changed.

## Checks

- `cargo test --all-targets --locked --offline`: 8 tests passed. Coverage includes
  tenant isolation, injection rejection, filter operators, footer pruning,
  projections, full records, stale objects, atomic refresh failure, all three
  export formats, single-use tickets, timeout interruption and dropped requests.
- Static-runtime `cargo test --release --all-targets --locked --offline`: the
  same 8 tests passed in the optimized build.
- `cargo clippy --all-targets --locked --offline -- -D warnings`: passed.
- Rust formatting, embedded JavaScript syntax, and PowerShell script syntax:
  passed.
- Static-runtime Windows release: built with `scripts/build-release.ps1`.
  `dumpbin /DEPENDENTS` reports only Windows system DLLs, including Restart
  Manager. No DuckDB, SQLite or MSVC runtime DLL needs separate distribution.
- Executable HTTP smoke test: passed against 1M rows. It checked health/readiness,
  anonymous rejection, refresh, one-file date pruning, 83 matching records,
  full-record retrieval, CSV export, single-use tickets, and SHA-256 equality of
  an original Parquet download.

## Release benchmarks

Each archive contains twelve monthly Parquet files, five columns, sequential
IDs and 1,000 org IDs. Query workers use two threads and a 512 MB DuckDB memory
limit. Searches return at most 100 rows; export filters org ID 183. Latencies
include planning/query/result conversion, but exclude opening a connection.
Catalog refresh reads footers; it does not scan all records.

| Operation | 1M rows, ms | 10M rows, ms | 100M rows, ms | Files selected |
| --- | ---: | ---: | ---: | ---: |
| Catalog refresh | 17 | 45 | 49 | 12 footers |
| Single ID | 53 | 49 | 62 | 1 |
| Org lookup | 61 | 65 | 68 | 12 |
| Date range | 34 | 51 | 74 | 1 |
| Date + org | 40 | 60 | 82 | 1 |
| Multiple columns | 69 | 68 | 80 | 12 |
| First page | 51 | 58 | 71 | 12 |
| Parquet export | 123 | 905 | 11,728 | 12 |

| Whole process, including generation and every operation | 1M | 10M | 100M |
| --- | ---: | ---: | ---: |
| Wall time, seconds | 3.42 | 11.31 | 117.57 |
| Sampled CPU time, seconds | 0.95 | 8.92 | 81.55 |
| Sampled peak working set, MiB | 42.94 | 35.68 | 229.93 |

Host process values are sampled at one-second intervals and may miss brief
peaks or the final CPU interval. Per-query DuckDB CPU time, peak buffer memory
and bytes read are available in `.verification/benchmark-*.jsonl`; process
samples are in `.verification/process-*.json`. Buffer memory is not process
RSS. Profiled bytes read are affected by caches and are not a reliable measure
of all physical I/O. Files selected describe catalog planning, not a guarantee
that DuckDB reads every selected file when a first-page limit ends work early.

These synthetic runs do not justify adding another index or search service to
V1. First-page limits, regular statistics and compressible synthetic values
make this workload easier than wide, nested, skewed or missing-statistics data.
Validate representative customer archives before drawing capacity conclusions.

## Reproduce

```powershell
cargo fetch --locked
./scripts/build-release.ps1
./scripts/benchmark-suite.ps1
./scripts/smoke-test.ps1 -Storage .verification/archive-1000000
```

Benchmark generation refuses to overwrite existing archives. Choose a fresh
`-OutputDirectory` for another suite. Tests use temporary storage and fake
credentials. Verification archives and build products are ignored by Git.

Linux/macOS builds and live browser interaction were not validated here.
Backend HTTP behavior and embedded JavaScript syntax were validated. Future
object-store support, keyset pagination, durable export jobs and metrics are
outside this completed local-storage V1.

## S3 and Azure gateway integration — 2026-10-13

The gateway regression suite passed 13 tests; both explicitly enabled emulator
integration tests passed against Moto 5.1.14 and Azurite 3.35.0. Coverage includes
manifest/key/size validation, namespace binding, mandatory trusted tenant mappings,
SQL and BSON retrieval, full records, file pruning, all three export formats,
original downloads, shared staging budgets, response-drop cleanup, same-length
remote tampering, incomplete uploads and atomic failed refresh.

Local validation used the unchanged gateway Rust sources through an isolated,
gitignored verification harness linked to the workspace's existing DuckDB 1.4.4
static library with Parquet/JSON and the static MSVC runtime. A clean native debug
build exhausted local disk; generated files from that failed build were removed.
The library and bindings reused by the harness match the pinned native dependency.
Product Cargo files retain their normal bundled-source build. The new CI workflow
builds from those files; that clean Linux CI run has not been executed locally.
Strict release Clippy (`-D warnings`), Rust formatting, YAML parsing and diff checks
passed. The gateway executable was rebuilt and successfully refreshed a catalog and
verified SHA-256/Parquet footers for an agent-produced format-2 archive in Moto
(3 rows, 2 objects). Smoke state is isolated under `.verification/`; no customer
source database or existing gateway state was changed.

Real AWS/Azure permissions, network, durability and large-archive throughput remain
outside emulator qualification.

## Cloud identity authentication — 2026-10-14

The normal bundled-source Windows build completed with `CARGO_PROFILE_DEV_DEBUG=0`,
`CARGO_INCREMENTAL=0` and two build jobs, outside the Windows sandbox. No substitute
DuckDB harness was used for this run. All 15 standard gateway tests and both Moto/
Azurite end-to-end tests passed. The cloud-auth tests cover legacy defaults,
namespace preservation across authentication changes, user-assigned identity
validation, and rejection of custom endpoints in cloud identity modes.

The agent suite passed 125 tests, strict Clippy, and both storage emulator tests.
Mock HTTP metadata tests exercised the SDK's EC2 IMDSv2 and Azure managed identity
credential retrieval and refresh. Real AWS/Azure identity, IAM/RBAC and network
access still require validation on the customer's VM; emulator results do not
verify those cloud permissions.
