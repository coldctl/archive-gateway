# Verification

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
