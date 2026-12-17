# Archive gateway V1

## Phase 1 trusted access

The optional `trust` configuration replaces manual mapping with administrator-owned namespace bindings. It pins a tenant and a set of Ed25519 public keys. The agent signs the entire manifest, including the policy UUID and export-start timestamp. The Gateway verifies before cataloging and ignores any tenant claims in the payload. Legacy mode remains available for explicit migration; it does not provide signed provenance.

Signature v1 removes the top-level `gateway_signature`, recursively sorts JSON object keys, serializes compact UTF-8 JSON using serde_json number/string encoding, and hashes those bytes with SHA-256. The signed message is the compact JSON array `["coldctl-manifest-v1", binding, lowercase_sha256]`. The signature envelope contains only `version`, `binding`, `public_key` and `signature`; key and signature use standard base64. Both repositories check an independently generated fixed test vector. This is a versioned encoding contract, not a claim of RFC 8785 compatibility. Manifests are bounded to 8 MiB.

Signed datasets are grouped by administrator tenant, policy UUID and exact Parquet schema. Grants remain keyed by tenant/policy UUID and exact column names across schema versions. Authorization produces a restricted dataset view before query planning. It removes hidden schema, partitions and ranges, refuses filters/projections on hidden columns, and denies raw-file downloads unless the complete file schema is granted. Export downloads recheck the authorization schema. Explicit data grants apply to administrators too.

OIDC uses a confidential authorization-code client with S256 PKCE, a browser-bound one-time state cookie, nonce, strict issuer/audience/authorized-party/RS256 checks, and server-side bounded sessions. Exact provider subject IDs map to local grants. The first provider fixture is Keycloak. Session cookies never contain ID/access tokens; cookie-authenticated writes require same-origin requests. See README for enrollment, migration and deployment settings.

## Legacy architecture

The existing workspace contains a CLI, archive orchestration, local Parquet
writer, and control-plane client. The gateway is a separate Rust project and
binary; it does not migrate the agent's state or modify archive files.

1. Modules: config, storage, catalog, query, auth, web, plus a small CLI.
2. DuckDB is bundled in the executable. It queries only catalog-selected local
   files; the catalog uses bundled SQLite, consistent with the agent.
3. ArchiveStorage owns discovery and verified materialization. LocalStorage
   rejects symlinks. S3/Azure adapters discover completed agent manifests, validate
   relative keys and stream whole objects to private temporary files with SHA-256
   checks. DuckDB never receives remote URLs or cloud credentials.
4. SQLite stores dataset identifiers, tenant, name, schema, objects, size,
   modification fingerprints, rows, partition values, column statistics and
   audit events. Refresh atomically replaces a snapshot and reuses metadata for
   unchanged objects. Parquet footers supply schema and counts without row scans.
5. Filters validate against schema; identifiers are quoted, values bound.
   Conservative per-file statistics prune only when exclusion is provable.
   DuckDB handles remaining row-group and projection pruning. V1 returns a
   bounded first page; it makes no claim of arbitrary deep pagination.
6. Each blocking worker owns its in-memory DuckDB connection. A semaphore bounds
   concurrent workers; limits are per connection and total RAM is approximately
   concurrency times memory_limit. Timeout and dropped request guards interrupt
   native queries. Catalog access uses short mutex-protected transactions.
7. Export jobs run outside HTTP request lifetime, COPY to private temporary
   files, enforce row/disk/time limits, then stream CSV, Parquet or JSONL.
   Jobs belong to users and expire. Original archives stream by catalog ID.
8. Bearer credentials come from environment variables referenced in TOML.
   Principals carry explicit tenant grants and admin permission. Every data
   operation authorizes before file resolution. The UI uses a tab-scoped token
   kept in memory. Use TLS at the ingress for non-loopback deployments.
9. One executable embeds HTML/JS/CSS. TOML plus CLI overrides configure storage,
   private state directory, listen address and resource bounds. No runtime
   database server or frontend runtime is required.
10. Sequence: local discovery/catalog, authorized schema/search, bounded record
    view, asynchronous exports, streamed downloads, adversarial integration
    tests and generated-data benchmark. Remote S3/Azure integration is now available;
    HTTP range reads, persistent caching and stable keyset cursors remain future work.

DuckDB threading reference:
https://duckdb.org/docs/current/clients/rust/connecting
duckdb-rs is pinned to 1.4.4, whose interrupt API and connection threading
traits are documented at https://docs.rs/duckdb/1.4.4/duckdb/struct.Connection.html.
Windows native compilation and executable checks are recorded in VERIFICATION.md.
Other deployment platforms require their own build and validation.

V1 discovery defaults to tenant/dataset/**/*.parquet. A root-level
`gateway-layout.json` can map path prefixes to tenant/name/source, including
the existing agent's job-oriented layout. Source provenance is unknown unless
explicitly supplied. Missing statistics mean unknown, never an invented range.

Remote storage uses one explicitly configured bucket/container and prefix per process.
Catalog identity is bound to that namespace, excluding rotatable credential references.
A trusted local layout file assigns tenant/dataset identity; manifest plan fields never
control access grants or storage destinations. Manifest formats 2 to 6 support SQL
(PostgreSQL, MySQL, SQL Server, Oracle) and BSON envelope archives. Supplied manifests establish content consistency, not
cryptographically authenticated provenance.

Materialized objects own temporary-file and global byte-budget leases. Query plans
retain them through DuckDB execution; original-download response streams retain them
and their worker permits through completion/disconnect. The same request paths serve
local and remote files. Failed downloads never publish a usable local path. Default
remote limits and emulator operation are documented in README.md.
