# Changelog

User-facing changes in each release. The release workflow copies the matching
section into the GitHub release notes.

## Unreleased

### New

- Serves SQL Server archives (agent manifest format 5). Their columns are
  text; binary values appear as upper-case hex.
- Serves Oracle archives (agent manifest format 6). Their columns are text;
  RAW and BLOB values appear as upper-case hex.

## v0.1.0

First public release of the coldctl Archive Gateway: a self-hosted service
that lets authorized people find, inspect and export rows archived by the
[coldctl](https://github.com/coldctl/coldctl) agent, without restoring them
into a database.

- **Browse archives in the browser.** Pick a dataset, filter typed fields,
  open a record and export CSV, JSONL or Parquet. Previews and exports are
  bounded. Queries run with an embedded DuckDB on your infrastructure.
- **Local disk, Amazon S3, Azure Blob and Google Cloud Storage** archives.
  Remote objects are verified against their recorded SHA-256 before use, and
  when a signed manifest records an object version (S3 version ID, Azure blob
  version, GCS generation) exactly that version is read.
- **Trusted catalog (opt-in).** Archives signed by an enrolled agent key are
  discovered automatically for the storage namespace an administrator bound to
  a tenant. Unsigned, wrongly signed or misplaced archives are excluded.
- **Access control.** OIDC browser sign-in (Keycloak validated), named bearer
  users, exact tenant and dataset grants, and column allowlists applied to
  search, previews, record views, exports and original Parquet downloads.
  New columns stay hidden until granted.
- **Audit.** Searches, record views, export creation and downloads are written
  to the local catalog before results are returned.
- **Deployment.** Linux x64 container image with a non-root, read-only
  filesystem, health check and graceful shutdown (see `DOCKER.md`), plus Linux
  x64 and Windows x64 binaries.

Not included: SQL or BI access, PII masking, legal holds, and search on
arbitrary nested MongoDB fields.
