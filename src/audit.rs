//! Audit events and the sink they are written to.
//!
//! The Gateway records every search, record view, export and archive download
//! before returning data. Recording is fail-closed: if the sink returns an
//! error, the request fails and no data leaves the Gateway.
//!
//! The default sink is the `audit` table in the catalog database. Builds that
//! need a different record (for example a tamper-evident log) supply their own
//! [`AuditSink`] through [`crate::web::Extensions`].

use anyhow::Result;

/// One audited data access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// Principal name, as authenticated (`oidc:<subject>` for SSO sessions).
    pub user: String,
    pub tenant: String,
    /// Catalog dataset identifier.
    pub dataset: String,
    /// `SEARCH`, `RECORD_VIEW`, `EXPORT_CREATED`, `EXPORT_DOWNLOADED` or
    /// `ARCHIVE_DOWNLOADED`.
    pub operation: String,
    /// Query fingerprint, export job or archive object identifier.
    pub fingerprint: String,
    pub rows: u64,
}

impl AuditEvent {
    pub fn new(
        user: &str,
        dataset: &crate::catalog::Dataset,
        operation: &str,
        fingerprint: &str,
        rows: usize,
    ) -> Self {
        Self {
            user: user.into(),
            tenant: dataset.tenant.clone(),
            dataset: dataset.id.clone(),
            operation: operation.into(),
            fingerprint: fingerprint.into(),
            rows: rows as u64,
        }
    }
}

/// Where audit events are written. `record` must return only after the event
/// is durable; an error refuses the request that caused it.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> Result<()>;
}

impl AuditSink for crate::catalog::Catalog {
    fn record(&self, event: &AuditEvent) -> Result<()> {
        self.audit_event(event)
    }
}
