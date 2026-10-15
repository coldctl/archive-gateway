use super::{ExportArtifact, Job};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};
#[derive(Clone)]
pub(super) struct Store {
    root: PathBuf,
}
impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        crate::monitoring::validate_path(root)?;
        let s = Self {
            root: root.to_owned(),
        };
        let path = root.join("exports.sqlite");
        crate::monitoring::validate_path(&path)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        s.connect()?.execute_batch(
            "CREATE TABLE IF NOT EXISTS export_jobs(id TEXT PRIMARY KEY, body TEXT NOT NULL);",
        )?;
        let files = root.join("exports");
        crate::monitoring::validate_path(&files)?;
        #[allow(unused_mut)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if !files.exists() {
            builder.create(files)?;
        }
        Ok(s)
    }
    fn connect(&self) -> Result<Connection> {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            crate::monitoring::validate_path(&self.root.join(format!("exports.sqlite{suffix}")))?;
        }
        let c = Connection::open(self.root.join("exports.sqlite"))?;
        c.busy_timeout(std::time::Duration::from_secs(2))?;
        Ok(c)
    }
    pub fn save(&self, job: &Job) -> Result<()> {
        self.connect()?.execute("INSERT INTO export_jobs(id,body) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET body=excluded.body",(&job.id,serde_json::to_string(job)?))?;
        Ok(())
    }
    pub fn directory(&self, id: &str) -> Result<PathBuf> {
        ensure!(
            uuid::Uuid::parse_str(id)?.to_string() == id,
            "invalid export ID"
        );
        let p = self.root.join("exports").join(id);
        crate::monitoring::validate_path(&p)?;
        Ok(p)
    }
    pub fn path(&self, job: &Job) -> Result<PathBuf> {
        ensure!(
            ["csv", "jsonl", "parquet"].contains(&job.format.as_str()),
            "invalid export format"
        );
        let p = self
            .directory(&job.id)?
            .join(format!("data.{}", job.format));
        crate::monitoring::validate_path(&p)?;
        Ok(p)
    }
    pub fn cleanup(&self, job: &Job) -> Result<()> {
        let dir = self.directory(&job.id)?;
        for p in [self.path(job)?, dir.join("data.partial")] {
            crate::monitoring::validate_path(&p)?;
            match std::fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Never recursively remove unknown files or operator-owned directories.
        match std::fs::remove_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub fn remove(&self, job: &Job) -> Result<()> {
        self.cleanup(job)?;
        self.connect()?
            .execute("DELETE FROM export_jobs WHERE id=?1", [&job.id])?;
        Ok(())
    }
    pub fn recover(&self, ttl: u64) -> Result<HashMap<String, Job>> {
        let c = self.connect()?;
        let mut stmt = c.prepare("SELECT body FROM export_jobs ORDER BY id")?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        drop(c);
        let mut jobs = HashMap::new();
        for row in rows {
            let mut job: Job = serde_json::from_str(&row)?;
            self.path(&job)?;
            if crate::monitoring::now().saturating_sub(job.created) >= ttl as i64 {
                self.remove(&job)?;
                continue;
            }
            ensure!(jobs.len() < 64, "too many persisted export jobs");
            if job.status == "READY" {
                let path = self.path(&job)?;
                if fingerprint(&path)
                    .is_ok_and(|(n, h)| job.bytes == Some(n) && job.sha256.as_ref() == Some(&h))
                {
                    job.file = Some(Arc::new(ExportArtifact { path }));
                } else {
                    job.status = "FAILED".into();
                }
            } else if job.status == "PREPARING" {
                job.status = "INTERRUPTED".into();
            }
            if job.status != "READY" {
                self.cleanup(&job)?;
            }
            self.save(&job)?;
            jobs.insert(job.id.clone(), job);
        }
        Ok(jobs)
    }
}
pub(super) fn fingerprint(path: &Path) -> Result<(u64, String)> {
    crate::monitoring::validate_path(path)?;
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut bytes = 0;
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        bytes += n as u64;
    }
    Ok((bytes, format!("{:x}", hash.finalize())))
}
pub(super) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
