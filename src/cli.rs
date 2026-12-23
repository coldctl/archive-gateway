//! The `coldctl-archive` command line, as a library so that other builds
//! (for example an enterprise build) can embed it and add their own
//! subcommands and [`web::Extensions`].

use crate::{auth, catalog, config, storage, web};
use anyhow::Result;
use clap::{Args, Subcommand};
use std::{path::PathBuf, sync::Arc};
use storage::ArchiveStorage;

#[derive(Args, Clone, Default)]
pub struct GlobalArgs {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[arg(long, global = true)]
    pub storage: Option<PathBuf>,
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,
}
#[derive(Subcommand)]
pub enum Command {
    /// Generate an Ed25519 enrollment key. Output contains a secret seed; store it securely.
    SigningKey,
    Serve {
        #[arg(long)]
        listen: Option<String>,
    },
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
    Verify,
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Version,
}
#[derive(Subcommand)]
pub enum CatalogCommand {
    Refresh,
    List,
}
#[derive(Subcommand)]
pub enum ConfigCommand {
    Check,
}
/// Load the configuration with command-line overrides applied, and validate it.
pub fn load_config(global: &GlobalArgs) -> Result<config::Config> {
    let mut c = config::Config::load(global.config.as_deref())?;
    if let Some(v) = &global.storage {
        anyhow::ensure!(
            c.remote.is_none(),
            "--storage cannot override a remote configuration"
        );
        c.storage = v.clone();
    }
    if let Some(v) = &global.state_dir {
        c.state_dir = v.clone();
    }
    c.validate()?;
    Ok(c)
}
/// Run one command. `make_extensions` is called for `serve` and `config check`
/// with the loaded configuration; the open-source binary returns the default.
pub async fn run(
    global: GlobalArgs,
    command: Command,
    make_extensions: impl FnOnce(&config::Config) -> Result<web::Extensions>,
) -> Result<()> {
    if matches!(command, Command::SigningKey) {
        use base64::Engine;
        use ring::{rand::SecureRandom, signature::KeyPair};
        let mut seed = [0; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| anyhow::anyhow!("key generation failed"))?;
        println!(
            "{}",
            serde_json::json!({"seed":base64::engine::general_purpose::STANDARD.encode(seed),"public_key":base64::engine::general_purpose::STANDARD.encode(key.public_key().as_ref())})
        );
        return Ok(());
    }
    if matches!(command, Command::Version) {
        println!("coldctl-archive {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let mut c = load_config(&global)?;
    if let Command::Serve {
        listen: Some(ref v),
    } = command
    {
        c.server.listen = v.clone();
    }
    c.validate()?;
    if matches!(command, Command::Config { .. }) {
        let extensions = make_extensions(&c)?;
        auth::Auth::configured_with(&c, !extensions.sessions.is_empty()).await?;
        c.alerts.check()?;
        println!("configuration valid");
        return Ok(());
    }
    std::fs::create_dir_all(&c.state_dir)?;
    let storage: Arc<dyn ArchiveStorage> = match &c.remote {
        Some(remote) => {
            let mut storage = crate::remote::RemoteStorage::new(remote.clone(), &c.state_dir)?;
            storage.trust = c.trust.clone();
            Arc::new(storage)
        }
        None => match &c.trust {
            Some(trust) => Arc::new(crate::trust::SignedLocal::new(&c.storage, trust.clone())?),
            None => Arc::new(storage::LocalStorage::new(&c.storage)?),
        },
    };
    let catalog = Arc::new(catalog::Catalog::open(&c.state_dir.join("catalog.sqlite"))?);
    if let Some(remote) = &c.remote {
        catalog.bind_identity(&remote.identity()?)?;
    } else {
        catalog.bind_storage(&c.storage)?;
    }
    match command {
        Command::Catalog {
            command: CatalogCommand::Refresh,
        } => {
            let monitor = crate::monitoring::Monitor::open(
                &c.state_dir.join("monitoring.sqlite"),
                "gateway",
                c.alerts.clone(),
            )?;
            let result = catalog.refresh_with_layout(storage.as_ref(), c.layout().as_deref());
            monitor.observe("refresh", "service", result.is_err())?;
            println!("{}", result?);
        }
        Command::Catalog {
            command: CatalogCommand::List,
        } => println!("{}", serde_json::to_string_pretty(&catalog.datasets()?)?),
        Command::Verify => {
            for obj in storage.discover()? {
                let object = storage.materialize(&obj)?;
                let reader = parquet::file::reader::SerializedFileReader::new(
                    std::fs::File::open(&object.path)?,
                )?;
                use parquet::file::reader::FileReader;
                reader.metadata();
            }
            println!(
                "Parquet footers verified; remote objects also checked against manifest SHA-256"
            );
        }
        Command::Serve { .. } => {
            let extensions = make_extensions(&c)?;
            web::serve_with(c, storage, catalog, extensions).await?
        }
        _ => {}
    }
    Ok(())
}
