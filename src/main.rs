use anyhow::Result;
use clap::{Parser, Subcommand};
use coldctl_archive::{auth, catalog, config, storage, web};
use std::{path::PathBuf, sync::Arc};
use storage::ArchiveStorage;

#[derive(Parser)]
#[command(version, about = "Search and retrieve ColdCTL Parquet archives")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    storage: Option<PathBuf>,
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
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
enum CatalogCommand {
    Refresh,
    List,
}
#[derive(Subcommand)]
enum ConfigCommand {
    Check,
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    if matches!(cli.command, Command::SigningKey) {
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
    if matches!(cli.command, Command::Version) {
        println!("coldctl-archive {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let mut c = config::Config::load(cli.config.as_deref())?;
    if let Some(v) = cli.storage {
        anyhow::ensure!(
            c.remote.is_none(),
            "--storage cannot override a remote configuration"
        );
        c.storage = v;
    }
    if let Some(v) = cli.state_dir {
        c.state_dir = v;
    }
    if let Command::Serve {
        listen: Some(ref v),
    } = cli.command
    {
        c.server.listen = v.clone();
    }
    c.validate()?;
    if matches!(cli.command, Command::Config { .. }) {
        auth::Auth::configured(&c).await?;
        c.alerts.check()?;
        println!("configuration valid");
        return Ok(());
    }
    std::fs::create_dir_all(&c.state_dir)?;
    let storage: Arc<dyn ArchiveStorage> = match &c.remote {
        Some(remote) => {
            let mut storage =
                coldctl_archive::remote::RemoteStorage::new(remote.clone(), &c.state_dir)?;
            storage.trust = c.trust.clone();
            Arc::new(storage)
        }
        None => match &c.trust {
            Some(trust) => Arc::new(coldctl_archive::trust::SignedLocal::new(
                &c.storage,
                trust.clone(),
            )?),
            None => Arc::new(storage::LocalStorage::new(&c.storage)?),
        },
    };
    let catalog = Arc::new(catalog::Catalog::open(&c.state_dir.join("catalog.sqlite"))?);
    if let Some(remote) = &c.remote {
        catalog.bind_identity(&remote.identity()?)?;
    } else {
        catalog.bind_storage(&c.storage)?;
    }
    match cli.command {
        Command::Catalog {
            command: CatalogCommand::Refresh,
        } => {
            let monitor = coldctl_archive::monitoring::Monitor::open(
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
        Command::Serve { .. } => web::serve(c, storage, catalog).await?,
        _ => {}
    }
    Ok(())
}
