use anyhow::Result;
use clap::Parser;
use coldctl_archive::cli;

#[derive(Parser)]
#[command(version, about = "Search and retrieve coldctl Parquet archives")]
struct Cli {
    #[command(flatten)]
    global: cli::GlobalArgs,
    #[command(subcommand)]
    command: cli::Command,
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    cli::run(cli.global, cli.command, |_| Ok(Default::default())).await
}
