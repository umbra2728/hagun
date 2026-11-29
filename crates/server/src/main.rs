mod checksystem;
mod config;
mod cookiefarm;
mod error;
mod export;
mod faust;
mod flow_collector;
mod forcad;
mod hackerdom;
mod hackerdom_live;
mod health;
mod live;
mod mctf;
mod runners;
mod sandcastle;
mod server;
mod skipper_live;
mod stats;
mod store;
mod themis;
mod themis_live;
mod tulip;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Config;

#[derive(Parser)]
#[command(name = "hagun-server", version, about = "Hagun Attack/Defense server")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long, default_value = "/etc/hagun/hagun.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/hagun")]
        data_dir: PathBuf,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Check {
        #[arg(long, default_value = "/etc/hagun/hagun.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hagun_server=info".into()),
        )
        .init();
    match Args::parse().command {
        Command::Serve { config, data_dir } => server::serve(config, data_dir).await?,
        Command::Config { command } => match command {
            ConfigCommand::Check { config } => {
                let loaded = Config::load(&config).await?;
                println!(
                    "valid configuration: {} teams, {} services",
                    loaded.teams.len(),
                    loaded.services.len()
                );
            }
        },
    }
    Ok(())
}
