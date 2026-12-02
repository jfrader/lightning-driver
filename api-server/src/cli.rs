use crate::{
    app::application,
    runtime::{open_auth_store, Runtime, StartupError},
};
use actix_web::HttpServer;
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use lightning_client::settings::Settings;
use std::{
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};

const HTTP_WORKERS: usize = 2;

#[derive(Parser)]
#[command(
    name = "api-server",
    version,
    about = "Single-operator Lightning and Bitcoin API (auth/config checkpoint)"
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the /api/v1 authentication, session and safe configuration API.
    Serve(Config),
    /// Host-authorized enrollment, recovery and password commands.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
}

#[derive(Args)]
struct Config {
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Print one expiring enrollment token. Existing authenticators are preserved.
    Enrollment(Config),
    /// Revoke all passkeys/sessions and print a new enrollment token. Operations are preserved.
    Recovery {
        #[command(flatten)]
        config: Config,
        #[arg(long)]
        confirm_reset_authentication: bool,
    },
    /// Set or replace the operator password (Argon2id).
    SetPassword(Config),
}

pub async fn execute(cli: Cli) -> Result<(), StartupError> {
    match cli.command {
        Command::Serve(config) => serve(load(config)?).await,
        Command::Auth { command } => match command {
            AuthCommand::Enrollment(config) => {
                let settings = load(config)?;
                let journal = open_auth_store(&settings).await?;
                let token = journal
                    .issue_enrollment(
                        Utc::now(),
                        Duration::from_secs(u64::from(settings.api.limits.preauth_seconds)),
                        false,
                    )
                    .await
                    .map_err(|_| StartupError::Storage)?;
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "{}", token.as_str()).map_err(|_| StartupError::Output)?;
                stdout.flush().map_err(|_| StartupError::Output)
            }
            AuthCommand::Recovery {
                config,
                confirm_reset_authentication,
            } => {
                if !confirm_reset_authentication {
                    return Err(StartupError::Confirmation);
                }
                let settings = load(config)?;
                let journal = open_auth_store(&settings).await?;
                let token = journal
                    .issue_enrollment(
                        Utc::now(),
                        Duration::from_secs(u64::from(settings.api.limits.preauth_seconds)),
                        true,
                    )
                    .await
                    .map_err(|_| StartupError::Storage)?;
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "{}", token.as_str()).map_err(|_| StartupError::Output)?;
                stdout.flush().map_err(|_| StartupError::Output)
            }
            AuthCommand::SetPassword(config) => set_password(load(config)?).await,
        },
    }
}

async fn set_password(settings: Settings) -> Result<(), StartupError> {
    const MIN_PASSWORD_BYTES: usize = 12;
    let password =
        rpassword::prompt_password("New password: ").map_err(|_| StartupError::Output)?;
    let confirm =
        rpassword::prompt_password("Repeat password: ").map_err(|_| StartupError::Output)?;
    if password.len() < MIN_PASSWORD_BYTES {
        eprintln!("password must be at least {MIN_PASSWORD_BYTES} bytes");
        return Err(StartupError::Configuration);
    }
    if password != confirm {
        eprintln!("passwords do not match");
        return Err(StartupError::Configuration);
    }
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| StartupError::Configuration)?
        .to_string();
    let journal = open_auth_store(&settings).await?;
    journal
        .set_password_hash(hash, Utc::now())
        .await
        .map_err(|_| StartupError::Storage)?;
    eprintln!("password updated");
    Ok(())
}

fn load(config: Config) -> Result<Settings, StartupError> {
    Settings::load(&config.config).map_err(|_| StartupError::Configuration)
}

async fn serve(settings: Settings) -> Result<(), StartupError> {
    let runtime = Runtime::prepare(&settings).await?;
    let state = runtime.state.clone();
    let server = HttpServer::new(move || application(state.clone()))
        .workers(HTTP_WORKERS)
        .bind(settings.api.bind)
        .map_err(|_| StartupError::Listener)?;
    for address in server.addrs() {
        crate::observability::Event::startup(&settings, address).emit();
    }
    let server = server.run();
    let result = server.await.map_err(|_| StartupError::Listener);
    drop(runtime);
    result
}
