use crate::{
    auth_plan::{build_auth_plan, format_auth_plan_text},
    cache::inspect_cache,
    config::{
        default_config_path, AppConfig, AuthMode, ConfigError, PartitionConfig, PartitionMode,
    },
    ops::{OpsEngine, OpsError},
    render::write_rendered_artifacts,
    runner::{CommandRunner, SystemRunner},
};
use anyhow::{anyhow, bail, Context, Result};
use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::{
    fs,
    io::{self, BufRead, ErrorKind, IsTerminal, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Parser)]
#[command(
    name = "cairndrive",
    version,
    about = "Cairndrive: manage Google Drive mounts and backups"
)]
pub struct Cli {
    /// Application configuration file.
    #[arg(long, global = true, default_value_os_t = default_config_path())]
    config: PathBuf,
    /// Legacy rclone configuration option; explicitly refused by the native engine.
    #[arg(long, global = true)]
    rclone_conf: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a default configuration without replacing an existing file.
    Init {
        /// Explicitly refused: replacing existing configuration may lose credentials.
        #[arg(long)]
        force: bool,
    },
    /// Show or generate configuration artifacts.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Configure and authorize Google Drive access.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Inspect, mount, or unmount a configured partition.
    Partition {
        #[command(subcommand)]
        command: PartitionCommand,
    },
    /// Run a backup or list snapshots.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Inspect the cache or preview pruning.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Check dependencies and configuration.
    Doctor {
        /// Emit JSON instead of a human-readable report.
        #[arg(long)]
        json: bool,
    },
    /// Run the local control server.
    Serve {
        /// Override the configured loopback address.
        #[arg(long)]
        bind: Option<SocketAddr>,
    },
    /// Launch the interactive terminal UI.
    Tui,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Show the configuration with secrets redacted.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Write native systemd user units without replacing existing files.
    Render {
        /// Directory for generated systemd user units.
        #[arg(long)]
        systemd_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommand {
    /// Explain how to configure native Google Drive authorization.
    Guide,
    /// Import a downloaded Google Desktop OAuth client JSON from redirected stdin.
    Import,
    /// Authorize this app directly with Google Drive.
    Login,
    /// Update Google Drive authentication settings.
    Set {
        #[arg(long, value_enum)]
        mode: CliAuthMode,
        #[arg(long)]
        client_id: Option<String>,
        /// OAuth client secret (visible in process arguments); prefer --client-secret-stdin.
        #[arg(long)]
        client_secret: Option<String>,
        /// Read the OAuth client secret as one line from stdin.
        #[arg(long, conflicts_with = "client_secret")]
        client_secret_stdin: bool,
        #[arg(long)]
        service_account_file: Option<PathBuf>,
        #[arg(long)]
        team_drive_id: Option<String>,
        /// Set publication status; omit to preserve it, or use --published=false to clear it.
        #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        published: Option<bool>,
    },
}

#[derive(Debug, Subcommand)]
enum PartitionCommand {
    /// List partitions and their current mount status.
    List,
    /// Show partition mount status.
    Status,
    /// Add a partition to the configuration.
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        folder: String,
        #[arg(long)]
        mount: PathBuf,
        #[arg(long, value_enum, default_value_t = CliPartitionMode::Crypt)]
        mode: CliPartitionMode,
        /// Read a native crypt passphrase from a pipe or file on stdin (not a terminal).
        #[arg(long)]
        crypt_password_stdin: bool,
        /// Read a native salt as the next stdin line.
        #[arg(long)]
        crypt_salt_stdin: bool,
        #[arg(long = "write-back-secs", default_value_t = 30)]
        write_back_secs: u64,
        #[arg(long)]
        auto_mount: bool,
    },
    /// Set credentials for an existing crypt partition, including the default partitions.
    SetCrypt {
        name: String,
        /// Read a native crypt passphrase from a pipe or file on stdin.
        #[arg(long)]
        crypt_password_stdin: bool,
        /// Read a native salt from stdin, after the password when both are set.
        #[arg(long)]
        crypt_salt_stdin: bool,
        /// Permit replacing existing credentials; changed keys may make encrypted data unreadable.
        #[arg(long)]
        replace_credentials: bool,
    },
    /// Remove a partition from the configuration.
    Remove { name: String },
    /// Run a native mount in the foreground until it exits.
    Mount { name: String },
    /// Confirm writes already accepted by the live mount have reached Drive.
    Sync { name: String },
    /// Explain why automatic unmount is unavailable and cached data must be preserved.
    Unmount { name: String },
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// List local jobs, independent of Drive access.
    Jobs,
    /// Inspect a job's selection without writing to Drive.
    Preview { job: String },
    /// Bind a job to the authorized Drive identity, private folder and backup key.
    Bind { job: String },
    /// Install the selected timer, or turn it off if the job has no schedule.
    Schedule { job: String },
    /// Report actual timer status and the last verified receipt.
    Status { job: String },
    /// Restore into temporary storage and verify a snapshot.
    Verify { snapshot: String },
    /// Run a native backup (or validate the sources without writing with --dry-run).
    /// Exclusions are exact source-basename-relative subtree paths, not globs.
    Run {
        #[arg(long)]
        dry_run: bool,
        /// Run a named packed job instead of the raw configured directories.
        #[arg(long)]
        job: Option<String>,
        #[arg(long, requires = "job", conflicts_with = "dry_run", hide = true)]
        approved: Option<String>,
    },
    /// Resume a definitely unsent snapshot, or verify a possibly sent one.
    Reconcile,
    /// Explicitly retry an inflight manifest using its original Drive ID and bytes.
    RetryInflight,
    /// Inspect and explicitly discard one definitely unsent conflicting local manifest.
    DiscardConflict,
    /// Report the journal state and finish an interrupted discard, without publishing.
    FinishDiscard,
    /// List a page of authenticated snapshots in ID order.
    Snapshots {
        /// Resume after the last snapshot ID from the previous page.
        #[arg(long)]
        after: Option<String>,
    },
    /// Restore a snapshot to a destination that does not already exist.
    Restore {
        snapshot: String,
        /// New directory to publish under an existing parent directory.
        #[arg(long)]
        destination: PathBuf,
        /// Expand a named backup pack safely into the new destination.
        #[arg(long)]
        unpack: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CacheCommand {
    /// Report cache size and budget.
    Status,
    /// Preview pruning; destructive application is refused to protect VFS data.
    Prune {
        /// Override the configured age threshold in hours.
        #[arg(long)]
        max_age_hours: Option<u64>,
        /// Request deletion instead of a dry run (currently refused).
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAuthMode {
    #[value(name = "personal-oauth")]
    PersonalOauth,
    #[value(name = "workspace-service-account")]
    WorkspaceServiceAccount,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPartitionMode {
    Crypt,
    Plain,
}

fn config_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn default_systemd_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("systemd/user")
}

fn load_config(path: &Path) -> Result<AppConfig> {
    match AppConfig::load(path) {
        Ok(cfg) => Ok(cfg),
        Err(ConfigError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            bail!(
                "configuration not found at {}; run `cairndrive --config <PATH> init` first",
                path.display()
            )
        }
        Err(ConfigError::Legacy) => {
            bail!("legacy configuration cannot be used by the native engine; preserve it and initialize a new configuration at a different --config path")
        }
        // TOML parse/validation diagnostics can include configuration values.
        Err(ConfigError::Parse(_)) | Err(ConfigError::Validation(_)) => {
            bail!("configuration is invalid; review the TOML and configured values")
        }
        Err(error) => Err(error).context("loading configuration"),
    }
}

fn save_config(cfg: &AppConfig, path: &Path) -> Result<()> {
    match cfg.save(path) {
        Ok(()) => Ok(()),
        Err(ConfigError::Validation(_)) => {
            bail!("configuration is invalid; review the configured values")
        }
        Err(ConfigError::Serialize(_)) | Err(ConfigError::Parse(_)) => {
            bail!("configuration could not be saved; review the configured values")
        }
        Err(error) => Err(error).context("saving configuration"),
    }
}

fn create_initial_config(path: &Path) -> Result<()> {
    let home = dirs::home_dir().context("cannot determine the home directory")?;
    let cfg = AppConfig::default_for_home(&home);
    let content = toml::to_string_pretty(&cfg).context("serializing initial configuration")?;
    fs::create_dir_all(config_parent(path)).context("creating configuration directory")?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Publish complete contents with an atomic no-replace hard link.
    let mut temp = config_parent(path).join(format!(".cairndrive-init-{}", std::process::id()));
    let mut suffix = 0u64;
    let mut file = loop {
        match options.open(&temp) {
            Ok(file) => break file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                suffix = suffix.checked_add(1).context("exhausted temporary names")?;
                temp = config_parent(path)
                    .join(format!(".cairndrive-init-{}-{suffix}", std::process::id()));
            }
            Err(error) => return Err(error).context("creating temporary configuration"),
        }
    };
    let result = (|| -> Result<()> {
        file.write_all(content.as_bytes())
            .context("writing initial configuration")?;
        file.sync_all().context("syncing initial configuration")?;
        drop(file);
        fs::hard_link(&temp, path).map_err(|error| {
            if error.kind() == ErrorKind::AlreadyExists {
                anyhow!(
                    "configuration already exists at {}; it was not changed",
                    path.display()
                )
            } else {
                anyhow!(error).context("publishing initial configuration")
            }
        })?;
        Ok(())
    })();
    let cleanup = fs::remove_file(&temp);
    result?;
    cleanup.context("removing temporary configuration")?;
    Ok(())
}

fn json<T: Serialize>(value: &T) -> Result<String> {
    Ok(serde_json::to_string_pretty(value)?)
}

fn read_secret_line(input: &mut impl BufRead, description: &str) -> Result<String> {
    let mut value = String::new();
    if input
        .read_line(&mut value)
        .map_err(|_| anyhow!("could not read {description} from stdin"))?
        == 0
    {
        bail!("no {description} received on stdin");
    }
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    Ok(value)
}

pub(crate) fn confirm_discard_conflict(
    terminal: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
    key: &str,
    reserved: &str,
    head: &str,
    revision: &str,
) -> Result<()> {
    if !terminal {
        bail!("discard-conflict requires terminal input and output");
    }
    writeln!(output, "Prepared manifest key: {key:?}\nReserved upload ID: {reserved:?}\nConflicting Drive head ID: {head:?}\nConflicting Drive head revision: {revision:?}")?;
    writeln!(output, "WARNING: This permanently discards the local unpublished manifest. It does not delete the remote object, repair the conflict, or recover the snapshot. There is no default confirmation.")?;
    writeln!(output, "Keep scheduled backups paused and do not run backup run, reconcile, snapshots or restore until recovery is resolved. If discard fails, preserve the journal and run backup finish-discard with the same configuration.")?;
    write!(
        output,
        "Type the exact reserved upload ID and press Enter: "
    )?;
    output.flush()?;
    read_confirmation_id(input, reserved)?;
    write!(
        output,
        "Type the exact conflicting Drive head ID and press Enter: "
    )?;
    output.flush()?;
    read_confirmation_id(input, head)?;
    writeln!(output, "Confirmation received, not yet applied; the conflict will be rechecked before discarding the local manifest.")?;
    output.flush()?;
    Ok(())
}

fn read_confirmation_id(input: &mut impl BufRead, expected: &str) -> Result<()> {
    let mut line = Vec::with_capacity(expected.len() + 2);
    (&mut *input)
        .take((expected.len() + 2) as u64)
        .read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        bail!("confirmation ended without a complete line");
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line != expected.as_bytes() {
        bail!("confirmation ID did not match");
    }
    Ok(())
}

fn format_discard_status(
    status: crate::native::drive_store::ManifestJournalStatus,
) -> &'static str {
    use crate::native::drive_store::ManifestJournalStatus;
    match status {
        ManifestJournalStatus::Empty => "Journal is empty and its absence is durable. This does not establish whether a prior discard occurred, inspect or repair the remote object, or recover the snapshot. Inspect the remote conflict before reconciling or running backup.",
        ManifestJournalStatus::Prepared => "Journal is prepared: a local manifest remains definitely unsent. An interrupted discard did not durably complete; do not assume it was discarded or reconcile or run backup until you understand the state and decide how to recover it.",
        ManifestJournalStatus::Inflight => "Journal is inflight: the remote publication outcome is unknown; nothing was discarded. Do not reconcile or run backup until you understand the state and decide how to recover it.",
        ManifestJournalStatus::Discarded => "Journal has a discarded marker; preserve the journal and retry backup finish-discard. Do not reconcile or run backup until the state is understood.",
    }
}

fn crypt_credentials(
    password_stdin: bool,
    salt_stdin: bool,
    read_secret: &mut impl FnMut(&str) -> Result<String>,
) -> Result<(Option<String>, Option<String>)> {
    let mut read = |requested: bool, description: &str| -> Result<Option<String>> {
        if !requested {
            return Ok(None);
        }
        let value = read_secret(description)?;
        if value.trim().is_empty() || value.chars().any(char::is_control) {
            bail!("{description} must be a non-empty single-line value");
        }
        Ok(Some(value))
    };
    Ok((
        read(password_stdin, "crypt password")?,
        read(salt_stdin, "crypt salt")?,
    ))
}

fn validate_auth_value(value: &str, description: &str) -> Result<()> {
    if value.is_empty()
        || value.trim() != value
        || value.chars().any(char::is_control)
        || value.starts_with('`')
        || value.starts_with("\"\"\"")
        || value.contains("%(")
    {
        bail!("invalid {description}; provide a non-empty, single-line value without surrounding whitespace or INI quoting");
    }
    Ok(())
}

#[derive(serde::Deserialize)]
enum GoogleClientDownload {
    #[serde(rename = "installed")]
    Installed(DesktopOAuthClient),
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum DesktopOAuthClient {
    // Accept a JSON object, not Serde's positional format for structs.
    Credentials {
        client_id: String,
        client_secret: String,
    },
}

const MAX_OAUTH_IMPORT_BYTES: usize = 16 * 1024;

fn read_oauth_download(terminal: bool, input: impl Read) -> Result<DesktopOAuthClient> {
    if terminal {
        bail!("refusing to read OAuth credentials from a terminal; redirect the private Google Desktop client JSON file to stdin");
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(MAX_OAUTH_IMPORT_BYTES + 1));
    input
        .take((MAX_OAUTH_IMPORT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("could not read the Google Desktop OAuth client JSON from stdin"))?;
    if bytes.len() > MAX_OAUTH_IMPORT_BYTES {
        bail!("Google Desktop OAuth client JSON is too large");
    }
    let GoogleClientDownload::Installed(client) = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("expected a Google Desktop OAuth client JSON file with an installed client ID and secret"))?;
    let DesktopOAuthClient::Credentials {
        client_id,
        client_secret,
    } = &client;
    validate_auth_value(client_id, "client ID")?;
    validate_auth_value(client_secret, "client secret")?;
    Ok(client)
}

fn refuse_stale_oauth_token(config_path: &Path) -> Result<()> {
    let token_path = crate::native::auth::token_path(config_path).map_err(|_| {
        anyhow!("could not determine whether this configuration has a cached OAuth token")
    })?;
    match fs::symlink_metadata(token_path) {
        Ok(_) => bail!("refusing to change OAuth credentials while this configuration has a saved token; preserve this profile and use a new --config path to authorize a different client"),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => bail!("could not determine whether this configuration has a cached OAuth token"),
    }
}

fn secret_in_command(command: &str, secret: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    command.contains(secret)
        || (secret.contains('\'') && command.contains(&secret.replace('\'', "'\\''")))
}

fn format_public_auth_plan(cfg: &AppConfig, path: &Path) -> String {
    let mut plan = build_auth_plan(&cfg.auth, path);
    let secrets = cfg.auth.client_secret.iter().chain(
        cfg.partitions
            .iter()
            .flat_map(|part| part.crypt_password.iter().chain(part.crypt_salt.iter())),
    );
    for secret in secrets {
        for step in &mut plan.steps {
            if step
                .command
                .as_deref()
                .is_some_and(|command| secret_in_command(command, secret))
            {
                step.command = None;
                step.action = "Authorization command omitted because its path or remote name contains a configured secret; choose a non-secret path and remote name.".into();
            }
        }
    }
    format_auth_plan_text(&plan)
}

fn render_failure(cfg: &AppConfig, error: anyhow::Error) -> anyhow::Error {
    let Some(publication) = error.downcast_ref::<crate::render::RenderPublicationError>() else {
        return anyhow!("rendering configuration failed; existing systemd units are never overwritten; check the output directory and use a different --systemd-dir");
    };
    let secrets: Vec<&str> = cfg
        .auth
        .client_secret
        .iter()
        .chain(
            cfg.partitions
                .iter()
                .flat_map(|part| part.crypt_password.iter().chain(part.crypt_salt.iter())),
        )
        .map(String::as_str)
        .filter(|secret| !secret.is_empty())
        .collect();
    let names = publication
        .published
        .iter()
        .map(|path| {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                return "[redacted]".to_owned();
            };
            let mut redacted = String::new();
            let mut covered_until = 0;
            for (offset, character) in name.char_indices() {
                for secret in &secrets {
                    if name[offset..].starts_with(secret) {
                        covered_until = covered_until.max(offset + secret.len());
                    }
                }
                redacted.push(if offset < covered_until {
                    '*'
                } else {
                    character
                });
            }
            format!("{redacted:?}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    anyhow!("rendering configuration failed after {} unit(s) were published: {}; these names record successful publications and may have changed since; inspect the output directory and choose an unused --systemd-dir before retrying", publication.published.len(), names)
}

async fn run_native<T: Send + 'static>(
    failure: &'static str,
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    match tokio::task::spawn_blocking(operation).await {
        Err(_) => Err(anyhow!("native operation outcome is unknown because its worker stopped unexpectedly; inspect any changes and preserve recovery data before retrying")),
        Ok(Err(error)) if error.is::<crate::native::backup::RestorePublishedNotDurable>() => Err(anyhow!(
            "restore was published, but durability is not confirmed because a directory sync failed; inspect the destination and preserve staging data before retrying"
        )),
        Ok(Err(error)) if error.is::<crate::native::backup::UnsafeLegacyModeRestore>() => Err(anyhow!(
            "restore refused: this legacy snapshot does not record source ACLs; its stored permissions cannot be restored safely. The snapshot was not modified"
        )),
        Ok(Err(error)) => match error.downcast_ref::<crate::native::repository::SnapshotPublicationError>() {
            Some(publication) => Err(anyhow!(
                "snapshot {} publication could not be confirmed; run backup reconcile before retrying",
                publication.snapshot_id()
            )),
            None => Err(anyhow!(failure)),
        },
        Ok(Ok(value)) => Ok(value),
    }
}

async fn run_job(
    path: PathBuf,
    action: crate::jobs::Action,
    approval: Option<String>,
) -> Result<String> {
    tokio::task::spawn_blocking(move || {
        crate::jobs::execute_approved(&path, action, approval.as_deref())
    })
    .await
    .map_err(|_| anyhow!("job interrupted; inspect the journal before retrying"))?
}

pub async fn execute(cli: Cli, runner: Arc<dyn CommandRunner>) -> Result<String> {
    let stdin = io::stdin();
    let is_terminal = stdin.is_terminal();
    execute_with_auth_input(cli, runner, |description| {
        if is_terminal {
            bail!("refusing to read {description} from an echoing terminal; pipe a private value to stdin");
        }
        read_secret_line(&mut stdin.lock(), description)
    }, || read_oauth_download(is_terminal, stdin.lock())).await
}

async fn execute_with_auth_input(
    cli: Cli,
    runner: Arc<dyn CommandRunner>,
    mut read_secret: impl FnMut(&str) -> Result<String>,
    read_oauth: impl FnOnce() -> Result<DesktopOAuthClient>,
) -> Result<String> {
    if matches!(
        &cli.command,
        Command::Backup {
            command: BackupCommand::DiscardConflict
        }
    ) && (!io::stdin().is_terminal() || !io::stdout().is_terminal())
    {
        bail!("discard-conflict requires terminal input and output; no discard was attempted");
    }
    let Cli {
        config: config_path,
        rclone_conf,
        command,
    } = cli;
    if rclone_conf.is_some() {
        bail!("--rclone-conf is a legacy option and cannot be used with the native engine; preserve the old file and use a new native configuration");
    }
    if let Command::Init { force } = command {
        if force {
            bail!("refusing --force: existing configuration and credentials are never overwritten by init");
        }
        create_initial_config(&config_path)?;
        return Ok(format!(
            "Created configuration at {}",
            config_path.display()
        ));
    }
    if let Command::Auth {
        command: AuthCommand::Import,
    } = command
    {
        let DesktopOAuthClient::Credentials {
            client_id,
            client_secret,
        } = read_oauth()?;
        let mut cfg = load_config(&config_path)?;
        let auth = &mut cfg.auth;
        if auth.mode != AuthMode::PersonalOAuth
            || auth.service_account_file.is_some()
            || auth.team_drive_id.is_some()
        {
            bail!("refusing to replace workspace authentication settings; use a new personal-oauth configuration");
        }
        if auth.client_id.as_ref().is_some_and(|old| old != &client_id)
            || auth
                .client_secret
                .as_ref()
                .is_some_and(|old| old != &client_secret)
        {
            bail!("refusing to replace different OAuth credentials; use a new --config path to authorize a different client");
        }
        if auth.client_id.is_some() && auth.client_secret.is_some() {
            return Ok("Google Desktop OAuth credentials are already configured".into());
        }
        refuse_stale_oauth_token(&config_path)?;
        auth.client_id = Some(client_id);
        auth.client_secret = Some(client_secret);
        save_config(&cfg, &config_path)?;
        return Ok("Imported Google Desktop OAuth credentials; run `cairndrive auth login` with the same configuration".into());
    }
    let mut cfg = load_config(&config_path)?;
    if cfg.auth.mode == AuthMode::WorkspaceServiceAccount
        && matches!(
            &command,
            Command::Partition {
                command: PartitionCommand::Mount { .. }
            } | Command::Backup { .. }
        )
    {
        bail!(
            "native service-account authentication is not supported; switch to personal-oauth mode"
        );
    }
    let engine = OpsEngine::new(runner);
    match command {
        Command::Init { .. } | Command::Auth { command: AuthCommand::Import } => unreachable!(),
        Command::Config { command: ConfigCommand::Show { json: as_json } } => {
            let redacted = cfg.redacted();
            if as_json { json(&redacted) } else { Ok(toml::to_string_pretty(&redacted)?) }
        }
        Command::Config { command: ConfigCommand::Render { systemd_dir } } => {
            let systemd_dir = systemd_dir.unwrap_or_else(default_systemd_dir);
            let bin = std::env::current_exe().context("determining executable path")?;
            let artifacts = write_rendered_artifacts(&cfg, &config_path, &systemd_dir, &bin)
                .map_err(|error| render_failure(&cfg, error))?;
            json(&artifacts)
        }
        Command::Auth { command: AuthCommand::Guide } => {
            Ok(format_public_auth_plan(&cfg, &config_path))
        }
        Command::Auth { command: AuthCommand::Login } => {
            if cfg.auth.mode != AuthMode::PersonalOAuth {
                bail!("native login requires personal-oauth mode");
            }
            if cfg.auth.client_id.is_none() || cfg.auth.client_secret.is_none() {
                bail!("set the Google Desktop OAuth client ID and secret before login");
            }
            run_native("Google Drive authorization failed; check the OAuth credentials and retry", move || {
                crate::native::runtime::login(&cfg, &config_path, |url| {
                    let mut stdout = io::stdout().lock();
                    writeln!(stdout, "Open this URL in your browser to authorize Google Drive:\n{url}")?;
                    stdout.flush()?;
                    Ok(())
                })
            }).await?;
            Ok("Google Drive authorization saved".into())
        }
        Command::Auth {
            command:
                AuthCommand::Set {
                    mode,
                    client_id,
                    client_secret,
                    client_secret_stdin,
                    service_account_file,
                    team_drive_id,
                    published,
                },
        } => {
            match mode {
                CliAuthMode::PersonalOauth => {
                    if service_account_file.is_some() || team_drive_id.is_some() {
                        bail!("service account options require workspace-service-account mode");
                    }
                    if let Some(id) = &client_id {
                        validate_auth_value(id, "client ID")?;
                    }
                    let secret = if client_secret_stdin { Some(read_secret("client secret")?) } else { client_secret };
                    if let Some(value) = &secret {
                        validate_auth_value(value, "client secret")?;
                    }
                    if cfg.auth.mode != AuthMode::PersonalOAuth
                        || client_id.as_ref().is_some_and(|id| cfg.auth.client_id.as_ref() != Some(id))
                        || secret.as_ref().is_some_and(|value| cfg.auth.client_secret.as_ref() != Some(value))
                    {
                        refuse_stale_oauth_token(&config_path)?;
                    }
                    cfg.auth.mode = AuthMode::PersonalOAuth;
                    cfg.auth.service_account_file = None;
                    cfg.auth.team_drive_id = None;
                    if client_id.is_some() { cfg.auth.client_id = client_id; }
                    if secret.is_some() { cfg.auth.client_secret = secret; }
                    if let Some(published) = published { cfg.auth.oauth_published = published; }
                }
                CliAuthMode::WorkspaceServiceAccount => {
                    bail!("native service-account authentication is not supported; use personal-oauth mode");
                }
            }
            save_config(&cfg, &config_path)?;
            Ok("Updated authentication configuration".into())
        }
        Command::Partition { command: PartitionCommand::List | PartitionCommand::Status } => {
            let mounts = fs::read_to_string("/proc/mounts").context("reading active mounts")?;
            json(&engine.partition_statuses(&cfg, Some(&mounts)))
        }
        Command::Partition {
            command:
                PartitionCommand::Add {
                    name,
                    folder,
                    mount,
                    mode,
                    crypt_password_stdin,
                    crypt_salt_stdin,
                    write_back_secs,
                    auto_mount,
                },
        } => {
            if !mount.is_absolute() { bail!("partition mount point must be absolute"); }
            if matches!(mode, CliPartitionMode::Crypt) && (!crypt_password_stdin || !crypt_salt_stdin) {
                bail!("crypt partitions require both --crypt-password-stdin and --crypt-salt-stdin");
            }
            if matches!(mode, CliPartitionMode::Plain) && (crypt_password_stdin || crypt_salt_stdin) {
                bail!("crypt credentials cannot be used with a plain partition");
            }
            let (crypt_password, crypt_salt) = crypt_credentials(crypt_password_stdin, crypt_salt_stdin, &mut read_secret)?;
            cfg.partitions.push(PartitionConfig {
                name: name.clone(),
                drive_folder: folder,
                mount_point: mount,
                mode: match mode {
                    CliPartitionMode::Crypt => PartitionMode::Crypt,
                    CliPartitionMode::Plain => PartitionMode::Plain,
                },
                write_back_secs,
                crypt_password,
                crypt_salt,
                auto_mount,
            });
            save_config(&cfg, &config_path)?;
            Ok(format!("Added partition {name}"))
        }
        Command::Partition { command: PartitionCommand::SetCrypt { name, crypt_password_stdin, crypt_salt_stdin, replace_credentials } } => {
            let part = cfg.partitions.iter_mut().find(|part| part.name == name).context("partition not found")?;
            if !matches!(part.mode, PartitionMode::Crypt) { bail!("partition is not in crypt mode"); }
            if !crypt_password_stdin && !crypt_salt_stdin { bail!("supply --crypt-password-stdin or --crypt-salt-stdin"); }
            let (password, salt) = crypt_credentials(crypt_password_stdin, crypt_salt_stdin, &mut read_secret)?;
            if !replace_credentials && (password.as_ref().is_some_and(|value| part.crypt_password.as_ref().is_some_and(|old| old != value))
                || salt.as_ref().is_some_and(|value| part.crypt_salt.as_ref().is_some_and(|old| old != value)
                    || (part.crypt_salt.is_none() && part.crypt_password.is_some()))) {
                bail!("refusing to replace existing crypt credentials; changed keys can make data unreadable (use --replace-credentials only after verifying the correct keys)");
            }
            if let Some(password) = password { part.crypt_password = Some(password); }
            if let Some(salt) = salt { part.crypt_salt = Some(salt); }
            if part.crypt_password.is_none() || part.crypt_salt.is_none() {
                bail!("crypt partitions require both a password and a salt");
            }
            save_config(&cfg, &config_path)?;
            Ok("Updated crypt credentials".into())
        }
        Command::Partition { command: PartitionCommand::Remove { name } } => {
            let Some(index) = cfg.partitions.iter().position(|part| part.name == name) else {
                bail!("partition '{name}' not found");
            };
            cfg.partitions.remove(index);
            save_config(&cfg, &config_path)?;
            Ok(format!("Removed partition {name}"))
        }
        Command::Partition { command: PartitionCommand::Mount { name } } => {
            run_native("mount failed; check the partition, authorization, mount point, and native cache", move || crate::native::runtime::mount(&cfg, &config_path, &name)).await?;
            Ok("mount exited".into())
        }
        Command::Partition { command: PartitionCommand::Sync { name } } => {
            let part = cfg.partitions.iter().find(|part| part.name == name).context("partition not found")?;
            let cache = cfg.cache.dir.join(&part.name);
            let mountpoint = part.mount_point.clone();
            run_native("mount sync could not be confirmed; check that the partition is mounted and preserve its native cache", move || {
                crate::native::mount::sync_mount(cache, mountpoint)?;
                Ok("mount sync completed; subsequent writes are not covered".into())
            }).await
        }
        Command::Partition { command: PartitionCommand::Unmount { name } } => {
            engine.unmount_partition(&cfg, &name).map_err(|error| {
                match error.downcast_ref::<OpsError>() {
                    Some(OpsError::ManualUnmountDisabled(_)) => anyhow!(
                        "automatic unmount is disabled; stop writers and use partition sync to verify prior uploads. Sync does not prevent new writes. Preserve the native cache for recovery if stopping the mount"
                    ),
                    Some(OpsError::PartitionNotFound(_)) => anyhow!("partition not found"),
                    _ => anyhow!("unmount failed; check the partition and service configuration"),
                }
            })?;
            Ok("unmount completed".into())
        }
        Command::Backup { command: BackupCommand::Jobs } => crate::jobs::list(&config_path),
        Command::Backup { command: BackupCommand::Run { job: Some(id), dry_run, approved } } => {
            let action = if dry_run {crate::jobs::Action::Preview(id)} else {crate::jobs::Action::Run(id)};
            run_job(config_path, action, approved).await
        }
        Command::Backup { command: BackupCommand::Run { dry_run, job: None, .. } } => {
            run_native("backup failed; check the authorization, source paths, exclusions, repository, and password file", move || crate::native::runtime::backup(&cfg, &config_path, dry_run)).await
        }
        Command::Backup { command: BackupCommand::Reconcile } => {
            run_native("backup reconciliation could not be confirmed; preserve the recovery journal and check authorization and repository identity", move || {
                crate::native::runtime::reconcile_backup(&cfg, &config_path)?;
                Ok("No unresolved manifest remains in this configuration's recovery journal".into())
            }).await
        }
        Command::Backup { command: BackupCommand::RetryInflight } => {
            run_native("inflight retry could not be confirmed; preserve the journal and check the repository and Drive head before retrying", move || {
                crate::native::runtime::retry_inflight_backup(&cfg, &config_path)?;
                Ok("The inflight manifest was verified and its journal entry cleared".into())
            }).await
        }
        Command::Backup { command: BackupCommand::DiscardConflict } => {
            const RECOVERY: &str = "Keep scheduled backups paused. Preserve the recovery journal and run backup finish-discard with the same configuration. Do not run backup, reconcile, snapshots or restore until its status is understood";
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                bail!("discard-conflict requires terminal input and output; no discard was attempted. {RECOVERY}");
            }
            tokio::task::spawn_blocking(move || {
                crate::native::runtime::discard_conflicted_backup(&cfg, &config_path, |conflict| {
                    let stdin = io::stdin();
                    let stdout = io::stdout();
                    let terminal = stdin.is_terminal() && stdout.is_terminal();
                    confirm_discard_conflict(
                        terminal, &mut stdin.lock(), &mut stdout.lock(), conflict.key(),
                        conflict.reserved_id(), conflict.conflicting_id(), conflict.conflicting_revision(),
                    )
                })
            }).await.map_err(|_| anyhow!("discard outcome unknown. {RECOVERY}"))?
                .map_err(|error| anyhow!("{error}. {RECOVERY}"))?;
            Ok("The local unpublished manifest was discarded. The remote object was not deleted, the conflict was not repaired, and the snapshot was not recovered; inspect the remote conflict before proceeding.".into())
        }
        Command::Backup { command: BackupCommand::FinishDiscard } => {
            const FAILURE: &str = "backup finish-discard could not determine or durably finish the journal state; check authorization, the backup repository, and journal access. Keep scheduled backups paused, preserve the journal, and retry backup finish-discard with the same configuration";
            let status = tokio::task::spawn_blocking(move || crate::native::runtime::finish_discarded_backup(&cfg, &config_path))
                .await.map_err(|_| anyhow!(FAILURE))?.map_err(|_| anyhow!(FAILURE))?;
            if status != crate::native::drive_store::ManifestJournalStatus::Empty {
                bail!("{}", format_discard_status(status));
            }
            Ok(format_discard_status(status).into())
        }
        Command::Backup { command: BackupCommand::Preview { job } } => run_job(config_path, crate::jobs::Action::Preview(job), None).await,
        Command::Backup { command: BackupCommand::Bind { job } } => run_job(config_path, crate::jobs::Action::Bind(job), None).await,
        Command::Backup { command: BackupCommand::Schedule { job } } => run_job(config_path, crate::jobs::Action::Schedule(job), None).await,
        Command::Backup { command: BackupCommand::Status { job } } => run_job(config_path, crate::jobs::Action::Status(job), None).await,
        Command::Backup { command: BackupCommand::Verify { snapshot } } => run_job(config_path, crate::jobs::Action::Verify(snapshot), None).await,
        Command::Backup { command: BackupCommand::Snapshots { after } } => {
            run_native("listing snapshots failed; check the snapshot cursor, authorization, native repository, and password file", move || crate::native::runtime::snapshots(&cfg, &config_path, after.as_deref())).await
        }
        Command::Backup { command: BackupCommand::Restore { snapshot, destination, unpack: true } } => run_job(config_path, crate::jobs::Action::Restore {snapshot,destination},None).await,
        Command::Backup { command: BackupCommand::Restore { snapshot, destination, unpack: false } } => {
            run_native("restore failed; the destination must not exist and its parent must exist; check the snapshot, authorization, and repository, and preserve any staging data for recovery", move || crate::native::runtime::restore(&cfg, &config_path, &snapshot, &destination)).await?;
            Ok("restore completed".into())
        }
        Command::Cache { command: CacheCommand::Status } => {
            let mut report = inspect_cache(&cfg.cache.dir, cfg.cache.max_size_gib).map_err(|_| anyhow!("cache information is unavailable"))?;
            let secrets = cfg.auth.client_secret.iter().chain(cfg.partitions.iter().flat_map(|part| part.crypt_password.iter().chain(part.crypt_salt.iter()))).filter(|secret| !secret.is_empty());
            if secrets.into_iter().any(|secret| report.dir.to_string_lossy().contains(secret)) {
                report.dir = PathBuf::from("***");
            }
            json(&report)
        }
        Command::Cache { command: CacheCommand::Prune { max_age_hours, apply } } => {
            if apply {
                bail!("refusing destructive cache pruning: the cache may contain unsynchronized data needed for recovery")
            }
            json(&engine.prune_cache(&cfg, max_age_hours.unwrap_or(cfg.cache.max_age_hours), true, None).map_err(|_| anyhow!("cache information is unavailable"))?)
        }
        Command::Doctor { json: as_json } => {
            let report = engine.doctor(&cfg, &config_path);
            if as_json {
                json(&report)
            } else {
                let mut lines = Vec::with_capacity(report.checks.len() + 1);
                lines.push(if report.healthy { "Local checks passed (Drive access not checked)".to_owned() } else { "Local checks need attention (Drive access not checked)".to_owned() });
                for check in report.checks {
                    lines.push(format!("{} {}: {}", if check.ok { "OK" } else { "FAIL" }, check.name, check.detail));
                    if let Some(hint) = check.fix_hint { lines.push(format!("  {hint}")); }
                }
                Ok(lines.join("\n"))
            }
        }
        Command::Serve { bind } => {
            let bind = match bind {
                Some(address) => address,
                None => cfg.server.bind_addr.parse().context("invalid server bind address")?,
            };
            crate::server::serve(config_path, bind).await?;
            Ok(String::new())
        }
        Command::Tui => {
            crate::tui::run_tui(cfg, config_path, default_systemd_dir())?;
            Ok(String::new())
        }
    }
}

pub async fn run() -> Result<()> {
    let output = execute(Cli::parse(), Arc::new(SystemRunner)).await?;
    if !output.is_empty() {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{output}")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::AppConfig, runner::MockRunner};
    use std::fs;
    use tempfile::tempdir;

    async fn invoke(args: &[&str]) -> anyhow::Result<String> {
        execute(Cli::try_parse_from(args)?, Arc::new(MockRunner::default())).await
    }

    async fn invoke_with_stdin(args: &[&str], input: &str) -> anyhow::Result<String> {
        let mut lines = io::Cursor::new(input);
        execute_with_auth_input(
            Cli::try_parse_from(args)?,
            Arc::new(MockRunner::default()),
            |description| read_secret_line(&mut lines, description),
            || read_oauth_download(false, io::Cursor::new(input)),
        )
        .await
    }

    const DESKTOP_DOWNLOAD: &str = r#"{
        "installed": {
            "client_id": "sample-client.apps.googleusercontent.com",
            "client_secret": "sample-desktop-secret",
            "project_id": "sample-project",
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": ["http://localhost"]
        }
    }"#;

    #[tokio::test]
    async fn auth_import_saves_private_credentials_and_preserves_matching_authorization() {
        use crate::native::auth::token_path;

        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut expected = AppConfig::default_for_home(dir.path());
        expected.auth.oauth_published = true;
        expected.save(&path).unwrap();
        let args = [
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "import",
        ];

        let output = invoke_with_stdin(&args, DESKTOP_DOWNLOAD).await.unwrap();
        assert!(output.contains("auth login"));
        assert!(!output.contains("sample-client"));
        assert!(!output.contains("sample-desktop-secret"));
        expected.auth.client_id = Some("sample-client.apps.googleusercontent.com".into());
        expected.auth.client_secret = Some("sample-desktop-secret".into());
        assert_eq!(AppConfig::load(&path).unwrap(), expected);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let token = token_path(&path).unwrap();
        assert!(!token.exists());
        fs::create_dir_all(token.parent().unwrap()).unwrap();
        fs::write(&token, b"existing token bytes").unwrap();
        let before = fs::read(&path).unwrap();
        invoke_with_stdin(&args, DESKTOP_DOWNLOAD).await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(token).unwrap(), b"existing token bytes");
    }

    #[tokio::test]
    async fn auth_import_rejects_invalid_downloads_without_echoing_values_or_writing() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let args = [
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "import",
        ];
        let web = DESKTOP_DOWNLOAD.replace("installed", "web");
        let mixed = format!(
            "{}, \"web\": {{}}}}",
            DESKTOP_DOWNLOAD.strip_suffix('}').unwrap()
        );
        let oversized = format!("{DESKTOP_DOWNLOAD}{}", " ".repeat(MAX_OAUTH_IMPORT_BYTES));

        for input in [
            "",
            r#"{"type":"service_account","private_key":"never-echo"}"#,
            r#"{"installed":["sample-client","never-echo"]}"#,
            r#"{"installed":{"client_id":"sample-client","client_secret":{"never-echo":true}}}"#,
            r#"{"installed":{"client_id":"sample-client","client_secret":"never-echo","client_secret":"other"}}"#,
            r#"{"installed":{"client_id":"sample-client"}}"#,
            r#"{"installed":{"client_id":"sample-client","client_secret":"never-echo\n"}}"#,
            r#"{"installed":{"client_id":"sample-client","client_secret":"never-echo"}"#,
            &web,
            &mixed,
            &oversized,
        ] {
            let error = invoke_with_stdin(&args, input).await.unwrap_err();
            let diagnostic = format!("{error:#}");
            for value in ["never-echo", "sample-client", "sample-desktop-secret"] {
                assert!(!diagnostic.contains(value));
            }
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn auth_import_rejects_terminal_before_reading_and_accepts_no_credential_arguments() {
        let mut input = io::Cursor::new(DESKTOP_DOWNLOAD);
        let Err(error) = read_oauth_download(true, &mut input) else {
            panic!("accepted terminal input");
        };
        assert!(error.to_string().contains("terminal"));
        assert_eq!(input.position(), 0);
        assert!(Cli::try_parse_from(["cairndrive", "auth", "import", "file.json"]).is_err());
        assert!(
            Cli::try_parse_from(["cairndrive", "auth", "import", "--client-secret", "sample"])
                .is_err()
        );
    }

    #[tokio::test]
    async fn auth_import_refuses_to_replace_different_credentials() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        let args = [
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "import",
        ];

        for (id, secret) in [
            (Some("existing-client"), None),
            (None, Some("existing-secret")),
        ] {
            cfg.auth.client_id = id.map(str::to_owned);
            cfg.auth.client_secret = secret.map(str::to_owned);
            cfg.save(&path).unwrap();
            let before = fs::read(&path).unwrap();
            let error = invoke_with_stdin(&args, DESKTOP_DOWNLOAD)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("different OAuth credentials"));
            for value in [
                "existing-client",
                "existing-secret",
                "sample-client",
                "sample-desktop-secret",
            ] {
                assert!(!format!("{error:#}").contains(value));
            }
            assert_eq!(fs::read(&path).unwrap(), before);
        }

        cfg.auth.mode = AuthMode::WorkspaceServiceAccount;
        cfg.auth.client_secret = None;
        cfg.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let error = invoke_with_stdin(&args, DESKTOP_DOWNLOAD)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("workspace authentication settings"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn auth_import_and_set_refuse_credential_changes_with_an_existing_token() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_id = Some("sample-client.apps.googleusercontent.com".into());
        cfg.save(&path).unwrap();
        let config = path.to_str().unwrap();
        let before = fs::read(&path).unwrap();
        let token = crate::native::auth::token_path(&path).unwrap();
        fs::create_dir_all(token.parent().unwrap()).unwrap();
        fs::write(&token, b"existing token bytes").unwrap();

        for (args, input) in [
            (
                vec!["cairndrive", "--config", config, "auth", "import"],
                DESKTOP_DOWNLOAD,
            ),
            (
                vec![
                    "cairndrive",
                    "--config",
                    config,
                    "auth",
                    "set",
                    "--mode",
                    "personal-oauth",
                    "--client-secret-stdin",
                ],
                "sample-desktop-secret\n",
            ),
        ] {
            let error = invoke_with_stdin(&args, input).await.unwrap_err();
            assert!(error.to_string().contains("saved token"));
            assert!(!format!("{error:#}").contains("sample-desktop-secret"));
            assert_eq!(fs::read(&path).unwrap(), before);
            assert_eq!(fs::read(&token).unwrap(), b"existing token bytes");
        }
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--published",
        ])
        .await
        .unwrap();
        assert!(AppConfig::load(&path).unwrap().auth.oauth_published);
        assert_eq!(fs::read(token).unwrap(), b"existing token bytes");
    }

    #[test]
    fn discard_confirmation_requires_both_exact_ids_and_completed_lines() {
        let attempts = [
            (false, "reserved\nother\n"),
            (true, ""),
            (true, "reserved\n"),
            (true, "reserved\nother"),
            (true, " reserved\nother\n"),
            (true, "reserved\nwrong\n"),
            (true, "reserved\nother \n"),
            (true, "yes\nyes\n"),
        ];
        for (terminal, input) in attempts {
            assert!(
                confirm_discard_conflict(
                    terminal,
                    &mut io::Cursor::new(input),
                    &mut Vec::new(),
                    "manifests/one",
                    "reserved",
                    "other",
                    "1",
                )
                .is_err(),
                "accepted {input:?} with terminal={terminal}"
            );
        }
        assert!(confirm_discard_conflict(
            true,
            &mut io::Cursor::new("reserved\r\nother\r\n"),
            &mut Vec::new(),
            "manifests/one",
            "reserved",
            "other",
            "1",
        )
        .is_ok());
    }

    #[test]
    fn interrupted_confirmation_input_never_authorizes_discard() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("interrupted"))
            }
        }
        let mut input = io::BufReader::new(Broken);
        assert!(confirm_discard_conflict(
            true,
            &mut input,
            &mut Vec::new(),
            "manifests/one",
            "reserved",
            "other",
            "1",
        )
        .is_err());
    }

    #[test]
    fn discard_confirmation_rejects_nonterminal_input_before_reading() {
        let mut input = io::Cursor::new("reserved\nother\n");
        let mut output = Vec::new();
        assert!(confirm_discard_conflict(
            false,
            &mut input,
            &mut output,
            "manifests/one",
            "reserved",
            "other",
            "1",
        )
        .is_err());
        assert_eq!(input.position(), 0);
        assert!(output.is_empty());
    }

    #[test]
    fn discard_confirmation_escapes_untrusted_terminal_output() {
        let mut output = Vec::new();
        confirm_discard_conflict(
            true,
            &mut io::Cursor::new("reserved\nother\n"),
            &mut output,
            "manifests/one",
            "reserved",
            "other",
            "rev\x1b[2J\nspoof",
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("manifests/one"));
        assert!(text.contains("reserved"));
        assert!(text.contains("other"));
        assert!(text.contains("rev\\u{1b}[2J\\nspoof"));
        assert!(text.contains("does not delete the remote object"));
        assert!(text.contains("repair the conflict"));
        assert!(text.contains("finish-discard"));
        assert!(!text.contains('\x1b'));
        assert!(text.contains("not"));
    }

    struct FailOnFlush {
        flushes: usize,
        fail_on: usize,
    }

    impl Write for FailOnFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.flushes == self.fail_on {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "closed"));
            }
            Ok(())
        }
    }

    #[test]
    fn discard_confirmation_rejects_output_failure_even_after_ids_match() {
        for fail_on in 1..=3 {
            let mut output = FailOnFlush {
                flushes: 0,
                fail_on,
            };
            assert!(
                confirm_discard_conflict(
                    true,
                    &mut io::Cursor::new("reserved\nother\n"),
                    &mut output,
                    "manifests/one",
                    "reserved",
                    "other",
                    "1",
                )
                .is_err(),
                "accepted failed output flush {fail_on}"
            );
        }
    }

    #[test]
    fn finish_discard_reports_recovery_state_without_claiming_remote_repair() {
        use crate::native::drive_store::ManifestJournalStatus::*;
        let empty = format_discard_status(Empty);
        assert!(empty.contains("empty"));
        assert!(empty.contains("remote"));
        let prepared = format_discard_status(Prepared);
        assert!(prepared.contains("prepared"));
        assert!(prepared.contains("not"));
        let inflight = format_discard_status(Inflight);
        assert!(inflight.contains("inflight"));
        assert!(inflight.contains("unknown"));
        let discarded = format_discard_status(Discarded);
        assert!(discarded.contains("discarded"));
        assert!(discarded.contains("preserve"));
    }

    #[test]
    fn late_render_collision_reports_only_sanitized_published_unit_names() {
        use crate::render::RenderPublicationError;
        let dir = tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("token-abcd".into());
        cfg.partitions[0].name = "token-abcd-vault".into();
        cfg.partitions[0].crypt_password = Some("aba".into());
        cfg.partitions[0].crypt_salt = Some("bab".into());
        let units = dir.path().join("token-abcd-private-path");
        let error = RenderPublicationError {
            published: vec![
                units.join("cairndrive-mount-ababa.service"),
                units.join("cairndrive-mount-token-abcd-vault.service"),
                units.join("cairndrive-backup.service"),
                units.join("cairndrive-mount-public.service"),
            ],
            failed_path: units.join("cairndrive-server.service"),
            source: io::Error::new(ErrorKind::AlreadyExists, "token-abcd-private-source"),
        };
        let diagnostic = format!("{:#}", render_failure(&cfg, error.into()));
        assert!(diagnostic.contains("4"));
        assert!(diagnostic.contains("vault.service"));
        assert!(diagnostic.contains("cairndrive-mount-public.service"));
        assert!(diagnostic.contains("inspect"));
        assert!(diagnostic.contains("unused"));
        for secret in ["token-abcd", "aba", "bab", "private-path", "private-source"] {
            assert!(!diagnostic.contains(secret), "leaked {secret}");
        }
        assert!(!diagnostic.contains("rollback"));
    }

    #[test]
    fn repeated_overlapping_secret_matches_are_fully_redacted() {
        let mut cfg = AppConfig::default_for_home(tempdir().unwrap().path());
        cfg.auth.client_secret = Some("aba".into());
        let error = crate::render::RenderPublicationError {
            published: vec![PathBuf::from("cairndrive-mount-ababa.service")],
            failed_path: PathBuf::from("cairndrive-server.service"),
            source: io::Error::new(ErrorKind::AlreadyExists, "collision"),
        };
        let diagnostic = format!("{:#}", render_failure(&cfg, error.into()));
        assert!(diagnostic.contains("cairndrive-mount-*****.service"));
        assert!(!diagnostic.contains("aba"));
    }

    #[test]
    fn render_errors_without_publication_details_stay_generic_and_sanitized() {
        let cfg = AppConfig::default_for_home(tempdir().unwrap().path());
        let diagnostic = format!(
            "{:#}",
            render_failure(&cfg, anyhow!("private failure details"))
        );
        assert!(diagnostic.contains("rendering configuration failed"));
        assert!(!diagnostic.contains("private failure details"));
        assert!(!diagnostic.contains("published"));
    }

    #[tokio::test]
    async fn native_prepublication_error_is_sanitized_without_claiming_publication() {
        let error = run_native(
            "restore failed; inspect the destination",
            || -> Result<()> { Err(anyhow!("private-repository-error")) },
        )
        .await
        .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("restore failed"));
        assert!(!diagnostic.contains("private-repository-error"));
        assert!(!diagnostic.contains("outcome is unknown"));
        assert!(!diagnostic.contains("was published"));
    }

    #[tokio::test]
    async fn native_published_restore_warning_does_not_expose_error_chain_secrets() {
        let error = run_native("restore failed", || -> Result<()> {
            Err(crate::native::backup::RestorePublishedNotDurable::from(
                anyhow!("private-sync-error"),
            ))
            .context("private-repository-context")
        })
        .await
        .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("restore was published"));
        assert!(diagnostic.contains("durability"));
        assert!(diagnostic.contains("inspect"));
        assert!(!diagnostic.contains("private-sync-error"));
        assert!(!diagnostic.contains("private-repository-context"));
        assert!(!diagnostic.contains("restore failed"));
    }

    #[tokio::test]
    async fn legacy_acl_refusal_explains_why_restore_was_blocked() {
        let error = run_native("restore failed", || -> Result<()> {
            Err(crate::native::backup::UnsafeLegacyModeRestore.into())
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("does not record source ACLs"));
    }

    #[tokio::test]
    async fn native_worker_panic_reports_unknown_without_echoing_the_payload() {
        let error = run_native("restore failed", || -> Result<()> {
            panic!("private-restore-panic-payload")
        })
        .await
        .unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("outcome is unknown"));
        assert!(!diagnostic.contains("private-restore-panic-payload"));
        assert!(!diagnostic.contains("restore failed"));
    }

    #[tokio::test]
    async fn native_login_without_credentials_never_starts_authorization() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "login",
        ])
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "set the Google Desktop OAuth client ID and secret before login"
        );
        assert!(!dir.path().join("native-oauth").exists());
    }

    #[tokio::test]
    async fn existing_service_account_config_is_preserved_and_not_dispatched() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.mode = AuthMode::WorkspaceServiceAccount;
        cfg.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let config = path.to_str().unwrap();
        for command in [
            vec!["partition", "mount", "vault"],
            vec!["backup", "snapshots"],
            vec!["backup", "run"],
            vec!["backup", "restore", "snap", "--destination", "/tmp/unused"],
        ] {
            let mut args = vec!["cairndrive", "--config", config];
            args.extend(command);
            let error = invoke(&args).await.unwrap_err();
            assert!(error.to_string().contains("not supported"));
            assert_eq!(fs::read(&path).unwrap(), before);
        }
        assert!(
            invoke(&["cairndrive", "--config", config, "config", "show"])
                .await
                .is_ok()
        );
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
        ])
        .await
        .unwrap();
    }

    fn write_backup_config(dir: &Path, cfg: &AppConfig) {
        let path = dir.join("rclone.conf");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).unwrap();
        writeln!(
            file,
            "[{}]\ntype = drive\nskip_shortcuts = true",
            cfg.auth.remote_name
        )
        .unwrap();
        if let Some(id) = &cfg.auth.client_id {
            writeln!(file, "client_id = {id}").unwrap();
        }
        if let Some(secret) = &cfg.auth.client_secret {
            writeln!(file, "client_secret = {secret}").unwrap();
        }
        write!(
            file,
            "\n[gdrive-backup]\ntype = alias\nremote = {}:{}\n",
            cfg.auth.remote_name, cfg.backup.repo_folder
        )
        .unwrap();
    }
    #[tokio::test]
    async fn init_preserves_existing_config() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path = path.to_str().unwrap();
        invoke(&["cairndrive", "--config", path, "init"])
            .await
            .unwrap();
        fs::write(path, "existing configuration").unwrap();
        assert!(invoke(&["cairndrive", "--config", path, "init"])
            .await
            .is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "existing configuration");
    }

    #[tokio::test]
    async fn missing_and_malformed_config_do_not_expose_file_contents() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path = path.to_str().unwrap();
        let missing = invoke(&["cairndrive", "--config", path, "config", "show"])
            .await
            .unwrap_err();
        assert!(missing.to_string().contains("init"));
        fs::write(path, "client_secret = \"do-not-echo-this\n").unwrap();
        let malformed = invoke(&["cairndrive", "--config", path, "config", "show"])
            .await
            .unwrap_err();
        assert!(!format!("{malformed:#}").contains("do-not-echo-this"));
    }

    #[tokio::test]
    async fn config_show_redacts_secrets_and_render_preserves_legacy_files() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let legacy = dir.path().join("rclone.conf");
        let units = dir.path().join("units");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("oauth-secret-value".into());
        for part in &mut cfg.partitions {
            part.crypt_password = Some("private-password".into());
            part.crypt_salt = Some("private-salt".into());
        }
        cfg.save(&config_path).unwrap();
        fs::write(&legacy, "legacy credential data").unwrap();
        let config = config_path.to_str().unwrap();
        let show = invoke(&["cairndrive", "--config", config, "config", "show", "--json"])
            .await
            .unwrap();
        for secret in ["oauth-secret-value", "private-password", "private-salt"] {
            assert!(!show.contains(secret));
        }
        let rendered = invoke(&[
            "cairndrive",
            "--config",
            config,
            "config",
            "render",
            "--systemd-dir",
            units.to_str().unwrap(),
        ])
        .await
        .unwrap();
        for secret in ["oauth-secret-value", "private-password", "private-salt"] {
            assert!(!rendered.contains(secret));
        }
        assert_eq!(
            fs::read_to_string(&legacy).unwrap(),
            "legacy credential data"
        );
        assert!(units.join("cairndrive-backup.service").is_file());
    }

    #[tokio::test]
    async fn legacy_rclone_option_is_refused_without_touching_files() {
        let dir = tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let legacy = dir.path().join("rclone.conf");
        AppConfig::default_for_home(dir.path())
            .save(&config)
            .unwrap();
        fs::write(&legacy, "legacy credentials").unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            config.to_str().unwrap(),
            "--rclone-conf",
            legacy.to_str().unwrap(),
            "config",
            "show",
        ])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("--rclone-conf"));
        assert_eq!(fs::read_to_string(legacy).unwrap(), "legacy credentials");
    }

    #[tokio::test]
    async fn prune_is_dry_by_default_and_apply_never_deletes_vfs_data() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let cfg = AppConfig::default_for_home(dir.path());
        cfg.save(&config_path).unwrap();
        let cached_file = cfg.cache.dir.join("vault/vfs/gdrive-part-vault/pending");
        fs::create_dir_all(cached_file.parent().unwrap()).unwrap();
        fs::write(&cached_file, b"unsynced data").unwrap();
        let config = config_path.to_str().unwrap();
        let report = invoke(&[
            "cairndrive",
            "--config",
            config,
            "cache",
            "prune",
            "--max-age-hours",
            "0",
        ])
        .await
        .unwrap();
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(report["dry_run"], true);
        assert!(invoke(&[
            "cairndrive",
            "--config",
            config,
            "cache",
            "prune",
            "--max-age-hours",
            "0",
            "--apply"
        ])
        .await
        .is_err());
        assert_eq!(fs::read(cached_file).unwrap(), b"unsynced data");
    }

    #[tokio::test]
    async fn unmount_warns_that_pending_writes_require_cache_preservation() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path())
            .save(&config_path)
            .unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            config_path.to_str().unwrap(),
            "partition",
            "unmount",
            "vault",
        ])
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("partition sync"));
        assert!(error.contains("does not prevent new writes"));
        assert!(error.contains("Preserve the native cache"));
    }

    #[tokio::test]
    async fn foreground_mount_rejects_unknown_partition_without_external_commands() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path())
            .save(&config_path)
            .unwrap();
        let runner = Arc::new(MockRunner::default());
        let cli = Cli::try_parse_from([
            "cairndrive",
            "--config",
            config_path.to_str().unwrap(),
            "partition",
            "mount",
            "missing",
        ])
        .unwrap();
        let error = execute(cli, runner.clone()).await.unwrap_err();
        assert!(error.to_string().contains("partition"));
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn auth_guide_and_doctor_expose_no_configured_secrets() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("private-oauth-secret".into());
        cfg.partitions[0].crypt_password = Some("private-crypt-secret".into());
        cfg.save(&config_path).unwrap();
        let config = config_path.to_str().unwrap();
        let guide = invoke(&["cairndrive", "--config", config, "auth", "guide"])
            .await
            .unwrap();
        assert!(guide.contains("auth login"));
        assert!(!guide.contains("rclone"));
        let doctor = invoke(&["cairndrive", "--config", config, "doctor", "--json"])
            .await
            .unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&doctor).is_ok());
        for output in [guide, doctor] {
            assert!(!output.contains("private-oauth-secret"));
            assert!(!output.contains("private-crypt-secret"));
        }
    }

    #[tokio::test]
    async fn snapshots_without_native_credentials_do_not_run_external_tools() {
        use crate::runner::CommandOutput;
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let cfg = AppConfig::default_for_home(dir.path());
        cfg.save(&config_path).unwrap();
        write_backup_config(dir.path(), &cfg);
        let runner = Arc::new(MockRunner::default());
        runner.push_output(CommandOutput {
            status_code: 0,
            stdout: r#"[{"short_id":"abc123","time":"2026-01-01T12:00:00Z"}]"#.into(),
            stderr: String::new(),
        });
        let cli = Cli::try_parse_from([
            "cairndrive",
            "--config",
            config_path.to_str().unwrap(),
            "backup",
            "snapshots",
        ])
        .unwrap();
        assert!(execute(cli, runner.clone()).await.is_err());
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn restore_refuses_an_existing_destination_without_changing_it() {
        let dir = tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let destination = dir.path().join("restore");
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("keep"), b"original").unwrap();
        AppConfig::default_for_home(dir.path())
            .save(&config)
            .unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            config.to_str().unwrap(),
            "backup",
            "restore",
            "abc123",
            "--destination",
            destination.to_str().unwrap(),
        ])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("destination"));
        assert_eq!(fs::read(destination.join("keep")).unwrap(), b"original");
    }

    #[tokio::test]
    async fn cli_init_auth_set_partition_add_remove_and_tui_parse() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let legacy_path = dir.path().join("rclone.conf");
        let units_dir = dir.path().join("units");
        let archive_mount = dir.path().join("mnt/archive");
        let config = config_path.to_str().unwrap();

        invoke(&["cairndrive", "--config", config, "init"])
            .await
            .unwrap();
        assert!(config_path.is_file());

        let auth_out = invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--client-id",
            "test-client-id",
            "--client-secret",
            "test-client-secret",
            "--published",
        ])
        .await
        .unwrap();
        assert!(!auth_out.contains("test-client-secret"));

        let show = invoke(&["cairndrive", "--config", config, "config", "show", "--json"])
            .await
            .unwrap();
        assert!(!show.contains("test-client-secret"));
        let show_json: serde_json::Value = serde_json::from_str(&show).unwrap();
        assert_eq!(show_json["auth"]["client_id"], "test-client-id");
        assert_eq!(show_json["auth"]["client_secret"], "***");
        assert_eq!(show_json["auth"]["oauth_published"], true);

        let invalid_name = invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "../bad",
            "--folder",
            "bad",
            "--mount",
            archive_mount.to_str().unwrap(),
            "--mode",
            "plain",
        ])
        .await
        .unwrap_err();
        assert!(!format!("{invalid_name:#}").contains("../bad"));

        let duplicate_name = invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "vault",
            "--folder",
            "vault2",
            "--mount",
            archive_mount.to_str().unwrap(),
            "--mode",
            "plain",
        ])
        .await
        .unwrap_err();
        assert!(!format!("{duplicate_name:#}").contains("vault"));

        invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "archive",
            "--folder",
            "archive",
            "--mount",
            archive_mount.to_str().unwrap(),
            "--mode",
            "plain",
            "--write-back-secs",
            "15",
        ])
        .await
        .unwrap();

        let status = invoke(&["cairndrive", "--config", config, "partition", "status"])
            .await
            .unwrap();
        let statuses: serde_json::Value = serde_json::from_str(&status).unwrap();
        let archive = statuses
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "archive")
            .expect("archive partition in status");
        assert_eq!(archive["drive_folder"], "archive");
        assert_eq!(archive["mode"], "plain");
        assert_eq!(archive["mount_point"], archive_mount.to_str().unwrap());

        invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "remove",
            "archive",
        ])
        .await
        .unwrap();
        let status_after = invoke(&["cairndrive", "--config", config, "partition", "status"])
            .await
            .unwrap();
        let statuses_after: serde_json::Value = serde_json::from_str(&status_after).unwrap();
        assert!(!statuses_after
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "archive"));

        // Remove the default partitions before rendering units.
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "remove",
            "vault",
        ])
        .await
        .unwrap();
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "remove",
            "work",
        ])
        .await
        .unwrap();

        let rendered = invoke(&[
            "cairndrive",
            "--config",
            config,
            "config",
            "render",
            "--systemd-dir",
            units_dir.to_str().unwrap(),
        ])
        .await
        .unwrap();
        assert!(!rendered.contains("test-client-secret"));
        assert!(!legacy_path.exists());
        assert!(units_dir.join("cairndrive-backup.service").is_file());

        let doctor = invoke(&["cairndrive", "--config", config, "doctor", "--json"])
            .await
            .unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&doctor).is_ok());
        assert!(!doctor.contains("test-client-secret"));

        assert!(Cli::try_parse_from(["cairndrive", "tui"]).is_ok());
    }

    #[tokio::test]
    async fn auth_set_preserves_publication_unless_explicitly_changed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.oauth_published = true;
        cfg.save(&path).unwrap();
        let config = path.to_str().unwrap();

        invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--client-id",
            "new-id",
        ])
        .await
        .unwrap();
        assert!(AppConfig::load(&path).unwrap().auth.oauth_published);
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--published=false",
        ])
        .await
        .unwrap();
        assert!(!AppConfig::load(&path).unwrap().auth.oauth_published);
        invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--published",
        ])
        .await
        .unwrap();
        assert!(AppConfig::load(&path).unwrap().auth.oauth_published);
    }

    #[test]
    fn backup_requires_an_explicit_subcommand() {
        assert!(Cli::try_parse_from(["cairndrive", "backup"]).is_err());
        assert!(Cli::try_parse_from(["cairndrive", "backup", "run"]).is_ok());
        assert!(Cli::try_parse_from(["cairndrive", "backup", "retry-inflight"]).is_ok());
        assert!(Cli::try_parse_from(["cairndrive", "backup", "discard-conflict"]).is_ok());
        assert!(Cli::try_parse_from(["cairndrive", "backup", "finish-discard"]).is_ok());
        assert!(
            Cli::try_parse_from(["cairndrive", "backup", "discard-conflict", "--yes"]).is_err()
        );
        assert!(Cli::try_parse_from(["cairndrive", "backup", "snapshots"]).is_ok());
        assert!(Cli::try_parse_from([
            "cairndrive",
            "backup",
            "restore",
            "abc123",
            "--destination",
            "/tmp/restore"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["cairndrive", "backup", "restore", "abc123"]).is_err());
    }

    #[tokio::test]
    async fn crypt_partition_accepts_private_passphrases_without_requiring_external_tools() {
        const PASSWORD: &str = "a native private passphrase";
        const SALT: &str = "a private salt";
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let units = dir.path().join("units");
        let mount = dir.path().join("mount");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.partitions.clear();
        cfg.save(&path).unwrap();
        let config = path.to_str().unwrap();

        let output = invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "add",
                "--name",
                "private",
                "--folder",
                "private",
                "--mount",
                mount.to_str().unwrap(),
                "--crypt-password-stdin",
                "--crypt-salt-stdin",
            ],
            &format!("{PASSWORD}\n{SALT}\n"),
        )
        .await
        .unwrap();
        assert!(!output.contains(PASSWORD));
        assert!(!output.contains(SALT));
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(cfg.partitions[0].crypt_password.as_deref(), Some(PASSWORD));
        assert_eq!(cfg.partitions[0].crypt_salt.as_deref(), Some(SALT));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let output = invoke(&[
            "cairndrive",
            "--config",
            config,
            "config",
            "render",
            "--systemd-dir",
            units.to_str().unwrap(),
        ])
        .await
        .unwrap();
        assert!(!output.contains(PASSWORD));
        assert!(!output.contains(SALT));
        let unit = fs::read_to_string(units.join("cairndrive-mount-private.service")).unwrap();
        assert!(!unit.contains(PASSWORD));
        assert!(!unit.contains(SALT));
    }

    #[tokio::test]
    async fn native_crypt_credentials_are_protected_from_accidental_replacement() {
        const PASSWORD: &str = "native passphrase";
        const SALT: &str = "native salt";
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let config = path.to_str().unwrap();

        let output = invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                "--crypt-password-stdin",
                "--crypt-salt-stdin",
            ],
            &format!("{PASSWORD}\n{SALT}\n"),
        )
        .await
        .unwrap();
        assert!(!output.contains(PASSWORD));
        assert!(!output.contains(SALT));
        invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                "--crypt-password-stdin",
            ],
            &format!("{PASSWORD}\r\n"),
        )
        .await
        .unwrap();
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(cfg.partitions[0].crypt_password.as_deref(), Some(PASSWORD));
        assert_eq!(cfg.partitions[0].crypt_salt.as_deref(), Some(SALT));

        let before = fs::read(&path).unwrap();
        let error = invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                "--crypt-password-stdin",
            ],
            "replacement password\n",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("refusing"));
        assert!(!format!("{error:#}").contains("replacement password"));
        assert_eq!(fs::read(&path).unwrap(), before);
        let error = invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                "--crypt-password-stdin",
            ],
            "unsafe\rsecret\n",
        )
        .await
        .unwrap_err();
        assert!(!format!("{error:#}").contains("unsafe"));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "media",
                "--crypt-password-stdin"
            ],
            "password\n"
        )
        .await
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                "--crypt-password-stdin",
                "--replace-credentials",
            ],
            "replacement password\n",
        )
        .await
        .unwrap();
        let cfg = AppConfig::load(&path).unwrap();
        assert_eq!(
            cfg.partitions[0].crypt_password.as_deref(),
            Some("replacement password")
        );
        assert_eq!(cfg.partitions[0].crypt_salt.as_deref(), Some(SALT));
    }

    #[tokio::test]
    async fn crypt_input_errors_do_not_write_partial_or_unusable_partitions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let config = path.to_str().unwrap();
        let mount = dir.path().join("mount");
        let args = [
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "new",
            "--folder",
            "new",
            "--mount",
            mount.to_str().unwrap(),
            "--crypt-password-stdin",
            "--crypt-salt-stdin",
        ];

        assert!(
            invoke_with_stdin(&args, "AAAAAAAAAAAAAAAAAAAAADS62hEikNql\n")
                .await
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "new",
            "--folder",
            "new",
            "--mount",
            mount.to_str().unwrap()
        ])
        .await
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(invoke(&[
            "cairndrive",
            "--config",
            config,
            "partition",
            "add",
            "--name",
            "new",
            "--folder",
            "new",
            "--mount",
            "relative",
            "--mode",
            "plain"
        ])
        .await
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        let error = invoke_with_stdin(
            &[
                "cairndrive",
                "--config",
                config,
                "partition",
                "add",
                "--name",
                "do-not-echo-name",
                "--folder",
                "../invalid",
                "--mount",
                mount.to_str().unwrap(),
                "--mode",
                "plain",
            ],
            "",
        )
        .await
        .unwrap_err();
        assert!(!format!("{error:#}").contains("do-not-echo-name"));
        assert_eq!(fs::read(&path).unwrap(), before);
        for flag in ["--crypt-password-stdin", "--crypt-salt-stdin"] {
            let args = [
                "cairndrive",
                "--config",
                config,
                "partition",
                "add",
                "--name",
                "new",
                "--folder",
                "new",
                "--mount",
                mount.to_str().unwrap(),
                flag,
            ];
            assert!(invoke_with_stdin(&args, "secret\n").await.is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
            let args = [
                "cairndrive",
                "--config",
                config,
                "partition",
                "set-crypt",
                "vault",
                flag,
            ];
            assert!(invoke_with_stdin(&args, "secret\n").await.is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
        }
        for input in ["\nsalt\n", "password\n\n"] {
            assert!(invoke_with_stdin(&args, input).await.is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn save_validation_does_not_disclose_partition_credentials() {
        let dir = tempdir().unwrap();
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("do-not-echo-client-secret".into());
        cfg.partitions[0].name = "do-not-echo-client-secret".into();
        cfg.partitions[0].crypt_password = Some("do-not-echo-password\n".into());
        let error = save_config(&cfg, &dir.path().join("config.toml")).unwrap_err();
        let diagnostic = format!("{error:#}");
        assert!(!diagnostic.contains("do-not-echo-client-secret"));
        assert!(!diagnostic.contains("do-not-echo-password"));
    }

    #[tokio::test]
    async fn auth_guide_never_embeds_configured_secrets_in_command_arguments() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("private'credential".into());
        cfg.save(&path).unwrap();
        let output = invoke(&[
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "guide",
        ])
        .await
        .unwrap();
        assert!(output.contains("auth login"));
        assert!(!output.contains("private'credential"));
    }

    #[tokio::test]
    async fn auth_set_rejects_invalid_inputs_and_inapplicable_flags() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("old-secret".into());
        cfg.save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let config = path.to_str().unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--client-id",
            "private\ninput",
        ])
        .await
        .unwrap_err();
        assert!(!format!("{error:#}").contains("private"));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "workspace-service-account",
            "--published"
        ])
        .await
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), before);

        let error = invoke(&[
            "cairndrive",
            "--config",
            config,
            "auth",
            "set",
            "--mode",
            "workspace-service-account",
            "--service-account-file",
            "/tmp/service-account.json",
            "--team-drive-id",
            "drive-id",
        ])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("not supported"));
        assert_eq!(fs::read(&path).unwrap(), before);
    }
    #[tokio::test]
    async fn stdin_auth_failure_never_echoes_the_secret() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        let args = [
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--client-secret-stdin",
        ];
        let error = invoke_with_stdin(&args, "private-secret\rmore\n")
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("private-secret"));
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[tokio::test]
    async fn stdin_auth_secret_is_persisted_without_being_echoed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        AppConfig::default_for_home(dir.path()).save(&path).unwrap();
        let args = [
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "auth",
            "set",
            "--mode",
            "personal-oauth",
            "--client-secret-stdin",
        ];
        let output = invoke_with_stdin(&args, "private-oauth-secret\r\n")
            .await
            .unwrap();
        assert!(!output.contains("private-oauth-secret"));
        assert_eq!(
            AppConfig::load(&path)
                .unwrap()
                .auth
                .client_secret
                .as_deref(),
            Some("private-oauth-secret")
        );
    }

    #[tokio::test]
    async fn cache_and_doctor_do_not_emit_secrets_from_diagnostic_paths() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = AppConfig::default_for_home(dir.path());
        cfg.auth.client_secret = Some("private-credential".into());
        cfg.cache.dir = dir.path().join("private-credential");
        cfg.save(&path).unwrap();
        let config = path.to_str().unwrap();
        for args in [
            vec!["cairndrive", "--config", config, "cache", "status"],
            vec!["cairndrive", "--config", config, "doctor"],
            vec!["cairndrive", "--config", config, "doctor", "--json"],
        ] {
            let output = invoke(&args).await.unwrap();
            assert!(!output.contains("private-credential"));
        }
    }

    #[tokio::test]
    async fn force_init_is_explicitly_refused_without_replacing_config() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "existing configuration").unwrap();
        let error = invoke(&[
            "cairndrive",
            "--config",
            path.to_str().unwrap(),
            "init",
            "--force",
        ])
        .await
        .unwrap_err();
        assert!(error.to_string().contains("refus"));
        assert_eq!(fs::read_to_string(path).unwrap(), "existing configuration");
    }
}
