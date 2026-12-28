//! `longship` — private seed-to-seed Bitcoin migration tool.
//!
//! Local server + browser UI. Opens the encrypted store, builds shared state, and serves the
//! API + SPA on 127.0.0.1. Prints a token URL to open in the browser.
//!
//! Usage:
//!   LONGSHIP_PASSPHRASE=… longship [--db PATH] [--create] [--port N]
//!                                  [--network regtest|testnet|bitcoin]
//!                                  [--electrum URL] [--electrum-local]
//!                                  [--broadcast-electrum URL]... [--broadcast-pool]
//!                                  [--tor] [--tor-control ADDR]
//!                                  [--tor-auth cookie|password|none]
//!                                  [--tick-secs N]   (default 60; 0 = scheduler off)
//!                                  [--keep-sending-after-restart]
//!                                  [--startos [--startos-mempool URL]
//!                                             [--startos-mempool-link URL]]
//!                                  [--docker]   (not with --startos)
//!   longship link [--port N] --token-file PATH
//!   longship restore <backup.zip> [--vault-dir DIR]

mod link;
mod restore;

use std::path::PathBuf;
use std::sync::Arc;

use server::{AppState, ChainSettings};
use wallet::Network;

struct Config {
    db: PathBuf,
    port: u16,
    network: Network,
    /// `--electrum`, when it was given; what the server starts with is [`boot_electrum`].
    electrum: Option<String>,
    use_tor: bool,
    /// `--electrum` names a trusted LOCAL node on this host / private network (the StartOS
    /// same-box electrs over the container bridge): direct connection, allowed on mainnet
    /// without the clearnet ack, transport label `local node`. Refused at parse time unless
    /// the URL's host is a private-range IP literal or an accepted name (`chain::own_host`), and
    /// refused together with `--tor` (D58).
    electrum_local: bool,
    /// The **broadcast pool** (D60/D62): public Electrum servers reached over Tor (SOCKS5,
    /// stream-isolated per send, a different server per send), used for
    /// `transaction.broadcast` ONLY while every read stays on `--electrum`. Never a private
    /// IP. `--broadcast-electrum URL` (repeatable) adds one; `--broadcast-pool` adds the
    /// built-in list for the network (Electrum's `.onion` servers, pinned).
    broadcast_pool: Vec<String>,
    use_builtin_pool: bool,
    vault_dir: PathBuf,
    /// Tor control-port address for identity rotation (None = rotation off).
    tor_control: Option<String>,
    /// Control auth: "cookie" (default), "password" (password from LONGSHIP_TOR_CONTROL_PASSWORD),
    /// or "none".
    tor_auth: String,
    /// Scheduler tick interval in seconds. Default 60 — the heartbeat is the privacy
    /// mechanism (one rotated broadcast per beat on the randomized schedule); `0` turns it
    /// off, which leaves broadcasting to the one-tx-per-click manual tick (audit F6).
    tick_secs: u64,
    /// Bind address. Default 127.0.0.1 (localhost-only). A non-loopback bind is for running
    /// behind a TLS/Tor reverse proxy ONLY (e.g. StartOS) — never raw LAN HTTP — or inside the
    /// Docker version's container (`--docker`).
    bind: std::net::IpAddr,
    /// Pinned Tor SOCKS5 proxy address (None = auto-detect 9050, then Tor Browser 9150).
    /// Needed where Tor isn't on localhost — e.g. StartOS provides it as a service host.
    tor_socks5: Option<String>,
    /// Write the per-run auth token to this file (0600) at boot. For headless/service runs
    /// (StartOS "Properties" panel) where nobody reads the printed URL.
    token_file: Option<PathBuf>,
    /// Allow `--db` to CREATE a fresh vault when the file is absent. Off by default: an
    /// explicit `--db` path must already exist, so a typo'd path fails instead of silently
    /// booting a fresh empty vault (N6).
    create: bool,
    /// D123 `--keep-sending-after-restart`: while a vault's plan sends, save its key beside
    /// it so that after a restart the vault opens by itself (screen-locked) and the plan
    /// carries on. Anyone who can read the vault directory can then open that vault. Off by
    /// default; the StartOS package turns it on.
    keep_sending_after_restart: bool,
    /// `--startos`: this process runs as a StartOS service. "Detect my node" then tries the
    /// saved node and the StartOS services only, and the page is told so.
    startos: bool,
    /// `--startos-mempool http://10.0.3.1:<port>`: where the server reaches Mempool over the
    /// container bridge (the probe, dollar values). Plain http to a private or loopback IP
    /// literal or to `startos.internal:<port>`; needs `--startos`.
    startos_mempool: Option<String>,
    /// `--startos-mempool-link <url>`: the Mempool address a browser can open (explorer
    /// links). The saved-explorer rule applies; needs `--startos`.
    startos_mempool_link: Option<String>,
    /// `--docker`: this process runs as the Docker version (`docker/compose.yaml`), whose page
    /// is published on this computer only. The page is told so. Never with `--startos`.
    docker: bool,
}

/// The page's port unless `--port` names another.
const DEFAULT_PORT: u16 = 8734;

/// Default heartbeat interval. Matches the StartOS package's default and `run.sh`. Idle beats
/// cost one store read (no network); the interval is also the floor between two broadcasts.
const DEFAULT_TICK_SECS: u64 = 60;

/// The read server a vault has before it saves its own: the given `--electrum`, else the
/// developer default. The Docker version has no default: there it would be an address inside the
/// container, so the vault says that no server is chosen yet.
fn boot_electrum(cfg: &Config) -> Option<String> {
    cfg.electrum.clone().or_else(|| (!cfg.docker).then(|| server::DEFAULT_ELECTRUM_URL.to_string()))
}

fn parse_args() -> Result<Config, String> {
    parse_args_from(std::env::args().skip(1))
}

/// Parse from an explicit arg list — `parse_args` reads the real process args; this split
/// exists so the flag grammar is unit-testable (e.g. the `--tor-control` optional-value
/// regression that broke `run.sh`).
fn parse_args_from<I: Iterator<Item = String>>(args: I) -> Result<Config, String> {
    let mut cfg = Config {
        db: PathBuf::from("data/longship.db"),
        port: DEFAULT_PORT,
        network: Network::Regtest, // safe default for development; production passes --network bitcoin
        electrum: None,
        use_tor: false,
        electrum_local: false,
        broadcast_pool: Vec::new(),
        use_builtin_pool: false,
        vault_dir: PathBuf::from("vaults"), // app-managed vault dir, under the launch (project) dir
        tor_control: None, // identity rotation OFF by default — opt in with --tor-control
        tor_auth: "cookie".into(),
        tick_secs: DEFAULT_TICK_SECS, // scheduler ON by default (audit F6) — `--tick-secs 0` opts out
        bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        tor_socks5: None,
        token_file: None,
        create: false, // opt in with --create — never create a vault from a typo'd --db
        keep_sending_after_restart: false, // D123: opt in (the StartOS package does)
        startos: false,
        startos_mempool: None,
        startos_mempool_link: None,
        docker: false,
    };
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        // `value` takes the iterator explicitly (not as a capture) so `--tor-control`'s
        // optional-value peek below can also touch `args` inside a match arm.
        let value = |flag: &str, args: &mut std::iter::Peekable<I>| -> Result<String, String> {
            args.next().ok_or_else(|| format!("{flag} requires a value"))
        };
        match a.as_str() {
            "--db" => cfg.db = PathBuf::from(value("--db", &mut args)?),
            "--create" => cfg.create = true,
            "--port" => {
                let v = value("--port", &mut args)?;
                cfg.port = v.parse().map_err(|_| format!("--port must be a number, got '{v}'"))?;
            }
            "--network" => {
                let v = value("--network", &mut args)?;
                cfg.network = match v.as_str() {
                    "bitcoin" | "mainnet" => Network::Bitcoin,
                    "testnet" => Network::Testnet,
                    "signet" => Network::Signet,
                    "regtest" => Network::Regtest,
                    other => return Err(format!("--network must be bitcoin|testnet|signet|regtest, got '{other}'")),
                };
            }
            "--electrum" => cfg.electrum = Some(value("--electrum", &mut args)?),
            "--electrum-local" => cfg.electrum_local = true,
            "--broadcast-electrum" => {
                let v = value("--broadcast-electrum", &mut args)?;
                server::check_broadcast_electrum_url(&v)
                    .map_err(|e| format!("--broadcast-electrum: {e}"))?;
                if !cfg.broadcast_pool.contains(&v) {
                    cfg.broadcast_pool.push(v);
                }
            }
            "--broadcast-pool" => cfg.use_builtin_pool = true,
            "--tor" => cfg.use_tor = true,
            // Optional value (README: `--tor-control [ADDR]`): only consume the next arg
            // when it doesn't look like a flag — bare `--tor-control` means "default
            // control addr" (mapped later). run.sh uses the bare form; before this, it
            // swallowed the following flag and died on strict-flag parsing (D19 follow-up).
            "--tor-control" => match args.peek() {
                Some(n) if !n.starts_with("--") => {
                    let addr = n.clone();
                    args.next();
                    cfg.tor_control = Some(addr);
                }
                _ => cfg.tor_control = Some(String::new()),
            },
            "--tor-auth" => {
                let v = value("--tor-auth", &mut args)?;
                if !matches!(v.as_str(), "cookie" | "password" | "none") {
                    return Err(format!("--tor-auth must be cookie|password|none, got '{v}'"));
                }
                cfg.tor_auth = v;
            }
            "--vault-dir" => cfg.vault_dir = PathBuf::from(value("--vault-dir", &mut args)?),
            "--bind" => {
                let v = value("--bind", &mut args)?;
                cfg.bind = v
                    .parse()
                    .map_err(|_| format!("--bind must be an IP address (e.g. 127.0.0.1 or 0.0.0.0), got '{v}'"))?;
            }
            "--tor-socks5" => cfg.tor_socks5 = Some(value("--tor-socks5", &mut args)?),
            "--token-file" => cfg.token_file = Some(PathBuf::from(value("--token-file", &mut args)?)),
            "--keep-sending-after-restart" => cfg.keep_sending_after_restart = true,
            "--startos" => cfg.startos = true,
            "--docker" => cfg.docker = true,
            "--startos-mempool" => {
                let v = value("--startos-mempool", &mut args)?;
                cfg.startos_mempool = Some(
                    server::detect::check_startos_mempool_url(&v).map_err(|e| format!("--startos-mempool: {e}"))?,
                );
            }
            "--startos-mempool-link" => {
                let v = value("--startos-mempool-link", &mut args)?;
                cfg.startos_mempool_link = Some(
                    server::check_startos_mempool_link(&v).map_err(|e| format!("--startos-mempool-link: {e}"))?,
                );
            }
            "--tick-secs" => {
                let v = value("--tick-secs", &mut args)?;
                cfg.tick_secs = v.parse().map_err(|_| format!("--tick-secs must be a number, got '{v}'"))?;
            }
            other => return Err(format!("unknown flag '{other}' (see --help in README)")),
        }
    }
    if cfg.use_builtin_pool {
        // Resolved after the loop: the network flag may come in any position.
        for url in server::default_broadcast_pool(cfg.network) {
            if !cfg.broadcast_pool.contains(&url) {
                cfg.broadcast_pool.push(url);
            }
        }
        if cfg.broadcast_pool.is_empty() {
            return Err(format!(
                "--broadcast-pool: no built-in broadcast servers for {:?}; pass --broadcast-electrum URL instead",
                cfg.network
            ));
        }
    }
    // R7a, resolved after the loop because --network may come in any position: on mainnet
    // every broadcast server must be a .onion (a clearnet target hands the signed tx to a
    // Tor exit). The per-flag check above already refused private IPs and bad schemes.
    for url in &cfg.broadcast_pool {
        server::check_broadcast_electrum_url_for(url, cfg.network)
            .map_err(|e| format!("--broadcast-electrum: {e}"))?;
    }
    if cfg.docker && cfg.startos {
        return Err("--docker and --startos cannot be combined: longship runs in one of them".into());
    }
    // After the loop: --startos may come in any position.
    if !cfg.startos {
        if cfg.startos_mempool.is_some() {
            return Err("--startos-mempool requires --startos".into());
        }
        if cfg.startos_mempool_link.is_some() {
            return Err("--startos-mempool-link requires --startos".into());
        }
    }
    if cfg.electrum_local {
        // A local node is a direct connection by definition — never both.
        if cfg.use_tor {
            return Err("--electrum-local is a direct connection to a trusted node on this \
                        host/private network and cannot be combined with --tor (drop one)"
                .into());
        }
        let place = if cfg.docker { server::Place::DockerVersion } else { server::Place::Elsewhere };
        // The locality is structural: the same private-IP-literal rule the backend enforces,
        // applied here so a misconfigured service fails at boot with the reason instead of
        // at the first chain call.
        server::check_local_electrum_url(cfg.electrum.as_deref().unwrap_or(server::DEFAULT_ELECTRUM_URL), place)
            .map_err(|e| format!("--electrum-local: {e}"))?;
    }
    Ok(cfg)
}

/// Hands every WARN and ERROR record the process raises to the audit trail
/// (`server::trail::mirror`), which writes it into the open vault at the next safe point.
/// The record is only queued here: it is often raised while the store lock is held.
struct VaultMirror;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for VaultMirror {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => "error",
            tracing::Level::WARN => "warn",
            _ => return,
        };
        let mut text = server::trail::FieldText::default();
        event.record(&mut text);
        let target = text.target(meta.target()).to_string();
        server::trail::mirror(level, &target, text.finish());
    }
}

/// Refuse any old `SEEDMIG_*` environment variable up front (clean break, no fallback).
fn check_legacy_env_vars() -> Result<(), String> {
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if let Some(suffix) = key.strip_prefix("SEEDMIG_") {
            return Err(format!("{key} is no longer used; set LONGSHIP_{suffix} instead"));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = check_legacy_env_vars() {
        eprintln!("argument error: {e}");
        std::process::exit(2);
    }
    // Commands with a module of their own. They start no server and write no process log.
    let mut words = std::env::args_os().skip(1);
    match words.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("link") => std::process::exit(link::run(words)),
        Some("restore") => std::process::exit(restore::run(words)),
        _ => {}
    }
    {
        use tracing_subscriber::prelude::*;
        // The process log as before (RUST_LOG filters it), plus — unfiltered by RUST_LOG —
        // every WARN and ERROR into the open vault's audit trail (D93).
        let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(filter))
            // A per-layer WARN filter: without it the registry treats every debug/trace
            // callsite of every dependency as wanted, only for `on_event` to drop it (D116).
            .with(VaultMirror.with_filter(tracing_subscriber::filter::LevelFilter::WARN))
            .init();
    }

    // Subcommand: `longship secure-erase --db PATH --confirm [--force]` — wipe the plan DB +
    // salt + journal siblings + plaintext PSBT exports, and exit. (See
    // docs/runbooks/secure-erase.md. Destroys data; requires --confirm.) Like `/vault/erase`
    // (D51), it REFUSES while a migration is in flight — a non-completed plan or a live
    // broadcast lease — unless `--force` is also given; a vault it cannot open (wrong or
    // missing passphrase) cannot be inspected, so that path needs `--force` too.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("secure-erase") {
        let db = args
            .iter()
            .position(|a| a == "--db")
            .and_then(|i| args.get(i + 1))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/longship.db"));
        if !args.iter().any(|a| a == "--confirm") {
            eprintln!("secure-erase DESTROYS the plan database at {}. Re-run with --confirm to proceed.", db.display());
            std::process::exit(2);
        }
        // A missing/typo'd path must FAIL, not "succeed" by creating-then-erasing a fresh
        // empty vault while the real one survives (Store::open creates by design).
        if !db.exists() {
            eprintln!("no vault at {} — nothing erased (check the path)", db.display());
            std::process::exit(1);
        }
        // Open (to get a Store) then erase. Wrong passphrase still erases (it's deletion, not read).
        let force = args.iter().any(|a| a == "--force");
        let passphrase = std::env::var("LONGSHIP_PASSPHRASE").unwrap_or_default();
        let report = match store::Store::open(&db, &passphrase) {
            Ok(s) => {
                if !force {
                    match server::migration_in_flight(&s) {
                        Ok(Some(why)) => {
                            eprintln!(
                                "secure-erase REFUSED: {why}\n  Erasing now would destroy the only record of \
                                 transactions that may be on the network. Finish or complete the plan \
                                 first, or re-run with --force to erase anyway."
                            );
                            std::process::exit(3);
                        }
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!("secure-erase REFUSED: could not check for an in-flight migration ({e}); re-run with --force to erase anyway");
                            std::process::exit(3);
                        }
                    }
                }
                match s.secure_erase(&db) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("secure-erase failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            Err(_) => {
                // Can't open (wrong passphrase/corrupt) — still overwrite + delete the files,
                // but only under --force: an unopenable vault cannot be checked for an
                // in-flight migration, and refusing is the conservative direction (D51).
                if !force {
                    eprintln!(
                        "secure-erase REFUSED: cannot open {} with the given passphrase, so it cannot be \
                         checked for an in-flight migration. Set LONGSHIP_PASSPHRASE, or re-run with --force \
                         to erase without checking.",
                        db.display()
                    );
                    std::process::exit(3);
                }
                // Reuses the store's random-overwrite wipe (D19: this path used to zero-fill
                // and skip -wal/-shm; now one shared implementation with the open path).
                match store::secure_erase_files(&db) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("secure-erase: wipe failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
        };
        println!("secure-erased {} (db + salt + journal + any psbt-exports/)", db.display());
        // Honest wipe summary (same wording as the UI): a deleted-but-not-overwritten file
        // may leave recoverable content on disk.
        if !report.deleted_without_overwrite.is_empty() {
            println!("  ⚠ deleted WITHOUT overwrite (not writable) — contents may be recoverable from disk:");
            for p in &report.deleted_without_overwrite {
                println!("    {}", p.display());
            }
        }
        if !report.left_behind.is_empty() {
            println!("  ⚠ NOT removed (unreadable or undeletable) — still on disk, remove by hand:");
            for p in &report.left_behind {
                println!("    {}", p.display());
            }
        }
        return;
    }

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("argument error: {e}");
            std::process::exit(2);
        }
    };

    // Boot paths:
    // - Dev/test shortcut: `--db PATH` + `LONGSHIP_PASSPHRASE` set → open that vault immediately
    //   and skip the welcome screen (used by the regtest runbooks + tests). The path must
    //   already EXIST unless `--create` is also passed (N6 below).
    // - Default (real users, and the StartOS service): boot LOCKED — the browser shows a
    //   welcome screen to open an existing vault or create a new one. The app never scans
    //   directories; the user supplies the vault path. No passphrase is read from the
    //   environment on this path.
    let has_db_flag = std::env::args().any(|a| a == "--db");
    let passphrase = std::env::var("LONGSHIP_PASSPHRASE").ok().filter(|p| !p.is_empty());
    if cfg.create && !(has_db_flag && passphrase.is_some()) {
        // Alone it does nothing — refuse rather than boot to the welcome screen while the
        // user believes a vault was just created.
        eprintln!("argument error: --create requires --db PATH and LONGSHIP_PASSPHRASE (it creates the vault at that path on boot)");
        std::process::exit(2);
    }
    let token = AppState::fresh_token();

    // Boot-time chain defaults; a persisted vault setting overrides these once the vault opens.
    // The control-port password (when --tor-auth password) is read from the env at connect time,
    // never stored. --tor-control with no address uses the default 127.0.0.1:9051.
    let chain = ChainSettings {
        electrum_url: boot_electrum(&cfg),
        tor_enabled: Some(cfg.use_tor),
        clearnet_ack: false,
        tor_control_addr: cfg
            .tor_control
            .clone()
            // Tor's default control port; duplicated here so the binary doesn't need a chain dep.
            .map(|a| if a.is_empty() { "127.0.0.1:9051".to_string() } else { a }),
        tor_auth_kind: Some(cfg.tor_auth.clone()),
        // Pinned via --tor-socks5, else auto-detect (9050 local tor, else Tor Browser 9150).
        tor_socks5: cfg.tor_socks5.clone(),
        electrum_local: cfg.electrum_local,
        broadcast_pool: cfg.broadcast_pool.clone(),
        // D119: a per-vault declaration made in the Connect step; never a boot default.
        node_private_broadcast: false,
    };

    let state = match (has_db_flag, passphrase) {
        (true, Some(pw)) => {
            // Dev/test shortcut — but the vault-network binding still applies: a vault
            // stamped for another network must be refused here exactly like on the
            // welcome-screen path (Store::open alone skipped the check).
            //
            // N6: a missing/typo'd --db path must FAIL, not "succeed" by creating and
            // network-stamping a fresh empty vault while the real one survives elsewhere
            // (Store::open creates by design; same guard as secure-erase). An empty vault
            // boots indistinguishably from the real one — mid-migration the scheduler
            // would drive it while the signed txs silently never broadcast. Creating a
            // NEW vault here is explicit opt-in: --create.
            let fresh = !cfg.db.exists();
            if fresh && !cfg.create {
                eprintln!(
                    "no vault at {} — refusing to create one implicitly (a typo'd path would \
                     silently boot an empty vault). Pass --create to make a new vault here, \
                     or boot without --db and create one on the welcome screen.",
                    cfg.db.display()
                );
                std::process::exit(1);
            }
            if !fresh && cfg.create {
                // Also strict the other way (mirrors /vault/create): opening an OLD vault
                // while believing you created a fresh one is its own confusion.
                eprintln!(
                    "--create: a vault already exists at {} — drop --create to open it.",
                    cfg.db.display()
                );
                std::process::exit(1);
            }
            let server_net = format!("{:?}", cfg.network);
            let store = match AppState::open_and_check(&cfg.db, &pw, &server_net, fresh) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed to open store at {}: {e}", cfg.db.display());
                    std::process::exit(1);
                }
            };
            Arc::new(AppState::new_with_vault_dir(store, cfg.network, token, chain, cfg.vault_dir))
        }
        (db_flag, pw) => {
            if db_flag || pw.is_some() {
                eprintln!(
                    "note: --db and LONGSHIP_PASSPHRASE must BOTH be set to skip the welcome screen; \
                     booting to the welcome screen instead."
                );
            }
            Arc::new(AppState::locked(cfg.network, token, chain, cfg.vault_dir))
        }
    };

    // D123: the vault whose plan was sending opens by itself after a restart (server::run
    // does it before listening). Never for the `--db` dev path: that vault is already open.
    state.set_keep_sending_after_restart(cfg.keep_sending_after_restart);
    state.set_startos(cfg.startos.then(|| server::StartosBoot {
        mempool: cfg.startos_mempool.clone(),
        mempool_link: cfg.startos_mempool_link.clone(),
    }));
    state.set_docker(cfg.docker);

    // Headless/service runs (StartOS): expose the per-run token via a 0600 file the service
    // wrapper can surface (Properties panel) — nobody is reading the printed URL there.
    if let Some(path) = &cfg.token_file {
        if let Err(e) = write_token_file(path, &state.auth_token) {
            eprintln!("failed to write --token-file {}: {e}", path.display());
            std::process::exit(1);
        }
    }

    let tick = if cfg.tick_secs > 0 {
        Some(std::time::Duration::from_secs(cfg.tick_secs))
    } else {
        None
    };
    if let Err(e) = server::run(state, cfg.bind, cfg.port, tick).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
    // Not by returning: that waits for a beat that is asking a slow node.
    std::process::exit(0);
}

/// Write the per-run token to `path` with owner-only permissions. On unix the file is
/// CREATED 0600 — write-then-chmod left a window where the token was world-readable.
fn write_token_file(path: &PathBuf, token: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600); // applies at creation — no world-readable window
    }
    // Non-unix: no mode bits here; the file inherits the platform's default ACLs (known gap).
    let mut f = opts.open(path)?;
    f.write_all(format!("{token}\n").as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A PRE-EXISTING file keeps its old mode despite `.mode(0o600)` — tighten it too.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// D93: the layer hands WARN and ERROR records — message, then fields, as the process
    /// log prints them — to the audit trail's queue, and nothing below WARN.
    #[test]
    fn warnings_and_errors_are_queued_for_the_audit_trail() {
        use tracing_subscriber::prelude::*;
        let subscriber = tracing_subscriber::registry().with(super::VaultMirror);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("routine");
            tracing::debug!("detail");
            tracing::warn!(tx = 7, error = %"server said no", "broadcast failed");
            tracing::error!("beat PANICKED");
        });
        let queued: Vec<(&'static str, String)> = server::trail::drain_pending()
            .into_iter()
            .filter(|m| m.target.starts_with("longship"))
            .map(|m| (m.level, m.text))
            .collect();
        assert_eq!(queued, vec![
            ("warn", "broadcast failed tx=7 error=server said no".to_string()),
            ("error", "beat PANICKED".to_string()),
        ]);
    }

    use super::*;

    fn args(v: &[&str]) -> std::vec::IntoIter<String> {
        v.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }

    /// D19 follow-up regression: the exact `run.sh` flag order. `--tor-control` (optional
    /// value) used to swallow the following `--tick-secs` and die on its value as an
    /// unknown flag.
    #[test]
    fn tor_control_bare_form_does_not_swallow_next_flag() {
        let cfg = parse_args_from(args(&[
            "--network", "signet", "--tor", "--tor-control", "--tick-secs", "60",
        ]))
        .unwrap();
        assert_eq!(cfg.tor_control.as_deref(), Some(""));
        assert_eq!(cfg.tick_secs, 60);
        assert!(cfg.use_tor);
    }

    #[test]
    fn tor_control_explicit_address_still_works() {
        let cfg =
            parse_args_from(args(&["--tor-control", "127.0.0.1:19051", "--tick-secs", "5"]))
                .unwrap();
        assert_eq!(cfg.tor_control.as_deref(), Some("127.0.0.1:19051"));
        assert_eq!(cfg.tick_secs, 5);
    }

    #[test]
    fn unknown_flag_is_hard_error() {
        assert!(parse_args_from(args(&["--bogus"])).is_err());
    }

    /// D60: `--broadcast-electrum` takes a public server URL (tcp/ssl), refuses a private IP.
    #[test]
    fn broadcast_electrum_flag_is_public_only() {
        let cfg = parse_args_from(args(&["--broadcast-electrum", "ssl://example.onion:50002", "--broadcast-electrum", "tcp://b.onion:50001", "--broadcast-electrum", "ssl://example.onion:50002"])).unwrap();
        assert_eq!(cfg.broadcast_pool, vec!["ssl://example.onion:50002".to_string(), "tcp://b.onion:50001".to_string()]);
        // The built-in list, resolved for the network wherever the flag sits.
        let cfg = parse_args_from(args(&["--broadcast-pool", "--network", "bitcoin"])).unwrap();
        assert!(cfg.broadcast_pool.len() >= 10 && cfg.broadcast_pool.iter().all(|u| u.contains(".onion:")), "{:?}", cfg.broadcast_pool);
        let err = parse_args_from(args(&["--broadcast-pool", "--network", "regtest"])).err().expect("no built-in pool on regtest");
        assert!(err.contains("no built-in broadcast servers"), "{err}");
        let err = parse_args_from(args(&["--broadcast-electrum", "tcp://10.0.3.1:50001"])).err().expect("a private IP is refused");
        assert!(err.contains("--broadcast-electrum") && err.contains("private"), "{err}");
        let err = parse_args_from(args(&["--broadcast-electrum", "http://x:1"])).err().expect("a non-electrum scheme is refused");
        assert!(err.contains("--broadcast-electrum"), "{err}");
        assert!(parse_args_from(args(&[])).unwrap().broadcast_pool.is_empty());
        // R7a: a clearnet broadcast host is refused on mainnet wherever --network sits, and
        // accepted on the test networks (no signet onions exist to rehearse against).
        for order in [
            &["--broadcast-electrum", "tcp://electrum.example.org:50001", "--network", "bitcoin"][..],
            &["--network", "bitcoin", "--broadcast-electrum", "tcp://electrum.example.org:50001"][..],
        ] {
            let err = parse_args_from(args(order)).err().expect("clearnet broadcast on mainnet is refused");
            assert!(err.contains("--broadcast-electrum") && err.contains(".onion"), "{err}");
        }
        let cfg = parse_args_from(args(&["--broadcast-electrum", "tcp://electrum.example.org:50001", "--network", "signet"])).unwrap();
        assert_eq!(cfg.broadcast_pool, vec!["tcp://electrum.example.org:50001".to_string()]);
    }

    /// StartOS enablers: --bind (IP only, loopback default), --tor-socks5, --token-file.
    #[test]
    fn bind_socks5_and_token_file_flags_parse() {
        let cfg = parse_args_from(args(&[])).unwrap();
        assert!(cfg.bind.is_loopback(), "default bind is localhost-only");
        assert_eq!(cfg.tor_socks5, None);
        assert_eq!(cfg.token_file, None);

        let cfg = parse_args_from(args(&[
            "--bind", "0.0.0.0", "--tor-socks5", "10.0.0.2:9050", "--token-file", "/tmp/tok",
        ]))
        .unwrap();
        assert_eq!(cfg.bind.to_string(), "0.0.0.0");
        assert_eq!(cfg.tor_socks5.as_deref(), Some("10.0.0.2:9050"));
        assert_eq!(cfg.token_file.as_deref(), Some(std::path::Path::new("/tmp/tok")));

        assert!(parse_args_from(args(&["--bind", "not-an-ip"])).is_err());
        assert!(parse_args_from(args(&["--bind"])).is_err());
    }

    /// D58 (StartOS same-box electrs): `--electrum-local` parses, defaults off, is refused
    /// with `--tor`, and is refused for any host that is not a private-range IP literal —
    /// the flag can never point a direct mainnet connection at a public server.
    #[test]
    fn electrum_local_flag_parses_and_is_structurally_local() {
        assert!(!parse_args_from(args(&[])).unwrap().electrum_local);
        let cfg = parse_args_from(args(&[
            "--network", "bitcoin", "--electrum", "tcp://10.0.3.1:50001", "--electrum-local",
        ]))
        .unwrap();
        assert!(cfg.electrum_local);
        assert!(!cfg.use_tor);
        assert_eq!(cfg.electrum.as_deref(), Some("tcp://10.0.3.1:50001"));
        // order-independent: the check runs after the whole line is parsed
        assert!(parse_args_from(args(&["--electrum-local", "--electrum", "ssl://192.168.1.9:50002"])).is_ok());
        // the binary default (127.0.0.1:60401) is loopback, so the bare flag is accepted
        assert!(parse_args_from(args(&["--electrum-local"])).is_ok());

        let e = parse_args_from(args(&["--electrum-local", "--tor"])).err().expect("refused");
        assert!(e.contains("--tor"), "{e}");
        let e = parse_args_from(args(&[
            "--electrum", "ssl://electrum.example.onion:50002", "--electrum-local",
        ]))
        .err()
        .expect("a named host is refused");
        assert!(e.contains("--electrum-local"), "{e}");
        let e = parse_args_from(args(&["--electrum", "tcp://203.0.113.5:50001", "--electrum-local"]))
            .err()
            .expect("a public IP is refused");
        assert!(e.contains("public address"), "{e}");
    }

    /// Newer StartOS names its container bridge: `startos.internal:<port>` (SDK 5.0.0) where it
    /// gave `10.0.3.1:<port>`. Both bridge flags take that exact name. What it resolves to is
    /// checked at each connection, so the flags look nothing up.
    #[test]
    fn bridge_flags_accept_startos_internal_and_no_other_name() {
        let cfg = parse_args_from(args(&[
            "--network", "bitcoin", "--electrum", "tcp://startos.internal:49517", "--electrum-local",
            "--startos", "--startos-mempool", "http://startos.internal:49720/",
        ]))
        .unwrap();
        assert!(cfg.electrum_local);
        assert_eq!(cfg.electrum.as_deref(), Some("tcp://startos.internal:49517"));
        assert_eq!(cfg.startos_mempool.as_deref(), Some("http://startos.internal:49720"));

        for bad in [
            "tcp://startos:49517",
            "tcp://electrs.startos:49517",
            "tcp://electrs.startos.internal:49517",
            "tcp://startos.internal.example.com:49517",
            "tcp://startos.internal.:49517",
            "tcp://STARTOS.INTERNAL:49517",
            "tcp://user@startos.internal:49517",
            "tcp://startos.internal@example.com:49517",
            "tcp://startos.internal:1@example.com:49517",
            "tcp://startos.internal:49517/x",
            "tcp://startos.internal:+49517",
            "tcp://startos.internal:0",
            "tcp://startos.internal",
            "ssl://startos.internal:49517",
        ] {
            let e = parse_args_from(args(&["--electrum", bad, "--electrum-local"])).err().unwrap_or_else(|| panic!("{bad} must be refused"));
            assert!(e.starts_with("--electrum-local: "), "{bad}: {e}");
        }
        for bad in [
            "http://startos:49720",
            "http://mempool.startos.internal:49720",
            "http://startos.internal.example.com:49720",
            "http://startos.internal.:49720",
            "http://STARTOS.INTERNAL:49720",
            "http://user@startos.internal:49720",
            "http://startos.internal:49720/api",
            "http://startos.internal:0",
            "http://startos.internal",
            "http://[startos.internal]:49720",
            "https://startos.internal:49720",
        ] {
            let e = parse_args_from(args(&["--startos", "--startos-mempool", bad])).err().unwrap_or_else(|| panic!("{bad} must be refused"));
            assert!(e.starts_with("--startos-mempool: "), "{bad}: {e}");
        }
        // A browser cannot open the name, and a public broadcast server is never the box itself.
        assert!(parse_args_from(args(&["--startos", "--startos-mempool-link", "http://startos.internal:49720"])).is_err());
        let e = parse_args_from(args(&["--network", "signet", "--broadcast-electrum", "tcp://startos.internal:49517"])).err().expect("refused");
        assert!(e.contains("this StartOS box"), "{e}");
    }

    /// `--electrum-local` follows the rule of the place the flags name, in any order.
    #[test]
    fn electrum_local_takes_the_docker_name_with_docker_only() {
        let name = ["--electrum", "tcp://host.docker.internal:50001", "--electrum-local"];
        assert!(parse_args_from(args(&[&name[..], &["--docker"]].concat())).unwrap().electrum_local);
        assert!(parse_args_from(args(&name)).is_err());
        let e = parse_args_from(args(&["--docker", "--electrum", "tcp://127.0.0.1:50001", "--electrum-local"])).err().expect("refused");
        assert!(e.contains("tcp://host.docker.internal:50001"), "{e}");
    }

    /// The server can tell a given `--electrum` from none, also when it names the default's
    /// address. Without one, only the Docker version starts with no read server.
    #[test]
    fn only_the_docker_version_starts_without_a_read_server() {
        let boot = |v: &[&str]| boot_electrum(&parse_args_from(args(v)).unwrap());
        let default = Some("tcp://127.0.0.1:60401".to_string());
        assert_eq!(boot(&["--docker", "--network", "bitcoin", "--tor"]), None);
        assert_eq!(boot(&["--docker", "--electrum", "tcp://127.0.0.1:60401"]), default);
        assert_eq!(boot(&["--electrum", "tcp://10.0.0.5:50001", "--docker"]), Some("tcp://10.0.0.5:50001".to_string()));
        assert_eq!(boot(&[]), default);
        assert_eq!(boot(&["--startos"]), default);
    }

    /// The StartOS wrapper's flags: `--startos`, where the server reaches Mempool over the
    /// bridge, and the address a browser opens. Each bad value is refused at start with a
    /// message naming the flag.
    #[test]
    fn startos_flags_parse_and_each_bad_value_is_refused_by_name() {
        let cfg = parse_args_from(args(&[])).unwrap();
        assert_eq!((cfg.startos, cfg.startos_mempool, cfg.startos_mempool_link), (false, None, None));
        let cfg = parse_args_from(args(&["--startos"])).unwrap();
        assert_eq!((cfg.startos, cfg.startos_mempool, cfg.startos_mempool_link), (true, None, None));

        // Order-independent; the bridge address is kept without a trailing slash, the link with one.
        let cfg = parse_args_from(args(&[
            "--startos-mempool", "http://10.0.3.1:49720/",
            "--startos-mempool-link", "https://mempool-abc.local",
            "--startos",
        ]))
        .unwrap();
        assert!(cfg.startos);
        assert_eq!(cfg.startos_mempool.as_deref(), Some("http://10.0.3.1:49720"));
        assert_eq!(cfg.startos_mempool_link.as_deref(), Some("https://mempool-abc.local/"));
        let cfg = parse_args_from(args(&["--startos", "--startos-mempool", "http://127.0.0.1:3006"])).unwrap();
        assert_eq!(cfg.startos_mempool.as_deref(), Some("http://127.0.0.1:3006"));
        let cfg = parse_args_from(args(&["--startos", "--startos-mempool-link", "http://abcdef.onion/"])).unwrap();
        assert_eq!(cfg.startos_mempool_link.as_deref(), Some("http://abcdef.onion/"));

        let refused = |line: &[&str]| parse_args_from(args(line)).err().unwrap_or_else(|| panic!("{line:?} must be refused"));
        // Each Mempool flag needs --startos.
        assert_eq!(refused(&["--startos-mempool", "http://10.0.3.1:49720"]), "--startos-mempool requires --startos");
        assert_eq!(refused(&["--startos-mempool-link", "https://mempool-abc.local/"]), "--startos-mempool-link requires --startos");
        // --startos-mempool: plain http to a private or loopback IP literal.
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "https://10.0.3.1:49720"]),
            "--startos-mempool: 'https://10.0.3.1:49720' must start with http:// (the StartOS bridge is plain HTTP, e.g. http://10.0.3.1:49720)"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://8.8.8.8:49720"]),
            "--startos-mempool: '8.8.8.8' is a public address: only a private or loopback IP is accepted"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://mempool.embassy:8080"]),
            "--startos-mempool: 'mempool.embassy' is neither an IP address nor startos.internal: use the address StartOS gives the service (e.g. http://10.0.3.1:49720)"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://10.0.3.1:49720/api"]),
            "--startos-mempool: 'http://10.0.3.1:49720/api' must be just http://ip[:port], with no path, credentials, query or fragment"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://10.0.3.1:port"]),
            "--startos-mempool: 'http://10.0.3.1:port' has a port that is not a number"
        );
        // A bracketed IPv6 address takes a port or nothing after the bracket.
        let cfg = parse_args_from(args(&["--startos", "--startos-mempool", "http://[::1]:3006"])).unwrap();
        assert_eq!(cfg.startos_mempool.as_deref(), Some("http://[::1]:3006"));
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://[::1]junk"]),
            "--startos-mempool: 'http://[::1]junk' has text after ']' that is not a port"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool", "http://[::1]3006"]),
            "--startos-mempool: 'http://[::1]3006' has text after ']' that is not a port"
        );
        assert_eq!(refused(&["--startos", "--startos-mempool"]), "--startos-mempool requires a value");
        // --startos-mempool-link: the explorer rule (the user's own explorer only).
        assert_eq!(
            refused(&["--startos", "--startos-mempool-link", "https://mempool.space/"]),
            "--startos-mempool-link: 'mempool.space' is not your own explorer: use a private IP (10/8, 172.16/12, 192.168/16), localhost, a .local LAN name \
             or a .onion — a public explorer learns every address and transaction you click"
        );
        assert_eq!(
            refused(&["--startos", "--startos-mempool-link", "mempool-abc.local"]),
            "--startos-mempool-link: explorer URL must start with http:// or https:// (e.g. https://192.168.1.10:4080/)"
        );
        assert_eq!(refused(&["--startos", "--startos-mempool-link", ""]), "--startos-mempool-link: the address is empty");
    }

    /// `--docker` marks the Docker version. It and `--startos` name two different places to
    /// run, so together they are refused, in either order.
    #[test]
    fn docker_flag_parses_and_is_refused_with_startos() {
        assert!(!parse_args_from(args(&[])).unwrap().docker);
        assert!(parse_args_from(args(&["--docker"])).unwrap().docker);
        for line in [["--docker", "--startos"], ["--startos", "--docker"]] {
            let e = parse_args_from(args(&line)).err().unwrap_or_else(|| panic!("{line:?} must be refused"));
            assert_eq!(e, "--docker and --startos cannot be combined: longship runs in one of them");
        }
    }

    /// Audit F6: the scheduler — the privacy mechanism — is ON by default; `0` is the
    /// explicit opt-out (the manual tick then sends one tx per click).
    #[test]
    fn keep_sending_after_restart_is_off_unless_asked() {
        assert!(!parse_args_from(args(&[])).unwrap().keep_sending_after_restart);
        assert!(parse_args_from(args(&["--keep-sending-after-restart", "--tick-secs", "5"])).unwrap().keep_sending_after_restart);
    }

    #[test]
    fn tick_secs_defaults_on_and_zero_disables() {
        assert_eq!(parse_args_from(args(&[])).unwrap().tick_secs, DEFAULT_TICK_SECS);
        assert_eq!(DEFAULT_TICK_SECS, 60);
        assert_eq!(parse_args_from(args(&["--tick-secs", "0"])).unwrap().tick_secs, 0);
        assert_eq!(parse_args_from(args(&["--tick-secs", "300"])).unwrap().tick_secs, 300);
    }

    #[test]
    fn default_db_is_data_longship_db() {
        assert_eq!(parse_args_from(args(&[])).unwrap().db, PathBuf::from("data/longship.db"));
    }

    #[test]
    fn flag_missing_value_is_error() {
        assert!(parse_args_from(args(&["--network"])).is_err());
    }

    /// N6: vault creation via `--db` is opt-in. Default is OFF so a typo'd path refuses
    /// instead of silently booting a fresh empty vault (the refusal itself lives in `main`
    /// and is exercised by `tests/boot_guard.rs`).
    #[test]
    fn create_flag_parses_and_defaults_off() {
        assert!(!parse_args_from(args(&["--db", "x.db"])).unwrap().create);
        assert!(parse_args_from(args(&["--db", "x.db", "--create"])).unwrap().create);
    }

    /// The token file must be 0600 from its first byte (created with mode 0600, not
    /// chmod'd after the write — the race window itself isn't observable from a test;
    /// eliminating write-then-chmod is the fix this asserts the visible half of).
    #[cfg(unix)]
    #[test]
    fn token_file_is_created_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_token_file(&path, "deadbeefcafef00d").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "token file perms must be 0600, got {mode:o}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "deadbeefcafef00d\n");

        // A pre-existing looser file is tightened to 0600 on rewrite.
        let loose = dir.path().join("loose");
        std::fs::write(&loose, "old").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_token_file(&loose, "deadbeefcafef00d").unwrap();
        let mode = std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "pre-existing token file tightened to 0600");
    }
}
