//! `discover_onion_pool` — find and verify `.onion` Electrum servers for the broadcast pool.
//!
//! The engine is [`chain::discover`] (the same one the app's "Find more servers" runs, D99);
//! this binary bakes its result into the built-in pool (`scripts/refresh-broadcast-pool.sh`).
//! It starts from the built-in seeds for the network — the bundled pool, every onion a
//! previous discovery heard of, and the clearnet servers that answered it — plus any seed
//! URLs in a file, and writes JSON on stdout (or `--out`): the verified servers with the
//! version and tip each reported, the rest with why they failed, and the servers that
//! answered the crawl.
//!
//! Usage:
//!   discover_onion_pool --socks 127.0.0.1:9150 [--network bitcoin|testnet|signet]
//!       [--seeds FILE] [--rounds 3] [--concurrency 12] [--no-retry] [--out FILE]

use chain::{discover, DiscoverOptions, Progress};

struct Args {
    opts: DiscoverOptions,
    out: Option<String>,
}

fn parse_args() -> Args {
    let mut args = std::env::args().skip(1);
    let (mut socks, mut network, mut seeds, mut rounds, mut concurrency, mut retry, mut out) =
        (None, wallet::Network::Bitcoin, Vec::new(), 3usize, 12usize, true, None);
    while let Some(a) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage(&format!("{a} needs a value")));
        match a.as_str() {
            "--socks" => socks = Some(value()),
            "--network" => {
                network = match value().to_ascii_lowercase().as_str() {
                    "bitcoin" | "mainnet" => wallet::Network::Bitcoin,
                    "testnet" => wallet::Network::Testnet,
                    "signet" => wallet::Network::Signet,
                    other => usage(&format!("unknown network {other}")),
                }
            }
            "--seeds" => {
                let text = std::fs::read_to_string(value()).unwrap_or_else(|e| usage(&format!("seeds: {e}")));
                seeds.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from));
            }
            "--rounds" => rounds = value().parse().unwrap_or_else(|_| usage("--rounds needs a number")),
            "--concurrency" => concurrency = value().parse().unwrap_or_else(|_| usage("--concurrency needs a number")),
            "--no-retry" => retry = false,
            "--out" => out = Some(value()),
            other => usage(&format!("unknown argument {other}")),
        }
    }
    let mut all_seeds = chain::discovery_seeds(network);
    all_seeds.extend(seeds);
    Args {
        opts: DiscoverOptions {
            socks: socks.unwrap_or_else(|| usage("--socks HOST:PORT is required (every connection goes through Tor)")),
            network,
            seeds: all_seeds,
            rounds: rounds.max(1),
            concurrency: concurrency.clamp(1, 64),
            retry,
        },
        out,
    }
}

fn usage(why: &str) -> ! {
    eprintln!("{why}\n\nusage: discover_onion_pool --socks 127.0.0.1:9150 [--network bitcoin] [--seeds FILE] [--rounds 3] [--concurrency 12] [--no-retry] [--out FILE]");
    std::process::exit(2)
}

fn main() {
    let args = parse_args();
    let d = discover(&args.opts, &|p: Progress| match p {
        Progress::Crawling { round, rounds, asking, heard_of } => {
            eprintln!("round {round}/{rounds}: asking {asking} server(s) for their peers … ({heard_of} onion(s) known)")
        }
        Progress::Verifying { total, done: 0, retry } => {
            eprintln!("verifying {total} onion server(s) over Tor{} …", if retry { " (second try for the silent ones)" } else { "" })
        }
        Progress::Verifying { .. } => {}
    });
    let text = serde_json::to_string_pretty(&d).unwrap();
    match &args.out {
        Some(path) => std::fs::write(path, &text).unwrap_or_else(|e| usage(&format!("--out: {e}"))),
        None => println!("{text}"),
    }
    eprintln!(
        "done in {} s: {} verified ({} within {} blocks of tip {}), {} not, of {} onion(s) heard of; {} of {} servers answered the crawl",
        d.took_secs, d.verified.len(), d.within_tip().len(), chain::TIP_SLACK_BLOCKS, d.best_tip,
        d.not_verified.len(), d.onions_heard_of, d.crawl_answered.len(), d.servers_asked
    );
}
