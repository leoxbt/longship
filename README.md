<picture>
  <source media="(prefers-color-scheme: dark)" srcset="crates/server/assets/brand/longship-mark-white.svg">
  <source media="(prefers-color-scheme: light)" srcset="crates/server/assets/brand/longship-mark-black.svg">
  <img src="crates/server/assets/brand/longship-mark.svg" alt="longship" width="56">
</picture>

# longship

A local, watch-only Bitcoin seed-migration tool. Moves BTC from an old seed to a new seed as a plan of separate sends spread over time, using timing and amount variation.

## what it is

- **Watch-only.** Xpubs and output descriptors only. No seed or private key ever enters the process.
- **You sign on your own device.** Sign in one sitting from a Chromium browser over WebUSB, WebHID, or WebSerial (Trezor, Ledger, BitBox02, Coldcard USB, Blockstream Jade), over local server-attached USB (Trezor), or externally by pasting/dropping signed PSBTs from any coordinator or air-gapped wallet such as Sparrow, Coldcard SD, Passport, or SeedSigner. Supports single-sig (BIP44/49/84/86) and native SegWit P2WSH `sortedmulti` multisig.
- **Burst-sign locally, broadcast spread out.** Signed transactions are held in an encrypted vault and broadcast one at a time by a background scheduler across randomized send windows.
- **Tor-only on mainnet.** Chain queries and broadcasts go over Tor by default, with optional `.onion` broadcast pools so no single server sees every send.
- **Self-contained local app.** Runs as a local Axum server on `127.0.0.1` with an inline, dependency-free browser interface.

## what it is not

- **Not a CoinJoin or a mixer.** Every transaction is public on-chain and spends one old coin into fresh destination outputs.
- **Not a seed or key manager.** It never generates seeds, never holds private keys, and cannot move funds without your hardware signer or external coordinator.
- **Not cryptographic anonymity.** Timing and amount variation defeats casual linkage and cheap clustering heuristics, not a well-resourced chain-analysis adversary. Total outputs plus fees still equal the migrated inputs.

Read [docs/privacy.md](docs/privacy.md) in full before moving real funds.

## hardware wallets

Browser connections run locally through the checked-in `bhwi-wasm` module in a Chromium-family browser (Chrome, Chromium, Brave, Edge) over HTTPS or `localhost` — no vendor site, iframe, or third-party server is contacted. External PSBT export/import works in every browser (including Firefox and Safari) and with any air-gapped wallet.

| Signer | Transport | Single-sig (browser) | Multisig (P2WSH `sortedmulti`) | Verification status |
| --- | --- | --- | --- | --- |
| **Trezor** (Safe 3, Safe 7, Model T / Safe 5) | WebUSB / THP (+ local server-USB fallback for non-THP models) | Import, verify address, sign | Destination verify via local server-USB; sign via external PSBT | **Physically verified on hardware** (Safe 3, Safe 7 via WebUSB / THP; Model T) |
| **Ledger** | WebHID | Import, verify address, sign | Browser policy registration, address verify, and signing | **Wired via `bhwi-wasm`, not verified on a device.** The bundled module connects a Ledger whatever product name it reports, checked on a fake transport with the names in Ledger's own source (`Nano S`, `Nano X`, `Nano S+`, `Stax`, `Flex`, `Nano Gen5`); the browser's device window lists only Ledger's USB vendor id. Not verified: the connection and any command on a real Ledger. If yours fails, sign through External PSBT |
| **BitBox02** | WebHID (with on-screen pairing confirmation) | Import, verify address, sign | Browser policy registration, address verify, and signing | **Wired via `bhwi-wasm`, not verified on a device.** A BitBox02 refuses every command before `unlock`; the page now calls it after connect, proven against the bundled module on a fake transport and a mocked page. Its four product names (`BitBox02`, `BitBox02BTC`, `BitBox02 Nova Multi`, `BitBox02 Nova BTC-only`) all pass the module's name check. Not verified: the pairing and any command on a real BitBox02 |
| **Coldcard (USB)** | WebHID | Import, verify address, sign | External PSBT | **Wired via `bhwi-wasm`; one import worked on a real device, nothing else verified on one.** On the first real Coldcard tried, the import failed with `Engine not ready`: the page never started the encrypted session. Fixed: the page now calls `unlock` after connect, proven against the bundled module on a fake transport and a mocked page; a real Coldcard then imported (model not noted). The product name in Coldcard's firmware source, `Coldcard Wallet` (same for the Mk4 and the Q), passes the module's name check. Not verified on a real Coldcard: address check and signing |
| **Blockstream Jade** | WebSerial (with unlock) | Import, verify address, sign | External PSBT | **Wired via `bhwi-wasm`** (mocked in CI; awaiting community hardware reports) |
| **External PSBT** (Coldcard SD, Passport, SeedSigner, Sparrow, etc.) | File / paste (any browser) | Import xpub, sign via PSBT | Import descriptor, merge `k`-of-`n` partial PSBTs | **Universal fallback** (works in Firefox, Safari, and air-gapped workflows) |

- **Blockstream Jade PIN unlock:** longship's strict same-origin CSP (`connect-src 'self'`) intentionally blocks clearnet blind-oracle PIN-server requests. Unlock Jade offline (QR PIN unlock or stateless SeedQR) before connecting, or use external PSBT export/import.
- **Multisig policy HMACs:** when Ledger or BitBox02 registers a `wsh(sortedmulti(...))` wallet policy in the browser, any returned HMAC is held in page memory for the current session only and cleared on vault lock or reload — never written to disk or browser storage.

## security model

- **Localhost and per-run token.** Binds `127.0.0.1` by default and requires a fresh random `X-Longship-Token` header on every API call. The URL is printed only to an interactive terminal; headless runs use `--token-file` (`0600`).
- **One encrypted vault.** Plans, xpubs, PSBTs, and audit events live in a SQLCipher-encrypted SQLite database keyed by Argon2id (64 MiB, `t=3`) with `journal_mode = DELETE` (never WAL, so no plaintext sidecar pages exist on disk). A vault backup is two files: `<name>.db` and its non-secret `<name>.db.salt` sidecar. Opening a vault with a newer version updates its tables for good, and an older version then refuses it (*database schema version … is newer than supported …*, the file untouched): copy the two files before the first open with a new version if you may want to go back.
- **Nothing leaves before Start.** Signed transactions stay held with placeholder windows until you explicitly confirm Start. Every signed transaction is verified against the planned inputs, outputs, amounts, `nLockTime = 0`, and `SIGHASH_ALL` before it is recorded.
- **Separated reads and sends.** Read balances from your own Electrum node and send through a pool of `.onion` Electrum servers (one fresh Tor circuit per send, never falling back to your node on failure), or use Bitcoin Core 31.1+ `-privatebroadcast`.
- **Crash-safe and chain-verified.** Broadcasts are bracketed by durable leases in the store. Confirmations are checked by merkle proof against a verified header chain, watched for six blocks, and completion is verified against the chain before cleanup.
- **Guarded cleanup.** `longship secure-erase` (and the UI erase flow) overwrites and removes vault files, refusing while a plan is in flight or under six confirmations deep unless forced.

## quick start

Requires Rust 1.75+ (stable) and, for mainnet or Tor transport, a running Tor daemon.

Build the release binary:

```bash
cargo build --release -p longship
```

Start the local server (mainnet over Tor):

```bash
./target/release/longship --network bitcoin --tor
```

Open the printed `http://127.0.0.1:8734/#token=…` URL in your browser. Create a vault (each vault is bound to its chosen network) and follow the four steps in **move**: `wallets`, `plan`, `sign`, `start`.

To read from a local Electrum node on this machine and broadcast through the bundled mainnet `.onion` pool:

```bash
./target/release/longship \
  --network bitcoin \
  --electrum tcp://127.0.0.1:50001 \
  --electrum-local \
  --broadcast-pool
```

To wipe a finished vault from the command line:

```bash
./target/release/longship secure-erase --db vaults/<name>.db --confirm
```

### common flags

| Flag | Purpose | Default |
| --- | --- | --- |
| `--port N` | Local HTTP port | `8734` |
| `--bind IP` | Bind address (non-loopback only behind a TLS/Tor proxy) | `127.0.0.1` |
| `--network bitcoin\|testnet\|signet\|regtest` | Start-up network (opened vaults use their own network) | `regtest` |
| `--electrum URL` | Read Electrum server (`tcp://…` or `ssl://…`) | `tcp://127.0.0.1:60401` |
| `--electrum-local` | Direct connection to a private-IP local node (mutually exclusive with `--tor`) | off |
| `--tor` | Route chain traffic over Tor SOCKS5 | off |
| `--tor-socks5 ADDR` | Explicit Tor SOCKS5 proxy address | auto-detect `9050` / `9150` |
| `--tor-control [ADDR]` | Request a fresh Tor circuit (`NEWNYM`) before each send | off (`127.0.0.1:9051`) |
| `--tor-auth cookie\|password\|none` | Tor control-port authentication (`LONGSHIP_TOR_CONTROL_PASSWORD` for password) | `cookie` |
| `--broadcast-pool` | Send through the bundled network `.onion` pool over Tor | off |
| `--broadcast-electrum URL` | Add a `.onion` broadcast server (repeatable) | — |
| `--tick-secs N` | Mean scheduler beat in seconds (jittered `N/2` to `1.5N`; `0` = manual only) | `60` |
| `--vault-dir PATH` | Directory for vault files | `vaults/` |
| `--token-file PATH` | Write the per-run auth token (`0600`) for headless runs | — |
| `--keep-sending-after-restart` | Save vault key beside active vault for unattended resume after restart | off |

### release forms

longship ships as source (build with `cargo build --release -p longship`) and as a Start9 / StartOS package wired to the box's electrs and Tor services. No prebuilt binaries are distributed yet.

## documentation

- [docs/product.md](docs/product.md) — who longship is for, the four setup steps, and what a running plan looks like.
- [docs/architecture.md](docs/architecture.md) — workspace crates, why crate boundaries are trust boundaries, and the path of one send.
- [docs/privacy.md](docs/privacy.md) — what timing and amount variation do, what an observer still learns, and what longship does not claim.

## contributing, security, and licence

- **Issues and patches:** Bug reports and questions are welcome; pull requests are not taken yet. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security reports:** Report vulnerabilities privately rather than opening a public issue. See [SECURITY.md](SECURITY.md).
- **Licence:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
- **Third-party notices:** See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the checked-in hardware-wallet WebAssembly module and its patches.
