# architecture

longship is a Rust workspace split into eight crates. Each crate has one job, and crate boundaries are trust boundaries: a crate receives only the data and authority its responsibility requires.

## workspace crates

- **`store`** — SQLCipher-encrypted SQLite (`bundled-sqlcipher-vendored-openssl`), the only persistent authority for wallets, coins, plans, planned transactions, PSBTs, and audit events. Uses `journal_mode = DELETE` (never WAL, so no plaintext `-wal` sidecar can exist outside the encrypted database). Derives its key from your passphrase with Argon2id (64 MiB, `t=3`) using a non-secret `<db>.salt` sidecar, and zeroizes key material on drop.
- **`planner`** — Pure functions: UTXO set, descriptors, pace, output shape, and fee basis in; migration plan out. No network access, no database handle, no hardware access.
- **`wallet`** — Watch-only BDK wallets (separate descriptors and keychains for source and destination). Runs strictly in memory (`create_wallet_no_persist`), rebuilt from stored descriptors on open. Descriptors embed full origin paths (`[fingerprint/purpose'/coin'/account']`) so hardware signers recognize every input.
- **`chain`** — Electrum transport, header-chain and merkle-proof verification, fee estimation, and transaction broadcast. Enforces Tor-only chain access on mainnet, stream-isolated `.onion` broadcast pools, and optional Tor control-port identity rotation.
- **`engine`** — Per-transaction state machine and the sole writer of state transitions (all persisted through `store`). Owns plan gates, durable broadcast leases, confirmation depth, reorg handling, and conflict tracking.
- **`trezor`** — `trezor-client` `SignTx` protobuf loop over USB HID and PSBT-to-`SignTx` translation. Prefers the device-serialized signed transaction over witness reassembly.
- **`server`** — Axum HTTP API, background scheduler, and inline single-file browser interface (no npm build step, strict CSP, bundled fonts and brand SVGs, and the WebUSB Trezor module). Binds `127.0.0.1` by default and requires the per-run `X-Longship-Token` header on every API route.
- **`longship`** — Thin binary entrypoint: parses CLI flags, checks environment guards, manages the vault directory, wires `AppState`, starts the scheduler, and implements `secure-erase`.

## why crate boundaries are trust boundaries

- **No private keys anywhere.** No crate accepts, stores, or derives private keys. Signing happens on a Trezor or in an external coordinator.
- **Pure planning.** Because `planner` cannot touch the store or the network, schedule generation, amount splitting, fee bounds, and pace draws are deterministic under a fixed seed and testable without mocks.
- **One persistent authority.** `wallet` holds no on-disk BDK database. Everything durable passes through `store`, so encryption at rest and `secure-erase` cover one known set of files.
- **One state-transition writer.** `server` and the UI cannot mutate transaction or plan states directly; every transition goes through `engine`, which enforces plan gates and identity-bound writes.
- **Structural transport rules.** `chain` enforces mainnet Tor-only transport and `.onion`-only broadcast pools in code rather than UI validation alone, and refuses to fall back to a local read node when a broadcast pool is unreachable.
- **Stripped release builds.** The release profile sets `debug = false` and LTO so release binaries carry no debug symbols.

## path of one send

```text
planner (PlannedTx)
  -> store (commit plan, check destination addresses on-chain)
  -> wallet (build PSBT matching plan inputs/outputs exactly)
  -> awaiting_signature
  -> trezor / WebUSB / external signer
  -> engine (verify inputs, outputs, amounts, nLockTime=0, SIGHASH_ALL)
  -> signed (held in store; nothing broadcast)
  -> user confirms Start (engine anchors send windows with planned gaps)
  -> scheduler beat opens send window
  -> engine (write durable broadcast lease + exposure marker in store)
  -> chain (send attempt over Tor / .onion pool or configured node)
  -> broadcasting -> confirming (merkle proof on verified headers) -> confirmed -> watched (6 blocks)
```

1. **Plan.** `planner` groups the selected coins by address and turns each address group into one `PlannedTx` (all its coins as inputs, never coins of two addresses, no change back to the old seed, 1–4 fresh destination outputs, ±25% jittered fee band, `nLockTime = 0`, and a random send-window offset). A group too big for one standard transaction is split into neighbouring sends. Before committing, `server`/`chain` checks that drawn destination addresses have no prior on-chain history.
2. **Build.** `wallet` constructs the PSBT with coin selection overridden to spend exactly the planned coins and pay the exact planned outputs. The transaction enters `awaiting_signature`.
3. **Sign and hold.** The user signs via USB Trezor, browser WebUSB, or pasted PSBTs. `engine` verifies that the signed transaction matches the planned inputs, outputs, amounts, and locktime, and that every signature commits to `SIGHASH_ALL`. The signed bytes are stored in `signed` state and held.
4. **Start.** Pressing Start shifts every send window by `now − plan creation`, preserving all planned gaps and order. Before Start, windows are placeholders and the scheduler never treats them as due.
5. **Lease and send.** When a waiting send's window opens, the scheduler runs on a randomized beat (at most one send per beat). `engine` writes a durable broadcast lease and stamps the exposure marker in `store` before any bytes leave the machine. `chain` then makes a **send attempt** over Tor (on its own SOCKS5 stream to a shuffled `.onion` pool server, or to the configured node).
6. **Confirm and watch.** Once the transaction appears in a block whose header passes linkage, proof-of-work, and mainnet difficulty checks and whose merkle branch verifies inclusion, `engine` advances it through `confirming` to `confirmed` (1 block by default, raisable per vault) and watches it for six blocks. If a transaction drops from the mempool before confirming, the same signed bytes are re-sent at random intervals (shown to at most three pool servers); fees are never bumped via RBF.
7. **Complete.** When every transaction is confirmed at depth, the scheduler re-scans the source wallet from scratch and verifies every txid against the verified header chain before marking the plan complete.

## code comments and D-numbers

Comments across the workspace reference numbered entries such as `D72`, `D106`, or `D127`, as well as audit tags such as `R5` or `F01`. Those numbers point at a private design and deviation log kept outside the public repository. The behavior itself is documented in the surrounding comments, tests, and these public docs.

See [product.md](product.md) for the user workflow and [privacy.md](privacy.md) for the privacy model.
