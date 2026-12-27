# privacy model and honest limits

Read this before moving real funds. It states plainly what longship does and does not protect against.

## the core truth

Every transaction is public on-chain. Moving BTC from one wallet to another always produces visible transactions; there is no way to teleport value without them.

- A **direct sweep** (all old coins into one new address in one transaction) is a 100% link.
- **Sending on a fixed schedule** is still linked by timing and amount correlation.
- **Timing and amount variation** (what longship does) reduces casual linkage and denies an observer cheap heuristics (common-input ownership, round amounts, address reuse, a burst of sends), **but it is not CoinJoin and does not hide the transaction graph.**

Total outputs plus fees still equal the migrated inputs. A resourced chain-analysis adversary can still cluster the transactions (including from one fee snapshot or your machine's awake hours), and Tor hides your IP from servers without changing what the chain shows. Combining outputs from different old coins later, depositing straight to a KYC service, or sharing the destination xpub can undo the migration.

## what timing and amount variation do

1. **One old address per transaction, no change.** Coins on one address move together; coins on different addresses never do. Every migration transaction spends the coins of one old address (most often a single coin) completely into fresh destination outputs plus fee. The shared address already links its coins, so spending them together adds no new link between them, and none of them waits behind a public key the first send has just shown. An address whose transaction would be too big to relay (from 1,468 coins on Native SegWit) leaves in several sends next to each other. A coin that is unconfirmed, too small for its own fee or not selected stays behind, and the plan says so.
2. **Per-transaction amount decorrelation (not in aggregate).** By default, what each transaction moves is split into 1–4 non-round outputs that never repeat across the plan. The output count is one random draw per transaction (mostly 2, sometimes 1 or 3, rarely 4) that ignores both the amount and your pace, so it leaks neither. No split output is smaller than the smallest-output floor (0.0005 BTC by default), so an amount under twice that floor moves whole. If you choose whole-coin mode, each transaction pays one destination address minus its fee (the coins of one old address arrive as one) and amount decorrelation does not apply.
3. **Poisson timing with no clock grid.** Send windows are drawn from truncated-exponential gaps scaled by your pace, in a shuffled order. With **Send key-visible coins first** switched on, the coins with a visible key and those not known go first, shuffled among themselves, then the rest, shuffled; a change of pace keeps that order. The scheduler's own beat gap is also a fresh random draw (30–90 s at the default 60 s mean), so send instants do not sit on a fixed clock grid. After downtime (sleep or restart), remaining windows are re-anchored with their planned gaps intact and never drained in a burst.
4. **Fresh destination address per output.** Destination addresses are never reused within a plan or across plans. Drawn addresses are checked on-chain for prior history before a plan commits, and re-checked right before each send when reading from your own node. (An address paid from outside the plan after its transaction has already gone out cannot be undone — do not hand out receive addresses from the destination wallet while a plan is running.)
5. **Per-transaction fee jitter around one snapshot.** Each transaction's fee rate is jittered ±25% around the market estimate at planning time, drawn inside its floor and ceiling rather than clamped onto shared edges. Sub-1 sat/vB markets are honored down to 0.1 sat/vB rather than lifted to a flat 1 sat/vB. Fees are fixed at signing; there is deliberately no RBF, because fee replacement links the cluster.
6. **`nLockTime = 0` on every transaction.** A shared build-time tip height across transactions broadcast over days is a strong "created together, spread on a schedule" fingerprint. Zero is the largest anonymity set.

## visible keys

After a scan each source coin has one of three labels.

- **Key visible:** its address has been spent from before (for a multisig, its script was shown), or the address is Taproot, which shows its key on arrival.
- **Key hidden:** no spend from its address was found, so the chain shows only a hash of its key until the coin is spent.
- **Key exposure not known:** the check did not finish for this coin. Scan again.

**The check costs no privacy.** It reads the transactions a normal scan already fetches and asks the read server for nothing more.

**What it cannot see:** forks such as Bitcoin Cash, where the same key may have been shown; an xpub you shared; and whatever the read server leaves out. A server that hides a spend makes a visible key read as hidden.

**Two costs of moving such coins.**

1. **A send with several coins looks different from the others.** Most sends of a plan spend one coin, so one that spends several coins of one address stands out. It shows nothing new about those coins, which their address already links.
2. **The switch makes the order a hint.** With **Send key-visible coins first** on, an observer who sees which addresses had been spent from before can read the order as a sign that these sends belong together. It is off by default; without it the order is one full shuffle.

**What moving does not do.** longship is not quantum-proof. A hidden key shows when the coin is spent, a Taproot destination shows its keys as soon as coins arrive, and another move will probably be needed once Bitcoin has new signatures.

## network layer: who sees what

On-chain variation affects what the ledger shows; the network layer decides who watches your queries and broadcasts.

- **Your read Electrum server sees the full map.** It sees every old address, every destination address drawn before the first send, every txid, and near-exact send times. **Use your own node for reads.** Its logs and index then hold that map and deserve the same care as the vault.
- **Tor by default on mainnet.** With a public server, every query and broadcast goes over Tor (enforced in code). Honest limit: a fresh Tor circuit changes the route, not your Tor guard; the guard persists by Tor's design and can correlate traffic over a migration.
- **Sending through a `.onion` broadcast pool (recommended with your own node).** Broadcasting from your own node sends every transaction from your node's IP. A broadcast pool instead sends each transaction over Tor to a shuffled public `.onion` Electrum server — previous server last, fresh SOCKS5 circuit per send, never seeing any address query. Mainnet pool entries must be `.onion` addresses so no Tor exit holds a signed transaction. If no pool server answers, the send is held and never falls back to your node. One transaction is shown to at most three pool servers across its send, re-sends, and mempool checks. Honest limit: each server sees the transactions it receives, and colluding servers or servers sharing an operator can still correlate sightings. Optional `--tor-control` requests a new Tor exit (`NEWNYM`) before each send, with the same guard caveat.
- **Or your own node's `-privatebroadcast`.** Bitcoin Core 31.1+ with `-privatebroadcast` sends each transaction on its own short-lived Tor or I2P connection to a random peer without entering its own mempool first. Honest limit: longship cannot inspect Core's configuration, so this route is recorded as declared; if the option is off, Core relays normally from your node. Use Core 31.1 or later (31.0 could retry over IPv4/IPv6 without Tor).
- **Server discovery and optional price fetches.** Server discovery asks public Electrum servers for peers over Tor with no wallet data, only on explicit click; a run produces a burst of a few hundred Tor connections from your guard in a few minutes. Optional BTC/USD display is off by default; when set to fetch over Tor, it makes one isolated HTTP GET at most every 10 minutes with no wallet data, and never writes prices into the plan or logs.
- **Clearnet override.** Connecting to a public server without Tor exposes your IP to the server and your ISP, and on mainnet requires explicit acknowledgment.

## what this defeats

- Casual and automated block-explorer "follow the money" linkage between the old and new seeds.
- Common-input-ownership clustering of your old addresses (coins of two addresses are never spent together).
- Per-transaction amount matching and destination address reuse.
- Clock-grid and burst detection of sends.
- IP-level linkage of your addresses to you (with your own node or Tor), and a single server seeing every broadcast (with a broadcast pool or `-privatebroadcast`).

## what an observer still learns

- **The aggregate is exact.** Per transaction, outputs plus fee equal the input to the sat. Across the migration, total new outputs plus total fees equal the old wallet's migrated balance exactly. Whole-coin plans and 1-output transactions pass their input straight through minus a small fee.
- **The transactions group as one event.** The whole plan is priced from one market snapshot and never re-priced, so over days every transaction sits inside a ±25% envelope of one stale rate. Combined with funding transactions that each spend one old address and leave no change, a resourced analyst can cluster the set.
- **Which send held several coins, and perhaps which went first.** See [visible keys](#visible-keys).
- **Your awake hours and time zone.** Sends happen only while the machine is awake, and the schedule is not biased to active hours. Over a days-long migration, your sleep hours and a time-zone band are recoverable from the send times.
- **Multisig scripts announce themselves.** A P2WSH multisig destination produces distinguishable 32-byte `bc1q…` outputs; a P2WSH multisig source reveals its `k`-of-`n` script in every input witness. Neither can be hidden on-chain.
- **The destination wallet is classifiable.** Consecutive funded-from-zero indices, funders that each spend one old address, non-round unique amounts, and one fee band make a destination wallet with ten or more outputs classifiable as a scheduled migration. Anyone you show it to — by deposit or by xpub — can read that and enumerate the old coins through the funding transactions.
- **Dormancy break.** Old coins moving at all is an observable signal.
- **A lying chain server, past a point.** Confirmations are verified by merkle proof against linked headers with valid proof-of-work and a mainnet difficulty floor (`1e12`, roughly 1% of real per-header work, without retarget, `bits`-consistency, or timestamp checks). A forged 12–18 header chain costs tens of thousands of dollars of rented hashing, not a nation-state budget, and a stale-but-valid branch is not caught. Funds cannot be stolen this way, but a false confirmation could be shown. The remedy is your own node; longship deliberately does not cross-check a second public server, which would hand your address set to another operator.
- **Endpoint compromise.** A compromised host, browser profile, or hardware signer defeats every on-chain measure.

## what you do next can undo the migration

1. **Never spend outputs from two different sends in one transaction.** That single spend proves the old coins behind both had one owner and that the new wallet is that owner, transitively across later co-spends. Export the BIP-329 wallet labels (`<source wallet> · <old coin> · <part>`; coins that moved together are all named), import them into your destination wallet, and keep outputs of different sends separated. If you must consolidate, do so deliberately or through a CoinJoin.
2. **Do not deposit straight to a KYC service** from the destination wallet if you are separating from the old cluster. A direct deposit links your identity to the funding transaction and back to the old coin and its history. Put a privacy hop in between first.
3. **Do not share the destination xpub** and do not hand out receive addresses from the destination wallet until the plan completes.

## if you need stronger privacy

If your threat model includes a motivated, well-resourced chain-analysis adversary, timing and amount variation is the wrong tool. Use a real privacy protocol instead:

- **CoinJoin** — funds enter equal-output collaborative rounds so outputs are not linked to inputs.
- **CoinSwap** — atomic swaps of UTXOs with another party.
- **Lightning hop** — routing value through Lightning channels (bounded by channel liquidity and amounts).

## sensitive local files

- **The vault database** holds the complete old-to-new map and both wallets' xpubs. It is encrypted at rest with SQLCipher and Argon2id; run `secure-erase` once completion is chain-verified and every transaction is six blocks deep.
- **Your own node** holds the same address and transaction map in plaintext in its logs and index; treat it accordingly.
- **Exported BIP-329 labels** map destination outputs back to their source coin label and short txid. Keep the file with your wallet and delete it once imported; `secure-erase` cannot reach exported files.
- **Exported activity logs** contain the full run in plaintext (txids, timing, servers contacted, addresses, and amounts). Keep any export offline and delete it after review.
- **Unattended resume (`.resume` file).** When `--keep-sending-after-restart` is enabled (as on StartOS), the vault's key sits in `<name>.db.resume` while a plan is sending so the box can reopen it after a reboot. While that file exists, anyone who obtains the drive can read both xpubs and the plan and could broadcast remaining signed transactions early (collapsing timing privacy), though they cannot steal funds because no private keys exist in the vault. The file is removed when the plan settles, pauses, or closes; on copy-on-write filesystems or SSDs, prior blocks may persist.
