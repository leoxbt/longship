# product

longship moves bitcoin from an old seed to a new seed as a plan of separate transactions spread over time.

## who it is for

longship is built for technical self-hosters — people running their own node or a Start9 / Umbrel box who already understand xpubs, output descriptors, and PSBTs. It assumes you want to retire an old seed without sweeping every coin in a single transaction, and that you are willing to verify addresses on your hardware signer and read the privacy limits before moving funds.

## navigation and layout

The interface is a single page served from your local longship process with no external requests.

- **Left sidebar (desktop) / icon rail (tablet) / bottom bar (phone):** on desktop (`>= 1024px`), a collapsible `248px` left sidebar shows the active vault card (name, network, live progress, **Lock**, **Switch vault**), three groups — **move** (**wallets**, **plan**, **sign**, **start**), **watch** (**overview**, **timeline**, **activity**), and **more** (**connection**, **wallet tools**, **settings**, **help & privacy**) — a compact 3-way **Theme** toggle (**System** | **Dark** | **Light**) right above the bottom divider, and a pinned **Node / Tor / Scheduler** health footer (clicking Node or Tor opens connection details with a **Manage connection →** link). On tablets (`721–1023px`, or when collapsed) it becomes a `68px` icon rail with a dedicated theme-cycle button above the Health icons; on phones (`<= 720px`) a 5-tab bottom bar (**move**, **overview**, **timeline**, **activity**, **more**) pairs with a compact top bar and slide-out **more** drawer.
- **connection** (under **more**) holds all Bitcoin node and Tor route configuration — **Read balances from** (own node, Tor server, or clearnet with explicit mainnet acknowledgment) and **Send transactions through** (same server, own node `-privatebroadcast`, or Tor `.onion` broadcast pool) — along with a **StartOS local node** badge in the status strip when recognised and an explicit local/LAN-only **Detect my node** readout (never run silently on boot; the check itself changes nothing and lists what answered and what did not; **Use for reads** saves and tests the read server at once while sends go through the Tor pool and nothing is unsaved, and fills the draft otherwise; **Use for links** saves a local explorer).
- **settings** holds **Transaction explorer**, **Appearance** (**Theme**: system / dark / light, and **Sidebar**: full / icons), **Dollar values**, and **This vault** backup details.
- **lock** is one press away on every screen.
- **State glow & living mark:** The bottom of the screen carries a subtle ambient mist matching the plan's state — calm dusk/haze while on schedule, warm sand when something needs a signature, and neutral stone when a send failed, conflicted, or stopped. The ship mark in the sidebar and phone top bar drops its sail once when a vault opens, rides a slow swell while the plan is sending with nothing wrong, and crests once when a send goes out. On a slow unlock (> 400 ms), **overview** centres a ship-under-way scene (`Vault open — loading…`) until the first load settles; inline waits show a small moving **wait line** after 400 ms without shifting text; an empty **timeline** shows the ship **at anchor** and an empty **activity** log shows a quiet **open water** row. Every state is also stated in words, and every piece becomes a still under `prefers-reduced-motion: reduce`.

Each vault is bound to one network chosen when you create it. Opening an existing vault asks only for its password and switches the app to that vault's network. Creating a new vault launches a focused **2-step setup** before **wallets** (with the sidebar visible while **move** steps stay gated): **1. Connect to Bitcoin** verifies your Read/Send route (one-click **Continue →** and quiet **Detect my node** text in the status strip when StartOS or local defaults auto-verify, or the **Detect my node** readout above the form when editing or failing), followed on Mainnet/Signet/Testnet by optional **2. Explorer & Dollar values** (**Skip for now** or **Save & continue to Wallets →**; Regtest goes straight from Step 1 to **wallets**). Existing vaults that already have wallets or a plan never see onboarding.

## the four steps

Under **move**, setting up a migration follows four steps in order.

### wallets

When your Bitcoin connection is healthy, **wallets** shows only your paired **Source → Destination** cards (if the connection is broken or untested, a single compact amber banner offers **Test again** and **Open Connection →** and holds **Continue to plan →** until healthy):

1. **Source wallet.** Import the old wallet as watch-only. Paste an account-level `xpub`/`tpub`, or choose **Hardware wallet** and pick your device (**Trezor**, **Ledger**, **BitBox02**, **Coldcard**, or **Jade** — importing with "scan all types" discovers used accounts across standard address types). You can also import a native SegWit P2WSH `sortedmulti` multisig output descriptor; compare the first receive and change addresses against your coordinator before planning.
2. **Destination wallet.** Import the new wallet's account xpub (preferring a hardware-wallet import so the device displays the key on its own screen) or a P2WSH `sortedmulti` multisig descriptor. Verify address 0 on your hardware signer (**Verify on device** in the browser for single-sig on all five device families, browser policy registration + address display for multisig on Ledger and BitBox02, or local server-USB **Show on Trezor** for Trezor multisig) and compare against your coordinator.

### plan

1. **Coins.** All confirmed coins are selected by default. You can choose a subset, filter by status, and inspect address-reuse flags. Unconfirmed coins are skipped until mined.
2. **Pace & fees.** Pick a **pace** from 1 to 10 to set how far apart sends are spaced. Choose the output shape: split each coin into 1–4 non-round outputs (respecting the smallest-output floor, 0.0005 BTC by default) or keep each coin whole. Fee rates start from your node's live estimate with ±25% per-transaction jitter, or an optional manual range. Built-in guards skip any coin that would lose more than 20% to fees and refuse a plan whose total fee exceeds 10% unless overridden manually.
3. **Review.** Inspect the transaction count, total amount, fees, relative schedule offsets from Start, per-transaction input/output diagrams, and the full privacy limits statement. Before Start, **Redraw** generates a fresh random plan from the same coins, pace, and output settings; if a Redraw fails, the current plan stays intact.

### sign

Prepare the PSBTs in one batch, then burst-sign every transaction locally in one sitting:

- **USB device.** Pick your hardware wallet and sign directly from a Chromium-family browser over WebUSB (Trezor, including Safe 7 THP pairing), WebHID (Ledger, BitBox02 with on-screen pairing confirmation, Coldcard USB), or WebSerial (Blockstream Jade with on-device unlock), or over server-attached USB for Trezor. For `wsh(sortedmulti(...))` multisig sources, Ledger and BitBox02 register the wallet policy in-session (memory-only HMAC) and sign directly in the browser; Trezor, Coldcard USB, and Jade leave multisig transactions for External PSBT signing. Verify every output and fee on the device's own screen.
- **External signer.** Copy or download unsigned PSBTs, sign in Sparrow, Coldcard SD, Passport, SeedSigner, or any other PSBT signer, and drop or paste the signed PSBTs back. Partial multisig signatures are merged as they arrive until `k` of `n` valid `SIGHASH_ALL` signatures are collected. This is the universal fallback for air-gapped signers and browsers without WebUSB/WebHID/WebSerial (Firefox, Safari, Tor Browser).

Signing never broadcasts anything. Every signed transaction is verified against the plan and held in the vault.

### start

Review the start preview — first and last **send window**, confirmation depth, and the full privacy limits — and confirm **Start migration**. Pressing Start anchors every send window to that moment while keeping the planned random gaps intact.

## a running plan

Once started, longship hands out **waiting sends** one at a time as their send windows open:

- **No bursts after downtime.** The scheduler runs on a randomized beat and sends at most one transaction per beat. If the machine slept or restarted, remaining send windows are re-anchored with their planned gaps preserved rather than drained all at once.
- **Background sending while locked.** You can press **lock** and close the browser; the server keeps sending in the background while the process runs. With `--keep-sending-after-restart` (enabled on StartOS), the vault reopens screen-locked after a reboot so a long plan finishes unattended.
- **Tracking.** **overview** leads with what needs your attention, where the bitcoin is (confirmed, on the network, still in the old wallet, fees), and the next waiting sends. **timeline** shows the full schedule chart, broadcast-server distribution, and per-transaction lifecycle (Planned → Signed → Held → Sent → Mempool → In a block → Confirmed → Watched). **activity** holds the filterable event log and plaintext export.
- **Pause and resume.** Pausing stops both broadcasting and confirmation checks until you resume.
- **Change pace.** You can move all remaining waiting sends to a different pace (1–10) without re-signing. The card shows one real **Draw** and whether its last send lands inside the **Usual range** (8 of 10 draws, p10 to p90). **Draw again** is offered only when the shown Draw lands outside the Usual range. Applying writes that exact Draw; every **plan gate** gives the same answer in preview and on action.
- **Retries and conflicts.** A failed send does not stall the rest of the plan. Pressing **retry** puts it back in line with a fresh send window one normal gap at the current pace from that moment. If a competing spend appears on-chain, the transaction is marked conflicted and watched until the race resolves.
- **Completion and cleanup.** When every transaction confirms at depth, longship re-scans the source wallet and verifies every txid against the header chain. On a verified completion, the completion card opens with a one-time **landfall** scene (the ship coming to rest on a confirmed green line, remembered per migration inside the encrypted vault so return visits show the held still). Export the BIP-329 wallet labels (`<source wallet> · <old coin> · <part>`) into your destination wallet so you never co-spend outputs from different old coins, verify the balance in your own wallet, and run `secure-erase` once every transaction is six blocks deep.

## hardware wallet support

Browser signing uses the bundled `bhwi-wasm` WebAssembly module directly from your local longship origin (Chromium-family browser over HTTPS or `localhost`). Only Trezor has been physically verified on hardware so far; the other four `bhwi-wasm` device families are wired end-to-end and tested against mocked browser transports in CI while awaiting community hardware reports.

| Signer | Transport | Single-sig (browser) | Multisig (P2WSH `sortedmulti`) | Verification status |
| --- | --- | --- | --- | --- |
| **Trezor** (Safe 3, Safe 7, Model T / Safe 5) | WebUSB / THP (+ local server-USB fallback for non-THP models) | Import, verify address, sign | Destination verify via local server-USB; sign via external PSBT | **Physically verified on hardware** (Safe 3, Safe 7 via WebUSB / THP; Model T) |
| **Ledger** | WebHID | Import, verify address, sign | Browser policy registration, address verify, and signing | **Wired via `bhwi-wasm`** (mocked in CI; awaiting community hardware reports) |
| **BitBox02** | WebHID (with on-screen pairing confirmation) | Import, verify address, sign | Browser policy registration, address verify, and signing | **Wired via `bhwi-wasm`** (mocked in CI; awaiting community hardware reports) |
| **Coldcard (USB)** | WebHID | Import, verify address, sign | External PSBT | **Wired via `bhwi-wasm`** (mocked in CI; awaiting community hardware reports) |
| **Blockstream Jade** | WebSerial (with unlock) | Import, verify address, sign | External PSBT | **Wired via `bhwi-wasm`** (mocked in CI; awaiting community hardware reports) |
| **External PSBT** (Coldcard SD, Passport, SeedSigner, Sparrow, etc.) | File / paste (any browser) | Import xpub, sign via PSBT | Import descriptor, merge `k`-of-`n` partial PSBTs | **Universal fallback** (Firefox, Safari, air-gapped signers) |

- **Blockstream Jade unlock note:** longship's strict same-origin CSP (`connect-src 'self'`) intentionally blocks clearnet blind-oracle PIN-server calls. Unlock Jade offline (QR PIN unlock or stateless SeedQR) before connecting, or use external PSBT export/import.
- **Multisig policy registration:** Ledger and BitBox02 call `register_wallet` once per browser session per device/policy; any returned HMAC is kept in page memory only (cleared on vault lock or reload) and never written to disk or browser storage.

See [architecture.md](architecture.md) for how the crates enforce these rules, and [privacy.md](privacy.md) for the full privacy model.
