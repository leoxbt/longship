//! Versioned, append-only schema migrations.
//!
//! The schema is the contract the whole tool builds on (see the spec §4.8). Migrations are
//! applied in order inside a transaction, and the current version is tracked in
//! `schema_migrations`. Never edit an already-applied migration — add a new one.

/// A Rust-side migration step: runs on the migration's own transaction; an `Err` (the
/// reason) rolls the whole version back.
pub(crate) type Backfill = fn(&rusqlite::Connection) -> std::result::Result<(), String>;

/// One migration: a monotonically increasing version and its SQL.
pub(crate) struct Migration {
    pub(crate) version: u32,
    pub(crate) name: &'static str,
    pub(crate) sql: &'static str,
    /// A Rust-side step run inside the SAME transaction, after `sql` — for work SQL cannot
    /// express (D56: parsing PSBT blobs). `None` for the pure-SQL migrations.
    pub(crate) backfill: Option<Backfill>,
}

/// All migrations, in ascending version order.
///
/// v1 establishes the core schema from the spec: wallets, utxos, plans, planned_txs, psbts,
/// addresses, events. Later milestones extend this via *new* migrations, not edits.
pub(crate) const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial schema",
        sql: r#"
        -- Imported wallets (old + new). Watch-only: descriptors/xpubs, NEVER private material.
        CREATE TABLE wallets (
            id            INTEGER PRIMARY KEY,
            role          TEXT NOT NULL CHECK (role IN ('old', 'new')),
            label         TEXT,
            -- Output descriptor (or xpub) for this wallet/script-type. Sensitive-ish; DB is encrypted.
            descriptor    TEXT NOT NULL,
            script_type   TEXT NOT NULL,           -- pkh | sh-wpkh | wpkh | tr
            source        TEXT NOT NULL,           -- trezor-usb | xpub
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );

        -- UTXOs belonging to the OLD wallet, discovered via chain sync.
        CREATE TABLE utxos (
            outpoint      TEXT PRIMARY KEY,        -- "<txid>:<vout>"
            wallet_id     INTEGER NOT NULL REFERENCES wallets(id),
            address       TEXT NOT NULL,
            script_type   TEXT NOT NULL,
            amount_sats   INTEGER NOT NULL,
            confirmations INTEGER NOT NULL DEFAULT 0,
            -- Spent-in-plan guard: set when a PlannedTx first references this outpoint.
            spent_in_plan INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );

        -- Migration plans. Each regeneration supersedes the prior one.
        CREATE TABLE plans (
            id            INTEGER PRIMARY KEY,
            dial          INTEGER NOT NULL CHECK (dial BETWEEN 1 AND 10),
            fee_budget_sats INTEGER,               -- optional cap
            privacy_score REAL,                    -- 0.0..=1.0, with explanation in `notes`
            notes         TEXT,                    -- human-readable privacy explanation
            status        TEXT NOT NULL DEFAULT 'draft'
                          CHECK (status IN ('draft','approved','superseded','completed')),
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );

        -- One row per planned transaction; drives the per-UTXO state machine.
        CREATE TABLE planned_txs (
            id            INTEGER PRIMARY KEY,
            plan_id       INTEGER NOT NULL REFERENCES plans(id),
            seq           INTEGER NOT NULL,        -- ordering within the plan
            -- JSON: inputs (outpoints), outputs (amount + new address), fee band, time window.
            spec          TEXT NOT NULL,
            state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN
                          ('queued','building','awaiting_signature','signed',
                           'broadcasting','confirmed','failed')),
            txid          TEXT,                    -- set once broadcast
            not_before    INTEGER,                 -- earliest scheduled broadcast (unix ts)
            not_after     INTEGER,                 -- latest scheduled broadcast (window end)
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
            updated_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        CREATE INDEX idx_planned_txs_state ON planned_txs(state);
        CREATE INDEX idx_planned_txs_plan ON planned_txs(plan_id);

        -- PSBTs (unsigned + signed) for audit. Sensitive; DB is encrypted.
        CREATE TABLE psbts (
            id            INTEGER PRIMARY KEY,
            planned_tx_id INTEGER NOT NULL REFERENCES planned_txs(id),
            kind          TEXT NOT NULL CHECK (kind IN ('unsigned','signed')),
            psbt_base64   TEXT NOT NULL,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        CREATE INDEX idx_psbts_tx ON psbts(planned_tx_id);

        -- NEW-wallet receive addresses handed out by the planner; never reused.
        CREATE TABLE addresses (
            id            INTEGER PRIMARY KEY,
            wallet_id     INTEGER NOT NULL REFERENCES wallets(id),
            address       TEXT NOT NULL UNIQUE,
            derivation    TEXT NOT NULL,           -- e.g. m/84'/0'/0'/0/7
            used          INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );

        -- Append-only audit log. No secrets; operational events only.
        CREATE TABLE events (
            id            INTEGER PRIMARY KEY,
            kind          TEXT NOT NULL,           -- e.g. 'plan.approved','tx.broadcast',...
            detail        TEXT,                    -- JSON blob, free-form
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        CREATE INDEX idx_events_kind ON events(kind);
    "#,
        backfill: None,
    },
    Migration {
        version: 2,
        name: "settings key-value table",
        sql: r#"
        -- Sensitive configuration that must survive restart inside the encrypted vault:
        -- the custom electrum node + Tor/clearnet choice (chain.* keys). Persisted here (not in
        -- a plaintext config file) because the node URL can identify the user's own node.
        CREATE TABLE settings (
            key         TEXT PRIMARY KEY,
            value       TEXT NOT NULL,
            updated_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
    "#,
        backfill: None,
    },
    Migration {
        version: 3,
        name: "address derivation index (no cross-plan address reuse)",
        sql: r#"
        -- Fix C: the planner must never hand out a destination address that any earlier
        -- plan already used (on-chain clustering). This column records the external-chain
        -- derivation index each handed-out address came from, so plan generation resumes
        -- after the persisted high-water mark instead of restarting at index 0.
        ALTER TABLE addresses ADD COLUMN derivation_index INTEGER NOT NULL DEFAULT 0;
        CREATE INDEX idx_addresses_wallet_idx ON addresses(wallet_id, derivation_index);
    "#,
        backfill: None,
    },
    Migration {
        version: 4,
        name: "conflicted state (double-spend detection, Fix D)",
        sql: r#"
        -- Fix D: a broadcasting tx whose planned input was spent by a DIFFERENT transaction
        -- (external spend / RBF competitor) can never land. It moves to 'conflicted' instead
        -- of being falsely marked confirmed. SQLite can't alter a CHECK in place, so the
        -- table is rebuilt (standard copy-drop-rename recipe; FKs re-bind by name).
        CREATE TABLE planned_txs_v4 (
            id            INTEGER PRIMARY KEY,
            plan_id       INTEGER NOT NULL REFERENCES plans(id),
            seq           INTEGER NOT NULL,
            spec          TEXT NOT NULL,
            state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN
                          ('queued','building','awaiting_signature','signed',
                           'broadcasting','confirmed','failed','conflicted')),
            txid          TEXT,
            not_before    INTEGER,
            not_after     INTEGER,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
            updated_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        INSERT INTO planned_txs_v4 SELECT id, plan_id, seq, spec, state, txid, not_before,
                                   not_after, created_at, updated_at FROM planned_txs;
        DROP TABLE planned_txs;
        ALTER TABLE planned_txs_v4 RENAME TO planned_txs;
        CREATE INDEX idx_planned_txs_state ON planned_txs(state);
        CREATE INDEX idx_planned_txs_plan ON planned_txs(plan_id);
    "#,
        backfill: None,
    },
    Migration {
        version: 5,
        name: "broadcast failure counter (per-tx isolation, Fix P2.3)",
        sql: r#"
        -- Consecutive failed broadcast attempts for a signed tx. After N strikes the tx
        -- moves to 'failed' so one poison tx (below min-relay, conflicting spend) can no
        -- longer stall the whole queue — the scheduler skips it and drives the rest.
        ALTER TABLE planned_txs ADD COLUMN broadcast_failures INTEGER NOT NULL DEFAULT 0;
    "#,
        backfill: None,
    },
    Migration {
        version: 6,
        name: "utxo enrichment: change flag, confirmation time, address history (D26)",
        sql: r#"
        -- Sync-step UX enrichment (D26). All four columns are re-populated by every sync,
        -- so pre-v6 rows self-heal on the next scan; plain ADD COLUMN, no table rebuild.
        --
        -- is_change: 1 when the UTXO sits on the internal (1/*) keychain of the source
        -- xpub's own derivation — BDK computed this in memory since M2 but it was never
        -- persisted, so the UI could not label change vs. receive coins.
        ALTER TABLE utxos ADD COLUMN is_change INTEGER NOT NULL DEFAULT 0;
        -- On-chain confirmation data from the sync anchor (BDK ConfirmationBlockTime):
        -- block height + that block's header time (unix). NULL = unconfirmed (mempool).
        -- Deliberately separate from created_at, which is ROW-insertion time, not chain time.
        ALTER TABLE utxos ADD COLUMN confirmed_height INTEGER;
        ALTER TABLE utxos ADD COLUMN confirmed_at_ts INTEGER;
        -- Address-usage indicator: how many distinct on-chain transactions touch this
        -- UTXO's address (electrum get_history at last sync — funding AND spending txs;
        -- see routes::sync_old_wallet for the exact semantics). NULL = history unknown
        -- (query failed or never ran) — the UI degrades to the live-coin count.
        ALTER TABLE utxos ADD COLUMN address_history_count INTEGER;
    "#,
        backfill: None,
    },
    Migration {
        version: 7,
        name: "single active wallet set per role (audit F1)",
        sql: r#"
        -- F1 (Critical): imports used to APPEND wallet rows with no uniqueness, while
        -- planning read the OLDEST matching descriptor and recorded the address cursor
        -- under the NEWEST wallet id. A corrected destination import could therefore still
        -- pay the previously imported wallet. From v7 on, exactly ONE wallet row per
        -- (role, script_type) is `active`; imports supersede (deactivate) the previous
        -- active set atomically, and every reader filters on `active = 1`.
        ALTER TABLE wallets ADD COLUMN active INTEGER NOT NULL DEFAULT 1;

        -- Existing duplicates: the LATEST import per (role, script_type) wins — pre-v7
        -- vaults recorded the address cursor under the newest wallet id, so keeping the
        -- newest row also preserves the cursor anchoring for the common case.
        UPDATE wallets SET active = 0
         WHERE id NOT IN (SELECT MAX(id) FROM wallets GROUP BY role, script_type);
        -- The destination is single-typed by contract (script_type 'all' is source-only),
        -- so at most ONE new-role row stays active — the newest overall. Without this, a
        -- pre-v7 "corrected the script type" vault would keep two active destinations.
        UPDATE wallets SET active = 0
         WHERE role = 'new' AND id != (SELECT MAX(id) FROM wallets WHERE role = 'new');

        -- Landmine repair (audit §7 wallet note 1): destination-cursor rows recorded under
        -- a now-deactivated duplicate move to the surviving row when BOTH rows derive from
        -- the same extended key — otherwise the surviving row's cursor restarts at -1 and
        -- the next plan dies on the addresses UNIQUE constraint. The key is extracted from
        -- the descriptor text: drop the '[fingerprint/path]' origin (everything up to ']')
        -- or the leading wrapper '(' when there is no origin, strip a remaining nested
        -- 'wpkh(' (the sh-wpkh no-origin shape), and cut at the first '/'.
        WITH t AS (
            SELECT id, role, script_type, active,
                   replace(CASE WHEN instr(descriptor, ']') > 0
                                THEN substr(descriptor, instr(descriptor, ']') + 1)
                                ELSE substr(descriptor, instr(descriptor, '(') + 1)
                           END, 'wpkh(', '') AS tail
              FROM wallets),
        xp AS (SELECT id, role, script_type, active,
                      substr(tail, 1, instr(tail || '/', '/') - 1) AS keyid
                 FROM t),
        remap AS (
            SELECT dup.id AS dup_id, keep.id AS keep_id
              FROM xp dup JOIN xp keep
                ON keep.role = dup.role AND keep.script_type = dup.script_type
               AND keep.active = 1 AND dup.active = 0
               AND keep.keyid = dup.keyid AND keep.id != dup.id)
        UPDATE addresses
           SET wallet_id = (SELECT keep_id FROM remap WHERE dup_id = addresses.wallet_id)
         WHERE wallet_id IN (SELECT dup_id FROM remap);

        -- §7 note 21 repair: the sync route stored every UTXO under the FIRST old-wallet
        -- row id while the scheduler used the finding descriptor's id. Re-anchor each UTXO
        -- to the active old-wallet row of its own script type (the row that actually finds
        -- it); rows whose script type has no active descriptor keep their old (still
        -- FK-valid) id and are pruned by the next sync.
        UPDATE utxos SET wallet_id = (
            SELECT w.id FROM wallets w
             WHERE w.role = 'old' AND w.active = 1 AND w.script_type = utxos.script_type)
         WHERE EXISTS (SELECT 1 FROM wallets w
             WHERE w.role = 'old' AND w.active = 1 AND w.script_type = utxos.script_type);

        -- The invariant, enforced by the schema itself: one active row per (role, type).
        CREATE UNIQUE INDEX idx_wallets_one_active ON wallets(role, script_type) WHERE active = 1;
    "#,
        backfill: None,
    },
    Migration {
        version: 8,
        name: "tx identity + vault uuid + broadcast leases (audit N3/F2/F3)",
        sql: r#"
        -- N3: `planned_txs.id` was a reusable rowid — after a plan reset, the next plan's
        -- rows took the deleted ids, so an in-flight write captured before a lock release
        -- (device session, Tor broadcast) landed on a DIFFERENT transaction and `transition`
        -- compared state, never identity. Two structural fixes, both here:
        --   1. AUTOINCREMENT: ids are never reused within a database's lifetime.
        --   2. `identity`: a per-row random nonce, assigned at insert and ROTATED whenever a
        --      new unsigned PSBT is recorded (new content = new identity). Every deferred
        --      write CASes on it, so neither a reused id nor a same-row rebuild can accept
        --      a stale write. AUTOINCREMENT alone misses same-row rebuilds; the CAS alone
        --      would be defeated by id reuse — the fix needs both.
        -- Rebuild recipe as in v4 (SQLite can't add AUTOINCREMENT in place); ids preserved,
        -- so psbts FK rows stay valid. Each copied row gets a fresh nonce from the DEFAULT.
        CREATE TABLE planned_txs_v8 (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            plan_id       INTEGER NOT NULL REFERENCES plans(id),
            seq           INTEGER NOT NULL,
            spec          TEXT NOT NULL,
            state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN
                          ('queued','building','awaiting_signature','signed',
                           'broadcasting','confirmed','failed','conflicted')),
            txid          TEXT,
            not_before    INTEGER,
            not_after     INTEGER,
            broadcast_failures INTEGER NOT NULL DEFAULT 0,
            -- The identity nonce (N3). Deferred writes (post-device, post-Tor) CAS on it.
            identity      TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))),
            -- F3: re-broadcast bookkeeping for an evicted `broadcasting` tx (same signed
            -- hex re-sent by the scheduler with capped backoff; never fee-replaced).
            rebroadcast_count   INTEGER NOT NULL DEFAULT 0,
            last_rebroadcast_ts INTEGER,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
            updated_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        INSERT INTO planned_txs_v8 (id, plan_id, seq, spec, state, txid, not_before,
                                    not_after, broadcast_failures, created_at, updated_at)
            SELECT id, plan_id, seq, spec, state, txid, not_before, not_after,
                   broadcast_failures, created_at, updated_at FROM planned_txs;
        DROP TABLE planned_txs;
        ALTER TABLE planned_txs_v8 RENAME TO planned_txs;
        CREATE INDEX idx_planned_txs_state ON planned_txs(state);
        CREATE INDEX idx_planned_txs_plan ON planned_txs(plan_id);

        -- F2: a durable per-vault UUID, so nothing written for one vault can be honored by
        -- a different one (broadcast leases below; every deferred route write re-checks it).
        -- Stamped once; stable across reopens; regenerated only with a fresh vault.
        INSERT INTO settings (key, value)
            SELECT 'vault.uuid', lower(hex(randomblob(16)))
            WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key = 'vault.uuid');

        -- F2: durable broadcast leases. A lease row is written (with the tx's identity, the
        -- vault's uuid, and the locally computed txid) in the SAME transaction that persists
        -- the txid, BEFORE the network send; the post-I/O write commits only under a
        -- still-valid lease, and a crash leaves the lease for the next beat to resolve via
        -- `transaction_exists`. The reset gate refuses while any lease is live: a signed tx
        -- with a lease may already be on the wire even though its state says `signed`.
        CREATE TABLE broadcast_leases (
            planned_tx_id INTEGER PRIMARY KEY REFERENCES planned_txs(id),
            identity      TEXT NOT NULL,
            vault_uuid    TEXT NOT NULL,
            txid          TEXT NOT NULL,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
    "#,
        backfill: None,
    },
    Migration {
        version: 9,
        name: "confirming state + confirmation depth + plan verification (audit F4/F5)",
        sql: r#"
        -- F4: one confirmation used to be terminal. A tx now moves to 'confirming' when
        -- its txid is first seen in a block and to 'confirmed' only once it has reached the
        -- network's required depth (1 regtest / 3 test networks / 6 mainnet — a vault may
        -- raise it, never lower it). A confirming tx is still watched every beat: if the
        -- block that held it drops out of the server's chain (reorg) it goes back to
        -- 'broadcasting' (the same signed tx is re-sent if it left the mempool), or to
        -- 'conflicted' if an input was meanwhile spent by a different transaction.
        -- SQLite cannot alter a CHECK in place: rebuild (v8 recipe, ids preserved).
        CREATE TABLE planned_txs_v9 (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            plan_id       INTEGER NOT NULL REFERENCES plans(id),
            seq           INTEGER NOT NULL,
            spec          TEXT NOT NULL,
            state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN
                          ('queued','building','awaiting_signature','signed',
                           'broadcasting','confirming','confirmed','failed','conflicted')),
            txid          TEXT,
            not_before    INTEGER,
            not_after     INTEGER,
            broadcast_failures INTEGER NOT NULL DEFAULT 0,
            identity      TEXT NOT NULL DEFAULT (lower(hex(randomblob(16)))),
            rebroadcast_count   INTEGER NOT NULL DEFAULT 0,
            last_rebroadcast_ts INTEGER,
            -- F4: the last confirmation observation — the block our txid was seen in and
            -- the depth (tip - height + 1) at the last beat. NULL/0 = not in a block.
            confirmed_height     INTEGER,
            confirmed_block_hash TEXT,
            confirmations        INTEGER NOT NULL DEFAULT 0,
            created_at    INTEGER NOT NULL DEFAULT (strftime('%s','now')),
            updated_at    INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        );
        INSERT INTO planned_txs_v9 (id, plan_id, seq, spec, state, txid, not_before, not_after,
                                    broadcast_failures, identity, rebroadcast_count,
                                    last_rebroadcast_ts, created_at, updated_at)
            SELECT id, plan_id, seq, spec, state, txid, not_before, not_after,
                   broadcast_failures, identity, rebroadcast_count, last_rebroadcast_ts,
                   created_at, updated_at FROM planned_txs;
        -- Preserve the AUTOINCREMENT high-water mark (N3: ids freed by earlier resets must
        -- stay unused forever). The copy above only advances the new table's counter to the
        -- highest SURVIVING id; carry the old counter over when it is higher (or when the
        -- table is empty and the copy left no counter row at all).
        INSERT INTO sqlite_sequence (name, seq)
            SELECT 'planned_txs_v9', seq FROM sqlite_sequence
             WHERE name = 'planned_txs'
               AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'planned_txs_v9');
        UPDATE sqlite_sequence
           SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'planned_txs')
         WHERE name = 'planned_txs_v9'
           AND seq < COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'planned_txs'), 0);
        DROP TABLE planned_txs;
        ALTER TABLE planned_txs_v9 RENAME TO planned_txs;
        CREATE INDEX idx_planned_txs_state ON planned_txs(state);
        CREATE INDEX idx_planned_txs_plan ON planned_txs(plan_id);

        -- F5: completion is a verified claim, not a state count. Once every tx is confirmed
        -- at depth the scheduler re-scans the source (the migrated coins must be gone) and
        -- checks every destination output on-chain at depth; the JSON result lives here and
        -- the plan is marked completed only on a pass. The UI reads it to say exactly what
        -- was and was not verified.
        ALTER TABLE plans ADD COLUMN verification TEXT;
        ALTER TABLE plans ADD COLUMN verified_at INTEGER;
    "#,
        backfill: None,
    },
    Migration {
        version: 10,
        name: "network-exposure marker per planned tx (post-remediation M1/M2)",
        sql: r#"
        -- M1: the reset gate asked only the STATE whether a tx was exposed, and the strike
        -- policy moves a `signed` tx to `failed` after three server-answered failures. A
        -- server that ACCEPTS the hex while answering "error" to the broadcast, "unknown" to
        -- transaction.get and empty histories therefore walked a live tx into an erasable
        -- state. `exposed_at` is the durable, state-independent record that this row's
        -- signed bytes were handed to a server at least once (unix time of the first
        -- hand-over, stamped right before the send and by every path that records a
        -- broadcast). NULL = never left this machine. Rows with a marker stay under the
        -- reset/complete gates whatever their state; only build/sign failures (no marker)
        -- stay freely resettable. Plain ADD COLUMN, no rebuild.
        ALTER TABLE planned_txs ADD COLUMN exposed_at INTEGER;
        -- Backfill conservatively: every row in an exposed state, every leased row, and
        -- every `failed` row that accrued broadcast strikes (strikes are only recorded on
        -- the send path, so its hex was handed over) is marked with its last update time.
        UPDATE planned_txs SET exposed_at = updated_at
         WHERE exposed_at IS NULL
           AND (state IN ('broadcasting','confirming','confirmed','conflicted')
                OR (state = 'failed' AND broadcast_failures > 0)
                OR id IN (SELECT planned_tx_id FROM broadcast_leases));
    "#,
        backfill: None,
    },
    Migration {
        version: 11,
        name: "explicit migration start: plans.started_at (D55)",
        sql: r#"
        -- D55: the schedule's clock starts when the user presses Start, not when the plan
        -- is generated. `started_at` is the unix time of that press. NULL = the plan is
        -- being signed (or fully signed) but its windows are placeholders: the scheduler
        -- never treats a signed tx of an un-started plan as due, never re-anchors it, and
        -- never flags it expired. Start moves every window forward by `now - created_at`
        -- (gaps and order preserved) and stamps this column in the same transaction.
        -- Plain ADD COLUMN, no rebuild.
        ALTER TABLE plans ADD COLUMN started_at INTEGER;
        -- Backfill rule: every plan that exists before this column does was driven under
        -- the old contract (the planner's clock started at generation and signing was the
        -- only gate), so it is ALREADY started — at its creation time, the anchor its
        -- windows were laid against. An in-flight migration keeps its windows and keeps
        -- broadcasting across the upgrade; nothing stalls, nothing shifts.
        UPDATE plans SET started_at = created_at WHERE started_at IS NULL;
    "#,
        backfill: None,
    },
    Migration {
        version: 12,
        name: "per-tx input total + fee persisted at build time (D56)",
        sql: r#"
        -- D56: every reader of a transaction's input total and fee resolved the spec's
        -- outpoints against the `utxos` rows the plan claimed — rows that
        -- `prune_confirmed_inputs` deletes once the tx is confirmed (audit §7 note 18), so
        -- a completed plan displayed `0 BTC` / `0 sats` (audit §7 notes 31/36). The unsigned
        -- PSBT the wallet builds carries every input's value (witness_utxo /
        -- non_witness_utxo) and every output — the numbers the signing device shows — so
        -- the engine now persists them here when the PSBT is recorded (re-set on every
        -- rebuild, NULL when the blob does not parse). NULL = unknown; a reader may fall
        -- back to the utxos rows for a never-built row and must otherwise say "unknown",
        -- never 0. Plain ADD COLUMN, no rebuild.
        ALTER TABLE planned_txs ADD COLUMN input_sats INTEGER;
        ALTER TABLE planned_txs ADD COLUMN fee_sats INTEGER;
        "#,
        // Backfill rule (Rust, same transaction — see `amounts::backfill_v12`): every
        // existing row with a PSBT blob takes input_sats / fee_sats from its NEWEST
        // parseable PSBT (the signed rows hold raw tx hex, which carries no input values,
        // so the unsigned PSBT beneath is the one that answers); rows without one stay NULL.
        backfill: Some(crate::amounts::backfill_v12),
    },
    Migration {
        version: 13,
        name: "plan output shape persisted (decision #13: whole coins or split)",
        sql: r#"
        -- Decision #13: a plan may be generated as WHOLE COINS (one output per coin, no
        -- amount splitting) instead of the default 1–4 output split. The shape is a
        -- property of the plan the Review step and the Dashboard must show on every
        -- visit, so it is a column, not an inference from the transaction shapes (a split
        -- plan over small coins at a low dial also has one output everywhere). Existing
        -- plans were all split. Plain ADD COLUMN, no rebuild.
        ALTER TABLE plans ADD COLUMN output_shape TEXT NOT NULL DEFAULT 'split';
        "#,
        backfill: None,
    },
    Migration {
        version: 14,
        name: "wallet account index: one active row per (role, script_type, account) (decision #14)",
        sql: r#"
        -- Decision #14 / D74: a seed holds coins on ANY BIP44 account, not only account 0,
        -- and the import used to pin every row to account 0 — a seed with coins on
        -- accounts 0 and 1 migrated account 0 and left account 1 behind, silently. Every
        -- wallet row now records the hardened account index its key sits at
        -- (m/purpose'/coin'/ACCOUNT'), and the active-set invariant (v7) becomes one row
        -- per (role, script_type, account). Existing rows were all imported at account 0 —
        -- the only account the pre-v14 import ever fetched — so the default is exact and
        -- no data is rewritten. Plain ADD COLUMN; the partial unique index is rebuilt.
        ALTER TABLE wallets ADD COLUMN account INTEGER NOT NULL DEFAULT 0;
        DROP INDEX idx_wallets_one_active;
        CREATE UNIQUE INDEX idx_wallets_one_active
            ON wallets(role, script_type, account) WHERE active = 1;
        "#,
        backfill: None,
    },
    Migration {
        version: 15,
        name: "plan smallest output persisted (decision #18 / D109)",
        sql: r#"
        -- D109: a split plan is made with a SMALLEST OUTPUT (default 50 000 sats = 0.0005 BTC:
        -- a coin under 0.001 BTC moves whole, no split output under the minimum). It is a
        -- property of the plan the Review step shows on every visit, so a column. NULL =
        -- a plan made before v15, with no floor beyond the dust limit. Plain ADD COLUMN.
        ALTER TABLE plans ADD COLUMN min_output_sats INTEGER;
        "#,
        backfill: None,
    },
    Migration {
        version: 16,
        name: "wallet import device persisted",
        sql: r#"
        -- The hardware wallet family a wallet was imported from (trezor, ledger, bitbox,
        -- coldcard, jade), so the destination's address check names the right device after a
        -- page reload. `source` cannot say it: every import through the browser is stored as
        -- 'trezor-browser', and other code reads that value. The server checks the value when
        -- it writes it. NULL = a pasted key, a multisig descriptor, or a wallet imported
        -- before v16. Plain ADD COLUMN.
        ALTER TABLE wallets ADD COLUMN device TEXT;
        "#,
        backfill: None,
    },
    Migration {
        version: 17,
        name: "plan notes persisted",
        sql: r#"
        -- What creating a plan had to say (see `plan_notes.rs`): where its fee came from and
        -- the rate, why there was no live estimate, the fee warning, the coins left out, the
        -- destination addresses passed over, and whether they were checked on the chain.
        -- `skipped_coins` and `stale_addresses_skipped` hold JSON. Written with the plan.
        -- All NULL = a plan made before v17: its facts are unknown. Plain ADD COLUMNs.
        ALTER TABLE plans ADD COLUMN fee_source TEXT;
        ALTER TABLE plans ADD COLUMN fee_sat_per_vb REAL;
        ALTER TABLE plans ADD COLUMN fee_note TEXT;
        ALTER TABLE plans ADD COLUMN fee_warning TEXT;
        ALTER TABLE plans ADD COLUMN skipped_coins TEXT;
        ALTER TABLE plans ADD COLUMN stale_addresses_skipped TEXT;
        ALTER TABLE plans ADD COLUMN address_freshness TEXT;
        "#,
        backfill: None,
    },
    Migration {
        version: 18,
        name: "key exposure per coin",
        sql: r#"
        -- Whether the public key of the coin's address can be read on the chain, as far as the
        -- read server shows: 1 = Key visible, 0 = Key hidden, NULL = Not known (a coin no scan
        -- has described since v18). Written with a scan's coin list only. Plain ADD COLUMN.
        ALTER TABLE utxos ADD COLUMN key_visible INTEGER;
        "#,
        backfill: None,
    },
    Migration {
        version: 19,
        name: "key-visible coins first, and what each send held",
        sql: r#"
        -- `key_visible_first`: the plan was made with the switch "Send key-visible coins
        -- first" (1) or without it (0; also every plan made before v19).
        ALTER TABLE plans ADD COLUMN key_visible_first INTEGER NOT NULL DEFAULT 0;
        -- The key exposure of the one address a send spends from, as the vault knew it when
        -- the plan was made: 'visible', 'hidden' or 'not_known'. Kept here because coin rows
        -- are deleted once their send confirms. NULL = a plan made before v19: no record.
        ALTER TABLE planned_txs ADD COLUMN key_exposure TEXT;
        "#,
        backfill: None,
    },
];

/// The highest schema version this build supports.
pub(crate) const LATEST_VERSION: u32 = MIGRATIONS[MIGRATIONS.len() - 1].version;
