//! Milestone 1 verification gate: encrypted-store round-trip tests.
//!
//! Covers: create+open, schema presence, idempotent re-open, wrong-passphrase rejection,
//! foreign-key enforcement, and CHECK constraints on the per-UTXO state machine.

use store::{Error, PlanNotes, SkippedCoins, SkippedGroup, Store};

/// Create a fresh store at a temp path, return (dir, db_path). The dir is kept alive by the
/// caller (dropping it deletes the files).
fn temp_db() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("longship.db");
    (dir, db)
}

#[test]
fn create_then_reopen_with_same_passphrase() {
    let (_dir, db) = temp_db();
    {
        let s = Store::open(&db, "correct horse battery staple").expect("create");
        assert_eq!(s.schema_version().unwrap(), 19, "fresh DB migrates to latest (v19: +key-visible coins first)");
    }
    // Re-open with the same passphrase must succeed and be idempotent.
    let s = Store::open(&db, "correct horse battery staple").expect("reopen");
    assert_eq!(s.schema_version().unwrap(), 19, "re-open does not re-migrate");
}

#[test]
fn salt_sidecar_is_written_on_create() {
    let (_dir, db) = temp_db();
    let _s = Store::open(&db, "pw").expect("create");
    // salt_path appends ".salt" to the full db file name.
    let salt = db.parent().unwrap().join("longship.db.salt");
    let text = std::fs::read_to_string(&salt).expect("salt sidecar exists");
    // P3 format: versioned header + KDF params + hex salt (not raw bytes).
    let mut lines = text.split('\n');
    assert_eq!(lines.next(), Some("SMKDF1"), "sidecar magic");
    let header = lines.next().unwrap_or("");
    let parts: Vec<u32> = header.split_whitespace().map(|v| v.parse().unwrap()).collect();
    assert_eq!(parts.len(), 3, "KDF params present");
    assert!(parts[0] >= 19_456, "m-cost at least the OWASP minimum, got {}", parts[0]);
    assert_eq!(lines.next().unwrap_or("").len(), 32, "salt is 16 bytes hex-encoded");
}

#[test]
fn wrong_passphrase_is_rejected_without_oracle() {
    let (_dir, db) = temp_db();
    let _s = Store::open(&db, "right-password").expect("create");
    match Store::open(&db, "wrong-password") {
        Err(Error::Open(msg)) => {
            // Must NOT reveal whether it was the passphrase or corruption.
            assert!(
                msg.contains("incorrect passphrase or corrupt"),
                "generic message, got: {msg}"
            );
        }
        Err(other) => panic!("expected Error::Open, got {other:?}"),
        Ok(_) => panic!("wrong passphrase must not open the store"),
    }
}

#[test]
fn all_spec_tables_exist() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    for table in [
        "wallets",
        "utxos",
        "plans",
        "planned_txs",
        "psbts",
        "addresses",
        "events",
        "schema_migrations",
    ] {
        let n: i64 = s
            .conn()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                [table],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1, "table {table} should exist");
    }
}

#[test]
fn foreign_keys_are_enforced() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    // Insert a planned_tx referencing a non-existent plan -> must fail (FK on).
    let res = s.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec) VALUES (999, 1, '{}')",
        [],
    );
    assert!(res.is_err(), "FK violation must be rejected");
}

#[test]
fn planned_tx_state_check_constraint() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    // Need a valid plan first.
    s.conn()
        .execute("INSERT INTO plans (dial) VALUES (5)", [])
        .unwrap();
        let bad = s.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (1, 1, '{}', 'bogus')",
        [],
    );
    assert!(bad.is_err(), "invalid state must be rejected by CHECK");

    let good = s.conn().execute(
        "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (1, 1, '{}', 'queued')",
        [],
    );
    assert!(good.is_ok(), "valid state accepted");
}

#[test]
fn wallet_role_is_constrained_to_old_or_new() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    let bad = s.conn().execute(
        "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('middle','x','wpkh','xpub')",
        [],
    );
    assert!(bad.is_err(), "role must be old|new");
}

/// Regression (found live in the wizard E2E): the v4 planned_txs rebuild (copy → DROP →
/// rename, to widen the state CHECK with `conflicted`) must succeed on a vault that
/// ALREADY has psbts rows referencing planned_txs — the implicit DELETE inside DROP
/// TABLE trips the FK otherwise. The migration defers FK checks to COMMIT; this test
/// reproduces the exact operation shape against a populated parent+child pair.
#[test]
fn v4_table_rebuild_survives_existing_child_rows() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");

    // Parent + child rows (the shape any mid-migration vault has).
    s.conn()
        .execute("INSERT INTO plans (dial, privacy_score, notes, status) VALUES (5, 0.5, 'n', 'approved')", [])
        .unwrap();
    s.conn()
        .execute(
            "INSERT INTO planned_txs (plan_id, seq, spec, state) VALUES (1, 0, '{}', 'signed')",
            [],
        )
        .unwrap();
    s.conn()
        .execute(
            "INSERT INTO psbts (planned_tx_id, kind, psbt_base64) VALUES (1, 'signed', 'deadbeef')",
            [],
        )
        .unwrap();

    // The exact v4 SQL, under the same FK-off recipe migrate() uses (pragma must be
    // outside the transaction — it's a no-op inside one).
    s.conn().execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    let tx = s.conn().unchecked_transaction().unwrap();
    tx.execute_batch(
        r#"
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
    )
    .expect("rebuild must not trip the psbts FK");
    tx.commit().unwrap();
    s.conn().execute_batch("PRAGMA foreign_keys = ON;").unwrap();

    // Child row still points at the copied parent; new state value now legal.
    let n: i64 = s
        .conn()
        .query_row("SELECT count(*) FROM psbts p JOIN planned_txs t ON t.id = p.planned_tx_id", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1, "child rows still resolve after rebuild");
    s.conn()
        .execute("UPDATE planned_txs SET state='conflicted' WHERE id=1", [])
        .expect("conflicted is a legal state post-v4");
}

#[test]
fn secure_erase_removes_db_and_salt() {
    let (_dir, db) = temp_db();
    let salt = db.parent().unwrap().join("longship.db.salt");
    {
        let s = Store::open(&db, "pw").expect("create");
        s.conn()
            .execute("INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')", [])
            .unwrap();
        assert!(db.exists() && salt.exists());
        s.secure_erase(&db).expect("erase");
    }
    assert!(!db.exists(), "db file deleted");
    assert!(!salt.exists(), "salt sidecar deleted");
}

/// The plaintext list hint (`<db>.meta`) names the vault's network: an erase that left it
/// behind would leave a trace of a vault that no longer exists.
#[test]
fn secure_erase_removes_the_list_hint() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    let hint = store::VaultHint { network: Some("Bitcoin".into()), last_opened_at: Some(1) };
    store::write_hint(&db, &hint).unwrap();
    assert!(store::hint_path(&db).exists());
    let report = s.secure_erase(&db).expect("erase");
    assert!(!store::hint_path(&db).exists(), "hint deleted");
    assert!(report.overwritten.contains(&store::hint_path(&db)), "{report:?}");
}

/// P3.3: erase must also take journal siblings and the plaintext psbt-exports/ directory.
#[test]
fn secure_erase_removes_journal_and_exports() {
    let (_dir, db) = temp_db();
    let parent = db.parent().unwrap();
    let s = Store::open(&db, "pw").expect("create");
    // Simulate a crash-orphaned journal + an exported PSBT.
    std::fs::write(parent.join("longship.db-journal"), b"orphan").unwrap();
    std::fs::create_dir_all(parent.join("psbt-exports")).unwrap();
    std::fs::write(parent.join("psbt-exports/tx-1.psbt"), b"cHNidP8...").unwrap();
    std::fs::create_dir_all(parent.join("psbt-exports/plan-2")).unwrap();
    std::fs::write(parent.join("psbt-exports/plan-2/tx-2.psbt"), b"cHNidP8...").unwrap();
    let report = s.secure_erase(&db).expect("erase");
    assert!(!parent.join("longship.db-journal").exists(), "journal removed");
    assert!(!parent.join("psbt-exports").exists(), "exports dir removed, subdirectories included (R7)");
    assert!(report.fully_overwritten() && report.left_behind.is_empty(), "{report:?}");
}

#[test]
fn utxo_spent_in_plan_defaults_to_unspent() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").expect("create");
    s.conn()
        .execute(
            "INSERT INTO wallets (role, descriptor, script_type, source) VALUES ('old','d','wpkh','xpub')",
            [],
        )
        .unwrap();
    s.conn()
        .execute(
            "INSERT INTO utxos (outpoint, wallet_id, address, script_type, amount_sats)
             VALUES ('aa:0', 1, 'addr', 'wpkh', 50000)",
            [],
        )
        .unwrap();
    let spent: i64 = s
        .conn()
        .query_row(
            "SELECT spent_in_plan FROM utxos WHERE outpoint='aa:0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(spent, 0, "new UTXO starts unspent-in-plan");
}

/// Vault compatibility across the rename: nothing a vault is made of changes.
/// Pins the literal sidecar suffixes (`.salt`, `.meta`, `.resume`) and the saved key's
/// first line (`SMRESUME1`), and verifies a saved key written with `SMRESUME1` before the
/// rename is still read.
#[test]
fn vault_compatibility_pins_sidecar_suffixes_and_resume_magic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("legacy.db");
    let (s, key) = Store::create_keyed(&db, "pw").expect("create vault");
    let hint = store::VaultHint { network: Some("Bitcoin".into()), last_opened_at: Some(1) };
    store::write_hint(&db, &hint).unwrap();

    // Literal sidecar suffixes beside `<name>.db`.
    let salt_path = dir.path().join("legacy.db.salt");
    assert!(salt_path.exists(), "expected .salt sidecar at {}", salt_path.display());
    assert_eq!(store::hint_path(&db), dir.path().join("legacy.db.meta"));
    assert!(store::hint_path(&db).exists(), "expected .meta sidecar");
    let resume_path = store::resume_key_path(&db);
    assert_eq!(resume_path, dir.path().join("legacy.db.resume"));

    // A saved key written with the pre-rename SMRESUME1 header is read back verbatim.
    let expected_key = [0x42u8; 32];
    let hex_key = "42".repeat(32);
    std::fs::write(&resume_path, format!("SMRESUME1\n{hex_key}\n")).unwrap();
    let loaded = store::read_resume_key(&db).expect("read SMRESUME1 saved key").expect("key present");
    assert_eq!(*loaded, expected_key);

    // Writing a new saved key keeps the SMRESUME1 header verbatim and reopens the vault.
    drop(s);
    store::write_resume_key(&db, &key).unwrap();
    let written = std::fs::read_to_string(&resume_path).unwrap();
    assert_eq!(written.lines().next(), Some("SMRESUME1"));
    let loaded = store::read_resume_key(&db).unwrap().unwrap();
    Store::open_with_key(&db, &loaded).expect("vault opens with read saved key");
}

/// Plans 1 to `n`, with nothing but a dial. By SQL: the engine writes plan rows, the store has
/// no call for it.
fn insert_plans(s: &Store, n: i64) {
    for id in 1..=n {
        s.conn().execute("INSERT INTO plans (id, dial) VALUES (?1, 5)", [id]).unwrap();
    }
}

/// First-box-run follow-ups 04: what creating a plan had to say is kept with the plan and
/// reads back the same after the vault is closed and opened again, each plan its own.
#[test]
fn plan_notes_are_kept_per_plan_across_a_reopen() {
    let (_dir, db) = temp_db();
    let full = PlanNotes {
        fee_source: "fallback".into(),
        fee_sat_per_vb: 5.0,
        fee_note: Some("electrum fee estimate unavailable (refused)".into()),
        fee_warning: Some("fees of 1300 sats are 10.8% of the 12000 sats".into()),
        skipped_coins: SkippedCoins {
            uneconomical: SkippedGroup { sats: 2600, outpoints: vec!["bb:0".into(), "cc:0".into()], on_planned_address: vec!["cc:0".into()] },
            unconfirmed: SkippedGroup { sats: 300_000, outpoints: vec!["uu:0".into()], ..Default::default() },
            not_selected: SkippedGroup { sats: 40_000, outpoints: vec!["nn:0".into()], ..Default::default() },
        },
        address_freshness: "unchecked".into(),
        stale_addresses_skipped: vec!["bcrt1qused".into()],
    };
    let plain = PlanNotes {
        fee_source: "live".into(),
        fee_sat_per_vb: 0.168,
        fee_note: None,
        fee_warning: None,
        skipped_coins: SkippedCoins::default(),
        address_freshness: "checked".into(),
        stale_addresses_skipped: vec![],
    };
    {
        let s = Store::open(&db, "pw").unwrap();
        insert_plans(&s, 3);
        s.save_plan_notes(1, &full).unwrap();
        s.save_plan_notes(2, &plain).unwrap();
    }
    let s = Store::open(&db, "pw").unwrap();
    assert_eq!(s.plan_notes(1).unwrap(), Some(full));
    assert_eq!(s.plan_notes(2).unwrap(), Some(plain));
    assert_eq!(s.plan_notes(3).unwrap(), None, "a plan nothing was kept for");
}

/// The notes of a plan made before the coins of one address moved together (0.1.1) still
/// read: the coins it left out, and nothing about shared addresses.
#[test]
fn plan_notes_kept_by_an_older_version_still_read() {
    let (_dir, db) = temp_db();
    let s = Store::open(&db, "pw").unwrap();
    insert_plans(&s, 1);
    // By SQL: no code writes the older form any more.
    s.conn().execute(
        r#"UPDATE plans SET fee_source = 'live', fee_sat_per_vb = 2.0, stale_addresses_skipped = '[]', address_freshness = 'checked',
           skipped_coins = '{"uneconomical":{"sats":600,"outpoints":["bb:0"]},"unconfirmed":{"sats":0,"outpoints":[]}}'"#, []).unwrap();
    assert_eq!(s.plan_notes(1).unwrap().unwrap().skipped_coins, SkippedCoins {
        uneconomical: SkippedGroup { sats: 600, outpoints: vec!["bb:0".into()], ..Default::default() },
        ..Default::default()
    });
}
