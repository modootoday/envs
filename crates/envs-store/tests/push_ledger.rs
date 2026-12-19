use std::fs;
use std::path::PathBuf;

use envs_store::{CatalogEntryRef, DriftKind, PushLedger, PushLedgerEntry, StoreError};

fn temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-ledger-test-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    dir
}

fn entry(
    target_id: &str,
    scope: &str,
    name: &str,
    version_id: u64,
    keyed_digest: &str,
    pushed_at: &str,
) -> PushLedgerEntry {
    PushLedgerEntry {
        target_id: target_id.to_owned(),
        connector_name: "github-actions".to_owned(),
        connector_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        scope: scope.to_owned(),
        secret_name: name.to_owned(),
        version_id,
        keyed_digest: keyed_digest.to_owned(),
        pushed_at: pushed_at.to_owned(),
    }
}

fn cat_ref(secret_name: &str, version_id: u64, keyed_digest: &str) -> CatalogEntryRef {
    CatalogEntryRef {
        secret_name: secret_name.to_owned(),
        version_id,
        keyed_digest: keyed_digest.to_owned(),
    }
}

#[test]
fn push_ledger_persists_with_private_permissions_and_computes_all_drift_kinds() {
    let root = temp_dir("persist");
    let ledger_path = root.join("state/ledger.sqlite");

    let mut ledger = PushLedger::open(&ledger_path).expect("create push ledger");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ledger_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    ledger
        .record_push(&[
            entry(
                "repo:modootoday/envs",
                "repository",
                "API_KEY",
                1,
                "hmac:v1",
                "2026-12-19T12:00:00.000Z",
            ),
            entry(
                "repo:modootoday/envs",
                "repository",
                "DB_URL",
                2,
                "hmac:v2",
                "2026-12-19T12:00:00.000Z",
            ),
            entry(
                "repo:modootoday/envs",
                "repository",
                "OLD_FLAG",
                1,
                "hmac:old",
                "2026-12-19T12:00:00.000Z",
            ),
            // Different scope must not leak into "repository" query.
            entry(
                "repo:modootoday/envs",
                "environment:prod",
                "API_KEY",
                9,
                "hmac:prod",
                "2026-12-19T12:00:00.000Z",
            ),
        ])
        .expect("record initial pushes");

    // Reopen and append newer API_KEY push; latest row wins.
    drop(ledger);
    let mut reopened = PushLedger::open(&ledger_path).expect("reopen push ledger");
    reopened
        .record_push(&[entry(
            "repo:modootoday/envs",
            "repository",
            "API_KEY",
            2,
            "hmac:v2-new",
            "2026-12-19T12:05:00.000Z",
        )])
        .expect("record update push");

    let current = vec![
        cat_ref("API_KEY", 2, "hmac:v2-new"),
        cat_ref("DB_URL", 3, "hmac:v3"),
        cat_ref("NEW_TOKEN", 1, "hmac:new"),
    ];

    let report = reopened
        .drift("repo:modootoday/envs", "repository", &current)
        .expect("drift report");
    assert!(report.has_drift());
    assert_eq!(report.in_sync_count(), 1);
    assert_eq!(report.stale_count(), 1);
    assert_eq!(report.missing_count(), 1);
    assert_eq!(report.extra_count(), 1);

    assert_eq!(report.entries[0].secret_name, "API_KEY");
    assert_eq!(report.entries[0].kind, DriftKind::InSync);
    assert_eq!(report.entries[0].catalog_version, Some(2));
    assert_eq!(report.entries[0].ledger_version, Some(2));

    assert_eq!(report.entries[1].secret_name, "DB_URL");
    assert_eq!(report.entries[1].kind, DriftKind::Stale);
    assert_eq!(report.entries[1].catalog_version, Some(3));
    assert_eq!(report.entries[1].ledger_version, Some(2));

    assert_eq!(report.entries[2].secret_name, "NEW_TOKEN");
    assert_eq!(report.entries[2].kind, DriftKind::Missing);
    assert_eq!(report.entries[2].ledger_version, None);

    assert_eq!(report.entries[3].secret_name, "OLD_FLAG");
    assert_eq!(report.entries[3].kind, DriftKind::Extra);
    assert_eq!(report.entries[3].catalog_version, None);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let state_mode = fs::metadata(root.join("state"))
            .expect("state dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o700);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn push_ledger_isolates_targets_and_rejects_mixed_batches() {
    let mut ledger = PushLedger::open_in_memory().expect("in-memory ledger");
    ledger
        .record_push(&[
            entry(
                "repo:modootoday/envs",
                "repository",
                "API_KEY",
                1,
                "hmac:v1",
                "2026-12-19T12:00:00.000Z",
            ),
            entry(
                "repo:modootoday/other",
                "repository",
                "OTHER_KEY",
                1,
                "hmac:other",
                "2026-12-19T12:06:00.000Z",
            ),
        ])
        .expect("record two targets");

    let current = vec![cat_ref("API_KEY", 1, "hmac:v1")];
    let isolated = ledger
        .drift("repo:modootoday/envs", "repository", &current)
        .expect("isolated drift");
    assert_eq!(isolated.entries.len(), 1);
    assert_eq!(isolated.entries[0].kind, DriftKind::InSync);

    // Batch with [valid, invalid] must validate upfront and roll back cleanly.
    let err = ledger
        .record_push(&[
            entry(
                "batch-target",
                "repository",
                "GOOD_KEY",
                1,
                "hmac:1",
                "2026-12-19T12:00:00.000Z",
            ),
            entry(
                "batch-target",
                "repository",
                "BAD\x07KEY",
                1,
                "hmac:2",
                "2026-12-19T12:00:00.000Z",
            ),
        ])
        .expect_err("mixed batch must fail atomically");
    assert!(matches!(err, StoreError::Input(_)));
    let batch_report = ledger
        .drift("batch-target", "repository", &[])
        .expect("empty report");
    assert_eq!(batch_report.entries.len(), 0);
}

#[test]
fn push_ledger_refuses_wal_header_schema_tamper_and_bad_inputs() {
    let mut ledger = PushLedger::open_in_memory().expect("in-memory ledger");

    for bad in [
        entry(
            "",
            "repository",
            "API_KEY",
            1,
            "hmac:1",
            "2026-12-19T12:00:00.000Z",
        ),
        PushLedgerEntry {
            connector_digest: "not-sha256".to_owned(),
            ..entry(
                "target",
                "repository",
                "API_KEY",
                1,
                "hmac:1",
                "2026-12-19T12:00:00.000Z",
            )
        },
        PushLedgerEntry {
            connector_digest:
                "sha256:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".to_owned(),
            ..entry(
                "target",
                "repository",
                "API_KEY",
                1,
                "hmac:1",
                "2026-12-19T12:00:00.000Z",
            )
        },
        entry("target", "repository", "API_KEY", 1, "hmac:1", "not-a-date"),
        entry(
            "target",
            "repository",
            "API\0KEY",
            1,
            "hmac:1",
            "2026-12-19T12:00:00.000Z",
        ),
        entry(
            "target",
            "repository",
            "API\nKEY",
            1,
            "hmac:1",
            "2026-12-19T12:00:00.000Z",
        ),
        entry(
            "target",
            "repository",
            &"K".repeat(513),
            1,
            "hmac:1",
            "2026-12-19T12:00:00.000Z",
        ),
        entry(
            "target",
            "repository",
            "API_KEY",
            1_u64 << 53,
            "hmac:1",
            "2026-12-19T12:00:00.000Z",
        ),
    ] {
        let err = ledger
            .record_push(&[bad])
            .expect_err("invalid entry must fail");
        assert!(matches!(err, StoreError::Input(_)));
    }

    let dup = vec![
        CatalogEntryRef {
            secret_name: "DUP".to_owned(),
            version_id: 1,
            keyed_digest: "h1".to_owned(),
        },
        CatalogEntryRef {
            secret_name: "DUP".to_owned(),
            version_id: 2,
            keyed_digest: "h2".to_owned(),
        },
    ];
    let err = ledger
        .drift("target", "repository", &dup)
        .expect_err("duplicate catalog entry must fail");
    assert!(matches!(err, StoreError::Input(_)));
}

#[test]
fn push_ledger_refuses_wal_and_tamper_and_permissions() {
    let root = temp_dir("security");
    fs::create_dir_all(&root).expect("mkdir");
    for (idx, flag_offset) in [18usize, 19usize].into_iter().enumerate() {
        let fake_wal = root.join(format!("wal-{idx}.sqlite"));
        let mut header = vec![0u8; 64];
        header[flag_offset] = 2;
        fs::write(&fake_wal, header).expect("write fake wal header");
        let err = PushLedger::open(&fake_wal).expect_err("WAL header must be refused");
        assert!(matches!(err, StoreError::File(_)));
    }

    let wrong_schema = root.join("wrong.sqlite");
    let conn = rusqlite::Connection::open(&wrong_schema).expect("open sqlite");
    conn.execute("CREATE TABLE other (id INTEGER PRIMARY KEY) STRICT", [])
        .expect("create table");
    drop(conn);
    let err = PushLedger::open(&wrong_schema).expect_err("unexpected table must be refused");
    assert!(matches!(err, StoreError::File(_)));

    let missing_idx_path = root.join("missing-idx.sqlite");
    drop(PushLedger::open(&missing_idx_path).expect("seed ledger"));
    let tamper = rusqlite::Connection::open(&missing_idx_path).expect("tamper open");
    tamper
        .execute("DROP INDEX idx_push_ledger_lookup", [])
        .expect("drop index");
    drop(tamper);
    let err = PushLedger::open(&missing_idx_path).expect_err("missing index must be refused");
    assert!(matches!(err, StoreError::File(_)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let real_path = root.join("real.sqlite");
        drop(PushLedger::open(&real_path).expect("seed real ledger"));
        let link_path = root.join("link.sqlite");
        std::os::unix::fs::symlink(&real_path, &link_path).expect("symlink");
        let err = PushLedger::open(&link_path).expect_err("symlink ledger must be refused");
        assert!(matches!(err, StoreError::File(_)));

        fs::set_permissions(&real_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let err = PushLedger::open(&real_path).expect_err("group/world-readable ledger refused");
        assert!(matches!(err, StoreError::File(_)));
    }

    let _ = fs::remove_dir_all(&root);
}
