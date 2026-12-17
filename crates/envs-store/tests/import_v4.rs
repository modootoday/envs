//! Section 12: version 4 catalogs built from the 0.6.0 vectors, imported end to end, and
//! every refusal and skip the section names.

mod common;
#[path = "../../envs-crypto/src/v4/json.rs"]
#[allow(dead_code)]
mod json;

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use common::{Temp, ident};
use envs_core::op::{Role, State, decode_entry};
use envs_crypto::identity::Identity;
use envs_crypto::kdf::sha256;
use envs_crypto::provider::{EnvsKek, KeyProvider, RecoveryCode};
use envs_crypto::v4;
use envs_crypto::{Key32, hex, random};
use envs_store::import_v4::{
    ImportError, ImportOptions, Plan, Report, SkipReason, Target, default_set_name, import_v4,
};
use envs_store::{ReadError, Selector, Session, Unlock};
use json::{Json, parse};
use rusqlite::{Connection, params};
use zeroize::Zeroizing;

const VECTORS: &str = include_str!("../../../vectors/v4/v4-vectors.json");
const NOW: &str = "2026-12-17T00:00:00.000Z";

/// The 0.x schema statements of versions 1 to 4, as envs 0.6.0 runs them.
const V4_SCHEMA: [&str; 13] = [
    "CREATE TABLE schema_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, catalog_id TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE TABLE sources (source_id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, alias TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, digest TEXT, added_at TEXT NOT NULL, last_seen_at TEXT, retired_at TEXT)",
    "CREATE TABLE alias_retired (alias TEXT PRIMARY KEY, source_id TEXT NOT NULL, retired_at TEXT NOT NULL)",
    "CREATE TABLE keys (key_hash BLOB PRIMARY KEY, first_seen_at TEXT NOT NULL)",
    "CREATE TABLE releases (revision_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, note TEXT)",
    "CREATE TABLE items (source_id TEXT NOT NULL REFERENCES sources (source_id), key_hash BLOB NOT NULL REFERENCES keys (key_hash), revision_id TEXT NOT NULL REFERENCES releases (revision_id), envelope BLOB NOT NULL, kek_version INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (source_id, key_hash, revision_id))",
    "CREATE INDEX items_by_revision ON items (revision_id)",
    "CREATE INDEX items_by_key ON items (key_hash)",
    "CREATE TABLE pointer (id INTEGER PRIMARY KEY CHECK (id = 1), revision_id TEXT NOT NULL REFERENCES releases (revision_id), updated_at TEXT NOT NULL)",
    "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, action TEXT NOT NULL, subject TEXT, detail TEXT)",
    "CREATE TABLE kek_history (version INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, retired_at TEXT)",
    "CREATE TABLE dek_wraps (wrap_id TEXT PRIMARY KEY, method TEXT NOT NULL CHECK (method IN ('kek', 'recovery')), salt BLOB NOT NULL, scrypt_n INTEGER NOT NULL, scrypt_r INTEGER NOT NULL, scrypt_p INTEGER NOT NULL, envelope BLOB NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, retired_at TEXT)",
    "CREATE TABLE watch_targets (target_id TEXT PRIMARY KEY, pattern TEXT NOT NULL UNIQUE, mode TEXT NOT NULL CHECK (mode IN ('include', 'exclude')), added_at TEXT NOT NULL)",
];
const V3_ALTER: &str = "ALTER TABLE keys ADD COLUMN sensitivity TEXT";
const V4_TEMPLATE: &str = "CREATE TABLE template_ref (name TEXT PRIMARY KEY, version INTEGER NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL, applied_at TEXT NOT NULL)";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Json {
    parse(VECTORS)
}

fn key_of(v: &Json, field: &str) -> Key32 {
    Key32::from_slice(&unhex(v.get(field).str())).unwrap()
}

fn kek() -> Key32 {
    key_of(&vectors(), "kek")
}

fn code_of(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

fn code() -> String {
    vectors().get("recovery_code").str().to_owned()
}

/// Seals an item as 0.x does; independent of the importer, through the AEAD crate itself.
fn seal_item(dek: &Key32, source_id: &str, hash: &[u8; 32], rev: &str, plain: &[u8]) -> Vec<u8> {
    let iv: [u8; 12] = random::bytes().unwrap();
    let mut out = b"ENVC".to_vec();
    out.push(1);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(12);
    out.extend_from_slice(&iv);
    let mut aad = out.clone();
    aad.extend_from_slice(&v4::item_context(source_id, hash, rev));
    let cipher = Aes256Gcm::new_from_slice(dek.expose()).unwrap();
    let body = cipher
        .encrypt(
            &Nonce::try_from(&iv[..]).unwrap(),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .unwrap();
    out.extend_from_slice(&body);
    out
}

/// A version 4 catalog with the vector wraps, built with plain SQLite as 0.x would.
struct V4 {
    conn: Connection,
    dek: Key32,
}

impl V4 {
    fn new(path: &Path, version: i64) -> Self {
        let conn = Connection::open(path).unwrap();
        for sql in V4_SCHEMA {
            conn.execute(sql, []).unwrap();
        }
        conn.execute(V3_ALTER, []).unwrap();
        conn.execute(V4_TEMPLATE, []).unwrap();
        conn.execute(
            "INSERT INTO schema_meta VALUES (1, ?1, 'catalog-1', '2025-01-01T00:00:00.000Z')",
            params![version],
        )
        .unwrap();
        let all = vectors();
        for w in all.get("wraps").list() {
            conn.execute(
                "INSERT INTO dek_wraps (wrap_id, method, salt, scrypt_n, scrypt_r, scrypt_p, envelope, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'x')",
                params![
                    w.get("wrap_id").str(),
                    w.get("method").str(),
                    unhex(w.get("salt").str()),
                    i64::try_from(w.get("n").num()).unwrap(),
                    i64::try_from(w.get("r").num()).unwrap(),
                    i64::try_from(w.get("p").num()).unwrap(),
                    unhex(w.get("envelope").str()),
                ],
            )
            .unwrap();
        }
        Self {
            conn,
            dek: key_of(&all, "dek"),
        }
    }

    fn source(&self, id: &str, alias: &str) -> &Self {
        self.conn
            .execute(
                "INSERT INTO sources (source_id, path, alias, kind, added_at) VALUES (?1, ?2, ?3, 'file', 'x')",
                params![id, format!("/p/{id}"), alias],
            )
            .unwrap();
        self
    }

    fn release(&self, rev: &str, created_at: &str) -> &Self {
        self.conn
            .execute(
                "INSERT INTO releases (revision_id, created_at) VALUES (?1, ?2)",
                params![rev, created_at],
            )
            .unwrap();
        self
    }

    fn pointer(&self, rev: &str) -> &Self {
        self.conn
            .execute(
                "INSERT INTO pointer (id, revision_id, updated_at) VALUES (1, ?1, 'x')",
                params![rev],
            )
            .unwrap();
        self
    }

    fn raw_item(&self, source_id: &str, hash: &[u8], rev: &str, envelope: &[u8]) -> &Self {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO keys (key_hash, first_seen_at) VALUES (?1, 'x')",
                params![hash],
            )
            .unwrap();
        self.conn
            .execute(
                "INSERT INTO items (source_id, key_hash, revision_id, envelope, kek_version, created_at) VALUES (?1, ?2, ?3, ?4, 1, 'x')",
                params![source_id, hash, rev, envelope],
            )
            .unwrap();
        self
    }

    /// An item `NAME=value` sealed with its correct key hash.
    fn item(&self, source_id: &str, rev: &str, name: &str, value: &[u8]) -> &Self {
        let hash = v4::name_mac(&self.dek, name);
        let mut plain = format!("{name}=").into_bytes();
        plain.extend_from_slice(value);
        let blob = seal_item(&self.dek, source_id, &hash, rev, &plain);
        self.raw_item(source_id, &hash, rev, &blob)
    }

    /// Every item of the vectors, with the blobs 0.6.0 wrote.
    fn vector_items(&self) -> &Self {
        for item in vectors().get("items").list() {
            self.raw_item(
                item.get("source_id").str(),
                &unhex(item.get("key_hash").str()),
                item.get("revision_id").str(),
                &unhex(item.get("blob").str()),
            );
        }
        self
    }
}

/// Three releases over two sources; the pointer is the middle one, as after a rollback.
fn standard(path: &Path) {
    let v = V4::new(path, 4);
    v.source("src-1", ".env")
        .source("src-2", "web/.env")
        .release("rev-1", "2025-01-01T00:00:00.000Z")
        .release("rev-2", "2025-02-01T00:00:00.000Z")
        .release("rev-3", "2025-03-01T00:00:00.000Z")
        .pointer("rev-2")
        .item("src-1", "rev-1", "API_TOKEN", b"old-value")
        .vector_items()
        .item("src-1", "rev-3", "API_TOKEN", b"newer-value")
        .item("src-1", "rev-3", "DATABASE_URL", b"postgres://u@h/db?a=b=c")
        .item("src-1", "rev-3", "EXTRA", b"only-new")
        .item("src-2", "rev-2", "PORT", b"8080");
}

fn file_hash(path: &Path) -> Option<[u8; 32]> {
    std::fs::read(path).ok().map(|b| sha256(&b))
}

fn wal_of(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push("-wal");
    PathBuf::from(p)
}

fn accept(_: &mut Plan) -> bool {
    true
}

fn dry(
    source: &Path,
    unlock: &dyn KeyProvider,
    confirm: &mut dyn envs_store::import_v4::Confirm,
) -> Result<Report, ImportError> {
    let id = ident();
    import_v4(
        source,
        ImportOptions {
            unlock,
            identity: &id,
            label: "importer",
            recovery_codes: 1,
            target: Target::DryRun,
        },
        confirm,
    )
}

fn read_value(s: &Session, id: &Identity, set: &str, name: &str, sel: Selector) -> Vec<u8> {
    s.read(Unlock::Identity(id), set, name, sel, NOW)
        .unwrap()
        .payload
        .value
        .to_vec()
}

#[test]
fn the_vector_catalog_imports_end_to_end_with_equal_digests() {
    let t = Temp::new("import-e2e");
    let src = t.path("catalog.db");
    standard(&src);
    let before = file_hash(&src);
    let out = t.path("v5.db");
    let id = ident();
    let kek = kek();
    let mut shown = None;
    let report = import_v4(
        &src,
        ImportOptions {
            unlock: &EnvsKek::new(kek.clone()),
            identity: &id,
            label: "importer",
            recovery_codes: 2,
            target: Target::Write {
                path: &out,
                trust: t.trust("trust"),
            },
        },
        &mut |plan: &mut Plan| {
            shown = Some(plan.clone());
            true
        },
    )
    .unwrap();
    assert_eq!(file_hash(&src), before);
    assert!(!wal_of(&src).exists());

    let plan = shown.unwrap();
    assert_eq!(plan.schema_version, 4);
    assert_eq!(plan.file_sha256, before.unwrap());
    let names: Vec<_> = plan.sets.iter().map(|s| s.set_name.as_str()).collect();
    assert_eq!(names, ["env", "web-.env"]);
    let revs: Vec<_> = plan
        .releases
        .iter()
        .map(|r| r.revision_id.as_str())
        .collect();
    assert_eq!(revs, ["rev-1", "rev-2", "rev-3"]);
    assert_eq!(plan.pointer.as_deref(), Some("rev-2"));
    assert_eq!(plan.skipped.len(), 0);

    assert!(!report.dry_run);
    assert_eq!(report.recovery_codes.0.len(), 2);
    let first = &report.sets[0];
    assert_eq!(
        (first.alias.as_str(), first.set_name.as_str()),
        (".env", "env")
    );
    assert_eq!(first.v4, first.v5);
    assert_eq!(first.v4.current.count, 2);
    assert_eq!(first.v4.history.count, 6);
    assert_eq!(report.sets[1].v4, report.sets[1].v5);
    assert_eq!(report.sets[1].v4.current.count, 1);

    // A fresh reader, from the file and the trust record the import made.
    let s = Session::open(&out, t.trust("trust"), report.genesis_hash.as_ref()).unwrap();
    let all = vectors();
    for item in all.get("items").list() {
        let value = read_value(&s, &id, "env", item.get("name").str(), Selector::Current);
        assert_eq!(value, unhex(item.get("value").str()));
    }
    assert_eq!(
        read_value(&s, &id, "env", "API_TOKEN", Selector::Number(1)),
        b"old-value"
    );
    let latest = s
        .read(
            Unlock::Identity(&id),
            "env",
            "API_TOKEN",
            Selector::Number(3),
            NOW,
        )
        .unwrap();
    assert_eq!(latest.payload.value.as_slice(), b"newer-value");
    let origin = latest.payload.origin.unwrap();
    assert_eq!(origin["import"], "v4");
    assert_eq!(origin["release"], "3");
    assert_eq!(origin["file_sha256"], hex::lower(&before.unwrap()));
    assert!(matches!(
        s.read(
            Unlock::Identity(&id),
            "env",
            "EXTRA",
            Selector::Current,
            NOW
        ),
        Err(ReadError::NoDefault)
    ));
    let states: Vec<State> = s
        .state()
        .secrets
        .values()
        .flat_map(|sec| sec.versions.iter().map(|v| v.state))
        .collect();
    assert_eq!(states.iter().filter(|s| **s == State::Enabled).count(), 3);
    assert_eq!(states.iter().filter(|s| **s == State::Disabled).count(), 4);
    owner_and_codes(&s, &id, &report);
}

/// The importing identity is the only owner, a root recipient, and signs every entry; the
/// fresh codes open the root and the 0.x code does not.
fn owner_and_codes(s: &Session, id: &Identity, report: &Report) {
    let fp = id.fingerprint();
    assert_eq!(s.state().role_of(&fp), Some(Role::Owner));
    assert_eq!(s.state().identities.len(), 1);
    for row in s.catalog().rows().unwrap() {
        assert_eq!(decode_entry(&row.entry).unwrap().signer, fp);
    }
    assert!(s.keys(Unlock::Identity(id)).unwrap().root().is_some());
    for code in &report.recovery_codes.0 {
        assert!(s.keys(Unlock::RecoveryCode(code)).unwrap().root().is_some());
    }
    assert!(s.keys(Unlock::RecoveryCode(&code())).is_err());
    assert_eq!(s.missing_blobs().unwrap().len(), 0);
    assert_eq!(s.unreferenced_blobs().unwrap().len(), 0);
    assert!(!format!("{report:?}").contains(report.recovery_codes.0[0].as_str()));
}

#[test]
fn every_vector_unlock_opens_and_a_dry_run_writes_nothing() {
    let t = Temp::new("import-unlocks");
    let src = t.path("catalog.db");
    standard(&src);
    let before = file_hash(&src);
    let kek = kek();
    let mut unlocks = vec![code()];
    for variant in vectors().get("recovery_code_variants").list() {
        unlocks.push(variant.str().to_owned());
    }
    let by_kek = dry(&src, &EnvsKek::new(kek.clone()), &mut accept).unwrap();
    assert!(by_kek.dry_run && by_kek.genesis_hash.is_none());
    assert_eq!(by_kek.recovery_codes.0.len(), 0);
    for c in &unlocks {
        let report = dry(&src, &RecoveryCode::new(code_of(c)), &mut accept).unwrap();
        assert_eq!(report.sets, by_kek.sets);
    }
    assert_eq!(file_hash(&src), before);
    let mut left: Vec<_> = std::fs::read_dir(&t.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["catalog.db"]);
}

#[test]
fn a_wal_is_read_from_the_copy_and_the_original_pair_is_untouched() {
    let t = Temp::new("import-wal");
    let live = t.path("live.db");
    let v = V4::new(&live, 4);
    v.conn
        .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    v.conn
        .query_row("PRAGMA wal_autocheckpoint = 0", [], |_| Ok(()))
        .unwrap();
    v.source("src-1", "app")
        .release("rev-1", "2025-01-01T00:00:00.000Z")
        .pointer("rev-1")
        .item("src-1", "rev-1", "IN_THE_WAL", b"v");
    // A crashed writer's pair: the main file and an uncheckpointed WAL.
    let src = t.path("catalog.db");
    std::fs::copy(&live, &src).unwrap();
    std::fs::copy(wal_of(&live), wal_of(&src)).unwrap();
    drop(v);
    let (main_before, wal_before) = (file_hash(&src), file_hash(&wal_of(&src)));
    assert!(wal_before.is_some());
    let kek = kek();
    let report = dry(&src, &EnvsKek::new(kek.clone()), &mut accept).unwrap();
    assert_eq!(report.sets[0].v5.current.count, 1);
    assert_eq!(file_hash(&src), main_before);
    assert_eq!(file_hash(&wal_of(&src)), wal_before);
}

#[test]
fn schemas_outside_1_to_4_and_foreign_schema_rows_are_refused() {
    let kek = kek();
    for version in [0, 5] {
        let t = Temp::new("import-version");
        let src = t.path("catalog.db");
        V4::new(&src, version);
        assert!(matches!(
            dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
            Err(ImportError::SchemaVersion(v)) if v == version
        ));
    }
    for extra in [
        "CREATE TABLE extra (a)",
        "CREATE VIEW v AS SELECT 1",
        "CREATE INDEX odd ON items (created_at)",
        "CREATE TRIGGER t AFTER INSERT ON audit BEGIN SELECT 1; END",
    ] {
        let t = Temp::new("import-schema");
        let src = t.path("catalog.db");
        V4::new(&src, 4).conn.execute(extra, []).unwrap();
        assert!(matches!(
            dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
            Err(ImportError::Source(_))
        ));
    }
    let t = Temp::new("import-column");
    let src = t.path("catalog.db");
    V4::new(&src, 4)
        .conn
        .execute("ALTER TABLE releases DROP COLUMN created_at", [])
        .unwrap();
    assert!(matches!(
        dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Source(_))
    ));
    let t = Temp::new("import-notdb");
    let src = t.path("catalog.db");
    std::fs::write(&src, b"not a database at all, just text").unwrap();
    assert!(dry(&src, &EnvsKek::new(kek.clone()), &mut accept).is_err());
}

#[test]
fn virtual_tables_and_hidden_columns_are_refused_under_allowed_names() {
    let kek = kek();
    for change in [
        "DROP TABLE watch_targets; CREATE VIRTUAL TABLE watch_targets USING fts5(a)",
        "DROP TABLE watch_targets; CREATE/**/VIRTUAL TABLE watch_targets USING fts5(a)",
        "ALTER TABLE releases ADD COLUMN g TEXT AS (upper(note))",
        "ALTER TABLE releases ADD COLUMN g TEXT AS (upper(note)) VIRTUAL",
    ] {
        let t = Temp::new("import-vtab");
        let src = t.path("catalog.db");
        standard(&src);
        Connection::open(&src)
            .unwrap()
            .execute_batch(change)
            .unwrap();
        assert!(
            matches!(
                dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
                Err(ImportError::Source(_))
            ),
            "{change}"
        );
    }
    // SQLite reads a blob root page as 0, so it must be refused before any module loads.
    let t = Temp::new("import-vtab-blob");
    let src = t.path("catalog.db");
    standard(&src);
    Connection::open(&src)
        .unwrap()
        .execute_batch(
            "DROP TABLE watch_targets; CREATE VIRTUAL TABLE watch_targets USING dbstat; \
             PRAGMA writable_schema = ON; \
             UPDATE sqlite_schema SET rootpage = CAST(char(48) AS BLOB) WHERE name = 'watch_targets'; \
             PRAGMA writable_schema = OFF",
        )
        .unwrap();
    assert!(matches!(
        dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Source("a table is a virtual table"))
    ));
}

#[test]
fn only_regular_files_up_to_the_size_cap_are_read() {
    let kek = kek();
    let t = Temp::new("import-regular");
    let src = t.path("catalog.db");
    standard(&src);
    let wal = wal_of(&src);
    std::fs::create_dir(&wal).unwrap();
    assert!(matches!(
        dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Source(_))
    ));
    std::fs::remove_dir(&wal).unwrap();
    // A sparse file: its length is past the cap without writing the bytes.
    let big = std::fs::File::create(&wal).unwrap();
    big.set_len(256 * 1024 * 1024 + 1).unwrap();
    drop(big);
    assert!(matches!(
        dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Source(_))
    ));
    std::fs::remove_file(&wal).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/dev/zero", &wal).unwrap();
        assert!(matches!(
            dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
            Err(ImportError::Source(_))
        ));
        std::fs::remove_file(&wal).unwrap();
    }
    assert!(matches!(
        dry(&t.dir, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Source(_))
    ));
    assert!(dry(&src, &EnvsKek::new(kek.clone()), &mut accept).is_ok());
}

#[test]
fn a_file_put_at_the_target_during_the_confirmation_survives() {
    let t = Temp::new("import-race");
    let src = t.path("catalog.db");
    standard(&src);
    let out = t.path("v5.db");
    let id = ident();
    let kek = kek();
    let result = import_v4(
        &src,
        ImportOptions {
            unlock: &EnvsKek::new(kek.clone()),
            identity: &id,
            label: "importer",
            recovery_codes: 1,
            target: Target::Write {
                path: &out,
                trust: t.trust("trust"),
            },
        },
        &mut |_: &mut Plan| {
            std::fs::write(&out, b"someone else").unwrap();
            true
        },
    );
    assert!(matches!(result, Err(ImportError::Store(_))));
    assert_eq!(std::fs::read(&out).unwrap(), b"someone else");
    assert_eq!(t.trust("trust").all().unwrap().len(), 0);
}

#[cfg(unix)]
#[test]
fn a_write_refused_by_the_trust_store_leaves_nothing_and_a_retry_works() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new("import-trust-refused");
    let src = t.path("catalog.db");
    standard(&src);
    let out = t.path("v5.db");
    let trust_dir = t.path("trust");
    let trust = t.trust("trust");
    let id = ident();
    let kek = kek();
    let write = |trust: envs_store::TrustStore| {
        import_v4(
            &src,
            ImportOptions {
                unlock: &EnvsKek::new(kek.clone()),
                identity: &id,
                label: "importer",
                recovery_codes: 1,
                target: Target::Write { path: &out, trust },
            },
            &mut accept,
        )
    };
    std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Rights that ignore modes, as root has, cannot show the refusal.
    if std::fs::write(trust_dir.join("probe"), b"").is_err() {
        assert!(matches!(write(trust.clone()), Err(ImportError::Store(_))));
        assert!(!out.exists());
    }
    std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_file(trust_dir.join("probe"));
    assert_eq!(trust.all().unwrap().len(), 0);
    write(trust.clone()).unwrap();
    assert!(out.exists());
    assert_eq!(trust.all().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn stale_scratch_directories_are_swept() {
    let temp = std::env::temp_dir();
    let tag = |b: u8| format!("envs-import-v4-{}", hex::lower(&[b; 12]));
    let stale = temp.join(tag(0xa5));
    let fresh = temp.join(tag(0x5a));
    for dir in [&stale, &fresh] {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir(dir).unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    std::fs::File::open(&stale)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let t = Temp::new("import-sweep");
    let src = t.path("catalog.db");
    standard(&src);
    let kek = kek();
    dry(&src, &EnvsKek::new(kek.clone()), &mut accept).unwrap();
    assert!(!stale.exists());
    assert!(fresh.exists());
    std::fs::remove_dir(&fresh).unwrap();
}

#[test]
fn bad_items_are_skipped_and_reported_and_the_import_goes_on() {
    let t = Temp::new("import-skips");
    let src = t.path("catalog.db");
    let v = V4::new(&src, 4);
    v.source("src-1", "app")
        .release("rev-1", "2025-01-01T00:00:00.000Z")
        .pointer("rev-1")
        .item("src-1", "rev-1", "GOOD", b"kept");
    let other = v4::name_mac(&v.dek, "OTHER");
    let forged = seal_item(&v.dek, "src-1", &other, "rev-1", b"API_TOKEN=x");
    v.raw_item("src-1", &other, "rev-1", &forged);
    v.raw_item("src-1", &[7; 32], "rev-1", b"ENVC not an envelope");
    let plain_hash = v4::name_mac(&v.dek, "NOEQ");
    let no_eq = seal_item(&v.dek, "src-1", &plain_hash, "rev-1", b"NOEQ");
    v.raw_item("src-1", &plain_hash, "rev-1", &no_eq);
    v.item("src-1", "rev-1", "1BAD", b"x");
    // A hostile or damaged file need not keep its foreign keys.
    v.conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
    v.item("src-9", "rev-1", "ORPHAN", b"x");
    v.item("src-1", "rev-9", "LOST", b"x");
    drop(v);
    let kek = kek();
    let report = dry(&src, &EnvsKek::new(kek.clone()), &mut accept).unwrap();
    let mut reasons: Vec<SkipReason> = report.skipped.iter().map(|s| s.reason).collect();
    reasons.sort_by_key(|r| r.describe());
    let mut want = vec![
        SkipReason::KeyHashMismatch,
        SkipReason::DoesNotOpen,
        SkipReason::NoEquals,
        SkipReason::InvalidName,
        SkipReason::UnknownSource,
        SkipReason::UnknownRelease,
    ];
    want.sort_by_key(|r| r.describe());
    assert_eq!(reasons, want);
    assert_eq!(report.sets[0].v5.current.count, 1);
    assert_eq!(report.sets[0].v4, report.sets[0].v5);
    let shown = format!("{report:?}");
    assert!(!shown.contains("kept") && !shown.contains("API_TOKEN"));
}

#[test]
fn unlock_failures_are_refused() {
    let t = Temp::new("import-unlock");
    let src = t.path("catalog.db");
    standard(&src);
    let wrong = Key32::from_bytes([9; 32]);
    assert!(matches!(
        dry(&src, &EnvsKek::new(wrong.clone()), &mut accept),
        Err(ImportError::Unlock)
    ));
    assert!(matches!(
        dry(
            &src,
            &RecoveryCode::new(code_of("ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-Z")),
            &mut accept
        ),
        Err(ImportError::Unlock)
    ));
    assert!(matches!(
        dry(
            &src,
            &RecoveryCode::new(code_of("not a code!")),
            &mut accept
        ),
        Err(ImportError::Crypto(_))
    ));
    Connection::open(&src)
        .unwrap()
        .execute(
            "UPDATE dek_wraps SET scrypt_n = 65536 WHERE method = 'recovery'",
            [],
        )
        .unwrap();
    assert!(matches!(
        dry(&src, &RecoveryCode::new(code_of(&code())), &mut accept),
        Err(ImportError::ScryptParams)
    ));
    let kek = kek();
    assert!(dry(&src, &EnvsKek::new(kek.clone()), &mut accept).is_ok());
    Connection::open(&src)
        .unwrap()
        .execute("UPDATE dek_wraps SET retired_at = 'x'", [])
        .unwrap();
    assert!(matches!(
        dry(&src, &EnvsKek::new(kek.clone()), &mut accept),
        Err(ImportError::Unlock)
    ));
}

#[test]
fn a_refused_pointer_writes_nothing_and_a_changed_one_is_what_is_written() {
    let t = Temp::new("import-pointer");
    let src = t.path("catalog.db");
    standard(&src);
    let out = t.path("v5.db");
    let id = ident();
    let kek = kek();
    let write = |confirm: &mut dyn envs_store::import_v4::Confirm| {
        import_v4(
            &src,
            ImportOptions {
                unlock: &EnvsKek::new(kek.clone()),
                identity: &id,
                label: "importer",
                recovery_codes: 1,
                target: Target::Write {
                    path: &out,
                    trust: t.trust("trust"),
                },
            },
            confirm,
        )
    };
    assert!(matches!(
        write(&mut |_: &mut Plan| false),
        Err(ImportError::Refused)
    ));
    assert!(!out.exists());
    assert!(matches!(
        write(&mut |p: &mut Plan| {
            p.sets[0].set_name = "Not Valid".to_owned();
            true
        }),
        Err(ImportError::Plan(_))
    ));
    assert!(matches!(
        write(&mut |p: &mut Plan| {
            p.pointer = Some("rev-404".to_owned());
            true
        }),
        Err(ImportError::Plan(_))
    ));
    assert!(!out.exists());

    // The user puts rev-3 first and moves the pointer to it; numbers follow that order.
    let report = write(&mut |p: &mut Plan| {
        p.releases.rotate_right(1);
        p.pointer = Some("rev-3".to_owned());
        p.sets[0].set_name = "app".to_owned();
        true
    })
    .unwrap();
    assert_eq!(report.sets[0].set_name, "app");
    assert_eq!(report.sets[0].v4, report.sets[0].v5);
    let s = Session::open(&out, t.trust("trust"), None).unwrap();
    assert_eq!(
        read_value(&s, &id, "app", "API_TOKEN", Selector::Current),
        b"newer-value"
    );
    assert_eq!(
        read_value(&s, &id, "app", "API_TOKEN", Selector::Number(1)),
        b"newer-value"
    );
    assert_eq!(
        read_value(&s, &id, "app", "EXTRA", Selector::Current),
        b"only-new"
    );
    assert!(matches!(
        s.read(
            Unlock::Identity(&id),
            "web-.env",
            "PORT",
            Selector::Current,
            NOW
        ),
        Err(ReadError::NoDefault)
    ));
    drop(s);
    assert!(matches!(write(&mut accept), Err(ImportError::Plan(_))));
}

#[test]
fn default_set_names_follow_section_12() {
    assert_eq!(default_set_name(".env"), "env");
    assert_eq!(default_set_name("Web/.ENV.local"), "web-.env.local");
    assert_eq!(default_set_name("--_x"), "x");
    assert_eq!(default_set_name("\u{65e5}\u{672c}"), "source");
    assert_eq!(default_set_name("..."), "source");
    assert_eq!(default_set_name(&"a".repeat(80)).len(), 63);

    let t = Temp::new("import-collide");
    let src = t.path("catalog.db");
    let long = "b".repeat(70);
    V4::new(&src, 4)
        .source("s1", "App")
        .source("s2", "app")
        .source("s3", "APP")
        .source("s4", &long)
        .source("s5", &format!("{long}x"));
    let kek = kek();
    let mut seen = None;
    dry(&src, &EnvsKek::new(kek.clone()), &mut |p: &mut Plan| {
        seen = Some(p.clone());
        true
    })
    .unwrap();
    let plan = seen.unwrap();
    let names: Vec<_> = plan.sets.iter().map(|s| s.set_name.clone()).collect();
    // Resolved in (alias, source_id) byte order: APP, App, app.
    assert_eq!(names[..3], ["app-2", "app-3", "app"]);
    assert_eq!(names[3], "b".repeat(63));
    assert_eq!(names[4], format!("{}-2", "b".repeat(61)));
    assert_eq!(plan.collisions.len(), 3);
}

/// Sources whose default names all collide, on one base and on one cut stem of 63 characters.
const COLLIDING: usize = if cfg!(debug_assertions) { 4000 } else { 16000 };
/// A loose bound for loaded CI machines; the scanning version took 179 s for 16000 sources.
const BOUND: std::time::Duration = std::time::Duration::from_secs(20);

#[test]
fn colliding_sources_and_many_releases_stay_linear() {
    let t = Temp::new("import-perf");
    let src = t.path("catalog.db");
    let v = V4::new(&src, 4);
    v.conn.execute_batch("BEGIN").unwrap();
    let long = "b".repeat(70);
    for i in 0..COLLIDING {
        // Every alias maps to the default name x, or to 63 b characters.
        let alias = if i % 2 == 0 {
            format!(
                "{}x",
                char::from_u32(0x100 + u32::try_from(i).unwrap()).unwrap()
            )
        } else {
            format!("{long}{i}")
        };
        v.source(&format!("s{i}"), &alias);
        v.release(&format!("r{i}"), "2025-01-01T00:00:00.000Z");
    }
    v.pointer("r0");
    for i in 1..COLLIDING / 8 {
        v.item(&format!("s{i}"), &format!("r{i}"), "KEY", b"v");
        v.item(&format!("s{i}"), "r0", "KEY", b"w");
    }
    v.conn.execute_batch("COMMIT").unwrap();
    drop(v);
    let kek = kek();

    let started = std::time::Instant::now();
    let mut names = Vec::new();
    let refused = dry(&src, &EnvsKek::new(kek.clone()), &mut |p: &mut Plan| {
        names = p.sets.iter().map(|s| s.set_name.clone()).collect();
        false
    });
    let planned = started.elapsed();
    assert!(matches!(refused, Err(ImportError::Refused)));
    let distinct: std::collections::HashSet<&String> = names.iter().collect();
    assert_eq!(distinct.len(), COLLIDING);
    assert!(names.iter().all(|n| n.len() <= 63));
    assert!(planned < BOUND, "plan took {planned:?}");

    let started = std::time::Instant::now();
    let report = dry(&src, &EnvsKek::new(kek.clone()), &mut accept).unwrap();
    let written = started.elapsed();
    assert_eq!(report.sets.len(), COLLIDING);
    assert!(report.sets.iter().all(|s| s.v4 == s.v5));
    assert!(written < BOUND * 3, "dry run took {written:?}");
    println!("plan {planned:?}, dry run {written:?} for {COLLIDING} sources");
}
