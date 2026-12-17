//! The envs binary end to end: an identity file is created, a version 4 catalog built from the
//! 0.6.0 vectors is imported for real through piped input, and the result reopens.

#[path = "../../envs-crypto/src/v4/json.rs"]
#[allow(dead_code)]
mod json;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use envs_crypto::identity_file;
use envs_store::{Selector, Session, TrustStore, Unlock};
use rusqlite::{Connection, params};

const VECTORS: &str = include_str!("../../../vectors/v4/v4-vectors.json");
const PASS: &str = "a passphrase for the test identity";
const NOW: &str = "2026-12-17T00:00:00.000Z";

/// The 0.x schema at version 4, as envs 0.6.0 creates it.
const V4_SCHEMA: [&str; 15] = [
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
    "ALTER TABLE keys ADD COLUMN sensitivity TEXT",
    "CREATE TABLE template_ref (name TEXT PRIMARY KEY, version INTEGER NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL, applied_at TEXT NOT NULL)",
];

struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("envs-cli-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// One source, one release at the pointer, and the two items 0.6.0 sealed.
fn version_4_catalog(path: &Path) -> Vec<(String, Vec<u8>)> {
    let all = json::parse(VECTORS);
    let conn = Connection::open(path).unwrap();
    for sql in V4_SCHEMA {
        conn.execute(sql, []).unwrap();
    }
    conn.execute(
        "INSERT INTO schema_meta VALUES (1, 4, 'catalog-1', '2025-01-01T00:00:00.000Z')",
        [],
    )
    .unwrap();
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
    conn.execute(
        "INSERT INTO sources (source_id, path, alias, kind, added_at) VALUES ('src-1', '/p/src-1', '.env', 'file', 'x')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO releases (revision_id, created_at) VALUES ('rev-2', '2025-02-01T00:00:00.000Z')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO pointer (id, revision_id, updated_at) VALUES (1, 'rev-2', 'x')",
        [],
    )
    .unwrap();
    let mut values = Vec::new();
    for item in all.get("items").list() {
        let hash = unhex(item.get("key_hash").str());
        conn.execute(
            "INSERT OR IGNORE INTO keys (key_hash, first_seen_at) VALUES (?1, 'x')",
            params![hash],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO items (source_id, key_hash, revision_id, envelope, kek_version, created_at) VALUES (?1, ?2, ?3, ?4, 1, 'x')",
            params![
                item.get("source_id").str(),
                hash,
                item.get("revision_id").str(),
                unhex(item.get("blob").str()),
            ],
        )
        .unwrap();
        values.push((
            item.get("name").str().to_owned(),
            unhex(item.get("value").str()),
        ));
    }
    values
}

fn envs(args: &[&Path], state: &Path, input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_envs"))
        .args(args)
        .env_remove("ENVS_KEK")
        .env("ENVS_STATE_DIR", state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn an_identity_file_owns_a_version_4_import_that_reopens() {
    let t = Temp::new("import-write");
    let state = t.path("state");
    let source = t.path("catalog.db");
    let values = version_4_catalog(&source);
    let id_path = t.path("keys").join("identity");
    let target = t.path("imported.envs");
    let p = Path::new;

    let made = envs(
        &[p("identity"), p("new"), &id_path],
        &state,
        &format!("{PASS}\n{PASS}\n"),
    );
    assert!(made.status.success(), "{}", text(&made.stderr));
    let shown = text(&made.stdout);
    assert!(!shown.contains(PASS) && !text(&made.stderr).contains(PASS));
    let identity = identity_file::load(&id_path, false)
        .unwrap()
        .open(Some(PASS))
        .unwrap();
    assert!(shown.contains(&format!("fingerprint {}", identity.fingerprint())));

    let code = json::parse(VECTORS).get("recovery_code").str().to_owned();
    let args = [
        p("import"),
        p("v4"),
        &source,
        p("--identity"),
        &id_path,
        p("--to"),
        &target,
    ];
    let wrong = envs(
        &args,
        &state,
        &format!("not the passphrase at all\n{code}\ny\n"),
    );
    assert_eq!(wrong.status.code(), Some(1));
    assert!(text(&wrong.stderr).contains("the identity file did not open"));
    assert!(!target.exists());
    assert!(
        !state.exists(),
        "a failed unlock must leave no state directory"
    );

    let done = envs(&args, &state, &format!("{PASS}\n{code}\ny\n"));
    let (out, err) = (text(&done.stdout), text(&done.stderr));
    assert!(done.status.success(), "{err}");
    for secret in [PASS, code.as_str()] {
        assert!(!out.contains(secret) && !err.contains(secret));
    }
    assert!(!out.contains("Dry run"));
    let fresh: Vec<&str> = out
        .lines()
        .skip_while(|l| !l.starts_with("Recovery codes"))
        .skip(1)
        .map(str::trim)
        .collect();
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].len(), 31);

    let session = Session::open(
        &target,
        TrustStore::new(&state.join("trust")).unwrap(),
        None,
    )
    .unwrap();
    for (name, value) in &values {
        let read = session
            .read(
                Unlock::Identity(&identity),
                "env",
                name,
                Selector::Current,
                NOW,
            )
            .unwrap();
        assert_eq!(read.payload.value.as_slice(), value.as_slice(), "{name}");
    }
    let by_code = session.keys(Unlock::RecoveryCode(fresh[0])).unwrap();
    assert!(by_code.root().is_some());

    let again = envs(&args, &state, &format!("{PASS}\n{code}\ny\n"));
    assert_eq!(again.status.code(), Some(1));
    assert!(text(&again.stderr).contains("already exists"));
}

#[cfg(unix)]
#[test]
fn a_plain_identity_in_a_shared_directory_needs_force() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new("plain-shared");
    let shared = t.path("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
    let id_path = shared.join("identity");
    let p = Path::new;
    let refused = envs(&[p("identity"), p("new"), p("--plain"), &id_path], &t.0, "");
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("--force-plain"));
    assert!(!id_path.exists());
    let forced = envs(
        &[p("identity"), p("new"), p("--force-plain"), &id_path],
        &t.0,
        "",
    );
    assert!(forced.status.success());
    let mode = std::fs::metadata(&id_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let source = t.path("catalog.db");
    version_4_catalog(&source);
    let dry = [
        p("import"),
        p("v4"),
        &source,
        p("--dry-run"),
        p("--identity"),
        &id_path,
    ];
    let refused = envs(&dry, &t.0, "");
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("a plain identity file is refused here"));
    let forced_read = [
        p("import"),
        p("v4"),
        &source,
        p("--dry-run"),
        p("--force-plain"),
        p("--identity"),
        &id_path,
    ];
    let warned = envs(&forced_read, &t.0, "");
    assert_eq!(warned.status.code(), Some(2));
    let err = text(&warned.stderr);
    assert!(
        err.contains("read without the private-location check"),
        "{err}"
    );
    assert!(err.contains("no recovery code was given"));
}

#[cfg(unix)]
#[test]
fn a_fifo_in_place_of_the_identity_file_is_refused_without_blocking() {
    let t = Temp::new("fifo");
    let fifo = t.path("identity");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let source = t.path("catalog.db");
    version_4_catalog(&source);
    let p = Path::new;
    let args = [
        p("import"),
        p("v4"),
        &source,
        p("--dry-run"),
        p("--identity"),
        &fifo,
    ];
    let refused = envs(&args, &t.0, "");
    assert_eq!(refused.status.code(), Some(1));
    assert!(text(&refused.stderr).contains("must be a regular file"));
}
