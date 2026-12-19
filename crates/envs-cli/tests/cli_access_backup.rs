use std::fs::{self, DirBuilder};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn private_temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-cli-access-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).expect("create private temp dir");
    dir
}

fn run_envs(state_dir: &Path, args: &[&str], stdin_data: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envs"));
    cmd.args(args)
        .env("ENVS_STATE_DIR", state_dir)
        .env_remove("ENVS_CATALOG")
        .env_remove("ENVS_IDENTITY")
        .env_remove("ENVS_KEK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn envs");
    if !stdin_data.is_empty() {
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait envs")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn must_ok(state_dir: &Path, args: &[&str], stdin_data: &str) -> String {
    let out = run_envs(state_dir, args, stdin_data);
    assert!(out.status.success(), "{args:?}: {}", stderr_str(&out));
    stdout_str(&out)
}

fn parse_pubkey(out: &str) -> (String, String, String) {
    let mut fp = None;
    let mut x = None;
    let mut e = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("fingerprint ") {
            fp = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("x25519 ") {
            x = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("ed25519 ") {
            e = Some(v.to_owned());
        }
    }
    (fp.expect("fp"), x.expect("x25519"), e.expect("ed25519"))
}

struct TestCatalog {
    root: PathBuf,
    state_owner: PathBuf,
    state_other: PathBuf,
    owner_id: PathBuf,
    other_id: PathBuf,
    cat_path: PathBuf,
}

impl TestCatalog {
    fn setup(label: &str) -> Self {
        let root = private_temp_dir(label);
        let state_owner = root.join("state-owner");
        let state_other = root.join("state-other");
        let owner_id = root.join("owner.id");
        let other_id = root.join("writer.id");
        let cat_path = root.join("catalog.sqlite");
        must_ok(
            &state_owner,
            &["identity", "new", "--plain", owner_id.to_str().unwrap()],
            "",
        );
        must_ok(
            &state_other,
            &["identity", "new", "--plain", other_id.to_str().unwrap()],
            "",
        );
        let cat = cat_path.to_str().unwrap();
        let own = owner_id.to_str().unwrap();
        must_ok(
            &state_owner,
            &["init", "--catalog", cat, "--identity", own],
            "",
        );
        Self {
            root,
            state_owner,
            state_other,
            owner_id,
            other_id,
            cat_path,
        }
    }

    fn owner(&self) -> &str {
        self.owner_id.to_str().unwrap()
    }

    fn other(&self) -> &str {
        self.other_id.to_str().unwrap()
    }

    fn cat(&self) -> &str {
        self.cat_path.to_str().unwrap()
    }

    fn owner_ok(&self, extra: &[&str], stdin_data: &str) -> String {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend(["--catalog", self.cat(), "--identity", self.owner()]);
        must_ok(&self.state_owner, &args, stdin_data)
    }

    fn trust_for_other(&self) {
        let trust = envs_store::TrustStore::new(&self.state_other.join("trust")).unwrap();
        let cat = envs_store::Catalog::open(&self.cat_path).unwrap();
        let rows = cat.rows().unwrap();
        let state = envs_store::replay(cat.catalog_id(), &rows).unwrap();
        trust
            .trust(&state.genesis_hash, Some(&self.cat_path))
            .unwrap();
    }

    fn other_out(&self, extra: &[&str], stdin_data: &str) -> Output {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend(["--catalog", self.cat(), "--identity", self.other()]);
        run_envs(&self.state_other, &args, stdin_data)
    }
}

impl Drop for TestCatalog {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn cli_grant_and_revoke_writer_access() {
    let ctx = TestCatalog::setup("grant-revoke");
    let pub_out = must_ok(&ctx.state_other, &["identity", "pubkey", ctx.other()], "");
    let (writer_fp, writer_x, writer_e) = parse_pubkey(&pub_out);
    ctx.owner_ok(&["grant", "--new-set", "prod"], "");
    ctx.owner_ok(
        &[
            "grant",
            "--x25519",
            &writer_x,
            "--ed25519",
            &writer_e,
            "--role",
            "writer",
            "--label",
            "ci-bot",
            "--set",
            "prod",
        ],
        "",
    );
    ctx.trust_for_other();
    let w_set = ctx.other_out(&["set", "API_KEY", "--set", "prod"], "TEST_VALUE_V1\n");
    assert!(w_set.status.success(), "{}", stderr_str(&w_set));
    let w_get = ctx.other_out(&["get", "API_KEY", "--raw", "--set", "prod"], "");
    assert!(w_get.status.success());
    assert_eq!(stdout_str(&w_get), "TEST_VALUE_V1");

    ctx.owner_ok(
        &["revoke", "--fingerprint", &writer_fp, "--set", "prod"],
        "",
    );
    ctx.owner_ok(&["set", "API_KEY", "--set", "prod"], "TEST_VALUE_V2\n");
    let blocked = ctx.other_out(&["get", "API_KEY", "--raw", "--set", "prod"], "");
    assert!(!blocked.status.success());
    ctx.owner_ok(&["revoke", "--fingerprint", &writer_fp], "");
}

#[test]
fn cli_root_recovery_passphrase_and_rotate() {
    let ctx = TestCatalog::setup("root-rotate");
    ctx.owner_ok(&["grant", "--new-set", "prod"], "");
    let rec = ctx.owner_ok(&["grant", "--recovery"], "");
    assert!(rec.starts_with("recovery code "));
    let mismatch = run_envs(
        &ctx.state_owner,
        &[
            "grant",
            "--passphrase",
            "--catalog",
            ctx.cat(),
            "--identity",
            ctx.owner(),
        ],
        "long-passphrase-one!!\nlong-passphrase-two!!\n",
    );
    assert_eq!(mismatch.status.code(), Some(2));
    assert!(!stderr_str(&mismatch).contains("long-passphrase"));
    ctx.owner_ok(
        &["grant", "--passphrase"],
        "very-strong-root-passphrase\nvery-strong-root-passphrase\n",
    );
    ctx.owner_ok(&["rotate", "--set", "prod"], "");
    let rot_root = ctx.owner_ok(&["rotate", "--root"], "");
    assert!(rot_root.contains("dropped 2 "), "{rot_root}");
}

#[test]
fn cli_backup_restore_trust_rollback_and_symlinks() {
    let ctx = TestCatalog::setup("backup-restore");
    let snap = ctx.root.join("snapshot.sqlite");
    let snap_s = snap.to_str().unwrap();
    let restored = ctx.root.join("restored.sqlite");
    let res_s = restored.to_str().unwrap();
    ctx.owner_ok(&["set", "DB_PASS"], "SNAP_SECRET_V1\n");
    must_ok(
        &ctx.state_owner,
        &["backup", "--catalog", ctx.cat(), "--to", snap_s],
        "",
    );
    assert_private_file(&snap);
    let dup = run_envs(
        &ctx.state_owner,
        &["backup", "--catalog", ctx.cat(), "--to", snap_s],
        "",
    );
    assert!(!dup.status.success());
    must_ok(
        &ctx.state_owner,
        &["backup", "--catalog", ctx.cat(), "--to", snap_s, "--force"],
        "",
    );
    let self_bak = run_envs(
        &ctx.state_owner,
        &[
            "backup",
            "--catalog",
            ctx.cat(),
            "--to",
            ctx.cat(),
            "--force",
        ],
        "",
    );
    assert!(!self_bak.status.success());
    assert!(stderr_str(&self_bak).contains("self-overwrite"));

    let untrusted = run_envs(&ctx.state_other, &["restore", snap_s, "--to", res_s], "");
    assert!(!untrusted.status.success());
    assert!(stderr_str(&untrusted).contains("pass --trust"));
    must_ok(
        &ctx.state_other,
        &["restore", snap_s, "--to", res_s, "--trust"],
        "",
    );
    assert_private_file(&restored);
    let got = must_ok(
        &ctx.state_other,
        &[
            "get",
            "DB_PASS",
            "--raw",
            "--catalog",
            res_s,
            "--identity",
            ctx.owner(),
        ],
        "",
    );
    assert_eq!(got, "SNAP_SECRET_V1");
    assert_rollback_and_symlink_guards(&ctx, &snap, &restored);
}

fn assert_private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn assert_rollback_and_symlink_guards(ctx: &TestCatalog, snap: &Path, restored: &Path) {
    let snap_s = snap.to_str().unwrap();
    let res_s = restored.to_str().unwrap();
    must_ok(
        &ctx.state_other,
        &[
            "set",
            "DB_PASS",
            "--catalog",
            res_s,
            "--identity",
            ctx.owner(),
        ],
        "SNAP_SECRET_V2\n",
    );
    let rollback = run_envs(
        &ctx.state_other,
        &["restore", snap_s, "--to", res_s, "--force"],
        "",
    );
    assert!(!rollback.status.success());
    assert!(stderr_str(&rollback).contains("rolled back"));

    #[cfg(unix)]
    {
        let link_snap = ctx.root.join("snap-link.sqlite");
        std::os::unix::fs::symlink(snap, &link_snap).unwrap();
        let r2 = ctx.root.join("r2.sqlite");
        let sym_in = run_envs(
            &ctx.state_other,
            &[
                "restore",
                link_snap.to_str().unwrap(),
                "--to",
                r2.to_str().unwrap(),
                "--trust",
            ],
            "",
        );
        assert!(!sym_in.status.success());
        let link_dst = ctx.root.join("dst-link.sqlite");
        std::os::unix::fs::symlink(restored, &link_dst).unwrap();
        let sym_out = run_envs(
            &ctx.state_other,
            &[
                "restore",
                snap_s,
                "--to",
                link_dst.to_str().unwrap(),
                "--force",
                "--trust",
            ],
            "",
        );
        assert!(!sym_out.status.success());
    }
}

#[test]
fn cli_access_and_backup_reject_invalid_cli_usage() {
    let root = private_temp_dir("usage");
    let state_dir = root.join("state");
    for bad in [
        &["grant"][..],
        &["grant", "--new-set", "prod", "--recovery"][..],
        &[
            "grant",
            "--x25519",
            &"0".repeat(64),
            "--ed25519",
            &"0".repeat(64),
            "--role",
            "owner",
            "--set",
            "prod",
        ][..],
        &["grant", "--x25519", "abcd"][..],
        &["revoke"][..],
        &[
            "revoke",
            "--fingerprint",
            &"a".repeat(52),
            "--set",
            "a",
            "--set",
            "b",
        ][..],
        &["rotate"][..],
        &["rotate", "--set", "a", "--set", "b"][..],
        &["rotate", "--set", "prod", "--root"][..],
        &["backup"][..],
        &["restore"][..],
        &["identity", "pubkey"][..],
    ] {
        let out = run_envs(&state_dir, bad, "");
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr_str(&out));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_backup_restore_handles_destroyed_blobs_and_expected_at_on_deleted_dest() {
    let ctx = TestCatalog::setup("destroyed-blobs");
    ctx.owner_ok(&["grant", "--new-set", "prod"], "");
    ctx.owner_ok(
        &["set", "DEAD_SECRET", "--set", "prod"],
        "TO_BE_DESTROYED\n",
    );
    let dead_blob_hash: Vec<u8> = rusqlite::Connection::open(ctx.cat())
        .unwrap()
        .query_row("SELECT hash FROM blobs LIMIT 1", [], |r| r.get(0))
        .unwrap();
    ctx.owner_ok(&["set", "ALIVE", "--set", "prod"], "STILL_HERE\n");
    assert_eq!(
        rusqlite::Connection::open(ctx.cat())
            .unwrap()
            .execute("DELETE FROM blobs WHERE hash = ?1", [&dead_blob_hash])
            .unwrap(),
        1
    );
    ctx.owner_ok(&["rotate", "--set", "prod", "--destroy-unreadable"], "");
    let snap = ctx.root.join("after-destroy.sqlite");
    must_ok(
        &ctx.state_owner,
        &[
            "backup",
            "--catalog",
            ctx.cat(),
            "--to",
            snap.to_str().unwrap(),
        ],
        "",
    );
    let restored = ctx.root.join("restored-destroyed.sqlite");
    must_ok(
        &ctx.state_other,
        &[
            "restore",
            snap.to_str().unwrap(),
            "--to",
            restored.to_str().unwrap(),
            "--trust",
        ],
        "",
    );
    let got = must_ok(
        &ctx.state_other,
        &[
            "get",
            "ALIVE",
            "--raw",
            "--set",
            "prod",
            "--catalog",
            restored.to_str().unwrap(),
            "--identity",
            ctx.owner(),
        ],
        "",
    );
    assert_eq!(got, "STILL_HERE");
    assert_corrupt_blob_and_deleted_dest_refused(&ctx, &snap, &restored);
}

fn assert_corrupt_blob_and_deleted_dest_refused(ctx: &TestCatalog, snap: &Path, restored: &Path) {
    let tampered = ctx.root.join("tampered-blob.sqlite");
    fs::copy(snap, &tampered).unwrap();
    rusqlite::Connection::open(&tampered)
        .unwrap()
        .execute("UPDATE blobs SET bytes = X'00'", [])
        .unwrap();
    let bad_blob = run_envs(
        &ctx.state_other,
        &[
            "restore",
            tampered.to_str().unwrap(),
            "--to",
            ctx.root.join("never.sqlite").to_str().unwrap(),
            "--trust",
        ],
        "",
    );
    assert!(!bad_blob.status.success());
    assert!(
        stderr_str(&bad_blob).contains("length or SHA-256 verification"),
        "{}",
        stderr_str(&bad_blob)
    );

    fs::remove_file(restored).unwrap();
    let other_cat = ctx.root.join("other-genesis.sqlite");
    must_ok(
        &ctx.state_owner,
        &[
            "init",
            "--catalog",
            other_cat.to_str().unwrap(),
            "--identity",
            ctx.owner(),
        ],
        "",
    );
    let other_snap = ctx.root.join("other-snap.sqlite");
    must_ok(
        &ctx.state_owner,
        &[
            "backup",
            "--catalog",
            other_cat.to_str().unwrap(),
            "--to",
            other_snap.to_str().unwrap(),
        ],
        "",
    );
    let replaced = run_envs(
        &ctx.state_other,
        &[
            "restore",
            other_snap.to_str().unwrap(),
            "--to",
            restored.to_str().unwrap(),
            "--trust",
        ],
        "",
    );
    assert!(!replaced.status.success());
    assert!(
        stderr_str(&replaced).contains("already holds trusted catalog"),
        "{}",
        stderr_str(&replaced)
    );
}
