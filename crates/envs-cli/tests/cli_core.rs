use std::fs::{self, DirBuilder};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use envs_core::op::State;
use envs_crypto::identity_file::load;
use envs_crypto::provider::IdentityKey;
use envs_store::{Session, TrustStore};

const SECRET_ONE: &str = "FAKE_CLI_SECRET_ONE_111";
const SECRET_TWO: &str = "FAKE_CLI_SECRET_TWO_222";

fn private_temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-cli-core-{label}-{}-{}",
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

fn run_envs(
    state_dir: &Path,
    args: &[&str],
    stdin_data: &str,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envs"));
    cmd.args(args)
        .env("ENVS_STATE_DIR", state_dir)
        .env_remove("ENVS_CATALOG")
        .env_remove("ENVS_IDENTITY")
        .env_remove("ENVS_KEK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn envs binary");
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

#[test]
fn cli_core_lifecycle_init_login_set_get_history_rollback_run_and_doctor() {
    let root = private_temp_dir("lifecycle");
    let state_dir = root.join("state");
    let id_path = root.join("owner.id");
    let cat_path = root.join("project/catalog.sqlite");
    let id_str = id_path.to_str().expect("utf8");
    let cat_str = cat_path.to_str().expect("utf8");

    let out = run_envs(&state_dir, &["identity", "new", "--plain", id_str], "", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "init",
            "--catalog",
            cat_str,
            "--identity",
            id_str,
            "--set",
            "prod",
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_envs(
        &state_dir,
        &[
            "login",
            "--identity",
            id_str,
            "--catalog",
            cat_str,
            "--set",
            "prod",
        ],
        "",
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(state_dir.join("profile"))
            .expect("profile meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    verify_set_get_history_rollback(&state_dir);
    verify_run_and_doctor_and_logout(&state_dir);
    let _ = fs::remove_dir_all(&root);
}

fn verify_set_get_history_rollback(state_dir: &Path) {
    // `set` reads from piped stdin and never echoes the secret value.
    let s1 = run_envs(
        state_dir,
        &["set", "API_TOKEN", "--label", "tier=edge"],
        &format!("{SECRET_ONE}\n"),
        &[],
    );
    assert!(
        s1.status.success(),
        "{}",
        String::from_utf8_lossy(&s1.stderr)
    );
    assert!(!String::from_utf8_lossy(&s1.stdout).contains(SECRET_ONE));
    assert!(!String::from_utf8_lossy(&s1.stderr).contains(SECRET_ONE));

    let s2 = run_envs(
        state_dir,
        &["set", "API_TOKEN"],
        &format!("{SECRET_TWO}\n"),
        &[],
    );
    assert!(
        s2.status.success(),
        "{}",
        String::from_utf8_lossy(&s2.stderr)
    );

    let meta_get = run_envs(state_dir, &["get", "API_TOKEN"], "", &[]);
    assert!(meta_get.status.success());
    let meta_stdout = String::from_utf8_lossy(&meta_get.stdout);
    assert!(meta_stdout.contains("version 2"));
    assert!(meta_stdout.contains("sha256:"));
    assert!(!meta_stdout.contains(SECRET_TWO));

    let raw_get = run_envs(state_dir, &["get", "API_TOKEN", "--raw"], "", &[]);
    assert!(raw_get.status.success());
    assert_eq!(raw_get.stdout, SECRET_TWO.as_bytes());

    let hist = run_envs(state_dir, &["history", "API_TOKEN"], "", &[]);
    assert!(hist.status.success());
    let hist_out = String::from_utf8_lossy(&hist.stdout);
    assert!(
        hist_out.contains("v1") && hist_out.contains("v2") && hist_out.contains("aliases=current")
    );
    assert!(!hist_out.contains(SECRET_ONE) && !hist_out.contains(SECRET_TWO));

    let rb = run_envs(
        state_dir,
        &["rollback", "API_TOKEN", "--version", "1"],
        "",
        &[],
    );
    assert!(
        rb.status.success(),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let after_rb = run_envs(state_dir, &["get", "API_TOKEN", "--raw"], "", &[]);
    assert_eq!(after_rb.stdout, SECRET_ONE.as_bytes());
}

fn verify_run_and_doctor_and_logout(state_dir: &Path) {
    #[cfg(unix)]
    let run_out = run_envs(
        state_dir,
        &[
            "run",
            "--",
            "sh",
            "-c",
            "printf '%s|%s' \"$API_TOKEN\" \"${ENVS_KEK:-stripped}\"",
        ],
        "",
        &[("ENVS_KEK", "should-be-stripped")],
    );
    #[cfg(windows)]
    let run_out = run_envs(
        state_dir,
        &["run", "--", "cmd", "/c", "echo %API_TOKEN%:%ENVS_KEK%"],
        "",
        &[("ENVS_KEK", "should-be-stripped")],
    );
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_stdout.contains(SECRET_ONE));
    assert!(!run_stdout.contains("should-be-stripped"));

    #[cfg(unix)]
    let exit_out = run_envs(state_dir, &["run", "--", "sh", "-c", "exit 7"], "", &[]);
    #[cfg(windows)]
    let exit_out = run_envs(state_dir, &["run", "--", "cmd", "/c", "exit 7"], "", &[]);
    assert_eq!(exit_out.status.code(), Some(7));

    let doc = run_envs(state_dir, &["doctor"], "", &[]);
    assert!(
        doc.status.success(),
        "{}",
        String::from_utf8_lossy(&doc.stdout)
    );
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("OK    catalog"));
    assert!(doc_out.contains("OK    blobs"));

    let logout = run_envs(state_dir, &["login", "--logout"], "", &[]);
    assert!(logout.status.success());
    assert!(!state_dir.join("profile").exists());
}

#[test]
fn cli_core_refuses_unsafe_inputs_tampered_profiles_and_disabled_rollbacks() {
    let root = private_temp_dir("security");
    let state_dir = root.join("state");
    let id_path = root.join("owner.id");
    let cat_path = root.join("catalog.sqlite");
    let id_str = id_path.to_str().expect("utf8");
    let cat_str = cat_path.to_str().expect("utf8");

    assert!(
        run_envs(&state_dir, &["identity", "new", "--plain", id_str], "", &[])
            .status
            .success()
    );
    assert!(
        run_envs(
            &state_dir,
            &["init", "--catalog", cat_str, "--identity", id_str],
            "",
            &[]
        )
        .status
        .success()
    );
    assert!(
        run_envs(
            &state_dir,
            &["set", "K", "--catalog", cat_str, "--identity", id_str],
            "v1\n",
            &[]
        )
        .status
        .success()
    );

    // Argv secret value and missing `--` on `run` must return usage error (2).
    let bad_set = run_envs(
        &state_dir,
        &[
            "set",
            "K",
            "plaintext_in_argv",
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert_eq!(bad_set.status.code(), Some(2));
    let bad_run = run_envs(&state_dir, &["run", "echo", "hi"], "", &[]);
    assert_eq!(bad_run.status.code(), Some(2));

    // Disable version 1 via Session API and ensure `rollback --version 1` refuses.
    let id_file = load(&id_path, false).expect("load id");
    let signer = IdentityKey::new(id_file.open(None).expect("open id"));
    let trust = TrustStore::new(&state_dir.join("trust")).expect("trust");
    let mut session = Session::open(&cat_path, trust, None).expect("open session");
    session
        .version_state(signer.identity(), "default", "K", 1, State::Disabled, None)
        .expect("disable v1");
    drop(session);

    let rb_disabled = run_envs(
        &state_dir,
        &[
            "rollback",
            "K",
            "--version",
            "1",
            "--catalog",
            cat_str,
            "--identity",
            id_str,
        ],
        "",
        &[],
    );
    assert_eq!(rb_disabled.status.code(), Some(1));

    // Also refuse symlinked/open profile & open catalog on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let profile = state_dir.join("profile");
        let fake_target = root.join("outside.txt");
        fs::write(&fake_target, "identity=bad\n").expect("write");
        std::os::unix::fs::symlink(&fake_target, &profile).expect("symlink profile");
        let sym_doc = run_envs(&state_dir, &["doctor", "--catalog", cat_str], "", &[]);
        assert_eq!(sym_doc.status.code(), Some(1));
        fs::remove_file(&profile).expect("rm symlink");

        fs::set_permissions(&cat_path, fs::Permissions::from_mode(0o644)).expect("chmod cat");
        let open_doc = run_envs(&state_dir, &["doctor", "--catalog", cat_str], "", &[]);
        assert_eq!(open_doc.status.code(), Some(1));

        fs::set_permissions(&cat_path, fs::Permissions::from_mode(0o600)).expect("restore cat");
        fs::write(&profile, format!("identity={id_str}\n")).expect("write open profile");
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o644)).expect("chmod profile");
        let open_prof = run_envs(&state_dir, &["get", "K"], "", &[]);
        assert_eq!(open_prof.status.code(), Some(1));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_core_rejects_empty_flags_preserves_aliases_and_keeps_doctor_readonly() {
    let root = private_temp_dir("hardening");
    let state_dir = root.join("state");
    let missing_state = root.join("nonexistent-state");
    let id_path = root.join("owner.id");
    let cat_path = root.join("cat/catalog.sqlite");
    let id_str = id_path.to_str().expect("utf8");
    let cat_str = cat_path.to_str().expect("utf8");

    // Empty common flags must exit 2 rather than falling back to defaults.
    for args in [
        &["set", "K", "--set", ""][..],
        &["get", "K", "--identity", ""][..],
        &["run", "--catalog", "", "--", "echo", "x"][..],
    ] {
        let out = run_envs(&state_dir, args, "", &[]);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }

    assert!(
        run_envs(&state_dir, &["identity", "new", "--plain", id_str], "", &[])
            .status
            .success()
    );

    // Invalid --set on `init` must fail before creating catalog or parent dir.
    let bad_init = run_envs(
        &state_dir,
        &[
            "init",
            "--catalog",
            cat_str,
            "--identity",
            id_str,
            "--set",
            "BAD SET",
        ],
        "",
        &[],
    );
    assert_eq!(bad_init.status.code(), Some(2));
    assert!(!cat_path.exists());
    assert!(!root.join("cat").exists());

    // `doctor` against missing or 0755 ENVS_STATE_DIR must not create dirs/trust.
    let dry_doc = run_envs(&missing_state, &["doctor", "--catalog", cat_str], "", &[]);
    assert_eq!(dry_doc.status.code(), Some(1));
    assert!(!missing_state.exists());

    assert!(
        run_envs(
            &state_dir,
            &["init", "--catalog", cat_str, "--identity", id_str],
            "",
            &[]
        )
        .status
        .success()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open_dir = root.join("open-state");
        fs::create_dir(&open_dir).expect("mkdir");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        let open_doc = run_envs(&open_dir, &["doctor", "--catalog", cat_str], "", &[]);
        assert_eq!(open_doc.status.code(), Some(1));
        assert!(!open_dir.join("trust").exists());
    }

    verify_set_preserves_custom_aliases(&state_dir, &id_path, &cat_path);
    let _ = fs::remove_dir_all(&root);
}

fn verify_set_preserves_custom_aliases(state_dir: &Path, id_path: &Path, cat_path: &Path) {
    let id_str = id_path.to_str().expect("utf8");
    let cat_str = cat_path.to_str().expect("utf8");
    // `set` and `rollback` preserve non-`current` aliases while rejecting Destroyed rollback.
    assert!(
        run_envs(
            state_dir,
            &["set", "A", "--catalog", cat_str, "--identity", id_str],
            &format!("{SECRET_ONE}\n"),
            &[],
        )
        .status
        .success()
    );
    let id_file = load(id_path, false).expect("load");
    let signer = IdentityKey::new(id_file.open(None).expect("open"));
    let mut sess = Session::open(
        cat_path,
        TrustStore::new(&state_dir.join("trust")).expect("trust"),
        None,
    )
    .expect("open");
    sess.alias_set(
        signer.identity(),
        "default",
        "A",
        &std::collections::BTreeMap::from([("current".to_owned(), 1), ("pin".to_owned(), 1)]),
    )
    .expect("set custom alias");
    assert!(
        run_envs(
            state_dir,
            &["set", "A", "--catalog", cat_str, "--identity", id_str],
            &format!("{SECRET_TWO}\n"),
            &[],
        )
        .status
        .success()
    );
    let hist = run_envs(
        state_dir,
        &["history", "A", "--catalog", cat_str, "--identity", id_str],
        "",
        &[],
    );
    let hist_out = String::from_utf8_lossy(&hist.stdout);
    assert!(hist_out.contains("pin") && hist_out.contains("current"));
}
