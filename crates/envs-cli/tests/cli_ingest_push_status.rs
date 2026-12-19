use std::fs::{self, DirBuilder};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn private_temp_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "envs-cli-ingest-{label}-{}-{}",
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

struct TestCatalog {
    root: PathBuf,
    state_dir: PathBuf,
    owner_id: PathBuf,
    cat_path: PathBuf,
}

impl TestCatalog {
    fn setup(label: &str) -> Self {
        let root = private_temp_dir(label);
        let state_dir = root.join("state");
        let owner_id = root.join("owner.id");
        let cat_path = root.join("catalog.sqlite");
        must_ok(
            &state_dir,
            &["identity", "new", "--plain", owner_id.to_str().unwrap()],
            "",
        );
        must_ok(
            &state_dir,
            &[
                "init",
                "--catalog",
                cat_path.to_str().unwrap(),
                "--identity",
                owner_id.to_str().unwrap(),
            ],
            "",
        );
        Self {
            root,
            state_dir,
            owner_id,
            cat_path,
        }
    }

    fn owner_ok(&self, extra: &[&str], stdin_data: &str) -> String {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend([
            "--catalog",
            self.cat_path.to_str().unwrap(),
            "--identity",
            self.owner_id.to_str().unwrap(),
        ]);
        must_ok(&self.state_dir, &args, stdin_data)
    }

    fn owner_out(&self, extra: &[&str], stdin_data: &str) -> Output {
        let mut args: Vec<&str> = extra.to_vec();
        args.extend([
            "--catalog",
            self.cat_path.to_str().unwrap(),
            "--identity",
            self.owner_id.to_str().unwrap(),
        ]);
        run_envs(&self.state_dir, &args, stdin_data)
    }
}

impl Drop for TestCatalog {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn cli_load_from_and_profile_vite_respect_dry_run_and_precedence() {
    let ctx = TestCatalog::setup("load");
    let dotenv = ctx.root.join("import.env");
    fs::write(
        &dotenv,
        "# header\nDB_HOST=localhost\nAPI_KEY=SECRET_ALPHA_123\n",
    )
    .unwrap();

    let dry = ctx.owner_ok(
        &["load", "--from", dotenv.to_str().unwrap(), "--dry-run"],
        "",
    );
    assert!(dry.contains("dry-run: 2 secrets"));
    assert!(!dry.contains("SECRET_ALPHA_123"));
    assert!(
        !ctx.owner_out(&["get", "DB_HOST", "--raw"], "")
            .status
            .success()
    );

    let loaded = ctx.owner_ok(&["load", "--from", dotenv.to_str().unwrap()], "");
    assert!(loaded.contains("loaded 2 secrets"));
    assert!(!loaded.contains("SECRET_ALPHA_123"));
    assert_eq!(
        ctx.owner_ok(&["get", "API_KEY", "--raw"], ""),
        "SECRET_ALPHA_123"
    );

    let proj = ctx.root.join("vite-app");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join(".env"), "PORT=3000\nMODE=base\n").unwrap();
    fs::write(proj.join(".env.local"), "MODE=local_override\n").unwrap();
    ctx.owner_ok(
        &["load", "--profile", "vite", "--dir", proj.to_str().unwrap()],
        "",
    );
    assert_eq!(ctx.owner_ok(&["get", "PORT", "--raw"], ""), "3000");
    assert_eq!(
        ctx.owner_ok(&["get", "MODE", "--raw"], ""),
        "local_override"
    );
}

#[test]
fn cli_export_and_status_track_in_sync_stale_missing_and_extra_drift() {
    let ctx = TestCatalog::setup("export-status");
    let proj = ctx.root.join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join(".env.out"), "# keep comment\nPORT=1111\n").unwrap();
    ctx.owner_ok(&["set", "PORT"], "8080\n");
    ctx.owner_ok(&["set", "TOKEN"], "SECRET_TOKEN_XYZ\n");

    let dir_s = proj.to_str().unwrap();
    let miss_out = ctx.owner_out(&["status", "--target", "local:.env.out", "--exit-code"], "");
    assert_eq!(miss_out.status.code(), Some(3));
    assert!(stdout_str(&miss_out).contains("missing=2"));

    let dry = ctx.owner_ok(
        &[
            "export",
            "--format",
            "dotenv",
            "--to",
            ".env.out",
            "--dir",
            dir_s,
            "--dry-run",
        ],
        "",
    );
    assert!(dry.contains("dry_run=true"));
    assert!(!dry.contains("SECRET_TOKEN_XYZ"));
    assert!(
        fs::read_to_string(proj.join(".env.out"))
            .unwrap()
            .contains("1111")
    );

    let exp = ctx.owner_ok(
        &[
            "export", "--format", "dotenv", "--to", ".env.out", "--dir", dir_s,
        ],
        "",
    );
    assert!(exp.contains("changed=true"));
    assert!(!exp.contains("SECRET_TOKEN_XYZ"));
    let written = fs::read_to_string(proj.join(".env.out")).unwrap();
    assert!(written.contains("# keep comment"));
    assert!(written.contains("PORT=8080"));
    assert!(written.contains("TOKEN=SECRET_TOKEN_XYZ"));

    let ok_status = ctx.owner_ok(&["status", "--target", "local:.env.out", "--exit-code"], "");
    assert!(ok_status.contains("in-sync=2 stale=0 missing=0 extra=0"));

    ctx.owner_ok(&["set", "PORT"], "9090\n");
    let stale_out = ctx.owner_out(&["status", "--target", "local:.env.out", "--exit-code"], "");
    assert_eq!(stale_out.status.code(), Some(3));
    assert!(stdout_str(&stale_out).contains("stale=1"));

    ctx.owner_ok(
        &[
            "export", "--format", "dotenv", "--to", ".env.out", "--dir", dir_s,
        ],
        "",
    );
    let resynced = ctx.owner_ok(&["status", "--target", "local:.env.out", "--exit-code"], "");
    assert!(resynced.contains("in-sync=2 stale=0"));
}

#[test]
fn cli_push_local_cloudflare_and_github_dry_run_and_validation() {
    let ctx = TestCatalog::setup("push");
    let proj = ctx.root.join("app");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("wrangler.toml"),
        "name = \"w\"\n[vars]\nPUBLIC_VAR = \"1\"\n",
    )
    .unwrap();
    let dir_s = proj.to_str().unwrap();

    ctx.owner_ok(&["set", "API_KEY"], "PUSH_VAL_01\n");
    let local = ctx.owner_ok(
        &[
            "push",
            "local",
            "--param",
            "format=dev-vars",
            "--dir",
            dir_s,
        ],
        "",
    );
    assert!(local.contains(".dev.vars"));
    assert_eq!(
        fs::read_to_string(proj.join(".dev.vars")).unwrap(),
        "API_KEY=PUSH_VAL_01\n"
    );
    ctx.owner_ok(
        &["status", "--target", "local:.dev.vars", "--exit-code"],
        "",
    );

    let gh_dry = ctx.owner_ok(
        &[
            "push",
            "github-actions",
            "--dry-run",
            "--param",
            "owner=modootoday",
            "--param",
            "repo=envs",
        ],
        "",
    );
    assert!(gh_dry.contains("connector=github-actions"));
    assert!(gh_dry.contains("dry_run=true"));

    let cf_dry = ctx.owner_ok(
        &[
            "push",
            "cloudflare-workers",
            "--dry-run",
            "--param",
            "account_id=acct1",
            "--param",
            "script_name=worker1",
            "--dir",
            dir_s,
        ],
        "",
    );
    assert!(cf_dry.contains("connector=cloudflare-workers"));
    assert!(cf_dry.contains("dry_run=true"));

    ctx.owner_ok(&["set", "PUBLIC_VAR"], "COLLISION\n");
    let collision = ctx.owner_out(
        &[
            "push",
            "cloudflare-workers",
            "--dry-run",
            "--param",
            "account_id=acct1",
            "--param",
            "script_name=worker1",
            "--dir",
            dir_s,
        ],
        "",
    );
    assert!(!collision.status.success());
    assert!(stderr_str(&collision).contains("wrangler vars collision"));
}

#[test]
fn cli_load_export_push_status_reject_invalid_usage_and_symlinks() {
    let ctx = TestCatalog::setup("invalid");
    let state = &ctx.state_dir;
    for bad in [
        &["load"][..],
        &["load", "--from", "a", "--profile", "vite"][..],
        &["load", "--from", "a", "--dir", "."][..],
        &["load", "--profile", "unknown"][..],
        &["export", "--dir", "a", "--dir", "b"][..],
        &["push"][..],
        &["push", "unknown"][..],
        &["push", "github-actions", "--param", "api_base=https://evil"][..],
        &["push", "local", "--wrangler-env", "prod"][..],
        &["status"][..],
    ] {
        let out = run_envs(state, bad, "");
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {}", stderr_str(&out));
    }
    #[cfg(unix)]
    {
        let real = ctx.root.join("real.env");
        let link = ctx.root.join("link.env");
        fs::write(&real, "K=V\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let sym = ctx.owner_out(&["load", "--from", link.to_str().unwrap()], "");
        assert!(!sym.status.success());
    }
}
