use std::io::{BufRead, Write};
use std::process::ExitCode;

use crate::keychain::Keychain;
use crate::secret::TerminalPrompt;
use crate::state::StateDir;
use crate::{
    access, backup, broker_cmd, catalog_inspect, doctor, hub_cmd, identity, import, ingest_cmd,
    login, mcp_cmd, push_cmd, run_cmd, secret_ops,
};

const HELP: &str = "envs: one encrypted catalog for every env file\n\n\
Usage: envs [--version | --help]\n       \
envs identity new [--plain | --force-plain] <path>\n       \
envs identity pubkey [--force-plain] <identity file | keychain:fingerprint>\n       \
envs identity keychain add [--force-plain] <identity file>\n       \
envs identity keychain remove <fingerprint>\n       \
envs login --identity <src> [--catalog <path>] [--set <name>] [--force-plain]\n       \
envs login --logout\n       \
envs init [--catalog <path>] [--identity <src>] [--label <name>] [--set <name>] [--force-plain]\n       \
envs set <name> [--set <set>] [--label <k=v>]... [--expires-at <rfc3339>] [common]\n       \
envs get <name> [--set <set>] [--version <n>] [--raw] [common]\n       \
envs history <name> [--set <set>] [common]\n       \
envs rollback <name> --version <n> [--set <set>] [common]\n       \
envs load (--from <file> [--dialect <name>] | --profile <name> [--dir <root>] [--target <name>]) [--set <set>] [--dry-run] [common]\n       \
envs export [--format <fmt>] [--to <rel-path>] [--dir <root>] [--scope <scope>] [--set <set>] [--dry-run] [common]\n       \
envs push <local|cloudflare-workers|github-actions> [--param <k=v>]... [--dir <root>] [--wrangler-env <name>] [--set <set>] [--dry-run] [common]\n       \
envs status --target <target_id> [--scope <scope>] [--set <set>] [--exit-code] [common]\n       \
envs grant (--new-set <set> | --x25519 <hex> --ed25519 <hex> [--set <set>]... | --fingerprint <fp> --set <set>... | --fingerprint <fp> --role <r> | --root-owner <fp> | --recovery | --passphrase) [common]\n       \
envs revoke --fingerprint <fp> [--set <set>] [--destroy-unreadable] [common]\n       \
envs rotate (--set <set> [--revoke <fp>]... | --root) [--destroy-unreadable] [common]\n       \
envs backup --to <snapshot> [--catalog <path>] [--force]\n       \
envs restore <snapshot> [--to <catalog> | --catalog <path>] [--force] [--trust]\n       \
envs run [--set <set>] [--oidc github --catalog <uuid> --policy <uuid> [--broker <url>] [--key <name>]...] [common] -- <command> [args...]\n       \
envs broker <opt-in|policy|run|audit|doctor> ...\n       \
envs catalog inspect [--set <name>] [--json] [common]\n       \
envs hub <auth|link|push|pull|status|refresh|schedule|oidc|webhook|audit> ...\n       \
envs mcp plan <list|show|approve|reject> ...\n       \
envs doctor [--catalog <path>]\n       \
envs import v4 <catalog.db> --identity <file> --to <new catalog>\n       \
envs import v4 <catalog.db> --dry-run\n\n\
Common options: [--catalog <path>] [--identity <src>] [--force-plain]\n";

/// `ENVS_KEK` as found in the environment.
#[derive(Debug, Default)]
pub enum Kek {
    #[default]
    Unset,
    Text(zeroize::Zeroizing<String>),
    /// Set, but not UTF-8: refused, never treated as unset.
    NotUnicode,
}

/// `ENVS_HUB_BEARER_TOKEN` as found in the environment.
#[derive(Debug, Default)]
pub enum BearerTokenEnv {
    #[default]
    Unset,
    Text(zeroize::Zeroizing<String>),
    /// Set, but not UTF-8: refused, never treated as unset.
    NotUnicode,
}

/// What the command reads from outside its arguments.
#[derive(Debug, Default)]
pub struct Env {
    /// `ENVS_KEK`, which opens a version 4 catalog only.
    pub kek: Kek,
    /// Reads secrets without echo; set only when standard input is a terminal.
    pub terminal: Option<TerminalPrompt>,
    /// The user's local state directory, which holds trust records.
    pub state_dir: StateDir,
    /// The OS keychain; `None` in a build without the os-keychain feature.
    pub keychain: Option<Box<dyn Keychain>>,
    /// `ENVS_CATALOG` default catalog path override.
    pub catalog: Option<String>,
    /// `ENVS_IDENTITY` default identity source override.
    pub identity: Option<String>,
    /// `ENVS_HUB_BEARER_TOKEN` bearer token override for Hub v2 authentication.
    pub hub_bearer_token: BearerTokenEnv,
    /// `ACTIONS_ID_TOKEN_REQUEST_URL` endpoint inside GitHub Actions for OIDC JWT minting.
    pub actions_id_token_request_url: Option<String>,
    /// `ACTIONS_ID_TOKEN_REQUEST_TOKEN` bearer token inside GitHub Actions for OIDC JWT minting.
    pub actions_id_token_request_token: BearerTokenEnv,
    /// `ENVS_BROKER_ORIGIN` default workload broker base URL override.
    pub broker_origin: Option<String>,
}

pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(first) = args.next() else {
        return write_ok(out, HELP);
    };
    match first.as_str() {
        "--version" | "-V" => write_ok(out, &format!("envs {}\n", envs_core::VERSION)),
        "--help" | "-h" => write_ok(out, HELP),
        "identity" => identity::run(args, env, input, out, err),
        "import" => import::run(args, env, input, out, err),
        "login" => login::run(args, env, input, out, err),
        "init" => secret_ops::run_init(args, env, input, out, err),
        "set" => secret_ops::run_set(args, env, input, out, err),
        "get" => secret_ops::run_get(args, env, input, out, err),
        "history" => secret_ops::run_history(args, env, input, out, err),
        "rollback" => secret_ops::run_rollback(args, env, input, out, err),
        "load" => ingest_cmd::run_load(args, env, input, out, err),
        "export" => ingest_cmd::run_export(args, env, input, out, err),
        "push" => push_cmd::run_push(args, env, input, out, err),
        "status" => push_cmd::run_status(args, env, input, out, err),
        "grant" => access::run_grant(args, env, input, out, err),
        "revoke" => access::run_revoke(args, env, input, out, err),
        "rotate" => access::run_rotate(args, env, input, out, err),
        "backup" => backup::run_backup(args, env, out, err),
        "restore" => backup::run_restore(args, env, input, out, err),
        "run" => run_cmd::run(args, env, input, out, err),
        "broker" => broker_cmd::run(args, env, input, out, err),
        "catalog" => catalog_inspect::run(args, env, input, out, err),
        "hub" => hub_cmd::run(args, env, input, out, err),
        "mcp" => mcp_cmd::run(args, env, input, out, err),
        "doctor" => doctor::run(args, env, out, err),
        other => {
            let _ = writeln!(
                err,
                "envs: unknown argument {}; see envs --help",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

fn write_ok(out: &mut impl Write, text: &str) -> ExitCode {
    if out.write_all(text.as_bytes()).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{Env, Kek, run};
    use std::process::ExitCode;

    fn call_with(args: &[&str], env: &Env, input: &str) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = input.as_bytes();
        let code = run(
            args.iter().map(ToString::to_string),
            env,
            &mut input,
            &mut out,
            &mut err,
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn call(args: &[&str]) -> (ExitCode, String, String) {
        call_with(args, &Env::default(), "")
    }

    #[test]
    fn version_prints_the_engine_version() {
        let (code, out, _) = call(&["--version"]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(out, format!("envs {}\n", envs_core::VERSION));
    }

    #[test]
    fn no_argument_prints_help() {
        let (code, out, _) = call(&[]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.starts_with("envs: "));
    }

    #[test]
    fn an_unknown_argument_is_a_usage_error() {
        let (code, out, err) = call(&["not-a-command"]);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("unknown argument not-a-command"));
    }

    #[test]
    fn import_without_dry_run_needs_an_identity_and_a_target() {
        let (code, out, err) = call(&["import", "v4", "c.db"]);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("writing needs --identity <file> and --to <new catalog>"));
        let (code, _, err) = call(&["import", "v4", "c.db", "--identity", "i", "--to", "n"]);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(err.contains("set ENVS_STATE_DIR"));
        let relative = Env {
            state_dir: crate::state::StateDir::Relative,
            ..Env::default()
        };
        let write = ["import", "v4", "c.db", "--identity", "i", "--to", "n"];
        let (code, _, err) = call_with(&write, &relative, "");
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("ENVS_STATE_DIR must be an absolute path"));
    }

    #[test]
    fn a_malformed_kek_is_refused_without_echoing_it() {
        let env = Env {
            kek: Kek::Text(zeroize::Zeroizing::new("bm90LWEta2V5".to_owned())),
            ..Env::default()
        };
        let (code, _, err) = call_with(&["import", "v4", "c.db", "--dry-run"], &env, "");
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("ENVS_KEK is not 32 bytes"));
        assert!(!err.contains("bm90LWEta2V5"));
    }

    #[test]
    fn a_kek_that_is_not_unicode_is_refused() {
        let env = Env {
            kek: Kek::NotUnicode,
            ..Env::default()
        };
        let (code, _, err) = call_with(&["import", "v4", "c.db", "--dry-run"], &env, "CODE\n");
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("ENVS_KEK is not UTF-8"));
        assert!(!err.contains("Recovery code"));
    }

    #[test]
    fn a_code_typed_at_a_terminal_goes_through_the_no_echo_reader() {
        let typed_at_the_terminal: crate::secret::TerminalPrompt = |prompt| {
            assert!(prompt.contains("Recovery code"));
            Ok("0123456789ABCDEFGHJKMNPQRS".to_owned())
        };
        let env = Env {
            terminal: Some(typed_at_the_terminal),
            ..Env::default()
        };
        let (code, out, err) = call_with(
            &["import", "v4", "missing-catalog-for-test.db", "--dry-run"],
            &env,
            "piped input is not read\n",
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, "");
        assert!(!err.contains("0123456789"));
        assert!(!err.contains("Recovery code"));
        assert!(!err.contains("visible"));
    }

    #[test]
    fn identity_new_refuses_differing_or_missing_passphrases() {
        let (code, out, err) = call_with(
            &["identity", "new", "never-written-id"],
            &Env::default(),
            "a passphrase of sixteen\nanother passphrase!!\n",
        );
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("the passphrases differ"));
        assert!(!err.contains("sixteen") && !err.contains("another"));
        let (code, _, err) = call(&["identity", "new", "never-written-id"]);
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("no passphrase was given"));
        let (code, _, err) = call_with(
            &["identity", "new", "never-written-id"],
            &Env::default(),
            "short\nshort\n",
        );
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("a passphrase needs at least 16 characters"));
        assert!(!std::path::Path::new("never-written-id").exists());
        let (code, _, err) = call(&["identity", "rotate"]);
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("unknown identity command"));
    }

    #[test]
    fn a_missing_code_or_file_fails_cleanly() {
        let (code, _, err) = call(&["import", "v4", "missing.db", "--dry-run"]);
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("no recovery code was given"));
        let typed = "0123456789ABCDEFGHJKMNPQRS";
        let (code, out, err) = call_with(
            &["import", "v4", "missing-catalog-for-test.db", "--dry-run"],
            &Env::default(),
            &format!("{typed}\n"),
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(out, "");
        assert!(!err.contains(typed));
        assert!(err.contains("ENVS_KEK is not set."));
        assert!(err.starts_with("envs: stop every envs 0.x process"));
        assert!(!err.contains("is visible"));
    }
}
