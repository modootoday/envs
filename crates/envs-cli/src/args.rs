use std::io::{BufRead, Write};
use std::process::ExitCode;

use crate::import;

const HELP: &str = "envs: one encrypted catalog for every env file\n\n\
Usage: envs [--version | --help]\n       envs import v4 <catalog.db> --dry-run\n\n\
The 1.0 rewrite is in progress; more commands arrive in later releases.\n";

/// `ENVS_KEK` as found in the environment.
#[derive(Debug, Default)]
pub enum Kek {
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
    /// Whether standard input is a terminal, where a typed code is visible.
    pub stdin_terminal: bool,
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
        "import" => import::run(args, &env.kek, env.stdin_terminal, input, out, err),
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
        let (code, out, err) = call(&["push"]);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("unknown argument push"));
    }

    #[test]
    fn import_without_dry_run_is_refused_until_identity_files_exist() {
        let (code, out, err) = call(&["import", "v4", "c.db"]);
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(out, "");
        assert!(err.contains("--dry-run only"));
    }

    #[test]
    fn a_malformed_kek_is_refused_without_echoing_it() {
        let env = Env {
            kek: Kek::Text(zeroize::Zeroizing::new("bm90LWEta2V5".to_owned())),
            stdin_terminal: false,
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
            stdin_terminal: false,
        };
        let (code, _, err) = call_with(&["import", "v4", "c.db", "--dry-run"], &env, "CODE\n");
        assert_eq!(code, ExitCode::from(2));
        assert!(err.contains("ENVS_KEK is not UTF-8"));
        assert!(!err.contains("Recovery code"));
    }

    #[test]
    fn a_code_typed_at_a_terminal_is_announced_as_visible() {
        let env = Env {
            kek: Kek::Unset,
            stdin_terminal: true,
        };
        let (code, _, err) = call_with(&["import", "v4", "c.db", "--dry-run"], &env, "");
        assert_eq!(code, ExitCode::from(2));
        let warned = err.find("is visible").unwrap();
        assert!(warned < err.find("ENVS_KEK is not set.").unwrap());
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
