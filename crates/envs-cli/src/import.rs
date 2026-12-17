//! `envs import v4 <catalog.db> --dry-run`: reads a version 4 catalog, shows the plan, asks
//! the user to confirm the unauthenticated releases and pointer, and reports counts and
//! digests only. Text taken from the version 4 file is escaped before it is shown.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use envs_crypto::identity::Identity;
use envs_crypto::v4::{Unlock, decode_kek};
use envs_crypto::{Key32, hex};
use envs_store::import_v4::{Digest, ImportError, ImportOptions, Plan, Report, Target, import_v4};
use zeroize::Zeroizing;

use crate::args::Kek;

pub const USAGE: &str = "Usage: envs import v4 <catalog.db> --dry-run [--set <alias>=<set name>]...\n\n\
Unlock with ENVS_KEK in the environment, or type a version 4 recovery code when asked.\n";

const NEEDS_IDENTITY: &str = "envs: writing a version 5 catalog needs an identity file, which \
arrives with key providers; this release imports with --dry-run only\n";

#[derive(Debug, Default)]
struct Args {
    path: Option<String>,
    dry_run: bool,
    renames: Vec<(String, String)>,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    match args.next().as_deref() {
        Some("v4") => {}
        Some(other) => return Err(format!("unknown import format {}", other.escape_debug())),
        None => return Err("missing the import format".to_owned()),
    }
    let mut parsed = Args::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" => parsed.dry_run = true,
            "--set" => {
                let value = args.next().ok_or("--set needs <alias>=<set name>")?;
                let (alias, name) = value
                    .split_once('=')
                    .ok_or("--set needs <alias>=<set name>")?;
                parsed.renames.push((alias.to_owned(), name.to_owned()));
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if parsed.path.is_none() => parsed.path = Some(arg),
            _ => return Err("only one catalog path is taken".to_owned()),
        }
    }
    if parsed.path.is_none() {
        return Err("missing the version 4 catalog path".to_owned());
    }
    Ok(parsed)
}

fn read_answer(input: &mut impl BufRead) -> Option<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    match input.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
            Some(trimmed)
        }
    }
}

/// The plan as shown to the user before the confirmation question.
pub fn show_plan(plan: &Plan, err: &mut impl Write) -> std::io::Result<()> {
    writeln!(
        err,
        "Version 4 catalog: schema {}, sha256 {}",
        plan.schema_version,
        hex::lower(&plan.file_sha256)
    )?;
    writeln!(err, "Sources and the sets they become:")?;
    for set in &plan.sets {
        writeln!(
            err,
            "  \"{}\" -> \"{}\"  ({} keys at the pointer, {} items)",
            set.alias.escape_debug(),
            set.set_name.escape_debug(),
            set.keys_at_pointer,
            set.items
        )?;
    }
    for (alias, name) in &plan.collisions {
        writeln!(
            err,
            "  note: the default name of \"{}\" collided; it becomes \"{}\"",
            alias.escape_debug(),
            name.escape_debug()
        )?;
    }
    writeln!(
        err,
        "Releases, oldest first. Version numbers follow this order; the version 4 file does \
         not authenticate it, nor the pointer:"
    )?;
    for (i, r) in plan.releases.iter().enumerate() {
        let mark = if plan.pointer.as_deref() == Some(r.revision_id.as_str()) {
            "  <- pointer: imported enabled, as current"
        } else {
            ""
        };
        writeln!(
            err,
            "  {:>3}  {}  {}  ({} items){mark}",
            i + 1,
            r.revision_id.escape_debug(),
            r.created_at.escape_debug(),
            r.items
        )?;
    }
    if plan.pointer.is_none() {
        writeln!(
            err,
            "  no pointer: every version is imported disabled, with no current"
        )?;
    }
    if !plan.skipped.is_empty() {
        writeln!(err, "Skipped items: {}", plan.skipped.len())?;
        for s in &plan.skipped {
            writeln!(
                err,
                "  source \"{}\", release \"{}\", key_hash {}: {}",
                s.source.as_deref().unwrap_or("?").escape_debug(),
                s.revision_id.as_deref().unwrap_or("?").escape_debug(),
                s.key_hash.as_deref().unwrap_or("?"),
                s.reason.describe()
            )?;
        }
    }
    Ok(())
}

fn digest_line(out: &mut impl Write, what: &str, v4: Digest, v5: Digest) -> std::io::Result<()> {
    writeln!(
        out,
        "  {what:<8} {:>5}  v4 {}  v5 {}",
        v4.count,
        hex::lower(&v4.sha256),
        hex::lower(&v5.sha256)
    )
}

/// The report: names of sets, counts and digests, never a value.
pub fn show_report(report: &Report, out: &mut impl Write) -> std::io::Result<()> {
    if report.dry_run {
        writeln!(out, "Dry run: nothing was written.")?;
    }
    writeln!(
        out,
        "Imported {} sources over {} releases from sha256 {}",
        report.sets.len(),
        report.releases,
        hex::lower(&report.file_sha256)
    )?;
    for set in &report.sets {
        writeln!(
            out,
            "set \"{}\" from \"{}\"",
            set.set_name.escape_debug(),
            set.alias.escape_debug()
        )?;
        digest_line(out, "current", set.v4.current, set.v5.current)?;
        digest_line(out, "history", set.v4.history, set.v5.history)?;
    }
    writeln!(out, "Skipped items: {}", report.skipped.len())?;
    Ok(())
}

/// What opens the version 4 file: `ENVS_KEK`, or a recovery code read from `input`.
enum Secret {
    Kek(Key32),
    Code(Zeroizing<String>),
}

fn unlock_secret(
    kek: &Kek,
    stdin_terminal: bool,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<Secret, ExitCode> {
    let text = match kek {
        Kek::Text(text) if !text.is_empty() => text.as_str(),
        Kek::Unset | Kek::Text(_) => "",
        Kek::NotUnicode => {
            let _ = writeln!(
                err,
                "envs: ENVS_KEK is not UTF-8; set it to standard base64"
            );
            return Err(ExitCode::from(2));
        }
    };
    if !text.is_empty() {
        return decode_kek(text).map(Secret::Kek).map_err(|e| {
            let _ = writeln!(err, "envs: {e}");
            ExitCode::from(2)
        });
    }
    if stdin_terminal {
        // Prompt handling without echo arrives with key providers.
        let _ = writeln!(err, "envs: warning: the recovery code you type is visible.");
    }
    let _ = write!(
        err,
        "ENVS_KEK is not set. Recovery code of the version 4 catalog (shown as typed): "
    );
    let _ = err.flush();
    match read_answer(input) {
        Some(code) if !code.is_empty() => Ok(Secret::Code(code)),
        _ => {
            let _ = writeln!(err, "\nenvs: no recovery code was given");
            Err(ExitCode::from(2))
        }
    }
}

pub fn run(
    args: impl Iterator<Item = String>,
    kek: &Kek,
    stdin_terminal: bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            let _ = writeln!(err, "envs: {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if !parsed.dry_run {
        let _ = err.write_all(NEEDS_IDENTITY.as_bytes());
        return ExitCode::from(2);
    }
    let _ = writeln!(
        err,
        "envs: stop every envs 0.x process that may write this catalog; it is copied without a lock."
    );
    let secret = match unlock_secret(kek, stdin_terminal, input, err) {
        Ok(secret) => secret,
        Err(code) => return code,
    };
    let unlock = match &secret {
        Secret::Kek(kek) => Unlock::Kek(kek),
        Secret::Code(code) => Unlock::Recovery(code),
    };
    let identity = match Identity::generate() {
        Ok(identity) => identity,
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut unknown_alias = false;
    let mut confirm = |plan: &mut Plan| {
        for (alias, name) in &parsed.renames {
            let Some(set) = plan.sets.iter_mut().find(|s| &s.alias == alias) else {
                unknown_alias = true;
                return false;
            };
            set.set_name.clone_from(name);
        }
        if show_plan(plan, err).is_err() {
            return false;
        }
        let _ = write!(
            err,
            "Import with these sets, this order and this pointer? [y/N] "
        );
        let _ = err.flush();
        matches!(
            read_answer(input).as_deref().map(|s| s.trim()),
            Some("y" | "Y" | "yes" | "YES")
        )
    };
    let options = ImportOptions {
        unlock,
        identity: &identity,
        label: "envs import v4",
        recovery_codes: 1,
        target: Target::DryRun,
    };
    let path = parsed.path.as_deref().unwrap_or_default();
    let result = import_v4(Path::new(path), options, &mut confirm);
    match result {
        Ok(report) => {
            if show_report(&report, out).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(ImportError::Refused) if unknown_alias => {
            let _ = writeln!(err, "envs: no source has the alias given to --set");
            ExitCode::from(2)
        }
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse, show_plan};
    use envs_store::import_v4::{Plan, Release, SetMapping};

    #[test]
    fn arguments_parse_and_refuse() {
        let ok = parse(
            ["v4", "c.db", "--dry-run", "--set", "web=web-app"]
                .iter()
                .map(ToString::to_string),
        )
        .unwrap();
        assert_eq!(ok.path.as_deref(), Some("c.db"));
        assert!(ok.dry_run);
        assert_eq!(ok.renames, vec![("web".to_owned(), "web-app".to_owned())]);
        for bad in [
            &["v3", "c.db"][..],
            &["v4"][..],
            &["v4", "a.db", "b.db"][..],
            &["v4", "c.db", "--set"][..],
            &["v4", "c.db", "--set", "noequals"][..],
            &["v4", "c.db", "--yes"][..],
        ] {
            assert!(parse(bad.iter().map(ToString::to_string)).is_err());
        }
    }

    #[test]
    fn the_plan_escapes_text_from_the_file() {
        let plan = Plan {
            file_sha256: [0; 32],
            schema_version: 4,
            sets: vec![SetMapping {
                source_id: "s".to_owned(),
                alias: "evil\u{1b}[2J".to_owned(),
                set_name: "named\u{1b}[2J by --set".to_owned(),
                keys_at_pointer: 1,
                items: 2,
            }],
            collisions: Vec::new(),
            releases: vec![Release {
                revision_id: "r\n1".to_owned(),
                created_at: "2025-01-01T00:00:00.000Z".to_owned(),
                items: 1,
            }],
            pointer: Some("r\n1".to_owned()),
            skipped: Vec::new(),
        };
        let mut shown = Vec::new();
        show_plan(&plan, &mut shown).unwrap();
        let text = String::from_utf8(shown).unwrap();
        assert!(!text.contains('\u{1b}'));
        assert!(text.contains("r\\n1"));
        assert!(text.contains("<- pointer"));
    }
}
