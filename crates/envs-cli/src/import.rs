//! `envs import v4 <catalog.db>`: reads a version 4 catalog, shows the plan, asks the user to
//! confirm the unauthenticated releases and pointer, then writes a version 5 catalog owned by
//! an identity file, or with --dry-run only reports. Text from the file is escaped when shown.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use envs_crypto::hex;
use envs_crypto::identity::Identity;
use envs_crypto::provider::{EnvsKek, IdentityKey, KeyProvider, RecoveryCode};
use envs_store::TrustStore;
use envs_store::import_v4::{Digest, ImportError, ImportOptions, Plan, Report, Target, import_v4};
use zeroize::Zeroizing;

use crate::args::{Env, Kek};
use crate::secret::{self, TerminalPrompt};
use crate::state::StateDir;

pub const USAGE: &str = "Usage: envs import v4 <catalog.db> --identity <file> --to <new catalog> \
[--force-plain] [--set <alias>=<set name>]...\n       envs import v4 <catalog.db> --dry-run \
[--identity <file>] [--set <alias>=<set name>]...\n\n\
The identity file becomes the owner of the new catalog; --identity keychain:<fingerprint> takes \
the identity from the OS keychain instead (envs identity keychain add). Unlock the version 4 catalog with \
ENVS_KEK in the environment, or type its recovery code when asked. Secrets are read without \
echo from the terminal, or one per line from piped input: the identity passphrase, then the \
recovery code, then the answer to the confirmation.\n";

#[derive(Debug, Default)]
struct Args {
    path: Option<String>,
    dry_run: bool,
    identity: Option<String>,
    to: Option<String>,
    force_plain: bool,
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
            "--force-plain" => parsed.force_plain = true,
            "--identity" => {
                parsed.identity = Some(args.next().ok_or("--identity needs a file path")?);
            }
            "--to" => parsed.to = Some(args.next().ok_or("--to needs the new catalog path")?),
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
    if parsed.dry_run && parsed.to.is_some() {
        return Err("--to writes a catalog; leave it out with --dry-run".to_owned());
    }
    if !parsed.dry_run && (parsed.identity.is_none() || parsed.to.is_none()) {
        return Err("writing needs --identity <file> and --to <new catalog>".to_owned());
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
    if let Some(genesis) = &report.genesis_hash {
        writeln!(out, "Genesis hash {}", hex::lower(genesis))?;
    }
    if !report.recovery_codes.0.is_empty() {
        writeln!(
            out,
            "Recovery codes, shown this once. Each one opens the whole catalog; keep them offline:"
        )?;
        for code in &report.recovery_codes.0 {
            writeln!(out, "  {}", code.as_str())?;
        }
    }
    Ok(())
}

/// What opens the version 4 file: `ENVS_KEK`, or a recovery code the user types.
fn unlock_secret(
    kek: &Kek,
    terminal: Option<TerminalPrompt>,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<Box<dyn KeyProvider>, ExitCode> {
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
        return match EnvsKek::from_base64(text) {
            Ok(kek) => Ok(Box::new(kek)),
            Err(e) => {
                let _ = writeln!(err, "envs: {e}");
                Err(ExitCode::from(2))
            }
        };
    }
    let prompt = "ENVS_KEK is not set. Recovery code of the version 4 catalog: ";
    match secret::read(prompt, terminal, input, err) {
        Some(code) if !code.is_empty() => Ok(Box::new(RecoveryCode::new(code))),
        _ => {
            let _ = writeln!(err, "envs: no recovery code was given");
            Err(ExitCode::from(2))
        }
    }
}

/// The owner of the new catalog: the identity file, or for a dry run without one a throwaway.
fn owner(
    parsed: &Args,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<IdentityKey, ExitCode> {
    if let Some(source) = &parsed.identity {
        return crate::identity::unlock(source, parsed.force_plain, env, input, err);
    }
    Identity::generate().map(IdentityKey::new).map_err(|e| {
        let _ = writeln!(err, "envs: {e}");
        ExitCode::FAILURE
    })
}

/// Where the trust record will go, checked before any key work; nothing is created yet.
fn trust_dir<'e>(
    parsed: &Args,
    env: &'e Env,
    err: &mut impl Write,
) -> Result<Option<&'e Path>, ExitCode> {
    if parsed.to.is_none() {
        return Ok(None);
    }
    match &env.state_dir {
        StateDir::Found(dir) => Ok(Some(dir)),
        StateDir::Relative => {
            let _ = writeln!(err, "envs: ENVS_STATE_DIR must be an absolute path");
            Err(ExitCode::from(2))
        }
        StateDir::Unset => {
            let _ = writeln!(
                err,
                "envs: no local state directory for the trust record; set ENVS_STATE_DIR"
            );
            Err(ExitCode::FAILURE)
        }
    }
}

fn target<'a>(
    parsed: &'a Args,
    state: Option<&Path>,
    err: &mut impl Write,
) -> Result<Target<'a>, ExitCode> {
    let Some(to) = &parsed.to else {
        return Ok(Target::DryRun);
    };
    // A write must never quietly become a dry run.
    let Some(state) = state else {
        let _ = writeln!(err, "envs: no local state directory for the trust record");
        return Err(ExitCode::FAILURE);
    };
    match TrustStore::new(&state.join("trust")) {
        Ok(trust) => Ok(Target::Write {
            path: Path::new(to),
            trust,
        }),
        Err(e) => {
            let _ = writeln!(err, "envs: {e}");
            Err(ExitCode::FAILURE)
        }
    }
}

pub fn run(
    args: impl Iterator<Item = String>,
    env: &Env,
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
    let _ = writeln!(
        err,
        "envs: stop every envs 0.x process that may write this catalog; it is copied without a lock."
    );
    let state = match trust_dir(&parsed, env, err) {
        Ok(state) => state,
        Err(code) => return code,
    };
    let owner = match owner(&parsed, env, input, err) {
        Ok(owner) => owner,
        Err(code) => return code,
    };
    let unlock = match unlock_secret(&env.kek, env.terminal, input, err) {
        Ok(unlock) => unlock,
        Err(code) => return code,
    };
    let target = match target(&parsed, state, err) {
        Ok(target) => target,
        Err(code) => return code,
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
        unlock: unlock.as_ref(),
        identity: owner.identity(),
        label: "envs import v4",
        recovery_codes: 1,
        target,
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
        let write = parse(
            [
                "v4",
                "c.db",
                "--identity",
                "id",
                "--to",
                "new.envs",
                "--force-plain",
            ]
            .iter()
            .map(ToString::to_string),
        )
        .unwrap();
        assert!(!write.dry_run && write.force_plain);
        assert_eq!(write.identity.as_deref(), Some("id"));
        assert_eq!(write.to.as_deref(), Some("new.envs"));
        for bad in [
            &["v4", "c.db"][..],
            &["v4", "c.db", "--identity", "id"][..],
            &["v4", "c.db", "--to", "new.envs"][..],
            &["v4", "c.db", "--dry-run", "--to", "new.envs"][..],
            &["v4", "c.db", "--dry-run", "--identity"][..],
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
