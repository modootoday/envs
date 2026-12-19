//! Access-control and key-rotation commands: `grant`, `revoke`, and `rotate`.

use std::io::{BufRead, Write};
use std::process::ExitCode;

use envs_core::op::{Role, RoleChange};
use envs_core::rules::valid_set_name;
use envs_store::{RotateOptions, RotationReport, Session};

use crate::args::Env;
use crate::catalog::{
    CommonOpts, consume_common_flag, load_optional_profile, open_session, report_store_error,
    resolve_catalog_path, unlock_resolved_identity,
};
use crate::{identity, keychain};

pub const GRANT_USAGE: &str = "Usage: envs grant --new-set <set> [--holder <fingerprint>]... [common]\n       \
envs grant --x25519 <hex> --ed25519 <hex> [--role owner|writer|reader] [--label <name>] [--set <set>]... [common]\n       \
envs grant --fingerprint <fp> --set <set>... [common]\n       \
envs grant --fingerprint <fp> --role <owner|writer|reader> [--destroy-unreadable] [common]\n       \
envs grant --root-owner <fp> [common]\n       \
envs grant --recovery [common]\n       \
envs grant --passphrase [common]\n";

pub const REVOKE_USAGE: &str = "Usage: envs revoke --fingerprint <fp> [--set <set>] \
[--destroy-unreadable] [common]\n";

pub const ROTATE_USAGE: &str = "Usage: envs rotate --set <set> [--revoke <fp>]... \
[--destroy-unreadable] [common]\n       \
envs rotate --root [--destroy-unreadable] [common]\n";

#[derive(Debug, Default)]
struct GrantArgs {
    common: CommonOpts,
    new_set: Option<String>,
    holders: Vec<String>,
    x25519: Option<String>,
    ed25519: Option<String>,
    role: Option<Role>,
    label: Option<String>,
    sets: Vec<String>,
    fingerprint: Option<String>,
    root_owner: Option<String>,
    recovery: bool,
    passphrase: bool,
    destroy_unreadable: bool,
}

#[derive(Debug)]
enum GrantMode {
    NewSet {
        name: String,
        holders: Vec<String>,
    },
    AddIdentity {
        x25519: [u8; 32],
        ed25519: [u8; 32],
        role: Role,
        label: String,
        sets: Vec<String>,
    },
    SetGrant {
        fingerprint: String,
        sets: Vec<String>,
    },
    SetRole {
        fingerprint: String,
        role: Role,
        destroy_unreadable: bool,
    },
    RootOwner(String),
    Recovery,
    Passphrase,
}

struct GrantParsed {
    common: CommonOpts,
    mode: GrantMode,
}

fn parse_grant(mut args: impl Iterator<Item = String>) -> Result<GrantParsed, String> {
    let mut raw = GrantArgs::default();
    while let Some(arg) = args.next() {
        if consume_grant_common(&arg, &mut args, &mut raw)? {
            continue;
        }
        match arg.as_str() {
            "--new-set" => raw.new_set = Some(next_value(&mut args, "--new-set needs a set name")?),
            "--holder" => raw
                .holders
                .push(next_value(&mut args, "--holder needs a fingerprint")?),
            "--x25519" => raw.x25519 = Some(next_value(&mut args, "--x25519 needs 64 hex chars")?),
            "--ed25519" => {
                raw.ed25519 = Some(next_value(&mut args, "--ed25519 needs 64 hex chars")?);
            }
            "--role" => {
                let text = next_value(&mut args, "--role needs owner, writer, or reader")?;
                raw.role = Some(parse_role(&text)?);
            }
            "--label" => raw.label = Some(next_value(&mut args, "--label needs a name")?),
            "--fingerprint" => {
                raw.fingerprint = Some(next_value(&mut args, "--fingerprint needs a fingerprint")?);
            }
            "--root-owner" => {
                raw.root_owner = Some(next_value(&mut args, "--root-owner needs a fingerprint")?);
            }
            "--recovery" => raw.recovery = true,
            "--passphrase" => raw.passphrase = true,
            "--destroy-unreadable" => raw.destroy_unreadable = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    let common = std::mem::take(&mut raw.common);
    let mode = resolve_grant_mode(raw)?;
    Ok(GrantParsed { common, mode })
}

fn consume_grant_common(
    arg: &str,
    args: &mut impl Iterator<Item = String>,
    raw: &mut GrantArgs,
) -> Result<bool, String> {
    if arg == "--set" {
        let val = next_value(args, "--set needs a set name")?;
        if !valid_set_name(&val) {
            return Err("invalid set name".to_owned());
        }
        raw.sets.push(val);
        return Ok(true);
    }
    consume_common_flag(arg, args, &mut raw.common)
}

fn resolve_grant_mode(raw: GrantArgs) -> Result<GrantMode, String> {
    let has_keys = raw.x25519.is_some() || raw.ed25519.is_some();
    let mode_count = usize::from(raw.new_set.is_some())
        + usize::from(has_keys)
        + usize::from(raw.fingerprint.is_some())
        + usize::from(raw.root_owner.is_some())
        + usize::from(raw.recovery)
        + usize::from(raw.passphrase);
    if mode_count == 0 {
        return Err("choose one grant action (--new-set, --x25519/--ed25519, --fingerprint, --root-owner, --recovery, or --passphrase)".to_owned());
    }
    if mode_count > 1 {
        return Err("conflicting grant options; choose a single action".to_owned());
    }
    build_grant_mode(raw)
}

fn build_grant_mode(mut raw: GrantArgs) -> Result<GrantMode, String> {
    if let Some(name) = raw.new_set.take() {
        return build_new_set_mode(&name, raw);
    }
    if raw.x25519.is_some() || raw.ed25519.is_some() {
        return build_add_identity_mode(raw);
    }
    if let Some(fp) = raw.fingerprint.take() {
        return build_fingerprint_mode(fp, raw);
    }
    if raw.role.is_some() || raw.label.is_some() || !raw.holders.is_empty() || !raw.sets.is_empty()
    {
        return Err("extra identity/set flags do not apply to this grant action".to_owned());
    }
    if raw.destroy_unreadable {
        return Err("--destroy-unreadable only applies with --fingerprint --role".to_owned());
    }
    if let Some(fp) = raw.root_owner {
        validate_fingerprint(&fp, "--root-owner")?;
        return Ok(GrantMode::RootOwner(fp));
    }
    if raw.recovery {
        return Ok(GrantMode::Recovery);
    }
    Ok(GrantMode::Passphrase)
}

fn build_new_set_mode(name: &str, raw: GrantArgs) -> Result<GrantMode, String> {
    if !valid_set_name(name) {
        return Err("invalid set name".to_owned());
    }
    if raw.role.is_some() || raw.label.is_some() || !raw.sets.is_empty() || raw.destroy_unreadable {
        return Err("--new-set takes only --holder and common options".to_owned());
    }
    for fp in &raw.holders {
        validate_fingerprint(fp, "--holder")?;
    }
    Ok(GrantMode::NewSet {
        name: name.to_owned(),
        holders: raw.holders,
    })
}

fn build_add_identity_mode(raw: GrantArgs) -> Result<GrantMode, String> {
    if !raw.holders.is_empty() || raw.destroy_unreadable {
        return Err(
            "--holder and --destroy-unreadable do not apply when adding an identity".to_owned(),
        );
    }
    if raw.role == Some(Role::Owner) && !raw.sets.is_empty() {
        return Err("owners hold every set; omit --set with --role owner".to_owned());
    }
    let x_hex = raw
        .x25519
        .ok_or("--x25519 and --ed25519 must be passed together")?;
    let e_hex = raw
        .ed25519
        .ok_or("--x25519 and --ed25519 must be passed together")?;
    Ok(GrantMode::AddIdentity {
        x25519: decode_hex32(&x_hex, "--x25519")?,
        ed25519: decode_hex32(&e_hex, "--ed25519")?,
        role: raw.role.unwrap_or(Role::Reader),
        label: raw.label.unwrap_or_else(|| "identity".to_owned()),
        sets: raw.sets,
    })
}

fn build_fingerprint_mode(fp: String, raw: GrantArgs) -> Result<GrantMode, String> {
    validate_fingerprint(&fp, "--fingerprint")?;
    if !raw.holders.is_empty() || raw.label.is_some() {
        return Err("--holder and --label do not apply to --fingerprint".to_owned());
    }
    match (raw.role, raw.sets.is_empty()) {
        (Some(role), true) => Ok(GrantMode::SetRole {
            fingerprint: fp,
            role,
            destroy_unreadable: raw.destroy_unreadable,
        }),
        (None, false) if !raw.destroy_unreadable => Ok(GrantMode::SetGrant {
            fingerprint: fp,
            sets: raw.sets,
        }),
        (Some(_), false) => Err("choose either --set or --role with --fingerprint".to_owned()),
        (None, true) => Err("--fingerprint requires --set <name> or --role <role>".to_owned()),
        (None, false) => Err("--destroy-unreadable applies to --role, not --set".to_owned()),
    }
}

pub fn run_grant(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_grant(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{GRANT_USAGE}");
            return ExitCode::from(2);
        }
    };
    let (mut session, key) = match open_write_session(&parsed.common, env, input, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    execute_grant(&mut session, &key, parsed.mode, env, input, out, err)
}

fn execute_grant(
    session: &mut Session,
    key: &envs_crypto::provider::IdentityKey,
    mode: GrantMode,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let signer = key.identity();
    match mode {
        GrantMode::NewSet { name, holders } => {
            let refs: Vec<&str> = holders.iter().map(String::as_str).collect();
            match session.set_create(signer, &name, &refs) {
                Ok(_) => write_line(out, &format!("created set {name}")),
                Err(e) => report_store_error(err, &e),
            }
        }
        GrantMode::AddIdentity {
            x25519,
            ed25519,
            role,
            label,
            sets,
        } => {
            let fp = match session.identity_add(signer, &x25519, &ed25519, role, &label) {
                Ok(fp) => fp,
                Err(e) => return report_store_error(err, &e),
            };
            if role != Role::Owner {
                for (done, set_name) in sets.iter().enumerate() {
                    if let Err(e) = session.set_grant(signer, set_name, &fp) {
                        let _ = writeln!(
                            err,
                            "envs: committed identity {fp} and {done} set grant(s), then failed on set {set_name}"
                        );
                        return report_store_error(err, &e);
                    }
                }
            }
            write_line(
                out,
                &format!("added identity {fp} role {}", role_name(role)),
            )
        }
        GrantMode::SetGrant { fingerprint, sets } => {
            for (done, set_name) in sets.iter().enumerate() {
                if let Err(e) = session.set_grant(signer, set_name, &fingerprint) {
                    if done > 0 {
                        let _ = writeln!(
                            err,
                            "envs: committed {done} grant(s) to {fingerprint}, then failed on set {set_name}"
                        );
                    }
                    return report_store_error(err, &e);
                }
            }
            write_line(
                out,
                &format!("granted {} sets to {fingerprint}", sets.len()),
            )
        }
        GrantMode::SetRole {
            fingerprint,
            role,
            destroy_unreadable,
        } => {
            let opts = RotateOptions { destroy_unreadable };
            match session.identity_role(signer, &fingerprint, RoleChange::To(role), opts) {
                Ok(rep) => report_rotation(
                    out,
                    &format!("set role {} for {fingerprint}", role_name(role)),
                    &rep,
                ),
                Err(e) => report_store_error(err, &e),
            }
        }
        GrantMode::RootOwner(fp) => match session.root_grant(signer, &fp) {
            Ok(()) => write_line(out, &format!("granted root access to {fp}")),
            Err(e) => report_store_error(err, &e),
        },
        GrantMode::Recovery => match session.recovery_add(signer) {
            Ok(code) => {
                if writeln!(out, "recovery code {}", code.as_str()).is_err() {
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            }
            Err(e) => report_store_error(err, &e),
        },
        GrantMode::Passphrase => {
            let prompt = "New root passphrase (at least 16 characters): ";
            let Ok(phrase) = identity::read_confirmed_passphrase(prompt, env.terminal, input, err)
            else {
                return ExitCode::from(2);
            };
            match session.passphrase_add(signer, &phrase) {
                Ok(()) => write_line(out, "added passphrase root unlock"),
                Err(e) => report_store_error(err, &e),
            }
        }
    }
}

#[derive(Debug, Default)]
struct RevokeArgs {
    common: CommonOpts,
    fingerprint: Option<String>,
    destroy_unreadable: bool,
}

fn parse_revoke(mut args: impl Iterator<Item = String>) -> Result<RevokeArgs, String> {
    let mut out = RevokeArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option; revoke takes a single set".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--fingerprint" => {
                out.fingerprint = Some(next_value(&mut args, "--fingerprint needs a fingerprint")?);
            }
            "--destroy-unreadable" => out.destroy_unreadable = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    let fp = out
        .fingerprint
        .as_deref()
        .ok_or("--fingerprint is required")?;
    validate_fingerprint(fp, "--fingerprint")?;
    if let Some(ref set) = out.common.set
        && !valid_set_name(set)
    {
        return Err("invalid set name".to_owned());
    }
    Ok(out)
}

pub fn run_revoke(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_revoke(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{REVOKE_USAGE}");
            return ExitCode::from(2);
        }
    };
    let (mut session, key) = match open_write_session(&parsed.common, env, input, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let opts = RotateOptions {
        destroy_unreadable: parsed.destroy_unreadable,
    };
    let fp = parsed.fingerprint.as_deref().unwrap_or_default();
    if let Some(set_name) = parsed.common.set.as_deref() {
        match session.set_rotate(key.identity(), set_name, &[fp], opts) {
            Ok(rep) => report_rotation(out, &format!("revoked {fp} from set {set_name}"), &rep),
            Err(e) => report_store_error(err, &e),
        }
    } else {
        match session.identity_role(key.identity(), fp, RoleChange::Removed, opts) {
            Ok(rep) => report_rotation(out, &format!("removed identity {fp}"), &rep),
            Err(e) => report_store_error(err, &e),
        }
    }
}

#[derive(Debug, Default)]
struct RotateArgs {
    common: CommonOpts,
    root: bool,
    revoke: Vec<String>,
    destroy_unreadable: bool,
}

fn parse_rotate(mut args: impl Iterator<Item = String>) -> Result<RotateArgs, String> {
    let mut out = RotateArgs::default();
    while let Some(arg) = args.next() {
        if arg == "--set" && out.common.set.is_some() {
            return Err("duplicate --set option; rotate takes a single set".to_owned());
        }
        if consume_common_flag(&arg, &mut args, &mut out.common)? {
            continue;
        }
        match arg.as_str() {
            "--root" => out.root = true,
            "--revoke" => out
                .revoke
                .push(next_value(&mut args, "--revoke needs a fingerprint")?),
            "--destroy-unreadable" => out.destroy_unreadable = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    match (out.root, out.common.set.as_deref()) {
        (true, Some(_)) => return Err("choose either --root or --set, not both".to_owned()),
        (false, None) => return Err("specify --set <name> or --root".to_owned()),
        (true, None) if !out.revoke.is_empty() => {
            return Err("--revoke only applies with --set".to_owned());
        }
        (false, Some(set)) if !valid_set_name(set) => return Err("invalid set name".to_owned()),
        _ => {}
    }
    for fp in &out.revoke {
        validate_fingerprint(fp, "--revoke")?;
    }
    Ok(out)
}

pub fn run_rotate(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_rotate(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{ROTATE_USAGE}");
            return ExitCode::from(2);
        }
    };
    let (mut session, key) = match open_write_session(&parsed.common, env, input, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let opts = RotateOptions {
        destroy_unreadable: parsed.destroy_unreadable,
    };
    if parsed.root {
        match session.root_rotate(key.identity(), opts) {
            Ok(rep) => report_rotation(out, "rotated root key", &rep),
            Err(e) => report_store_error(err, &e),
        }
    } else {
        let set_name = parsed.common.set.as_deref().unwrap_or_default();
        let refs: Vec<&str> = parsed.revoke.iter().map(String::as_str).collect();
        match session.set_rotate(key.identity(), set_name, &refs, opts) {
            Ok(rep) => report_rotation(out, &format!("rotated set {set_name}"), &rep),
            Err(e) => report_store_error(err, &e),
        }
    }
}

fn open_write_session(
    common: &CommonOpts,
    env: &Env,
    input: &mut impl BufRead,
    err: &mut impl Write,
) -> Result<(Session, envs_crypto::provider::IdentityKey), ExitCode> {
    let profile = load_optional_profile(env, err)?;
    let key = unlock_resolved_identity(common, env, &profile, input, err)?;
    let catalog_path = resolve_catalog_path(common.catalog.as_deref(), env, &profile);
    let session = open_session(&catalog_path, env, err)?;
    Ok((session, key))
}

fn report_rotation(out: &mut impl Write, action: &str, rep: &RotationReport) -> ExitCode {
    write_line(
        out,
        &format!(
            "{action}; destroyed {} unreadable secrets, dropped {} passphrase wraps",
            rep.destroyed.len(),
            rep.dropped_password_wraps
        ),
    )
}

fn write_line(out: &mut impl Write, line: &str) -> ExitCode {
    if writeln!(out, "{line}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn next_value(args: &mut impl Iterator<Item = String>, missing: &str) -> Result<String, String> {
    let val = args.next().ok_or_else(|| missing.to_owned())?;
    if val.is_empty() {
        return Err(missing.to_owned());
    }
    Ok(val)
}

fn validate_fingerprint(fp: &str, flag: &str) -> Result<(), String> {
    if keychain::is_fingerprint(fp) {
        Ok(())
    } else {
        Err(format!("{flag} must be a 52-character base32 fingerprint"))
    }
}

fn parse_role(text: &str) -> Result<Role, String> {
    match text {
        "owner" => Ok(Role::Owner),
        "writer" => Ok(Role::Writer),
        "reader" => Ok(Role::Reader),
        other => Err(format!("unknown role {}", other.escape_debug())),
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Writer => "writer",
        Role::Reader => "reader",
    }
}

fn decode_hex32(text: &str, flag: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("{flag} must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| format!("{flag} contains invalid hex"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| format!("{flag} contains invalid hex"))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
