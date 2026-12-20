//! Brand-agnostic RFC 8628 OAuth 2.0 Device Authorization Grant and bearer token store.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

use envs_crypto::hex::lower as hex_lower;
use envs_crypto::kdf::sha256;
use envs_crypto::random;
use envs_server::error::{format_utc_rfc3339_ms, now_utc_ms};

use crate::args::{BearerTokenEnv, Env};
use crate::catalog::{open_to_others, same_regular_file, state_dir_path};
use crate::hub_client::{
    HubClient, ParsedHubOrigin, ValidatedEndpoint, has_unsafe_url_chars, is_loopback_host,
    parse_endpoint_for_origin, parse_hub_origin,
};
use crate::state::StateDir;

const HUB_AUTH_DIR: &str = "hub-auth";
const MAX_AUTH_FILE_BYTES: usize = 64 * 1024;
const MAX_DEVICE_POLL_SECS: u64 = 600;
const MAX_POLL_ATTEMPTS: usize = 1_000;
const DEFAULT_POLL_INTERVAL_SECS: u64 = 5;
const DEFAULT_EXPIRES_IN_SECS: u64 = 600;
const REFRESH_LEEWAY_MS: i64 = 60_000;

pub const AUTH_USAGE: &str = "\
Usage: envs hub auth login <hub_origin> --issuer <url> --client-id <id> [--resource <url>] [--scope <scopes>]
       envs hub auth login <hub_origin> --token-stdin [--issuer <url>] [--resource <url>]
       envs hub auth status <hub_origin>
       envs hub auth logout <hub_origin>\n";

mod zeroizing_str {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(de).map(Zeroizing::new)
    }
}

mod zeroizing_opt_str {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        val: &Option<Zeroizing<String>>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            Some(s) => ser.serialize_some(s.as_str()),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(de).map(|opt| opt.map(Zeroizing::new))
    }
}

/// Persisted OAuth/bearer session for one canonical Hub v2 origin.
#[derive(Clone, Serialize, Deserialize)]
pub struct HubAuthSession {
    pub hub_origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(with = "zeroizing_str")]
    pub access_token: Zeroizing<String>,
    #[serde(
        default,
        with = "zeroizing_opt_str",
        skip_serializing_if = "Option::is_none"
    )]
    pub refresh_token: Option<Zeroizing<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

impl std::fmt::Debug for HubAuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubAuthSession")
            .field("hub_origin", &self.hub_origin)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("resource", &self.resource)
            .field("token_endpoint", &self.token_endpoint)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Dispatches `envs hub auth <login|status|logout>`.
pub fn run(
    mut args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(sub) = args.next() else {
        let _ = writeln!(err, "envs: missing hub auth subcommand\n{AUTH_USAGE}");
        return ExitCode::from(2);
    };
    match sub.as_str() {
        "login" => run_login(args, env, input, out, err),
        "status" => run_status(args, env, out, err),
        "logout" => run_logout(args, env, out, err),
        "-h" | "--help" | "help" => {
            let _ = writeln!(out, "{AUTH_USAGE}");
            ExitCode::SUCCESS
        }
        other => {
            let _ = writeln!(
                err,
                "envs: unknown hub auth subcommand `{}`\n{AUTH_USAGE}",
                other.escape_debug()
            );
            ExitCode::from(2)
        }
    }
}

/// Resolves an optional bearer token for `hub_origin`, preferring `ENVS_HUB_BEARER_TOKEN` and
/// auto-refreshing an expiring stored OAuth session when a `refresh_token` is present.
///
/// # Errors
/// Returns an explicit error if the override token is malformed, stored session files fail
/// symlink/permission checks, the stored token expired without a refresh token, or refresh fails.
pub fn resolve_hub_bearer_token(
    env: &Env,
    hub_origin: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    match &env.hub_bearer_token {
        BearerTokenEnv::Text(tok) => {
            validate_bearer_token(tok)?;
            return Ok(Some(Zeroizing::new(tok.as_str().to_owned())));
        }
        BearerTokenEnv::NotUnicode => {
            return Err("ENVS_HUB_BEARER_TOKEN is set but not valid UTF-8".to_owned());
        }
        BearerTokenEnv::Unset => {}
    }
    let StateDir::Found(dir) = &env.state_dir else {
        return Ok(None);
    };
    let parsed_hub = parse_hub_origin(hub_origin)?;
    let Some(mut session) = load_session(dir, &parsed_hub.canonical_origin)? else {
        return Ok(None);
    };
    if let Some(exp_ms) = session.expires_at_ms {
        let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
        if now_ms.saturating_add(REFRESH_LEEWAY_MS) >= exp_ms {
            if session.refresh_token.is_some() {
                refresh_session_tokens(dir, &mut session, now_ms)?;
            } else if now_ms >= exp_ms {
                return Err(format!(
                    "stored hub auth token for {} expired; run `envs hub auth login {}`",
                    parsed_hub.canonical_origin, parsed_hub.canonical_origin
                ));
            }
        }
    }
    Ok(Some(session.access_token.clone()))
}

#[derive(Default)]
struct LoginArgs {
    hub_origin: Option<String>,
    issuer: Option<String>,
    client_id: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    token_stdin: bool,
}

fn next_non_empty_flag(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<String, String> {
    let val = args
        .next()
        .ok_or_else(|| format!("{flag} needs an argument"))?;
    if val.is_empty() || val.chars().any(char::is_control) {
        return Err(format!(
            "{flag} value must be non-empty without control characters"
        ));
    }
    Ok(val)
}

fn parse_login(mut args: impl Iterator<Item = String>) -> Result<LoginArgs, String> {
    let mut out = LoginArgs::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--issuer" => out.issuer = Some(next_non_empty_flag(&mut args, "--issuer")?),
            "--client-id" => out.client_id = Some(next_non_empty_flag(&mut args, "--client-id")?),
            "--resource" => out.resource = Some(next_non_empty_flag(&mut args, "--resource")?),
            "--scope" => out.scope = Some(next_non_empty_flag(&mut args, "--scope")?),
            "--token-stdin" => out.token_stdin = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option {}", flag.escape_debug()));
            }
            _ if out.hub_origin.is_none() => out.hub_origin = Some(arg),
            other => return Err(format!("unexpected argument {}", other.escape_debug())),
        }
    }
    if out.hub_origin.is_none() {
        return Err("missing <hub_origin> URL".into());
    }
    if out.token_stdin {
        if out.client_id.is_some() || out.scope.is_some() {
            return Err("--token-stdin cannot be combined with --client-id or --scope".into());
        }
    } else if out.issuer.is_none() || out.client_id.is_none() {
        return Err("login requires --issuer <url> and --client-id <id> (or --token-stdin)".into());
    }
    Ok(out)
}

fn parse_single_origin_arg(
    mut args: impl Iterator<Item = String>,
) -> Result<ParsedHubOrigin, String> {
    let Some(raw) = args.next() else {
        return Err("missing <hub_origin> URL".into());
    };
    if raw.starts_with('-') {
        return Err(format!("unknown option {}", raw.escape_debug()));
    }
    if let Some(extra) = args.next() {
        return Err(format!("unexpected argument {}", extra.escape_debug()));
    }
    parse_hub_origin(&raw)
}

fn run_login(
    args: impl Iterator<Item = String>,
    env: &Env,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let parsed = match parse_login(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{AUTH_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Some(raw_hub) = parsed.hub_origin.as_deref() else {
        return ExitCode::from(2);
    };
    let hub_origin = match parse_hub_origin(raw_hub) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let issuer_origin = match parsed.issuer.as_deref().map(parse_hub_origin).transpose() {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(err, "envs: invalid --issuer: {msg}");
            return ExitCode::from(2);
        }
    };
    let resource = match parsed
        .resource
        .as_deref()
        .map(validate_resource_url)
        .transpose()
    {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::from(2);
        }
    };
    let Ok(state_dir) = state_dir_path(env, err) else {
        return ExitCode::FAILURE;
    };

    if parsed.token_stdin {
        return login_token_stdin(
            state_dir,
            &hub_origin,
            issuer_origin.as_ref(),
            resource,
            input,
            out,
            err,
        );
    }

    let (Some(issuer), Some(client_id)) = (issuer_origin, parsed.client_id) else {
        return ExitCode::from(2);
    };
    match run_device_flow_login(
        state_dir,
        &hub_origin,
        &issuer,
        &client_id,
        resource.as_deref(),
        parsed.scope.as_deref(),
        err,
        std::thread::sleep,
    ) {
        Ok(()) => {
            let _ = writeln!(out, "authenticated to {}", hub_origin.canonical_origin);
            ExitCode::SUCCESS
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn login_token_stdin(
    state_dir: &Path,
    hub_origin: &ParsedHubOrigin,
    issuer: Option<&ParsedHubOrigin>,
    resource: Option<String>,
    input: &mut impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let mut raw = Zeroizing::new(String::new());
    let mut limited = input.take(4098);
    if let Err(e) = limited.read_line(&mut raw) {
        let _ = writeln!(err, "envs: failed reading token from stdin: {e}");
        return ExitCode::FAILURE;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        let _ = writeln!(err, "envs: no bearer token provided on stdin");
        return ExitCode::from(2);
    }
    if let Err(msg) = validate_bearer_token(trimmed) {
        let _ = writeln!(err, "envs: {msg}");
        return ExitCode::from(2);
    }
    let session = HubAuthSession {
        hub_origin: hub_origin.canonical_origin.clone(),
        issuer: issuer.map(|o| o.canonical_origin.clone()),
        client_id: None,
        resource,
        token_endpoint: None,
        access_token: Zeroizing::new(trimmed.to_owned()),
        refresh_token: None,
        expires_at_ms: None,
    };
    if let Err(msg) = save_session(state_dir, &session) {
        let _ = writeln!(err, "envs: {msg}");
        return ExitCode::FAILURE;
    }
    let _ = writeln!(
        out,
        "saved hub auth token for {}",
        hub_origin.canonical_origin
    );
    ExitCode::SUCCESS
}

fn run_status(
    args: impl Iterator<Item = String>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let origin = match parse_single_origin_arg(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{AUTH_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(state_dir) = state_dir_path(env, err) else {
        return ExitCode::FAILURE;
    };
    let session = match load_session(state_dir, &origin.canonical_origin) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let _ = writeln!(
                out,
                "hub_origin: {}\nstatus: unauthenticated",
                origin.canonical_origin
            );
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(now_ms) = now_utc_ms() else {
        let _ = writeln!(err, "envs: system clock error");
        return ExitCode::FAILURE;
    };
    let (status_label, expires_str) = match session.expires_at_ms {
        Some(exp) => {
            let label = if now_ms >= exp { "expired" } else { "active" };
            let ts = format_utc_rfc3339_ms(exp).unwrap_or_else(|_| exp.to_string());
            (label, ts)
        }
        None => ("active", "none".to_owned()),
    };
    let issuer = session.issuer.as_deref().unwrap_or("none");
    let resource = session.resource.as_deref().unwrap_or("none");
    let refresh_state = if session.refresh_token.is_some() {
        "present"
    } else {
        "none"
    };
    let _ = writeln!(
        out,
        "hub_origin: {}\nissuer: {issuer}\nresource: {resource}\n\
         status: {status_label}\nexpires_at: {expires_str}\nrefresh_token: {refresh_state}",
        session.hub_origin
    );
    ExitCode::SUCCESS
}

fn run_logout(
    args: impl Iterator<Item = String>,
    env: &Env,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let origin = match parse_single_origin_arg(args) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}\n{AUTH_USAGE}");
            return ExitCode::from(2);
        }
    };
    let Ok(state_dir) = state_dir_path(env, err) else {
        return ExitCode::FAILURE;
    };
    match remove_session(state_dir, &origin.canonical_origin) {
        Ok(true) => {
            let _ = writeln!(out, "removed hub auth for {}", origin.canonical_origin);
            ExitCode::SUCCESS
        }
        Ok(false) => {
            let _ = writeln!(out, "no hub auth stored for {}", origin.canonical_origin);
            ExitCode::SUCCESS
        }
        Err(msg) => {
            let _ = writeln!(err, "envs: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Deserialize)]
struct OAuthMetadata {
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
    token_endpoint: String,
}

#[derive(Deserialize)]
struct DeviceAuthResponse {
    #[serde(with = "zeroizing_str")]
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
    #[serde(default = "default_interval")]
    interval: u64,
}

fn default_expires_in() -> u64 {
    DEFAULT_EXPIRES_IN_SECS
}

fn default_interval() -> u64 {
    DEFAULT_POLL_INTERVAL_SECS
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(with = "zeroizing_str")]
    access_token: Zeroizing<String>,
    #[serde(default, with = "zeroizing_opt_str")]
    refresh_token: Option<Zeroizing<String>>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn run_device_flow_login(
    state_dir: &Path,
    hub_origin: &ParsedHubOrigin,
    issuer: &ParsedHubOrigin,
    client_id: &str,
    resource: Option<&str>,
    scope: Option<&str>,
    prompt_out: &mut impl Write,
    sleep_fn: impl FnMut(Duration),
) -> Result<(), String> {
    let client = HubClient::new(&issuer.canonical_origin)?;
    let (device_ep, token_ep) = discover_endpoints(&client, issuer)?;
    let dev = request_device_code(&client, issuer, &device_ep, client_id, resource, scope)?;

    let _ = writeln!(prompt_out, "Open: {}", dev.verification_uri);
    let _ = writeln!(prompt_out, "Code: {}", dev.user_code);
    if let Some(full) = &dev.verification_uri_complete {
        let _ = writeln!(prompt_out, "Direct URL: {full}");
    }
    let _ = prompt_out.flush();

    let tok = poll_device_token(
        &DevicePollParams {
            client: &client,
            token_ep: &token_ep,
            client_id,
            device_code: &dev.device_code,
            resource,
            expires_in: dev.expires_in,
            interval: dev.interval,
        },
        sleep_fn,
    )?;

    let now_ms = now_utc_ms().map_err(|e| e.to_string())?;
    let expires_at_ms = tok.expires_in.map(|secs| {
        let delta = i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000);
        now_ms.saturating_add(delta)
    });
    let token_ep_url = format_endpoint_url(&token_ep);
    let session = HubAuthSession {
        hub_origin: hub_origin.canonical_origin.clone(),
        issuer: Some(issuer.canonical_origin.clone()),
        client_id: Some(client_id.to_owned()),
        resource: resource.map(str::to_owned),
        token_endpoint: Some(token_ep_url),
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        expires_at_ms,
    };
    save_session(state_dir, &session)?;
    Ok(())
}

fn format_endpoint_url(ep: &ValidatedEndpoint) -> String {
    if ep.query.is_empty() {
        format!("{}{}", ep.origin.canonical_origin, ep.path)
    } else {
        format!("{}{}?{}", ep.origin.canonical_origin, ep.path, ep.query)
    }
}

fn discover_endpoints(
    client: &HubClient,
    issuer: &ParsedHubOrigin,
) -> Result<(ValidatedEndpoint, ValidatedEndpoint), String> {
    let reply = client.request_raw(
        "GET",
        "/.well-known/oauth-authorization-server",
        "",
        &[],
        &[],
    )?;
    if reply.status != 200 {
        return Err(format!(
            "OAuth discovery failed (HTTP {}) at {}",
            reply.status, issuer.canonical_origin
        ));
    }
    let meta: OAuthMetadata = serde_json::from_slice(&reply.body)
        .map_err(|_| "malformed OAuth authorization server metadata JSON".to_owned())?;
    let md_iss = meta
        .issuer
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("OAuth discovery missing issuer")?;
    let parsed_iss = parse_hub_origin(md_iss)?;
    if parsed_iss.canonical_origin != issuer.canonical_origin {
        return Err(format!(
            "OAuth discovery issuer {} does not match expected {}",
            parsed_iss.canonical_origin, issuer.canonical_origin
        ));
    }
    let raw_dev = meta
        .device_authorization_endpoint
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("OAuth discovery missing device_authorization_endpoint")?;
    let device_ep = parse_endpoint_for_origin(raw_dev, issuer)?;
    let token_ep = parse_endpoint_for_origin(&meta.token_endpoint, issuer)?;
    Ok((device_ep, token_ep))
}

fn discover_token_endpoint(
    client: &HubClient,
    issuer: &ParsedHubOrigin,
) -> Result<ValidatedEndpoint, String> {
    let reply = client.request_raw(
        "GET",
        "/.well-known/oauth-authorization-server",
        "",
        &[],
        &[],
    )?;
    if reply.status != 200 {
        return Err(format!(
            "OAuth discovery failed (HTTP {}) at {}",
            reply.status, issuer.canonical_origin
        ));
    }
    let meta: OAuthMetadata = serde_json::from_slice(&reply.body)
        .map_err(|_| "malformed OAuth authorization server metadata JSON".to_owned())?;
    let md_iss = meta
        .issuer
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("OAuth discovery missing issuer")?;
    let parsed_iss = parse_hub_origin(md_iss)?;
    if parsed_iss.canonical_origin != issuer.canonical_origin {
        return Err(format!(
            "OAuth discovery issuer {} does not match expected {}",
            parsed_iss.canonical_origin, issuer.canonical_origin
        ));
    }
    parse_endpoint_for_origin(&meta.token_endpoint, issuer)
}

fn request_device_code(
    client: &HubClient,
    issuer: &ParsedHubOrigin,
    device_ep: &ValidatedEndpoint,
    client_id: &str,
    resource: Option<&str>,
    scope: Option<&str>,
) -> Result<DeviceAuthResponse, String> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("client_id", client_id);
    if let Some(sc) = scope {
        ser.append_pair("scope", sc);
    }
    if let Some(res) = resource {
        ser.append_pair("resource", res);
    }
    let body = ser.finish();
    let hdrs = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let reply = client.request_raw(
        "POST",
        &device_ep.path,
        &device_ep.query,
        &hdrs,
        body.as_bytes(),
    )?;
    if reply.status != 200 {
        return Err(format_oauth_failure("device authorization", &reply));
    }
    let mut resp: DeviceAuthResponse = serde_json::from_slice(&reply.body)
        .map_err(|_| "malformed device authorization JSON response".to_owned())?;
    if resp.device_code.is_empty() || resp.device_code.chars().any(char::is_control) {
        return Err("invalid device_code in device authorization response".into());
    }
    if resp.user_code.is_empty() || resp.user_code.chars().any(char::is_control) {
        return Err("invalid user_code in device authorization response".into());
    }
    if resp.expires_in == 0 {
        return Err("device authorization returned zero expires_in".into());
    }
    let ver_ep = parse_endpoint_for_origin(&resp.verification_uri, issuer)?;
    resp.verification_uri = format_endpoint_url(&ver_ep);
    if let Some(full) = &resp.verification_uri_complete {
        let full_ep = parse_endpoint_for_origin(full, issuer)?;
        resp.verification_uri_complete = Some(format_endpoint_url(&full_ep));
    }
    Ok(resp)
}

struct DevicePollParams<'a> {
    client: &'a HubClient,
    token_ep: &'a ValidatedEndpoint,
    client_id: &'a str,
    device_code: &'a str,
    resource: Option<&'a str>,
    expires_in: u64,
    interval: u64,
}

fn poll_device_token(
    params: &DevicePollParams<'_>,
    mut sleep_fn: impl FnMut(Duration),
) -> Result<TokenResponse, String> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
    ser.append_pair("device_code", params.device_code);
    ser.append_pair("client_id", params.client_id);
    if let Some(res) = params.resource {
        ser.append_pair("resource", res);
    }
    let body = Zeroizing::new(ser.finish());
    let hdrs = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];

    let max_secs = params.expires_in.clamp(1, MAX_DEVICE_POLL_SECS);
    let max_dur = Duration::from_secs(max_secs);
    let deadline = Instant::now() + max_dur;
    let mut simulated_elapsed = Duration::ZERO;
    let mut interval_secs = params.interval.max(1);

    for _ in 0..MAX_POLL_ATTEMPTS {
        let mut reply = params.client.request_raw(
            "POST",
            &params.token_ep.path,
            &params.token_ep.query,
            &hdrs,
            body.as_bytes(),
        )?;
        if reply.status == 200 {
            let parsed = parse_and_validate_token_reply(&reply.body);
            reply.body.zeroize();
            return parsed;
        }
        if reply.status >= 500 {
            return Err(format!(
                "OAuth token endpoint returned HTTP {}",
                reply.status
            ));
        }
        let Ok(err_body) = serde_json::from_slice::<OAuthErrorResponse>(&reply.body) else {
            return Err(format!(
                "OAuth token endpoint returned HTTP {}",
                reply.status
            ));
        };
        match err_body.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => {
                interval_secs = interval_secs.saturating_add(5);
            }
            "access_denied" => {
                return Err(with_description(
                    "OAuth authorization denied by user",
                    err_body.error_description.as_deref(),
                ));
            }
            "expired_token" => {
                return Err(with_description(
                    "OAuth device code expired",
                    err_body.error_description.as_deref(),
                ));
            }
            other => {
                return Err(with_description(
                    &format!("OAuth token error ({})", other.escape_debug()),
                    err_body.error_description.as_deref(),
                ));
            }
        }
        let wait_dur = Duration::from_secs(interval_secs);
        if simulated_elapsed.saturating_add(wait_dur) >= max_dur
            || Instant::now()
                .checked_add(wait_dur)
                .is_none_or(|t| t >= deadline)
        {
            return Err("OAuth device authorization timed out before completion".to_owned());
        }
        sleep_fn(wait_dur);
        simulated_elapsed = simulated_elapsed.saturating_add(wait_dur);
    }
    Err("OAuth device authorization exceeded maximum poll attempts".to_owned())
}

fn parse_and_validate_token_reply(body: &[u8]) -> Result<TokenResponse, String> {
    let tok: TokenResponse = serde_json::from_slice(body)
        .map_err(|_| "malformed OAuth token JSON response".to_owned())?;
    if let Some(tt) = tok.token_type.as_deref()
        && !tt.eq_ignore_ascii_case("bearer")
    {
        return Err(format!(
            "unsupported OAuth token_type `{}`",
            tt.escape_debug()
        ));
    }
    validate_bearer_token(&tok.access_token)?;
    if let Some(rt) = &tok.refresh_token {
        validate_refresh_token(rt)?;
    }
    Ok(tok)
}

fn refresh_session_tokens(
    state_dir: &Path,
    session: &mut HubAuthSession,
    now_ms: i64,
) -> Result<(), String> {
    let raw_issuer = session
        .issuer
        .as_deref()
        .ok_or("cannot refresh OAuth session without issuer")?;
    let client_id = session
        .client_id
        .as_deref()
        .ok_or("cannot refresh OAuth session without client_id")?;
    let rt = session
        .refresh_token
        .as_deref()
        .ok_or("cannot refresh OAuth session without refresh_token")?;
    let issuer = parse_hub_origin(raw_issuer)?;
    let client = HubClient::new(&issuer.canonical_origin)?;
    let token_ep = match session.token_endpoint.as_deref() {
        Some(raw_ep) => parse_endpoint_for_origin(raw_ep, &issuer)?,
        None => discover_token_endpoint(&client, &issuer)?,
    };

    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("grant_type", "refresh_token");
    ser.append_pair("refresh_token", rt);
    ser.append_pair("client_id", client_id);
    if let Some(res) = session.resource.as_deref() {
        ser.append_pair("resource", res);
    }
    let body = Zeroizing::new(ser.finish());
    let hdrs = [(
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    )];
    let mut reply = client.request_raw(
        "POST",
        &token_ep.path,
        &token_ep.query,
        &hdrs,
        body.as_bytes(),
    )?;
    if reply.status != 200 {
        return Err(format!(
            "{}; run `envs hub auth login {}`",
            format_oauth_failure("token refresh", &reply),
            session.hub_origin
        ));
    }
    let refreshed = parse_and_validate_token_reply(&reply.body);
    reply.body.zeroize();
    let refreshed = refreshed?;
    session.access_token = refreshed.access_token;
    if let Some(new_rt) = refreshed.refresh_token {
        session.refresh_token = Some(new_rt);
    }
    session.expires_at_ms = refreshed.expires_in.map(|secs| {
        let delta = i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000);
        now_ms.saturating_add(delta)
    });
    session.token_endpoint = Some(format_endpoint_url(&token_ep));
    save_session(state_dir, session)?;
    Ok(())
}

fn format_oauth_failure(phase: &str, reply: &crate::hub_client::HttpReply) -> String {
    if let Ok(err_body) = serde_json::from_slice::<OAuthErrorResponse>(&reply.body) {
        return with_description(
            &format!(
                "OAuth {phase} failed ({}, {})",
                reply.status,
                err_body.error.escape_debug()
            ),
            err_body.error_description.as_deref(),
        );
    }
    format!("OAuth {phase} failed (HTTP {})", reply.status)
}

fn with_description(prefix: &str, desc: Option<&str>) -> String {
    match desc.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => format!("{prefix}: {}", d.escape_debug()),
        None => prefix.to_owned(),
    }
}

fn validate_bearer_token(raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    if !(24..=4096).contains(&bytes.len()) {
        return Err("bearer token must be between 24 and 4096 characters".to_owned());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    {
        return Err("bearer token contains disallowed characters".to_owned());
    }
    Ok(())
}

fn validate_refresh_token(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 8192 || raw.chars().any(char::is_control) {
        return Err("invalid refresh_token format in OAuth response".to_owned());
    }
    Ok(())
}

fn validate_resource_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || has_unsafe_url_chars(raw) || raw.contains('#') {
        return Err(
            "--resource must be a clean URL without whitespace, control chars, or fragment"
                .to_owned(),
        );
    }
    if raw.contains('@') {
        return Err("--resource URL must not contain userinfo or @".to_owned());
    }
    let parsed = Url::parse(raw).map_err(|_| "malformed --resource URL".to_owned())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("--resource URL must not contain userinfo".to_owned());
    }
    match parsed.scheme() {
        "https" => {}
        "http" => {
            if parsed.port() == Some(443) {
                return Err("plaintext http:// on port 443 is refused".to_owned());
            }
            if !is_loopback_host(parsed.host().as_ref()) {
                return Err(
                    "plaintext http:// --resource URL is allowed only for loopback hosts".into(),
                );
            }
        }
        other => return Err(format!("unsupported --resource URL scheme {other}")),
    }
    if parsed.host_str().is_none() {
        return Err("--resource URL requires a hostname".to_owned());
    }
    Ok(raw.to_owned())
}

fn session_file_name(canonical_hub_origin: &str) -> String {
    format!(
        "{}.json",
        hex_lower(&sha256(canonical_hub_origin.as_bytes()))
    )
}

fn ensure_private_dir(path: &Path) -> Result<PathBuf, String> {
    if let Err(e) = fs::symlink_metadata(path) {
        if e.kind() == std::io::ErrorKind::NotFound {
            let mut db = DirBuilder::new();
            db.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                db.mode(0o700);
            }
            db.create(path)
                .map_err(|err| format!("cannot create directory {}: {err}", path.display()))?;
        } else {
            return Err(format!("cannot stat directory {}: {e}", path.display()));
        }
    }
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} must be a real directory", path.display()));
    }
    if open_to_others(&meta) {
        return Err(format!(
            "{} must not be accessible to group or other",
            path.display()
        ));
    }
    fs::canonicalize(path).map_err(|e| format!("cannot resolve {}: {e}", path.display()))
}

fn check_existing_private_dir(path: &Path) -> Result<Option<PathBuf>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} must be a real directory", path.display()));
    }
    if open_to_others(&meta) {
        return Err(format!(
            "{} must not be accessible to group or other",
            path.display()
        ));
    }
    fs::canonicalize(path)
        .map(Some)
        .map_err(|e| format!("cannot resolve {}: {e}", path.display()))
}

/// Atomically persists a `HubAuthSession` at mode `0600` inside `<state_dir>/hub-auth/`.
///
/// # Errors
/// Returns an error if directories/files are symlinks, open to others, or I/O fails.
pub fn save_session(state_dir: &Path, session: &HubAuthSession) -> Result<PathBuf, String> {
    let canon_state = ensure_private_dir(state_dir)?;
    let canon_auth = ensure_private_dir(&canon_state.join(HUB_AUTH_DIR))?;
    let dest = canon_auth.join(session_file_name(&session.hub_origin));

    let mut json_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(session)
            .map_err(|e| format!("cannot serialize hub auth session: {e}"))?,
    );
    json_bytes.push(b'\n');

    let nonce: [u8; 8] = random::bytes().map_err(|e| format!("cannot generate temp name: {e}"))?;
    let tmp_path = canon_auth.join(format!(".auth.tmp-{}", hex_lower(&nonce)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("cannot create hub auth temp file: {e}"))?;
    if let Err(e) = file.write_all(&json_bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("cannot write hub auth file: {e}"));
    }
    drop(file);

    match fs::symlink_metadata(&dest) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            let _ = fs::remove_file(&tmp_path);
            return Err("refusing to overwrite symlinked or non-regular hub auth file".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("cannot inspect hub auth destination: {e}"));
        }
    }

    fs::rename(&tmp_path, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("cannot replace hub auth file: {e}")
    })?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(&canon_auth) {
        let _ = dir.sync_all();
    }
    Ok(dest)
}

/// Safely loads the stored [`HubAuthSession`] for `canonical_hub_origin`, refusing symlinks or
/// group/world-accessible directories and files.
///
/// # Errors
/// Returns an error if directories/files fail safety checks or JSON/token validation fails.
pub fn load_session(
    state_dir: &Path,
    canonical_hub_origin: &str,
) -> Result<Option<HubAuthSession>, String> {
    let Some(canon_state) = check_existing_private_dir(state_dir)? else {
        return Ok(None);
    };
    let Some(canon_auth) = check_existing_private_dir(&canon_state.join(HUB_AUTH_DIR))? else {
        return Ok(None);
    };
    let path = canon_auth.join(session_file_name(canonical_hub_origin));
    let lmeta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat hub auth file: {e}")),
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err("hub auth file must be a regular file, not a symlink".into());
    }
    if open_to_others(&lmeta) {
        return Err("hub auth file must not be accessible to group or other".into());
    }
    let file = File::open(&path).map_err(|e| format!("cannot open hub auth file: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot stat opened hub auth file: {e}"))?;
    if !same_regular_file(&lmeta, &fmeta) {
        return Err("hub auth file changed while opening".into());
    }
    let post =
        fs::symlink_metadata(&path).map_err(|e| format!("cannot verify hub auth file: {e}"))?;
    if post.file_type().is_symlink() || !same_regular_file(&post, &fmeta) {
        return Err("hub auth file was replaced with a symlink or another file".into());
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(u64::try_from(MAX_AUTH_FILE_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read hub auth file: {e}"))?;
    if buf.len() > MAX_AUTH_FILE_BYTES {
        return Err("hub auth file exceeds size limit".into());
    }
    let mut session: HubAuthSession = serde_json::from_slice(&buf)
        .map_err(|_| "hub auth file contains malformed JSON".to_owned())?;
    buf.zeroize();
    if session.hub_origin != canonical_hub_origin {
        return Err("hub auth file hub_origin mismatch".into());
    }
    validate_bearer_token(&session.access_token)?;
    if let Some(rt) = &session.refresh_token {
        validate_refresh_token(rt)?;
    }
    if let Some(iss) = session.issuer.as_deref() {
        let parsed = parse_hub_origin(iss)?;
        session.issuer = Some(parsed.canonical_origin);
    }
    Ok(Some(session))
}

/// Removes the stored session file for `canonical_hub_origin` if present.
///
/// # Errors
/// Returns an error if the directory or file fails safety checks or removal fails.
pub fn remove_session(state_dir: &Path, canonical_hub_origin: &str) -> Result<bool, String> {
    let Some(canon_state) = check_existing_private_dir(state_dir)? else {
        return Ok(false);
    };
    let Some(canon_auth) = check_existing_private_dir(&canon_state.join(HUB_AUTH_DIR))? else {
        return Ok(false);
    };
    let path = canon_auth.join(session_file_name(canonical_hub_origin));
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            Err("hub auth file is a symlink or non-regular file".into())
        }
        Ok(_) => fs::remove_file(&path)
            .map(|()| true)
            .map_err(|e| format!("cannot remove hub auth file: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot stat hub auth file: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use serde_json::json;
    use zeroize::Zeroizing;

    #[cfg(unix)]
    use super::session_file_name;
    use super::{
        HubAuthSession, load_session, resolve_hub_bearer_token, run, run_device_flow_login,
        save_session, validate_bearer_token,
    };
    use crate::args::{BearerTokenEnv, Env};
    use crate::hub_client::parse_hub_origin;
    use crate::state::StateDir;
    use std::process::ExitCode;

    fn temp_dir(label: &str) -> PathBufWrapper {
        let mut p = std::env::temp_dir();
        let n: [u8; 6] = envs_crypto::random::bytes().unwrap();
        p.push(format!(
            "envs-hub-auth-unit-{label}-{}-{}",
            std::process::id(),
            envs_crypto::hex::lower(&n)
        ));
        std::fs::create_dir_all(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        PathBufWrapper(p)
    }

    struct PathBufWrapper(std::path::PathBuf);
    impl Drop for PathBufWrapper {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn spawn_scripted_oauth(
        handler: impl Fn(&str, &str) -> (u16, serde_json::Value) + Send + Sync + 'static,
    ) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 16384];
                        let mut total = 0usize;
                        loop {
                            let n = sock.read(&mut buf[total..]).unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            total += n;
                            if let Some(pos) =
                                buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let head =
                                    std::str::from_utf8(&buf[..pos]).unwrap_or("").to_owned();
                                let cl = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                let body_start = pos + 4;
                                while total < body_start + cl {
                                    let m = sock.read(&mut buf[total..]).unwrap_or(0);
                                    if m == 0 {
                                        break;
                                    }
                                    total += m;
                                }
                                let path = head
                                    .lines()
                                    .next()
                                    .and_then(|l| l.split_whitespace().nth(1))
                                    .unwrap_or("/");
                                let body_str =
                                    std::str::from_utf8(&buf[body_start..total]).unwrap_or("");
                                let (status, json_val) = handler(path, body_str);
                                let payload = serde_json::to_vec(&json_val).unwrap();
                                let resp = format!(
                                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                                let _ = sock.write_all(&payload);
                                let _ = sock.flush();
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{addr}"), stop, handle)
    }

    #[test]
    fn device_flow_handles_pending_and_slow_down_then_saves_session() {
        let dir = temp_dir("poll");
        let calls = Arc::new(Mutex::new(0usize));
        let calls_c = Arc::clone(&calls);
        let issuer_slot = Arc::new(Mutex::new(String::new()));
        let issuer_c = Arc::clone(&issuer_slot);

        let (issuer_url, stop, handle) = spawn_scripted_oauth(move |path, body| {
            let iss = issuer_c.lock().unwrap().clone();
            match path {
                "/.well-known/oauth-authorization-server" => (
                    200,
                    json!({
                        "issuer": iss,
                        "device_authorization_endpoint": format!("{iss}/oauth/device"),
                        "token_endpoint": format!("{iss}/oauth/token")
                    }),
                ),
                "/oauth/device" => (
                    200,
                    json!({
                        "device_code": "dev-code-123",
                        "user_code": "ABCD-EFGH",
                        "verification_uri": format!("{iss}/activate"),
                        "verification_uri_complete": format!("{iss}/activate?user_code=ABCD-EFGH"),
                        "expires_in": 300,
                        "interval": 2
                    }),
                ),
                "/oauth/token" => {
                    assert!(body.contains(
                        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
                    ));
                    let mut n = calls_c.lock().unwrap();
                    *n += 1;
                    match *n {
                        1 => (400, json!({ "error": "authorization_pending" })),
                        2 => (400, json!({ "error": "slow_down" })),
                        _ => (
                            200,
                            json!({
                                "access_token": "tok_access_0123456789abcdef0123456789",
                                "refresh_token": "tok_refresh_0123456789abcdef0123456789",
                                "expires_in": 3600,
                                "token_type": "Bearer"
                            }),
                        ),
                    }
                }
                _ => (404, json!({ "error": "not_found" })),
            }
        });
        *issuer_slot.lock().unwrap() = issuer_url.clone();

        let hub = parse_hub_origin("https://hub.example.com").unwrap();
        let iss = parse_hub_origin(&issuer_url).unwrap();
        let mut sleeps = Vec::new();
        let mut prompt_out = Vec::new();
        run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            Some("https://hub.example.com"),
            Some("hub:sync"),
            &mut prompt_out,
            |d| sleeps.push(d),
        )
        .unwrap();

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert_eq!(sleeps, vec![Duration::from_secs(2), Duration::from_secs(7)]);
        let prompt_str = String::from_utf8(prompt_out).unwrap();
        assert!(prompt_str.contains("ABCD-EFGH"));
        assert!(prompt_str.contains("/activate?user_code=ABCD-EFGH"));

        let loaded = load_session(&dir.0, hub.canonical_origin.as_str())
            .unwrap()
            .expect("session saved");
        assert_eq!(
            loaded.access_token.as_str(),
            "tok_access_0123456789abcdef0123456789"
        );
        assert_eq!(
            loaded.refresh_token.as_deref().map(String::as_str),
            Some("tok_refresh_0123456789abcdef0123456789")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let auth_dir = dir.0.join("hub-auth");
            assert_eq!(
                std::fs::metadata(&auth_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let file_path = auth_dir.join(session_file_name(&hub.canonical_origin));
            assert_eq!(
                std::fs::metadata(file_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn rejects_cross_origin_discovery_and_verification_uri() {
        let dir = temp_dir("ssrf");
        let issuer_slot = Arc::new(Mutex::new(String::new()));
        let issuer_c = Arc::clone(&issuer_slot);
        let (issuer_url, stop, handle) = spawn_scripted_oauth(move |path, _| {
            let iss = issuer_c.lock().unwrap().clone();
            match path {
                "/.well-known/oauth-authorization-server" => (
                    200,
                    json!({
                        "issuer": iss,
                        "device_authorization_endpoint": "https://evil.example.com/oauth/device",
                        "token_endpoint": format!("{iss}/oauth/token")
                    }),
                ),
                _ => (404, json!({})),
            }
        });
        *issuer_slot.lock().unwrap() = issuer_url.clone();

        let hub = parse_hub_origin("https://hub.example.com").unwrap();
        let iss = parse_hub_origin(&issuer_url).unwrap();
        let mut out = Vec::new();
        let err = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |_| {},
        )
        .unwrap_err();
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
        assert!(err.contains("does not match expected issuer origin"));
    }

    #[test]
    fn auto_refreshes_expiring_session_and_honors_env_override() {
        let dir = temp_dir("refresh");
        let issuer_slot = Arc::new(Mutex::new(String::new()));
        let issuer_c = Arc::clone(&issuer_slot);
        let (issuer_url, stop, handle) = spawn_scripted_oauth(move |path, body| {
            let iss = issuer_c.lock().unwrap().clone();
            match path {
                "/.well-known/oauth-authorization-server" => (
                    200,
                    json!({
                        "issuer": iss,
                        "device_authorization_endpoint": format!("{iss}/oauth/device"),
                        "token_endpoint": format!("{iss}/oauth/token")
                    }),
                ),
                "/oauth/token" => {
                    assert!(body.contains("grant_type=refresh_token"));
                    assert!(body.contains("refresh_token=old_refresh_tok_0123456789abcdef"));
                    (
                        200,
                        json!({
                            "access_token": "new_access_tok_0123456789abcdef012345",
                            "refresh_token": "new_refresh_tok_0123456789abcdef01234",
                            "expires_in": 3600,
                            "token_type": "Bearer"
                        }),
                    )
                }
                _ => (404, json!({})),
            }
        });
        *issuer_slot.lock().unwrap() = issuer_url.clone();

        let hub_url = "https://hub.example.com";
        let now_ms = envs_server::error::now_utc_ms().unwrap();
        let initial = HubAuthSession {
            hub_origin: hub_url.to_owned(),
            issuer: Some(issuer_url),
            client_id: Some("cli-client".to_owned()),
            resource: Some(hub_url.to_owned()),
            token_endpoint: None,
            access_token: Zeroizing::new("old_access_tok_0123456789abcdef012345".to_owned()),
            refresh_token: Some(Zeroizing::new(
                "old_refresh_tok_0123456789abcdef".to_owned(),
            )),
            expires_at_ms: Some(now_ms + 30_000),
        };
        save_session(&dir.0, &initial).unwrap();

        let env = Env {
            state_dir: StateDir::Found(dir.0.clone()),
            ..Env::default()
        };
        let resolved = resolve_hub_bearer_token(&env, hub_url).unwrap().unwrap();
        assert_eq!(resolved.as_str(), "new_access_tok_0123456789abcdef012345");

        let reloaded = load_session(&dir.0, hub_url).unwrap().unwrap();
        assert_eq!(
            reloaded.access_token.as_str(),
            "new_access_tok_0123456789abcdef012345"
        );
        assert_eq!(
            reloaded.refresh_token.as_deref().map(String::as_str),
            Some("new_refresh_tok_0123456789abcdef01234")
        );

        let override_env = Env {
            state_dir: StateDir::Found(dir.0.clone()),
            hub_bearer_token: BearerTokenEnv::Text(Zeroizing::new(
                "env_override_tok_0123456789abcdef0123".to_owned(),
            )),
            ..Env::default()
        };
        let ov = resolve_hub_bearer_token(&override_env, hub_url)
            .unwrap()
            .unwrap();
        assert_eq!(ov.as_str(), "env_override_tok_0123456789abcdef0123");

        let bad_env = Env {
            hub_bearer_token: BearerTokenEnv::Text(Zeroizing::new("too-short".to_owned())),
            ..Env::default()
        };
        assert!(resolve_hub_bearer_token(&bad_env, hub_url).is_err());

        let non_utf8_env = Env {
            state_dir: StateDir::Found(dir.0.clone()),
            hub_bearer_token: BearerTokenEnv::NotUnicode,
            ..Env::default()
        };
        let non_utf8_err = resolve_hub_bearer_token(&non_utf8_env, hub_url).unwrap_err();
        assert!(non_utf8_err.contains("UTF-8"));
        assert!(validate_bearer_token("bad token with spaces 0123456789").is_err());

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    fn call_auth(env: &Env, args: &[&str], stdin_data: &str) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut input = stdin_data.as_bytes();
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

    #[test]
    fn token_stdin_status_non_disclosure_logout_and_symlink_refusal() {
        let dir = temp_dir("stdin");
        let env = Env {
            state_dir: StateDir::Found(dir.0.clone()),
            ..Env::default()
        };
        let secret_tok = "tok_stdin_0123456789abcdef0123456789_secret";
        let hub_url = "https://hub.example.com";

        let (code, out, err) = call_auth(
            &env,
            &[
                "login",
                hub_url,
                "--token-stdin",
                "--issuer",
                "https://issuer.example.com",
                "--resource",
                "https://hub.example.com",
            ],
            &format!("{secret_tok}\n"),
        );
        assert_eq!(code, ExitCode::SUCCESS, "stderr={err}");
        assert!(out.contains("saved hub auth token"));
        assert!(!out.contains(secret_tok));

        let (code, out, err) = call_auth(&env, &["status", hub_url], "");
        assert_eq!(code, ExitCode::SUCCESS, "stderr={err}");
        assert!(out.contains("hub_origin: https://hub.example.com"));
        assert!(out.contains("issuer: https://issuer.example.com"));
        assert!(out.contains("resource: https://hub.example.com"));
        assert!(out.contains("status: active"));
        assert!(!out.contains(secret_tok));

        let resolved = resolve_hub_bearer_token(&env, hub_url).unwrap().unwrap();
        assert_eq!(resolved.as_str(), secret_tok);

        let (code, out, err) = call_auth(&env, &["logout", hub_url], "");
        assert_eq!(code, ExitCode::SUCCESS, "stderr={err}");
        assert!(out.contains("removed hub auth"));
        assert!(resolve_hub_bearer_token(&env, hub_url).unwrap().is_none());

        let (code, out, _) = call_auth(&env, &["status", hub_url], "");
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.contains("status: unauthenticated"));

        let (code, _, err) = call_auth(&env, &["login", hub_url, "--token-stdin"], "short\n");
        assert_eq!(code, ExitCode::from(2));
        assert!(!err.contains("short"));

        #[cfg(unix)]
        {
            let auth_dir = dir.0.join("hub-auth");
            std::fs::create_dir_all(&auth_dir).unwrap();
            let target = dir.0.join("target.json");
            std::fs::write(&target, b"{}").unwrap();
            let sym_path = auth_dir.join(session_file_name(hub_url));
            std::os::unix::fs::symlink(&target, &sym_path).unwrap();
            assert!(load_session(&dir.0, hub_url).is_err());
            assert!(resolve_hub_bearer_token(&env, hub_url).is_err());
        }
    }

    #[test]
    fn rejects_cross_origin_verification_uri_and_terminal_oauth_errors() {
        let dir = temp_dir("dev-err");
        let issuer_slot = Arc::new(Mutex::new(String::new()));
        let issuer_c = Arc::clone(&issuer_slot);
        let mode = Arc::new(Mutex::new("bad_uri"));
        let mode_c = Arc::clone(&mode);

        let (issuer_url, stop, handle) = spawn_scripted_oauth(move |path, _| {
            let iss = issuer_c.lock().unwrap().clone();
            let m = *mode_c.lock().unwrap();
            match path {
                "/.well-known/oauth-authorization-server" => (
                    200,
                    json!({
                        "issuer": iss,
                        "device_authorization_endpoint": format!("{iss}/oauth/device"),
                        "token_endpoint": format!("{iss}/oauth/token")
                    }),
                ),
                "/oauth/device" => {
                    let ver_uri = if m == "bad_uri" {
                        "https://phish.example.com/activate".to_owned()
                    } else {
                        format!("{iss}/activate")
                    };
                    (
                        200,
                        json!({
                            "device_code": "dev-123",
                            "user_code": "WXYZ-1234",
                            "verification_uri": ver_uri,
                            "expires_in": 60,
                            "interval": 1
                        }),
                    )
                }
                "/oauth/token" => (
                    400,
                    json!({
                        "error": if m == "denied" { "access_denied" } else { "expired_token" }
                    }),
                ),
                _ => (404, json!({})),
            }
        });
        *issuer_slot.lock().unwrap() = issuer_url.clone();

        let hub = parse_hub_origin("https://hub.example.com").unwrap();
        let iss = parse_hub_origin(&issuer_url).unwrap();
        let mut out = Vec::new();
        let e1 = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |_| {},
        )
        .unwrap_err();
        assert!(e1.contains("does not match expected issuer origin"));

        *mode.lock().unwrap() = "denied";
        let e2 = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |_| {},
        )
        .unwrap_err();
        assert!(e2.contains("denied"));

        *mode.lock().unwrap() = "expired";
        let e3 = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |_| {},
        )
        .unwrap_err();
        assert!(e3.contains("expired"));

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }

    #[test]
    fn rejects_missing_discovery_issuer_and_clamps_zero_poll_interval() {
        let dir = temp_dir("iss-interval");
        let issuer_slot = Arc::new(Mutex::new(String::new()));
        let issuer_c = Arc::clone(&issuer_slot);
        let mode = Arc::new(Mutex::new("missing_issuer"));
        let mode_c = Arc::clone(&mode);

        let (issuer_url, stop, handle) = spawn_scripted_oauth(move |path, _| {
            let iss = issuer_c.lock().unwrap().clone();
            let m = *mode_c.lock().unwrap();
            match path {
                "/.well-known/oauth-authorization-server" => {
                    if m == "missing_issuer" {
                        (
                            200,
                            json!({
                                "device_authorization_endpoint": format!("{iss}/oauth/device"),
                                "token_endpoint": format!("{iss}/oauth/token")
                            }),
                        )
                    } else {
                        (
                            200,
                            json!({
                                "issuer": iss,
                                "device_authorization_endpoint": format!("{iss}/oauth/device"),
                                "token_endpoint": format!("{iss}/oauth/token")
                            }),
                        )
                    }
                }
                "/oauth/device" => (
                    200,
                    json!({
                        "device_code": "dev-zero-int",
                        "user_code": "ZERO-1234",
                        "verification_uri": format!("{iss}/activate"),
                        "expires_in": 3,
                        "interval": 0
                    }),
                ),
                "/oauth/token" => (400, json!({ "error": "authorization_pending" })),
                _ => (404, json!({})),
            }
        });
        *issuer_slot.lock().unwrap() = issuer_url.clone();

        let hub = parse_hub_origin("https://hub.example.com").unwrap();
        let iss = parse_hub_origin(&issuer_url).unwrap();
        let mut out = Vec::new();
        let err_missing = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |_| {},
        )
        .unwrap_err();
        assert!(err_missing.contains("missing issuer"));

        *mode.lock().unwrap() = "zero_interval";
        let mut sleeps = Vec::new();
        let err_timeout = run_device_flow_login(
            &dir.0,
            &hub,
            &iss,
            "cli-client",
            None,
            None,
            &mut out,
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert!(err_timeout.contains("timed out"));
        assert_eq!(sleeps, vec![Duration::from_secs(1), Duration::from_secs(1)]);

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();
    }
}
