use std::io::IsTerminal;
use std::process::ExitCode;

mod access;
mod args;
mod backup;
mod broker_approval;
mod broker_client;
mod broker_cmd;
mod broker_reconcile;
mod catalog;
mod catalog_inspect;
mod doctor;
mod hub_admin;
mod hub_auth;
mod hub_client;
mod hub_cmd;
mod identity;
mod import;
mod ingest_cmd;
mod keychain;
mod login;
mod mcp_cmd;
mod push_cmd;
mod run_cmd;
mod secret;
mod secret_ops;
mod state;

fn main() -> ExitCode {
    let stdin_terminal = std::io::stdin().is_terminal();
    let env = args::Env {
        kek: match std::env::var("ENVS_KEK") {
            Ok(text) => args::Kek::Text(zeroize::Zeroizing::new(text)),
            Err(std::env::VarError::NotPresent) => args::Kek::Unset,
            Err(std::env::VarError::NotUnicode(_)) => args::Kek::NotUnicode,
        },
        terminal: stdin_terminal.then_some(secret::terminal_prompt as secret::TerminalPrompt),
        state_dir: state::state_dir(|name| std::env::var_os(name)),
        keychain: keychain::os_keychain(),
        catalog: std::env::var("ENVS_CATALOG").ok().filter(|s| !s.is_empty()),
        identity: std::env::var("ENVS_IDENTITY")
            .ok()
            .filter(|s| !s.is_empty()),
        hub_bearer_token: read_bearer_var("ENVS_HUB_BEARER_TOKEN"),
        actions_id_token_request_url: std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL")
            .ok()
            .filter(|s| !s.is_empty()),
        actions_id_token_request_token: read_bearer_var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        broker_origin: std::env::var("ENVS_BROKER_ORIGIN")
            .ok()
            .filter(|s| !s.is_empty()),
    };
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    args::run(
        std::env::args().skip(1),
        &env,
        &mut input,
        &mut out,
        &mut err,
    )
}

fn read_bearer_var(name: &str) -> args::BearerTokenEnv {
    match std::env::var(name) {
        Ok(text) if text.is_empty() => args::BearerTokenEnv::Unset,
        Ok(text) => args::BearerTokenEnv::Text(zeroize::Zeroizing::new(text)),
        Err(std::env::VarError::NotPresent) => args::BearerTokenEnv::Unset,
        Err(std::env::VarError::NotUnicode(_)) => args::BearerTokenEnv::NotUnicode,
    }
}
