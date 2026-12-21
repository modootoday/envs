use std::io::IsTerminal;
use std::process::ExitCode;

mod access;
mod args;
mod backup;
mod catalog;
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
        hub_bearer_token: match std::env::var("ENVS_HUB_BEARER_TOKEN") {
            Ok(text) if text.is_empty() => args::BearerTokenEnv::Unset,
            Ok(text) => args::BearerTokenEnv::Text(zeroize::Zeroizing::new(text)),
            Err(std::env::VarError::NotPresent) => args::BearerTokenEnv::Unset,
            Err(std::env::VarError::NotUnicode(_)) => args::BearerTokenEnv::NotUnicode,
        },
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
