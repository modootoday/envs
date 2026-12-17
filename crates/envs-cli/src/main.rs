use std::io::IsTerminal;
use std::process::ExitCode;

mod args;
mod import;

fn main() -> ExitCode {
    let env = args::Env {
        kek: std::env::var("ENVS_KEK").ok().map(zeroize::Zeroizing::new),
        stdin_terminal: std::io::stdin().is_terminal(),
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
