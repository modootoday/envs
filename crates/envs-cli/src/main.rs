use std::process::ExitCode;

mod args;

fn main() -> ExitCode {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    args::run(std::env::args().skip(1), &mut out, &mut err)
}
