use std::io::Write;
use std::process::ExitCode;

const HELP: &str = "envs: one encrypted catalog for every env file\n\n\
Usage: envs [--version | --help]\n\n\
The 1.0 rewrite is in progress; commands arrive in later releases.\n";

pub fn run(
    mut args: impl Iterator<Item = String>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let Some(first) = args.next() else {
        return write_ok(out, HELP);
    };
    match first.as_str() {
        "--version" | "-V" => write_ok(out, &format!("envs {}\n", envs_core::VERSION)),
        "--help" | "-h" => write_ok(out, HELP),
        other => {
            let _ = writeln!(err, "envs: unknown argument {other}; see envs --help");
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
    use super::run;
    use std::process::ExitCode;

    fn call(args: &[&str]) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(args.iter().map(ToString::to_string), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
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
}
