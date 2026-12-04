use std::process::ExitCode;

use moapstool::Error;
use moapstool::cli::output;

fn main() -> ExitCode {
    if let Err(error) = ctrlc::set_handler(|| {
        output::ng("Interrupted.");
        std::process::exit(130);
    }) {
        output::ng(format!("failed to install Ctrl-C handler: {error}"));
    }

    match moapstool::cli::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Interrupted) => {
            output::ng("Interrupted.");
            ExitCode::from(130)
        }
        Err(error) => {
            output::ng(error.to_string());
            ExitCode::from(error.exit_code())
        }
    }
}
