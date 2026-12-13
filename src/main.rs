// Release builds use the GUI subsystem (no console window); CLI modes re-attach
// to the parent console. Debug builds keep the console for logs.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

use std::process::ExitCode;

use netpulse::cli::{self, CliError, Command};
use netpulse::core::privilege;

fn main() -> ExitCode {
    let command = match cli::parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            privilege::attach_parent_console();
            eprintln!("error: {e}\n\n{}", cli::USAGE);
            return ExitCode::from(e.exit_code());
        }
    };

    if !matches!(command, Command::Gui { .. }) {
        privilege::attach_parent_console();
    }

    let result: Result<(), CliError> = match command {
        Command::Help => {
            print!("{}", cli::USAGE);
            Ok(())
        }
        Command::Version => {
            println!("netpulse {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::DumpConnections { resolve, compact } => cli::dump_connections(resolve, compact),
        Command::DumpApps {
            demo: true,
            compact,
            ..
        } => cli::dump_apps_demo(compact),
        Command::DumpApps {
            sample_secs,
            compact,
            demo: false,
        } => cli::dump_apps(sample_secs, compact),
        Command::Gui { demo } => {
            netpulse::ui::run(privilege::is_elevated(), demo).map_err(CliError::from)
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(e.exit_code())
        }
    }
}
