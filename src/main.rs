use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::generate;

mod audit;
mod auth;
mod broker;
mod client;
mod cmd;
mod control;
mod edit;
mod install;
mod launch;
mod pipe;
mod platform;
mod protocol;
mod windows;
mod worker;

#[cfg(test)]
mod boundaries;

#[derive(Parser)]
#[command(
    disable_help_subcommand = true,
    override_usage = "rsudo [OPTIONS] [--] [COMMAND [ARG]...]\n       rsudo [OPTIONS] <ACTION>",
    version,
    about,
    after_help = "Without a command, open the current shell. Standalone CMD builtins such as dir run through cmd.exe when no executable matches. For shell expressions, pass them explicitly (e.g. rsudo cmd /d /c \"dir /b | sort\").\nWithout --uac, an unelevated invocation uses the installed rsudo service and asks for your Windows account password."
)]
struct Cli {
    /// Never open an approval or password prompt
    #[arg(short = 'n', long, global = true, conflicts_with = "uac")]
    non_interactive: bool,

    /// Allow Windows to request approval (a separate window by default)
    #[arg(long, global = true)]
    uac: bool,

    #[command(flatten)]
    launch: launch::Launch,

    #[command(subcommand)]
    action: Option<Action>,

    /// Executable or CMD builtin and arguments. Use -- before a name that matches an rsudo action
    #[arg(value_name = "COMMAND", trailing_var_arg = true, num_args = 1..)]
    command: Vec<OsString>,
}

#[derive(Subcommand)]
enum Action {
    /// Install and start the broker from an elevated terminal and protected directory
    Install,
    /// Remove the broker using a separate copy of rsudo in an elevated terminal
    Uninstall,
    #[command(hide = true)]
    BrokerService,
    #[command(hide = true)]
    BrokerHelper { pipe: String },
    #[command(hide = true)]
    CmdBuiltin {
        #[arg(required = true, trailing_var_arg = true, num_args = 1..)]
        command: Vec<OsString>,
    },
    /// Show elevation, detected shell and Windows Sudo policy
    Status {
        /// Emit machine-readable status
        #[arg(long)]
        json: bool,
    },
    /// Edit a working copy as the current user; --uac permits a protected save
    #[command(short_flag = 'e', long_flag = "edit")]
    Edit {
        /// Editor executable that waits until the file is closed
        #[arg(long)]
        editor: Option<OsString>,
        file: PathBuf,
    },
    #[command(hide = true)]
    SaveEdit(edit::SaveArgs),
    /// Print tab completion for a shell
    Completions { shell: clap_complete::Shell },
}

fn main() {
    let code = match execute(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("rsudo: {error}");
            match error.kind() {
                io::ErrorKind::PermissionDenied => 1,
                io::ErrorKind::InvalidInput => 2,
                io::ErrorKind::NotFound => 127,
                _ => 126,
            }
        }
    };
    process::exit(code);
}

fn denied(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

fn execute(cli: Cli) -> io::Result<i32> {
    if cli.action.is_some() && cli.launch != launch::Launch::default() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "execution options apply only to native commands",
        ));
    }
    match cli.action {
        Some(Action::Install) => {
            install::install()?;
            Ok(0)
        }
        Some(Action::Uninstall) => {
            install::uninstall()?;
            Ok(0)
        }
        Some(Action::BrokerService) => {
            broker::dispatch()?;
            Ok(0)
        }
        Some(Action::BrokerHelper { pipe }) => worker::run(&pipe),
        Some(Action::CmdBuiltin { command }) => cmd::run(&command),
        Some(Action::Status { json }) => status(json),
        Some(Action::Completions { shell }) => {
            generate(shell, &mut Cli::command(), "rsudo", &mut io::stdout());
            Ok(0)
        }
        Some(Action::Edit { editor, file }) => edit::edit(&file, editor.as_deref(), cli.uac),
        Some(Action::SaveEdit(args)) => {
            if cli.non_interactive {
                return Err(denied("saving a protected edit requires confirmation"));
            }
            edit::save(args)
        }
        None => cli.launch.run(cli.uac, cli.non_interactive, cli.command),
    }
}

fn status(json: bool) -> io::Result<i32> {
    let elevated = windows::is_elevated()?;
    let shell = launch::Shell::detect().name();
    let sudo = platform::sudo_mode().name();
    if json {
        // The string fields are fixed enum labels, never user-supplied values.
        println!(r#"{{"elevated":{elevated},"shell":"{shell}","windows_sudo":"{sudo}"}}"#);
    } else {
        println!("Elevated: {}", if elevated { "yes" } else { "no" });
        println!("Shell: {shell}\nWindows Sudo: {sudo}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_switches_are_never_rsudo_options() {
        let cli =
            Cli::try_parse_from(["rsudo", "program", "--uac", "-n", "--help", "", "--"]).unwrap();
        assert!(!cli.uac);
        assert_eq!(cli.command, ["program", "--uac", "-n", "--help", "", "--"]);
    }

    #[test]
    fn separator_escapes_reserved_names() {
        let cli = Cli::try_parse_from(["rsudo", "--", "status", "--json"]).unwrap();
        assert!(cli.action.is_none());
        assert_eq!(cli.command, ["status", "--json"]);
    }
}
