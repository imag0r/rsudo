use std::env;
use std::ffi::OsString;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use clap::{Args, ValueEnum};
use windows_sys::Win32::System::Threading::CREATE_NEW_CONSOLE;

use crate::{cmd, denied, platform, windows};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Shell {
    Cmd,
    Powershell,
    Pwsh,
    Bash,
    Nu,
    Wsl,
}

impl Shell {
    pub(crate) fn detect() -> Self {
        platform::parent_name()
            .and_then(|name| {
                name.strip_suffix(".exe")
                    .and_then(|s| Self::from_str(s, true).ok())
            })
            .unwrap_or(Self::Cmd)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Cmd => "cmd",
            Self::Powershell => "powershell",
            Self::Pwsh => "pwsh",
            Self::Bash => "bash",
            Self::Nu => "nu",
            Self::Wsl => "wsl",
        }
    }

    fn start(self, login: bool) -> io::Result<(PathBuf, Vec<OsString>)> {
        let program = match self {
            Self::Cmd => windows::system_directory()?.join("cmd.exe"),
            Self::Powershell => {
                windows::system_directory()?.join(r"WindowsPowerShell\v1.0\powershell.exe")
            }
            _ => windows::executable(self.name().as_ref())?,
        };
        let options: &[&str] = match (self, login) {
            (Self::Cmd, false) => &["/d"],
            (Self::Powershell | Self::Pwsh, false) => &["-NoLogo", "-NoProfile"],
            (Self::Nu, false) => &["--no-config-file"],
            (Self::Bash, false) => &["--noprofile", "--norc"],
            (Self::Bash, true) => &["--login"],
            _ => &[],
        };
        Ok((program, options.iter().map(OsString::from).collect()))
    }
}

#[derive(Args, Default, PartialEq)]
pub(crate) struct Launch {
    /// Run in the current terminal (uses Microsoft Sudo with --uac)
    #[arg(long, group = "terminal")]
    inline: bool,
    /// Run inline with stdin closed
    #[arg(long, group = "terminal")]
    no_input: bool,
    /// Open a separate console and wait for the command
    #[arg(long, group = "terminal")]
    new: bool,
    /// Open a separate console without waiting
    #[arg(short = 'b', long, group = "terminal")]
    background: bool,
    /// Preserve environment across inline elevation with --uac
    #[arg(short = 'E', long, conflicts_with_all = ["background", "new"])]
    preserve_env: bool,
    /// Start the command in this directory
    #[arg(short = 'D', long, value_name = "DIR")]
    chdir: Option<PathBuf>,
    /// Start this shell instead of detecting the caller; pass switches after --
    #[arg(long, value_enum)]
    shell: Option<Shell>,
    /// Start a shell with its normal startup files in the caller's home directory
    #[arg(short = 'i', long, conflicts_with_all = ["chdir", "command"])]
    login: bool,
}

impl Launch {
    pub(crate) fn run(
        self,
        uac: bool,
        non_interactive: bool,
        mut args: Vec<OsString>,
    ) -> io::Result<i32> {
        let elevated = windows::is_elevated()?;
        if !elevated && !uac {
            if non_interactive {
                return Err(denied(
                    "administrator privileges required; -n cannot open a password prompt",
                ));
            }
            platform::check_broker_policy()?;
            if self.preserve_env {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "-E is supported only with --uac for inline elevation",
                ));
            }
        }
        if !elevated && self.preserve_env && !(self.inline || self.no_input) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "-E requires --inline or --no-input for elevation",
            ));
        }
        let mut shell_args;
        let (program, args) = match (self.shell, args.split_first()) {
            (None, Some((program, rest))) => match windows::executable(program) {
                Ok(path) => (path, rest),
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        && cmd::builtin(program).is_some() =>
                {
                    cmd::validate(rest)?;
                    // The broker carries argv, not a raw command line. Use the
                    // same launcher in every elevation mode so only cmd sees
                    // the command string, without Win32 argv quoting applied.
                    args.insert(0, "cmd-builtin".into());
                    (env::current_exe()?, args.as_slice())
                }
                Err(error) => return Err(error),
            },
            (shell, _) => {
                let (program, flags) = shell.unwrap_or_else(Shell::detect).start(self.login)?;
                shell_args = flags;
                shell_args.append(&mut args);
                (program, shell_args.as_slice())
            }
        };
        // Resolve the executable in the caller's directory, before changing the
        // working directory for this one-shot process and its child.
        if self.login {
            env::set_current_dir(
                env::home_dir()
                    .ok_or_else(|| io::Error::other("cannot determine home directory"))?,
            )?;
        } else if let Some(dir) = &self.chdir {
            env::set_current_dir(dir)?;
        }
        if elevated {
            return self.direct(Command::new(program).args(args));
        }
        if !uac {
            return crate::client::run(
                program,
                args,
                self.new || self.background,
                self.background,
                self.no_input,
            );
        }
        if !self.inline && !self.no_input {
            return windows::request_elevation(&program, args, !self.background);
        }
        let mode = platform::sudo_mode();
        if !mode.supports(self.no_input) {
            return Err(denied(format!(
                "Windows Sudo mode '{}' does not permit this terminal mode; use --uac --new or an elevated terminal",
                mode.name()
            )));
        }
        // A PATH search could resolve to a shell alias or another sudo implementation.
        let mut sudo = Command::new(windows::system_directory()?.join("sudo.exe"));
        sudo.arg("run").arg(if self.no_input {
            "--disable-input"
        } else {
            "--inline"
        });
        if self.preserve_env {
            sudo.arg("--preserve-env");
        }
        let status = sudo.arg("--").arg(program).args(args).status()?;
        Ok(status.code().unwrap_or(1))
    }

    fn direct(&self, child: &mut Command) -> io::Result<i32> {
        if self.new || self.background {
            child.creation_flags(CREATE_NEW_CONSOLE);
        }
        if self.no_input {
            child.stdin(Stdio::null());
        }
        let mut child = child.spawn()?;
        if self.background {
            return Ok(0);
        }
        Ok(child.wait()?.code().unwrap_or(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_failure_is_not_replaced_by_a_success_status() {
        let mut command = Command::new(windows::system_directory().unwrap().join("cmd.exe"));
        command.args(["/d", "/c", "exit", "/b", "37"]);
        assert_eq!(Launch::default().direct(&mut command).unwrap(), 37);
    }

    #[test]
    fn no_input_replaces_even_an_open_stdin_with_eof() {
        let mut command = Command::new(windows::system_directory().unwrap().join("cmd.exe"));
        command
            .args(["/d", "/c", "set /p rsudo_test="])
            .stdin(Stdio::piped());
        let launch = Launch {
            no_input: true,
            ..Launch::default()
        };
        assert_eq!(launch.direct(&mut command).unwrap(), 1);
    }
}
