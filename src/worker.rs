use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::ptr;

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, CreateProcessW, GetExitCodeProcess, INFINITE,
    PROCESS_INFORMATION, STARTUPINFOW, WaitForSingleObject,
};

use crate::control::reply_error;
use crate::pipe::{VerifiedBroker, connect_stream, send_proof};
use crate::protocol::{Channel, Response, RunRequest, read_frame, write_frame};
use crate::windows;

pub(crate) fn run(pipe: &str) -> io::Result<i32> {
    if !windows::is_elevated()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the broker helper must already be elevated",
        ));
    }
    let mut broker = VerifiedBroker::connect_helper(pipe, 5000)?;
    let (child, background) = match read_frame(&mut broker).and_then(start) {
        Ok(started) => started,
        Err(error) => {
            reply_error(&mut broker, error)?;
            return Ok(1);
        }
    };
    write_frame(
        &mut broker,
        &Response::Started {
            process_id: child.id(),
        },
    )?;
    let code = if background {
        // The child owns its console. Dropping our process handle does not
        // terminate it; zero reports successful launch, not its exit status.
        drop(child);
        0
    } else {
        match child.wait() {
            Ok(code) => code,
            Err(error) => {
                reply_error(&mut broker, error)?;
                return Ok(1);
            }
        }
    };
    write_frame(&mut broker, &Response::Exited { code })?;
    Ok(code)
}

fn start(request: RunRequest) -> io::Result<(Process, bool)> {
    if !request.program.is_absolute()
        || !request
            .program
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        || !request.cwd.is_absolute()
        || request.program.as_os_str().as_encoded_bytes().contains(&0)
        || request.cwd.as_os_str().as_encoded_bytes().contains(&0)
        || request
            .args
            .iter()
            .any(|arg| arg.as_encoded_bytes().contains(&0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute .exe path, an absolute working directory, and no embedded NULs",
        ));
    }
    if request.new_console {
        if request.stdin.is_some() || request.stdout.is_some() || request.stderr.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a separate console cannot use broker I/O channels",
            ));
        }
        return Ok((start_console(&request)?, request.background));
    }
    if request.background {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "background commands require a separate console",
        ));
    }
    let pid = request.client_pid;
    let child = Command::new(request.program)
        .args(request.args)
        .current_dir(request.cwd)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(stream(request.stdin, pid)?)
        .stdout(stream(request.stdout, pid)?)
        .stderr(stream(request.stderr, pid)?)
        .spawn()?;
    Ok((Process::Inline(child), false))
}

fn stream(channel: Option<Channel>, client_pid: u32) -> io::Result<Stdio> {
    let Some(channel) = channel else {
        return Ok(Stdio::null());
    };
    let pipe = connect_stream(&channel.name, client_pid, 5_000)?;
    send_proof(&pipe, &channel.proof)?;
    Ok(Stdio::from(pipe))
}

fn start_console(request: &RunRequest) -> io::Result<Process> {
    let program: Vec<_> = request
        .program
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let cwd: Vec<_> = request.cwd.as_os_str().encode_wide().chain([0]).collect();
    let mut args = windows::command_line(&request.program, &request.args);
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: all strings are NUL-terminated; Win32 may modify the command
    // line in place. No inherited handles or STARTF_USESTDHANDLES: Windows
    // assigns standard handles from the new console.
    unsafe {
        if CreateProcessW(
            program.as_ptr(),
            args.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NEW_CONSOLE,
            ptr::null(),
            cwd.as_ptr(),
            &startup,
            &mut process,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        drop(OwnedHandle::from_raw_handle(process.hThread));
        Ok(Process::Console {
            handle: OwnedHandle::from_raw_handle(process.hProcess),
            id: process.dwProcessId,
        })
    }
}

enum Process {
    Inline(Child),
    Console { handle: OwnedHandle, id: u32 },
}

impl Process {
    fn id(&self) -> u32 {
        match self {
            Self::Inline(child) => child.id(),
            Self::Console { id, .. } => *id,
        }
    }

    fn wait(self) -> io::Result<i32> {
        match self {
            Self::Inline(mut child) => child
                .wait()?
                .code()
                .ok_or_else(|| io::Error::other("Windows did not return an exit code")),
            Self::Console { handle, .. } => {
                let mut code = 0;
                // SAFETY: the process handle remains valid through both calls.
                unsafe {
                    if WaitForSingleObject(handle.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
                        || GetExitCodeProcess(handle.as_raw_handle(), &mut code) == 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(code as i32)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::{Direction, Server, random_name, verify_proof};
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn worker_preserves_pipe_input_output_and_child_status() -> io::Result<()> {
        let channel = |kind| -> io::Result<_> {
            let name = random_name(kind)?;
            let server = Server::private(&name, Direction::Duplex)?;
            Ok((
                server,
                Channel {
                    name,
                    proof: [17; 32],
                },
            ))
        };
        let (stdin, child_input) = channel("stdin")?;
        let (stdout, child_output) = channel("stdout")?;
        let (stderr, child_error) = channel("stderr")?;
        let (child, _) = start(RunRequest {
            // Test the real worker backend under the test runner's existing
            // token; this test does not install a service or request elevation.
            client_pid: std::process::id(),
            program: windows::system_directory()?.join("cmd.exe"),
            args: ["/d", "/c", "more & echo separate 1>&2 & exit /b 37"]
                .map(std::ffi::OsString::from)
                .into(),
            cwd: std::env::current_dir()?,
            stdin: Some(child_input),
            stdout: Some(child_output),
            stderr: Some(child_error),
            new_console: false,
            background: false,
        })?;
        let connect = |server: Server| -> io::Result<_> {
            let pipe = server.connect_until(Duration::from_secs(1))?;
            verify_proof(&pipe, &[17; 32])?;
            Ok(pipe)
        };
        let mut stdin = connect(stdin)?;
        stdin.write_all(b"input from client\r\n")?;
        drop(stdin);
        let (mut stdout, mut stderr) = (connect(stdout)?, connect(stderr)?);
        assert_eq!(child.wait()?, 37);
        let (mut output, mut error) = (String::new(), String::new());
        stdout.read_to_string(&mut output)?;
        stderr.read_to_string(&mut error)?;
        assert_eq!(output.trim(), "input from client");
        assert_eq!(error.trim(), "separate");
        Ok(())
    }
}
