use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::process::CommandExt;
use std::process::Command;

use windows_sys::Win32::System::Console::GetConsoleCP;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::windows;

// Standalone cmd.exe builtins. Control-flow statements (e.g. FOR, CALL, IF)
// and shell operators require an explicit cmd /c command string.
const BUILTINS: &[&str] = &[
    "assoc", "break", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "echo", "erase",
    "exit", "ftype", "md", "mkdir", "mklink", "move", "path", "pause", "popd", "prompt", "pushd",
    "rd", "rem", "ren", "rename", "rmdir", "set", "time", "title", "type", "ver", "verify", "vol",
];

pub(crate) fn builtin(name: &OsStr) -> Option<&'static str> {
    BUILTINS
        .iter()
        .copied()
        .find(|&word| name.eq_ignore_ascii_case(word))
}

pub(crate) fn validate(args: &[OsString]) -> io::Result<()> {
    if args.iter().any(|arg| {
        arg.as_encoded_bytes()
            .iter()
            .any(|byte| matches!(byte, 0 | b'\n' | b'\r' | b'"' | b'%'))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CMD builtin arguments cannot contain quotes, %, NUL, or line breaks; pass shell syntax explicitly with cmd /c",
        ));
    }
    Ok(())
}

pub(crate) fn run(args: &[OsString]) -> io::Result<i32> {
    let Some((name, args)) = args.split_first() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a CMD builtin",
        ));
    };
    let name = builtin(name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a CMD builtin"))?;
    validate(args)?;

    // /S unwraps the outer pair. Inner quotes protect literal arguments from
    // cmd's operator parser; cmd, unlike the CRT, doesn't escape backslashes.
    let mut tail = OsString::from("\"");
    tail.push(name);
    for arg in args {
        tail.push(" ");
        let quote = arg.is_empty()
            || arg.as_encoded_bytes().iter().any(|byte| {
                matches!(
                    byte,
                    b' ' | b'\t' | b'&' | b'|' | b'<' | b'>' | b'^' | b'(' | b')'
                )
            });
        if quote {
            tail.push("\"");
        }
        tail.push(arg);
        if quote {
            tail.push("\"");
        }
    }
    tail.push("\"");

    let mut child = Command::new(windows::system_directory()?.join("cmd.exe"));
    child.args(["/d", "/v:off", "/s", "/c"]).raw_arg(tail);
    // SAFETY: GetConsoleCP takes no arguments. Zero means the broker worker
    // started us without a console; do not pop a window for redirected I/O.
    if unsafe { GetConsoleCP() } == 0 {
        child.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(child.status()?.code().unwrap_or(1))
}
