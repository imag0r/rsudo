use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows_sys::w;

pub fn is_elevated() -> io::Result<bool> {
    let mut raw = ptr::null_mut();
    // SAFETY: OpenProcessToken returns an owned handle on success. The output
    // buffer matches the requested information class and lives through the call.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut length = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            ptr::from_mut(&mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(elevation.TokenIsElevated != 0)
    }
}

pub fn system_directory() -> io::Result<PathBuf> {
    let mut path = [0; 260];
    // SAFETY: the length is in UTF-16 code units, including space for a terminator.
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= path.len() {
        return Err(io::Error::other("Windows system directory is too long"));
    }
    Ok(OsString::from_wide(&path[..len]).into())
}

// Resolve before requesting consent. Never ask the shell to open a document,
// interpret a URL, or search the working directory for a bare executable name.
pub fn executable(name: &OsStr) -> io::Result<PathBuf> {
    let mut path = PathBuf::from(name);
    if path.file_name().is_none() || matches!(name.as_encoded_bytes().last(), Some(b'\\' | b'/')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an executable",
        ));
    }
    match path.extension() {
        None => {
            path.set_extension("exe");
        }
        Some(ext) if ext.eq_ignore_ascii_case("exe") => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a Windows .exe file",
            ));
        }
    }

    if path.parent() == Some(Path::new("")) {
        let system = system_directory()?.join(&path);
        if system.is_file() {
            return Ok(system);
        }
        if let Some(search) = env::var_os("PATH") {
            for dir in env::split_paths(&search).filter(|dir| dir.is_absolute()) {
                let candidate = dir.join(&path);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    } else if path.is_file() {
        return std::path::absolute(path);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("executable not found: {}", path.display()),
    ))
}

pub fn request_elevation(program: &Path, args: &[OsString], wait: bool) -> io::Result<i32> {
    let file: Vec<_> = program.as_os_str().encode_wide().chain([0]).collect();
    let cwd: Vec<_> = env::current_dir()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let params = parameters(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("runas"),
        lpFile: file.as_ptr(),
        lpParameters: params.as_ptr(),
        lpDirectory: cwd.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: the shell consumes the terminated buffers synchronously. Balance
    // both successful COM initialization results on this same thread.
    unsafe {
        let hr = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if hr < 0 {
            return Err(io::Error::other(format!(
                "COM initialization failed: {hr:#x}"
            )));
        }
        let launched = ShellExecuteExW(&mut info);
        let error = (launched == 0).then(io::Error::last_os_error);
        CoUninitialize();
        if let Some(error) = error {
            if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "elevation cancelled",
                ));
            }
            return Err(error);
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other("Windows did not return a process handle"));
        }
        // SEE_MASK_NOCLOSEPROCESS transfers this handle to the caller.
        let child = OwnedHandle::from_raw_handle(info.hProcess);
        if !wait {
            return Ok(0);
        }
        if WaitForSingleObject(child.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0;
        if GetExitCodeProcess(child.as_raw_handle(), &mut code) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(code as i32)
    }
}

pub(crate) fn command_line(program: &Path, args: &[OsString]) -> Vec<u16> {
    let mut out = Vec::new();
    append_parameter(&mut out, program.as_os_str());
    for arg in args {
        append_parameter(&mut out, arg);
    }
    out.push(0);
    out
}

// ShellExecuteEx takes one string, not argv. Under the Windows CRT rules,
// backslashes are special only immediately before a quote (including the end).
fn parameters(args: &[OsString]) -> Vec<u16> {
    let mut out = Vec::new();
    for arg in args {
        append_parameter(&mut out, arg);
    }
    out.push(0);
    out
}

fn append_parameter(out: &mut Vec<u16>, arg: &OsStr) {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    if !out.is_empty() {
        out.push(b' ' as u16);
    }
    if !arg.is_empty()
        && !arg
            .as_encoded_bytes()
            .iter()
            .any(|c| matches!(c, b' ' | b'\t' | b'"'))
    {
        out.extend(arg.encode_wide());
        return;
    }
    out.push(QUOTE);
    let mut slashes = 0;
    for unit in arg.encode_wide() {
        if unit == QUOTE {
            out.extend(std::iter::repeat_n(SLASH, slashes + 1));
        }
        out.push(unit);
        slashes = if unit == SLASH { slashes + 1 } else { 0 };
    }
    out.extend(std::iter::repeat_n(SLASH, slashes));
    out.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    #[test]
    fn shell_parameters_round_trip_through_windows() {
        let args = [
            "plain",
            "",
            "two words",
            "a\tb",
            "路径",
            r#"a"b"#,
            r#"one\"two"#,
            r#"three\\\"four"#,
            r"C:\Program Files\",
            r"C:\plain\",
            "--uac",
            "a&b",
        ]
        .map(OsString::from);
        let mut line: Vec<_> = "app.exe ".encode_utf16().collect();
        line.extend(parameters(&args));
        let mut count = 0;
        // SAFETY: line is NUL-terminated. The returned strings share one
        // LocalAlloc block, which is released after copying the parsed values.
        unsafe {
            let argv = CommandLineToArgvW(line.as_ptr(), &mut count);
            assert!(!argv.is_null());
            let parsed: Vec<_> = std::slice::from_raw_parts(argv, count as usize)
                .iter()
                .skip(1)
                .map(|&s| {
                    let mut len = 0;
                    while *s.add(len) != 0 {
                        len += 1;
                    }
                    OsString::from_wide(std::slice::from_raw_parts(s, len))
                })
                .collect();
            LocalFree(argv.cast());
            assert_eq!(parsed, args);
        }
    }

    #[test]
    fn shell_associations_are_not_executables() {
        for name in ["", "file.txt", "foo.cmd", "foo.exe.lnk", "dir/", "dir\\"] {
            assert_eq!(
                executable(OsStr::new(name)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn system_programs_resolve_with_or_without_extension() {
        let expected = system_directory().unwrap().join("whoami.exe");
        for name in ["whoami", "whoami.exe"] {
            assert_eq!(executable(OsStr::new(name)).unwrap(), expected);
        }
    }
}
