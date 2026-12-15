use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::w;

use crate::windows;

pub(crate) fn parent_name() -> Option<String> {
    // SAFETY: both walks use the same owned snapshot. The parent supplies only
    // a name for matching against Shell, never a path to execute.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let find = |pid| {
            let mut p = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut ok = Process32FirstW(snapshot.as_raw_handle(), &mut p);
            while ok != 0 {
                if p.th32ProcessID == pid {
                    return Some(p);
                }
                ok = Process32NextW(snapshot.as_raw_handle(), &mut p);
            }
            None
        };
        let parent = find(find(std::process::id())?.th32ParentProcessID)?;
        let len = parent.szExeFile.iter().position(|&u| u == 0)?;
        Some(
            String::from_utf16(&parent.szExeFile[..len])
                .ok()?
                .to_ascii_lowercase(),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SudoMode {
    Missing,
    Disabled,
    Window,
    NoInput,
    Inline,
}

impl SudoMode {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Missing => "unavailable",
            Self::Disabled => "disabled",
            Self::Window => "new-window",
            Self::NoInput => "no-input",
            Self::Inline => "inline",
        }
    }

    pub(crate) fn supports(self, no_input: bool) -> bool {
        self == Self::Inline || (self == Self::NoInput && no_input)
    }

    fn configured(setting: u32, policy: u32) -> Self {
        match setting.min(policy) {
            0 => Self::Disabled,
            1 => Self::Window,
            2 => Self::NoInput,
            _ => Self::Inline,
        }
    }
}

pub(crate) fn sudo_mode() -> SudoMode {
    if !windows::system_directory().is_ok_and(|p| p.join("sudo.exe").is_file()) {
        return SudoMode::Missing;
    }
    // Microsoft Sudo's own check at launch remains authoritative.
    let enabled = |key, absent| machine_dword(key, w!("Enabled"), absent).unwrap_or(0);
    SudoMode::configured(
        enabled(w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo"), 0),
        enabled(w!(r"SOFTWARE\Policies\Microsoft\Windows\Sudo"), 3),
    )
}

pub(crate) fn check_broker_policy() -> io::Result<()> {
    // Administrator Protection gives each elevation an isolated, Windows-managed
    // identity. Do not try to provide a substitute elevation path on these machines.
    let approval = machine_dword(
        w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"),
        w!("TypeOfAdminApprovalMode"),
        1,
    )?;
    let managed = machine_dword(
        w!(r"SOFTWARE\Microsoft\PolicyManager\current\device\LocalPoliciesSecurityOptions"),
        w!("UserAccountControl_TypeOfAdminApprovalMode"),
        1,
    )?;
    if approval != 1 || managed != 1 {
        return Err(crate::denied(
            "password elevation is unavailable under the configured Windows administrator protection policy",
        ));
    }
    Ok(())
}

fn machine_dword(key: *const u16, name: *const u16, absent: u32) -> io::Result<u32> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: callers pass terminated static strings; only DWORDs are accepted.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            ptr::from_mut(&mut value).cast(),
            &mut size,
        )
    };
    match rc {
        ERROR_SUCCESS => Ok(value),
        ERROR_FILE_NOT_FOUND => Ok(absent),
        _ => Err(io::Error::from_raw_os_error(rc as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_respects_settings_and_machine_policy() {
        for (setting, policy) in [(0, 3), (3, 0), (1, 3), (3, 1)] {
            let mode = SudoMode::configured(setting, policy);
            assert!(!mode.supports(true));
            assert!(!mode.supports(false));
        }
        for (setting, policy) in [(2, 3), (3, 2)] {
            let mode = SudoMode::configured(setting, policy);
            assert!(mode.supports(true));
            assert!(!mode.supports(false));
        }
        let inline = SudoMode::configured(3, 3);
        assert!(inline.supports(true) && inline.supports(false));
    }
}
