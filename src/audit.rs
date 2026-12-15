use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::w;

pub(crate) fn record(event: &str, user: &str, program: Option<&Path>) {
    let null_terminated = |value: &OsStr| value.encode_wide().chain([0]).collect::<Vec<_>>();
    let event = null_terminated(OsStr::new(event));
    let user = null_terminated(OsStr::new(user));
    let program = program.map(|path| null_terminated(path.as_os_str()));
    let strings = [
        event.as_ptr(),
        user.as_ptr(),
        program.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
    ];
    // SAFETY: the terminated strings outlive ReportEventW; this source handle
    // is owned until deregistered. Never include arguments or credentials.
    unsafe {
        let source = RegisterEventSourceW(ptr::null(), w!("rsudo"));
        if !source.is_null() {
            ReportEventW(
                source,
                EVENTLOG_INFORMATION_TYPE,
                0,
                1,
                ptr::null_mut(),
                if program.is_some() { 3 } else { 2 },
                0,
                strings.as_ptr(),
                ptr::null(),
            );
            DeregisterEventSource(source);
        }
    }
}
