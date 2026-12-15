use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    SE_TCB_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW, TerminateProcess,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::auth::{Grant, Revocations};
use crate::control;
use crate::pipe::{self, Direction, Server};
use crate::protocol::{self, Response, RunRequest};
use crate::{audit, install, platform, windows};

pub(crate) const SERVICE_NAME: &str = "rsudo";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
const MAX_CLIENTS: usize = 32;

define_windows_service!(ffi_service_main, service_main);

pub(crate) fn dispatch() -> io::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(io::Error::other)
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(error) = run_service() {
        audit::record("service failed", &error.to_string(), None);
    }
}

fn run_service() -> io::Result<()> {
    platform::check_broker_policy()?;
    enable_session_assignment()?;
    pipe::allow_service_waits()?;
    let stopping = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stopping);
    let revocations = Arc::new(Revocations::default());
    let controls = Arc::clone(&revocations);
    let mut listener = Server::control(true)?;
    let status = service_control_handler::register(SERVICE_NAME, move |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::SessionChange(_) => {
            // Deliberately conservative: lock, logoff, RDP disconnect or a
            // console switch invalidates existing grants across the service.
            controls.revoke_all();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Stop | ServiceControl::Shutdown => {
            signal.store(true, Ordering::Release);
            controls.revoke_all();
            // Unblock the synchronous listener without relying on another service.
            thread::spawn(|| {
                let _ = pipe::connect_data(pipe::CONTROL_NAME, Direction::Duplex, 1_000);
            });
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(io::Error::other)?;
    status
        .set_service_status(service_status(
            ServiceState::Running,
            ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE,
        ))
        .map_err(io::Error::other)?;

    let clients = Arc::new(AtomicUsize::new(0));
    let result = (|| -> io::Result<()> {
        while !stopping.load(Ordering::Acquire) {
            let connection = listener.connect()?;
            if stopping.load(Ordering::Acquire) {
                break;
            }
            // Keep at least one owned instance alive across every accept.
            listener = Server::control(false)?;
            if clients.load(Ordering::Acquire) >= MAX_CLIENTS {
                continue;
            }
            clients.fetch_add(1, Ordering::AcqRel);
            let client = ClientSlot(Arc::clone(&clients));
            let revocations = Arc::clone(&revocations);
            thread::Builder::new().spawn(move || {
                let _client = client;
                control::serve(connection, &revocations, run_request)
            })?;
        }
        Ok(())
    })();
    let mut stopped = service_status(ServiceState::Stopped, ServiceControlAccept::empty());
    if result.is_err() {
        stopped.exit_code = ServiceExitCode::ServiceSpecific(1);
    }
    status
        .set_service_status(stopped)
        .map_err(io::Error::other)?;
    result
}

struct ClientSlot(Arc<AtomicUsize>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn enable_session_assignment() -> io::Result<()> {
    let mut raw = ptr::null_mut();
    // SAFETY: the service may enable a privilege it already holds in its own token.
    unsafe {
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
            &mut raw,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(ptr::null(), SE_TCB_NAME, &mut luid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = AdjustTokenPrivileges(
            token.as_raw_handle(),
            0,
            &state,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        let error = io::Error::last_os_error();
        if ok == 0 || error.raw_os_error() != Some(ERROR_SUCCESS as i32) {
            return Err(error);
        }
        Ok(())
    }
}

fn service_status(state: ServiceState, accepted: ServiceControlAccept) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}

fn run_request(connection: &mut File, grant: Grant<'_>, mut request: RunRequest) -> io::Result<()> {
    request.client_pid = pipe::client_pid(connection)?;
    audit::record("launch authorized", &grant.user, Some(&request.program));
    let mut helper = match launch_helper(grant, &request) {
        Ok(helper) => helper,
        Err(error) => return control::reply_error(connection, error),
    };
    let started: Response = protocol::read_frame(&mut helper.pipe)?;
    protocol::write_frame(&mut *connection, &started)?;
    if !matches!(started, Response::Started { .. }) {
        return Ok(());
    }
    let finished: Response = protocol::read_frame(&mut helper.pipe)?;
    protocol::write_frame(connection, &finished)?;
    helper.finished = true;
    Ok(())
}

struct Helper {
    process: OwnedHandle,
    pipe: File,
    finished: bool,
}

impl Drop for Helper {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: this is the owned, still-pinned helper, never a caller PID.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
        }
    }
}

fn launch_helper(grant: Grant<'_>, request: &RunRequest) -> io::Result<Helper> {
    let token = grant.raw();
    validate_run(request)?;
    let name = pipe::random_name("helper")?;
    let server = Server::protected(&name, true)?;
    let executable = install::installed_binary()?;
    let args = [OsString::from("broker-helper"), OsString::from(&name)];
    let mut command = windows::command_line(&executable, &args);
    let application: Vec<_> = executable.as_os_str().encode_wide().chain([0]).collect();
    let mut desktop: Vec<_> = "winsta0\\default".encode_utf16().chain([0]).collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: SW_HIDE as u16,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    let mut environment = ptr::null_mut();
    // SAFETY: token is a primary token cached by the broker. All buffers remain
    // valid for the synchronous call and environment is destroyed afterwards.
    if unsafe { CreateEnvironmentBlock(&mut environment, token, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let launched = unsafe {
        CreateProcessAsUserW(
            token,
            application.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment,
            ptr::null(),
            &startup,
            &mut process,
        )
    };
    let error = (launched == 0).then(io::Error::last_os_error);
    drop(grant);
    unsafe { DestroyEnvironmentBlock(environment) };
    if let Some(error) = error {
        return Err(error);
    }
    // SAFETY: CreateProcessAsUser transferred both handles.
    let process_handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    drop(thread_handle);
    let connected = server
        .connect_until(Duration::from_secs(5))
        .and_then(|mut pipe| {
            if pipe::client_pid(&pipe)? != process.dwProcessId {
                return Err(crate::denied("unexpected helper process"));
            }
            protocol::write_frame(&mut pipe, request)?;
            Ok(pipe)
        });
    match connected {
        Ok(pipe) => Ok(Helper {
            process: process_handle,
            pipe,
            finished: false,
        }),
        Err(error) => {
            // SAFETY: terminate only the helper started by this exact call.
            unsafe { TerminateProcess(process_handle.as_raw_handle(), 1) };
            Err(error)
        }
    }
}

fn validate_run(request: &RunRequest) -> io::Result<()> {
    // Only check syntax here. A service must not probe an untrusted path or
    // network share using its own account to decide whether a user may run it.
    if !request.program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "command executable is unavailable",
        ));
    }
    if !request.cwd.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "working directory is unavailable",
        ));
    }
    if request.background && !request.new_console {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "background commands require a new console",
        ));
    }
    Ok(())
}
