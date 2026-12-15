use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_SUCCESS, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_FAILED, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SetKernelObjectSecurity, WinLocalSystemSid,
};
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_INBOUND;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    READ_CONTROL, SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, SetNamedPipeHandleState, WaitNamedPipeW,
};

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

pub(crate) const CONTROL_NAME: &str = r"\\.\pipe\rsudo-v2";
const BUFFER_SIZE: u32 = 64 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    Duplex,
    #[cfg(test)]
    Inbound,
}

impl Direction {
    fn server_access(self) -> FILE_FLAGS_AND_ATTRIBUTES {
        match self {
            Self::Duplex => PIPE_ACCESS_DUPLEX,
            #[cfg(test)]
            Self::Inbound => PIPE_ACCESS_INBOUND,
        }
    }

    fn client_access(self) -> u32 {
        match self {
            Self::Duplex => FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
            #[cfg(test)]
            Self::Inbound => FILE_WRITE_DATA | SYNCHRONIZE,
        }
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn control() -> io::Result<Self> {
        // Exclude both package groups (including restricted application packages).
        // CreateFile opens read attributes as well as the requested data access.
        // Give interactive clients just those rights, never Generic Write (which
        // includes FILE_CREATE_PIPE_INSTANCE). Mark this object medium so the
        // SYSTEM service can serve medium clients without admitting low writes.
        let peer =
            SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_DATA | FILE_WRITE_DATA;
        Self::parse(&format!(
            "O:SYD:P(D;;GA;;;S-1-15-2-1)(D;;GA;;;S-1-15-2-2)(A;;GA;;;SY)(A;;0x{peer:08x};;;IU)S:(ML;;NW;;;ME)"
        ))
    }

    fn parse(text: &str) -> io::Result<Self> {
        let text = wide(text);
        let mut descriptor = ptr::null_mut();
        // SAFETY: text is terminated and descriptor receives a LocalAlloc block.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: both descriptor-producing APIs transfer a LocalAlloc block.
        unsafe { LocalFree(self.0.cast()) };
    }
}

pub(crate) struct Server {
    file: File,
}

impl Server {
    pub(crate) fn control(first_instance: bool) -> io::Result<Self> {
        Self::protected(CONTROL_NAME, first_instance)
    }

    pub(crate) fn protected(name: &str, first_instance: bool) -> io::Result<Self> {
        let descriptor = SecurityDescriptor::control()?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        Self::create(name, Direction::Duplex, &attributes, first_instance)
    }

    pub(crate) fn private(name: &str, direction: Direction) -> io::Result<Self> {
        Self::create(name, direction, ptr::null(), true)
    }

    fn create(
        name: &str,
        direction: Direction,
        attributes: *const SECURITY_ATTRIBUTES,
        first_instance: bool,
    ) -> io::Result<Self> {
        let name = wide(name);
        // SAFETY: name and attributes outlive the call; the returned handle is owned.
        let raw = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                direction.server_access()
                    | if first_instance {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_SIZE,
                BUFFER_SIZE,
                0,
                attributes,
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateNamedPipe transferred ownership on success.
        Ok(Self {
            file: unsafe { File::from_raw_handle(raw) },
        })
    }

    pub(crate) fn connect(self) -> io::Result<File> {
        // SAFETY: synchronous connection on a live server handle.
        if unsafe { ConnectNamedPipe(self.file.as_raw_handle(), ptr::null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                return Err(error);
            }
        }
        Ok(self.file)
    }

    pub(crate) fn connect_until(self, timeout: Duration) -> io::Result<File> {
        self.mode(PIPE_NOWAIT)?;
        let started = Instant::now();
        loop {
            // SAFETY: temporarily nonblocking; this listener owns the instance.
            let connected = unsafe { ConnectNamedPipe(self.file.as_raw_handle(), ptr::null_mut()) };
            let error = io::Error::last_os_error();
            // In PIPE_NOWAIT a nonzero result can mean "now listening", not "connected".
            if connected == 0 && error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
                self.mode(PIPE_WAIT)?;
                return Ok(self.file);
            }
            if connected == 0 && error.raw_os_error() != Some(ERROR_PIPE_LISTENING as i32) {
                return Err(error);
            }
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pipe connection timed out",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn mode(&self, mode: u32) -> io::Result<()> {
        // SAFETY: mode points to one DWORD; the optional parameters are absent.
        if unsafe {
            SetNamedPipeHandleState(self.file.as_raw_handle(), &mode, ptr::null(), ptr::null())
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

pub(crate) fn connect_data(name: &str, direction: Direction, timeout_ms: u32) -> io::Result<File> {
    open_pipe(name, direction.client_access(), 0, timeout_ms)
}

pub(crate) fn connect_stream(name: &str, expected_pid: u32, timeout_ms: u32) -> io::Result<File> {
    if !["stdin", "stdout", "stderr"]
        .into_iter()
        .any(|kind| valid_name(name, kind))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid stream pipe name",
        ));
    }
    let file = connect_data(name, Direction::Duplex, timeout_ms)?;
    require_server_pid(&file, expected_pid)?;
    Ok(file)
}

fn valid_name(name: &str, kind: &str) -> bool {
    let prefix = format!(r"\\.\pipe\rsudo-{kind}-");
    name.strip_prefix(&prefix).is_some_and(|tail| {
        tail.len() == 32
            && tail
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// Allow an interactive client to pin the running service, not open its token
/// or memory. The service's protected process handle stays private.
pub(crate) fn allow_service_waits() -> io::Result<()> {
    let descriptor = SecurityDescriptor::parse("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)")?;
    // SAFETY: the descriptor contains a DACL and is live throughout the call.
    if unsafe {
        SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor.0)
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_pipe(name: &str, access: u32, context_tracking: u32, timeout_ms: u32) -> io::Result<File> {
    let name = wide(name);
    // SAFETY: name is terminated and remains valid through both calls.
    unsafe {
        if WaitNamedPipeW(name.as_ptr(), timeout_ms) == 0 {
            return Err(context(
                "waiting for a pipe instance",
                io::Error::last_os_error(),
            ));
        }
        let raw = CreateFileW(
            name.as_ptr(),
            access,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL
                | SECURITY_SQOS_PRESENT
                | SECURITY_IDENTIFICATION
                | context_tracking,
            ptr::null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(raw))
    }
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(handle: SC_HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: this handle came from OpenSCManagerW or OpenServiceW.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn context(stage: &'static str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{stage}: {error}"))
}

fn running_pid(service: &ScHandle) -> io::Result<u32> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: status is aligned, writable and exactly the size specified.
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of_val(&status) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    live_own_process_pid(&status)
}

fn live_own_process_pid(status: &SERVICE_STATUS_PROCESS) -> io::Result<u32> {
    if status.dwCurrentState != SERVICE_RUNNING
        || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || status.dwProcessId == 0
    {
        return Err(denied("broker is not a running own-process service"));
    }
    Ok(status.dwProcessId)
}

struct ServiceProcess {
    service: ScHandle,
    process: OwnedHandle,
    pid: u32,
}

impl ServiceProcess {
    fn pin(name: &str) -> io::Result<Self> {
        // SAFETY: null machine and database select the local active SCM.
        let scm =
            ScHandle::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })
                .map_err(|error| context("opening the service manager", error))?;
        let name = wide(name);
        // SAFETY: SCM is open and the service name is terminated.
        let service =
            ScHandle::new(unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_QUERY_STATUS) })?;
        let pid =
            running_pid(&service).map_err(|error| context("querying the broker service", error))?;
        // SAFETY: request only the right needed to observe process termination.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return Err(context(
                "pinning the broker process",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: OpenProcess returned an owned process handle.
        let this = Self {
            process: unsafe { OwnedHandle::from_raw_handle(handle) },
            service,
            pid,
        };
        this.check_live()?;
        Ok(this)
    }

    fn check_live(&self) -> io::Result<()> {
        if running_pid(&self.service)? != self.pid {
            return Err(denied("broker service process changed"));
        }
        // A PID alone is recyclable. Require the pinned process to still be alive
        // after querying SCM, including after the handshake on the connected pipe.
        // SAFETY: synchronous zero-time wait on our live process handle.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(denied("broker service process terminated")),
        }
    }
}

fn is_system_owned(file: &File) -> io::Result<bool> {
    let mut owner = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: query the kernel object behind this exact handle. owner points
    // into the returned descriptor and is consumed before the descriptor drops.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if error != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _descriptor = SecurityDescriptor(descriptor);
    Ok(!owner.is_null() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0)
}

fn require_server_pid(file: &File, expected_pid: u32) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: a live client-side pipe handle and writable PID output.
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if pid != expected_pid {
        return Err(denied("control pipe is not served by the broker process"));
    }
    Ok(())
}

fn verify_endpoint(file: File, expected_pid: u32) -> io::Result<File> {
    if !is_system_owned(&file)? {
        return Err(denied("control pipe is not owned by LocalSystem"));
    }
    require_server_pid(&file, expected_pid)?;
    Ok(file)
}

/// A connection to the pinned local broker. No constructor from `File`, handle
/// accessor, or reconnect-by-name: identity and subsequent I/O share ownership.
pub(crate) struct VerifiedBroker {
    file: File,
    process: ServiceProcess,
}

impl VerifiedBroker {
    pub(crate) fn connect(timeout_ms: u32) -> io::Result<Self> {
        Self::open(CONTROL_NAME, timeout_ms)
    }

    pub(crate) fn connect_helper(name: &str, timeout_ms: u32) -> io::Result<Self> {
        if !valid_name(name, "helper") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid helper pipe name",
            ));
        }
        Self::open(name, timeout_ms)
    }

    fn open(name: &str, timeout_ms: u32) -> io::Result<Self> {
        Self::connect_with(ServiceProcess::pin(crate::broker::SERVICE_NAME), || {
            open_pipe(
                name,
                Direction::Duplex.client_access() | READ_CONTROL,
                SECURITY_CONTEXT_TRACKING,
                timeout_ms,
            )
        })
    }

    fn connect_with(
        process: io::Result<ServiceProcess>,
        open: impl FnOnce() -> io::Result<File>,
    ) -> io::Result<Self> {
        let process = process?;
        let file = open().map_err(|error| context("opening the broker pipe", error))?;
        let file = verify_endpoint(file, process.pid)
            .map_err(|error| context("verifying the broker pipe", error))?;
        process
            .check_live()
            .map_err(|error| context("checking broker liveness", error))?;
        Ok(Self { file, process })
    }

    pub(crate) fn check_live(&self) -> io::Result<()> {
        self.process.check_live()
    }
}

impl Read for VerifiedBroker {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.file.read(bytes)
    }
}

impl Write for VerifiedBroker {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(crate) fn client_pid(pipe: &File) -> io::Result<u32> {
    let mut pid = 0;
    // SAFETY: this is a connected server-side pipe and pid is writable.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(pid)
    }
}

pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    // SAFETY: system-preferred RNG accepts a null algorithm handle.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        Err(io::Error::other(format!(
            "random generation failed: {status:#x}"
        )))
    } else {
        Ok(bytes)
    }
}

pub(crate) fn random_name(kind: &str) -> io::Result<String> {
    let bytes = random_bytes::<16>()?;
    let mut suffix = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(suffix, "{byte:02x}").unwrap();
    }
    Ok(format!(r"\\.\pipe\rsudo-{kind}-{suffix}"))
}

pub(crate) fn send_proof(mut pipe: &File, proof: &[u8; 32]) -> io::Result<()> {
    pipe.write_all(proof)
}

pub(crate) fn verify_proof(mut pipe: &File, expected: &[u8; 32]) -> io::Result<()> {
    let mut proof = [0; 32];
    pipe.read_exact(&mut proof)?;
    if &proof == expected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid data-channel proof",
        ))
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Action, Request, VERSION, password_from_string};
    use std::thread;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST};

    fn fake_pipe(extra_access: u32) -> (File, File) {
        let name = random_name("fake").unwrap();
        let server = Server::private(&name, Direction::Duplex).unwrap();
        let client = open_pipe(
            &name,
            Direction::Duplex.client_access() | extra_access,
            SECURITY_CONTEXT_TRACKING,
            1_000,
        )
        .unwrap();
        (server.connect().unwrap(), client)
    }

    fn assert_nothing_received(mut fake: File) {
        let mut byte = [0];
        match fake.read(&mut byte) {
            Ok(0) => (),
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => (),
            result => panic!("untrusted peer did not get an empty, closed stream: {result:?}"),
        }
    }

    #[test]
    fn impersonator_cannot_get_a_channel_even_with_a_matching_pid() {
        let (fake, client) = fake_pipe(READ_CONTROL);
        let actual_pid = std::process::id();
        require_server_pid(&client, actual_pid).unwrap();
        assert_eq!(
            require_server_pid(&client, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // When the test runner itself owns objects as SYSTEM, exercise the PID
        // mismatch instead. No account or service is created for these tests.
        let expected_pid = if is_system_owned(&client).unwrap() {
            0
        } else {
            actual_pid
        };
        assert_eq!(
            verify_endpoint(client, expected_pid).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_nothing_received(fake);
    }

    #[test]
    fn unreadable_owner_is_not_treated_as_verified() {
        let (fake, client) = fake_pipe(0);
        assert_eq!(
            verify_endpoint(client, std::process::id())
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32)
        );
        assert_nothing_received(fake);
    }

    #[test]
    fn scm_status_requires_unambiguous_running_own_process() {
        use windows_sys::Win32::System::Services::{
            SERVICE_STOP_PENDING, SERVICE_WIN32_SHARE_PROCESS,
        };
        let running = SERVICE_STATUS_PROCESS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_RUNNING,
            dwProcessId: 42,
            ..Default::default()
        };
        assert_eq!(live_own_process_pid(&running).unwrap(), 42);
        for invalid in [
            SERVICE_STATUS_PROCESS {
                dwCurrentState: SERVICE_STOP_PENDING,
                ..running
            },
            SERVICE_STATUS_PROCESS {
                dwServiceType: SERVICE_WIN32_SHARE_PROCESS,
                ..running
            },
            SERVICE_STATUS_PROCESS {
                dwProcessId: 0,
                ..running
            },
        ] {
            assert_eq!(
                live_own_process_pid(&invalid).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn unavailable_or_denied_service_sends_no_request_or_password() {
        let missing = format!(
            "rsudo-test-{:x}",
            u128::from_le_bytes(random_bytes().unwrap())
        );
        let unavailable = ServiceProcess::pin(&missing);
        assert!(
            matches!(
                unavailable.as_ref().err().map(io::Error::kind),
                Some(io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied)
            ) || unavailable.as_ref().err().and_then(io::Error::raw_os_error)
                == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32)
        );
        for lookup in [
            unavailable,
            Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32)),
        ] {
            let (fake, client) = fake_pipe(READ_CONTROL);
            let result =
                VerifiedBroker::connect_with(lookup, || Ok(client)).and_then(|mut broker| {
                    broker.send_request(
                        &Request {
                            version: VERSION,
                            action: Action::Validate,
                        },
                        &password_from_string("test-only marker".into()),
                    )
                });
            assert!(result.is_err());
            assert_nothing_received(fake);
        }
    }

    #[test]
    fn local_pipe_round_trip_and_reports_the_real_client() {
        let name = random_name("test").unwrap();
        let server = Server::private(&name, Direction::Duplex).unwrap();
        let copy = name.clone();
        let client = thread::spawn(move || {
            let mut pipe = connect_data(&copy, Direction::Duplex, 5_000).unwrap();
            pipe.write_all(b"request").unwrap();
            let mut reply = [0; 5];
            pipe.read_exact(&mut reply).unwrap();
            reply
        });
        let mut pipe = server.connect().unwrap();
        assert_eq!(client_pid(&pipe).unwrap(), std::process::id());
        let mut request = [0; 7];
        pipe.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"request");
        pipe.write_all(b"reply").unwrap();
        assert_eq!(&client.join().unwrap(), b"reply");
    }
}
