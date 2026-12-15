use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorControl, INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ADD_FILE,
    FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    FileDispositionInfoEx, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    OPEN_EXISTING, READ_CONTROL, SetFileInformationByHandle, VOLUME_NAME_DOS, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};
use windows_sys::w;

use crate::broker::SERVICE_NAME;
use crate::windows;

const DISPLAY_NAME: &str = "rsudo privileged command broker";
const SERVICE_ARGUMENT: &str = "broker-service";
const EXECUTABLE: &str = "rsudo.exe";
const SERVICE_ACCESS: ServiceAccess = ServiceAccess::QUERY_STATUS
    .union(ServiceAccess::STOP)
    .union(ServiceAccess::DELETE);
const STATE_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const DRIVE_FIXED: u32 = 3;

pub(crate) fn install() -> io::Result<()> {
    require_elevated()?;
    crate::platform::check_broker_policy()?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(scm_error)?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(_) => return Err(service_exists()),
        Err(error) => match scm_error(error) {
            error if os_error(&error, ERROR_SERVICE_DOES_NOT_EXIST) => {}
            error if os_error(&error, ERROR_SERVICE_MARKED_FOR_DELETE) => {
                return Err(service_exists());
            }
            error => return Err(error),
        },
    }

    let trust = Trust::new()?;
    let directory_path = installation_directory(&trust)?;
    let binary_path = directory_path.join(EXECUTABLE);

    // current_exe is a name, not a handle to the image. Do not reopen it
    // through a location where a non-elevated user can swap in another file.
    let source = std::env::current_exe()?;
    let parent = source.parent().ok_or_else(|| unsafe_path(&source))?;
    let source_path = trust.directories(parent)?.join(normal_name(
        source.file_name().ok_or_else(|| unsafe_path(&source))?,
    )?);
    let mut image = open_existing(&source_path, GENERIC_READ, FILE_SHARE_READ)?;
    trust.check(&image, &source_path, Object::File, false)?;

    let descriptor =
        LocalAllocation::descriptor(w!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let wide = wide_path(&directory_path);
    // SAFETY: the path is terminated and the security descriptor lives through the call.
    // CreateDirectoryW fails atomically if anything already occupies this name.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let directory = open_existing(&directory_path, DELETE, SHARE_ALL)?;
    trust.check(&directory, &directory_path, Object::Directory, true)?;

    let identity = match copy_image(&mut image, &binary_path, &attributes, &trust) {
        Ok(identity) => identity,
        Err(error) => return Err(with_cleanup(error, unlink(directory))),
    };
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: binary_path.clone(),
        launch_arguments: vec![SERVICE_ARGUMENT.into()],
        dependencies: vec![],
        account_name: None, // SCM's default LocalSystem account.
        account_password: None,
    };
    let cleanup_files = || -> io::Result<()> {
        let binary = open_existing(&binary_path, DELETE, SHARE_ALL)?;
        if trust.check(&binary, &binary_path, Object::File, true)? != identity {
            return Err(unsafe_path(&binary_path));
        }
        unlink(binary)?;
        unlink(directory)
    };
    let service = match manager.create_service(&info, SERVICE_ACCESS | ServiceAccess::START) {
        Ok(service) => service,
        Err(error) => return Err(with_cleanup(scm_error(error), cleanup_files())),
    };
    if let Err(error) = start(&service) {
        let cleanup = remove_registration(&manager, service).and_then(|()| cleanup_files());
        return Err(with_cleanup(error, cleanup));
    }
    Ok(())
}

pub(crate) fn uninstall() -> io::Result<()> {
    require_elevated()?;
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(scm_error)?;
    let service = manager
        .open_service(SERVICE_NAME, SERVICE_ACCESS | ServiceAccess::QUERY_CONFIG)
        .map_err(scm_error)?;
    let trust = Trust::new()?;
    let directory_path = installation_directory(&trust)?;
    let binary_path = directory_path.join(EXECUTABLE);
    let config = service.query_config().map_err(scm_error)?;
    if config.service_type != ServiceType::OWN_PROCESS
        || config.display_name != DISPLAY_NAME
        || !config.account_name.as_deref().is_some_and(|name| name.eq_ignore_ascii_case("LocalSystem"))
        || !config.dependencies.is_empty()
        || config.load_order_group.is_some()
        // windows-service exposes the entire SCM command line here, not just argv[0].
        || config.executable_path.as_os_str() != service_command(&binary_path).as_os_str()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the registered rsudo service does not match this installation",
        ));
    }
    let directory = open_existing(&directory_path, DELETE, SHARE_ALL)?;
    trust.check(&directory, &directory_path, Object::Directory, true)?;
    let binary = open_existing(&binary_path, DELETE, SHARE_ALL)?;
    let installed = trust.check(&binary, &binary_path, Object::File, true)?;
    let running_image = open_existing(&std::env::current_exe()?, 0, SHARE_ALL)?;
    if file_identity(&running_image)? == installed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "run uninstall from a separate copy of rsudo.exe, not the installed service binary",
        ));
    }
    drop(running_image);

    remove_registration(&manager, service)?;
    // Unlink only the verified executable and the directory itself. If another
    // file was added, Windows refuses to remove the non-empty directory.
    unlink(binary)
        .and_then(|()| unlink(directory))
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("service removed; could not remove installed files: {error}"),
            )
        })
}

pub(crate) fn installed_binary() -> io::Result<PathBuf> {
    let trust = Trust::new()?;
    let directory = installation_directory(&trust)?;
    trust.check(
        &open_existing(&directory, 0, SHARE_ALL)?,
        &directory,
        Object::Directory,
        true,
    )?;
    let binary = directory.join(EXECUTABLE);
    trust.check(
        &open_existing(&binary, 0, SHARE_ALL)?,
        &binary,
        Object::File,
        true,
    )?;
    Ok(binary)
}

fn service_command(binary: &Path) -> OsString {
    // windows-service 0.8.1 quotes paths with spaces. Other quoting characters
    // cannot occur in these paths, and the final component cannot end in a slash.
    let quoted = binary.as_os_str().as_encoded_bytes().contains(&b' ');
    let mut command = OsString::new();
    if quoted {
        command.push("\"");
    }
    command.push(binary);
    if quoted {
        command.push("\"");
    }
    command.push(" ");
    command.push(SERVICE_ARGUMENT);
    command
}

fn require_elevated() -> io::Result<()> {
    if windows::is_elevated()? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "service setup and removal require administrator elevation",
        ))
    }
}

fn start(service: &Service) -> io::Result<()> {
    service.start::<&OsStr>(&[]).map_err(scm_error)?;
    let deadline = Instant::now() + STATE_TIMEOUT;
    loop {
        let status = service.query_status().map_err(scm_error)?;
        match status.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::StartPending => pause(deadline, "starting rsudo service")?,
            state => {
                return Err(io::Error::other(format!(
                    "rsudo service did not start: {state:?} ({:?})",
                    status.exit_code
                )));
            }
        }
    }
}

fn remove_registration(manager: &ServiceManager, service: Service) -> io::Result<()> {
    let deadline = Instant::now() + STATE_TIMEOUT;
    let mut stop_sent = false;
    loop {
        match service.query_status().map_err(scm_error)?.current_state {
            ServiceState::Stopped => break,
            ServiceState::Running | ServiceState::Paused if !stop_sent => {
                match service.stop().map_err(scm_error) {
                    Err(error) if !os_error(&error, ERROR_SERVICE_NOT_ACTIVE) => return Err(error),
                    _ => {}
                }
                stop_sent = true;
            }
            _ => {}
        }
        pause(deadline, "stopping rsudo service")?;
    }
    service.delete().map_err(scm_error)?;
    drop(service);
    let deadline = Instant::now() + STATE_TIMEOUT;
    loop {
        if let Err(error) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            let error = scm_error(error);
            if os_error(&error, ERROR_SERVICE_DOES_NOT_EXIST) {
                return Ok(());
            }
            if !os_error(&error, ERROR_SERVICE_MARKED_FOR_DELETE) {
                return Err(error);
            }
        }
        pause(deadline, "removing rsudo service registration")?;
    }
}

fn pause(deadline: Instant, action: &str) -> io::Result<()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out {action}"),
        ));
    }
    std::thread::sleep(remaining.min(POLL_INTERVAL));
    Ok(())
}

fn scm_error(error: windows_service::Error) -> io::Error {
    match error {
        windows_service::Error::Winapi(error) => error,
        error => io::Error::other(error),
    }
}

fn os_error(error: &io::Error, expected: u32) -> bool {
    error.raw_os_error() == Some(expected as i32)
}

fn service_exists() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "an rsudo service is already registered",
    )
}

fn with_cleanup(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup) => io::Error::new(
            error.kind(),
            format!("{error}; cleanup was incomplete: {cleanup}"),
        ),
    }
}

fn installation_directory(trust: &Trust) -> io::Result<PathBuf> {
    let mut raw = ptr::null_mut();
    // SAFETY: the shell returns a terminated UTF-16 allocation via `raw`.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut raw) };
    let path = if hr < 0 || raw.is_null() {
        Err(io::Error::other(format!(
            "could not locate Program Files: HRESULT {hr:#x}"
        )))
    } else {
        // SAFETY: success returned a non-null, terminated UTF-16 path.
        let units = unsafe {
            let len = (0..).find(|i| *raw.add(*i) == 0).unwrap();
            std::slice::from_raw_parts(raw, len)
        };
        Ok(PathBuf::from(OsString::from_wide(units)))
    };
    // SAFETY: the API requires freeing even on failure; null is permitted.
    unsafe { CoTaskMemFree(raw.cast()) };
    let path = path?;
    if path.parent().is_none() {
        return Err(unsafe_path(&path));
    }
    Ok(trust.directories(&path)?.join(SERVICE_NAME))
}

fn copy_image(
    source: &mut File,
    path: &Path,
    attributes: &SECURITY_ATTRIBUTES,
    trust: &Trust,
) -> io::Result<FileIdentity> {
    let wide = wide_path(path);
    // SAFETY: both buffers are valid for the call. CREATE_NEW never opens an
    // existing entry; the explicit ACL applies from the instant of creation.
    let mut target = owned_file(unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    })?;
    let result = (|| {
        let identity = trust.check(&target, path, Object::File, true)?;
        io::copy(source, &mut target)?;
        target.sync_all()?;
        Ok(identity)
    })();
    result.map_err(|error| with_cleanup(error, unlink(target)))
}

fn open_existing(path: &Path, access: u32, share: u32) -> io::Result<File> {
    let wide = wide_path(path);
    // SAFETY: the path is terminated, and CreateFileW returns an owned handle.
    // Never follow a reparse point in the last component; callers inspect it.
    owned_file(unsafe {
        CreateFileW(
            wide.as_ptr(),
            access | READ_CONTROL | FILE_READ_ATTRIBUTES,
            share,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    })
}

fn owned_file(handle: *mut c_void) -> io::Result<File> {
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a unique, valid file or directory handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn unlink(file: File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: the handle has DELETE access and the buffer matches the info class.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            ptr::from_ref(&disposition).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // Closing this handle removes the name, even if another reader still has it open.
    drop(file);
    Ok(())
}

struct LocalAllocation(*mut c_void);

impl LocalAllocation {
    fn descriptor(sddl: *const u16) -> io::Result<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: caller supplies a terminated SDDL constant; `raw` is an out pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(raw))
    }
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: these Win32 APIs return LocalFree-owned buffers.
        unsafe { LocalFree(self.0) };
    }
}

struct Trust {
    trusted_installer: LocalAllocation,
}

enum Object {
    Root,
    Directory,
    File,
}

#[derive(PartialEq, Eq)]
struct FileIdentity(u32, u32, u32);

fn file_identity(file: &File) -> io::Result<FileIdentity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and the output structure is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileIdentity(
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

impl Trust {
    fn new() -> io::Result<Self> {
        let mut sid = ptr::null_mut();
        // SAFETY: the TrustedInstaller service SID literal is terminated.
        if unsafe {
            ConvertStringSidToSidW(
                w!("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"),
                &mut sid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            trusted_installer: LocalAllocation(sid),
        })
    }

    fn directories(&self, path: &Path) -> io::Result<PathBuf> {
        let mut components = path.components();
        let drive = match components.next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
                _ => return Err(unsafe_path(path)),
            },
            _ => return Err(unsafe_path(path)),
        };
        if components.next() != Some(Component::RootDir) {
            return Err(unsafe_path(path));
        }
        let mut prefix = PathBuf::from(format!("{}:\\", char::from(drive)));
        let root = open_existing(&prefix, 0, SHARE_ALL)?;
        self.check(&root, &prefix, Object::Root, false)?;
        let wide = wide_path(&prefix);
        let mut actual = [0; 8];
        // SAFETY: all buffers are live. The canonical root must be this exact
        // volume mount, not a SUBST alias, network share or removable drive.
        let actual_len = unsafe {
            if GetDriveTypeW(wide.as_ptr()) != DRIVE_FIXED {
                return Err(unsafe_path(path));
            }
            GetFinalPathNameByHandleW(
                root.as_raw_handle(),
                actual.as_mut_ptr(),
                actual.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if actual_len != 7
            || !r"\\?\".encode_utf16().eq(actual[..4].iter().copied())
            || actual[4..] != wide[..]
        {
            return Err(unsafe_path(path));
        }
        for component in components {
            let Component::Normal(name) = component else {
                return Err(unsafe_path(path));
            };
            prefix.push(normal_name(name)?);
            let directory = open_existing(&prefix, 0, SHARE_ALL)?;
            self.check(&directory, &prefix, Object::Directory, false)?;
        }
        Ok(prefix)
    }

    fn check(
        &self,
        file: &File,
        path: &Path,
        object: Object,
        installed: bool,
    ) -> io::Result<FileIdentity> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let handle = file.as_raw_handle();
        // SAFETY: the output receives the metadata of this opened object, not a path lookup.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let directory = !matches!(object, Object::File);
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(unsafe_path(path));
        }
        let mut raw = ptr::null_mut();
        let mut owner = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        // SAFETY: a successful call returns owner and ACL pointers into the
        // allocated descriptor held for the remainder of this method.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut raw,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let descriptor = LocalAllocation(raw);
        if owner.is_null() || dacl.is_null() || !self.trusted(owner) {
            return Err(unsafe_path(path));
        }
        if installed {
            let mut flags = 0;
            let mut revision = 0;
            // SAFETY: `descriptor` is the live SECURITY_DESCRIPTOR from GetSecurityInfo.
            if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut flags, &mut revision) } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if flags & SE_DACL_PROTECTED == 0
                || unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) } == 0
            {
                return Err(unsafe_path(path));
            }
        }
        let mut unsafe_rights = GENERIC_ALL
            | GENERIC_WRITE
            | DELETE
            | WRITE_DAC
            | WRITE_OWNER
            | FILE_WRITE_ATTRIBUTES
            | FILE_WRITE_EA;
        if directory {
            unsafe_rights |= FILE_ADD_FILE | FILE_DELETE_CHILD;
            // The default system drive grants creation of new root folders,
            // but not deletion or modification of existing protected entries.
            if !matches!(object, Object::Root) {
                unsafe_rights |= FILE_ADD_SUBDIRECTORY;
            }
        } else {
            unsafe_rights |= FILE_WRITE_DATA | FILE_APPEND_DATA;
        }
        // SAFETY: GetAce returns a validated ACE record inside this live ACL.
        for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
            let mut raw = ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let ace = unsafe { &*raw.cast::<ACE_HEADER>() };
            if u32::from(ace.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match u32::from(ace.AceType) {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
                    if ace.Mask & unsafe_rights != 0
                        && !self.trusted(ptr::from_ref(&ace.SidStart).cast_mut().cast())
                    {
                        return Err(unsafe_path(path));
                    }
                }
                _ => return Err(unsafe_path(path)),
            }
        }
        Ok(FileIdentity(
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }

    fn trusted(&self, sid: PSID) -> bool {
        // SAFETY: sid belongs to a live owner or access-allowed ACE.
        unsafe {
            IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || EqualSid(sid, self.trusted_installer.0) != 0
        }
    }
}

fn normal_name(name: &OsStr) -> io::Result<&OsStr> {
    let bytes = name.as_encoded_bytes();
    if matches!(bytes.last(), None | Some(b'.' | b' '))
        || bytes.iter().any(|byte| {
            matches!(
                byte,
                0..=31 | b'"' | b'%' | b':' | b'/' | b'\\' | b'<' | b'>' | b'|' | b'?' | b'*'
            )
        })
    {
        return Err(unsafe_path(Path::new(name)));
    }
    Ok(name)
}

fn unsafe_path(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("not a protected local path: {}", path.display()),
    )
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}
