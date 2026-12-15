use std::fs::File;
use std::io;
use std::ops::Deref;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::{Mutex, RwLock, RwLockReadGuard};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AccessCheck, CheckTokenMembership, CopySid, CreateWellKnownSid, DuplicateTokenEx,
    GENERIC_MAPPING, GetLengthSid, GetSidIdentifierAuthority, GetSidSubAuthority,
    GetSidSubAuthorityCount, GetTokenInformation, IsValidSid, IsWellKnownSid,
    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, LookupAccountSidW,
    PRIVILEGE_SET, RevertToSelf, SECURITY_MANDATORY_LABEL_AUTHORITY, SID_NAME_USE,
    SecurityIdentification, SecurityImpersonation, SetTokenInformation, TOKEN_ALL_ACCESS,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER, TokenAppContainerSid,
    TokenElevation, TokenElevationType, TokenElevationTypeLimited, TokenImpersonation,
    TokenImpersonationLevel, TokenIntegrityLevel, TokenLinkedToken, TokenPrimary,
    TokenRestrictedSids, TokenSessionId, TokenStatistics, TokenUser, WinAnonymousSid,
    WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use zeroize::Zeroizing;

const AUTHORIZATION_TTL: Duration = Duration::from_secs(5 * 60);
// Windows applies account lockout. Also prevent parallel password guessing
// across connections, including when the configured lockout is disabled.
static AUTHENTICATOR: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct IdentityKey {
    sid: Vec<u8>,
    authentication_id: (u32, i32),
    session_id: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct ClientIdentity {
    pub key: IdentityKey,
    pub username: String,
    pub domain: String,
    pub display: String,
}

pub(crate) struct AuthorizedToken {
    handle: OwnedHandle,
    pub user: String,
}

impl AuthorizedToken {
    pub(crate) fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }
}

// Only the revocation generation is shared, never token handles or credentials.
#[derive(Default)]
pub(crate) struct Revocations(RwLock<u64>);

impl Revocations {
    pub(crate) fn revoke_all(&self) {
        let mut generation = self.0.write().expect("revocation lock poisoned");
        *generation = next_generation(*generation);
    }

    fn generation(&self) -> RwLockReadGuard<'_, u64> {
        self.0.read().expect("revocation lock poisoned")
    }
}

fn next_generation(generation: u64) -> u64 {
    generation
        .checked_add(1)
        .expect("revocation generation exhausted")
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    external: u64,
    local: u64,
}

struct Entry<T> {
    identity: IdentityKey,
    stamp: Stamp,
    expires: Instant,
    token: T,
}

// Owned by exactly one live pipe handler. Dropping it closes its token.
pub(crate) struct Cache<'a, T = AuthorizedToken> {
    revocations: &'a Revocations,
    local: u64,
    entry: Option<Entry<T>>,
}

pub(crate) struct Grant<'a, T = AuthorizedToken> {
    entry: &'a Entry<T>,
    _generation: RwLockReadGuard<'a, u64>,
}

impl<T> Deref for Grant<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.entry.token
    }
}

impl<T> Grant<'_, T> {
    pub(crate) fn expires_in(&self) -> u64 {
        self.entry
            .expires
            .saturating_duration_since(Instant::now())
            .as_secs()
    }
}

impl<'a, T> Cache<'a, T> {
    pub(crate) fn new(revocations: &'a Revocations) -> Self {
        Self {
            revocations,
            local: 0,
            entry: None,
        }
    }

    pub(crate) fn invalidate(&mut self) {
        self.local = next_generation(self.local);
        self.entry = None;
    }

    fn begin(&self) -> Stamp {
        Stamp {
            external: *self.revocations.generation(),
            local: self.local,
        }
    }

    fn finish(
        &mut self,
        stamp: Stamp,
        identity: &IdentityKey,
        token: T,
        now: Instant,
    ) -> io::Result<()> {
        let generation = self.revocations.generation();
        if *generation != stamp.external || self.local != stamp.local {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "authorization revoked",
            ));
        }
        self.entry = Some(Entry {
            identity: identity.clone(),
            stamp,
            expires: now + AUTHORIZATION_TTL,
            token,
        });
        Ok(())
    }

    pub(crate) fn get(&mut self, identity: &ClientIdentity) -> Option<Grant<'_, T>> {
        self.get_at(&identity.key, Instant::now)
    }

    fn get_at(
        &mut self,
        identity: &IdentityKey,
        clock: impl FnOnce() -> Instant,
    ) -> Option<Grant<'_, T>> {
        let generation = self.revocations.generation();
        let entry = self.entry.as_ref()?;
        if entry.identity != *identity
            || entry.stamp.external != *generation
            || entry.expires <= clock()
        {
            self.entry = None;
            return None;
        }
        Some(Grant {
            entry: self.entry.as_ref()?,
            _generation: generation,
        })
    }
}

impl Cache<'_> {
    pub(crate) fn authenticate(
        &mut self,
        identity: &ClientIdentity,
        password: &Zeroizing<Vec<u16>>,
    ) -> io::Result<()> {
        let stamp = self.begin();
        if password.len() <= 1 || password.last() != Some(&0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "password required",
            ));
        }
        let _attempt = AUTHENTICATOR.try_lock().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "another password check is in progress",
            )
        })?;
        let username = wide(&identity.username);
        let domain = wide(&identity.domain);
        let mut raw = ptr::null_mut();
        // SAFETY: strings are terminated; password is zeroized on drop; the
        // returned token is owned on success.
        if unsafe {
            LogonUserW(
                username.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &mut raw,
            )
        } == 0
        {
            // Slow online guessing independently of the machine's account-lockout policy.
            thread::sleep(Duration::from_secs(1));
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "authentication failed",
            ));
        }
        // SAFETY: LogonUser transferred a token handle.
        let logged_on = unsafe { OwnedHandle::from_raw_handle(raw) };
        let logged_sid = token_sid(logged_on.as_raw_handle())?;
        if identity.key.sid != logged_sid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "credentials do not match the calling account",
            ));
        }
        let source = elevated_source(logged_on.as_raw_handle())?;
        let source_raw = source
            .as_ref()
            .map_or(logged_on.as_raw_handle(), AsRawHandle::as_raw_handle);
        let elevation: TOKEN_ELEVATION = fixed_token_info(source_raw, TokenElevation)?;
        if elevation.TokenIsElevated == 0 || !is_administrator(source_raw)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the calling account is not an administrator",
            ));
        }
        let mut primary = ptr::null_mut();
        // SAFETY: source is a live token and primary receives ownership.
        if unsafe {
            DuplicateTokenEx(
                source_raw,
                TOKEN_ALL_ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: DuplicateTokenEx transferred ownership.
        let primary = unsafe { OwnedHandle::from_raw_handle(primary) };
        let session = identity.key.session_id;
        // SAFETY: token is writable and session points to a DWORD.
        if unsafe {
            SetTokenInformation(
                primary.as_raw_handle(),
                TokenSessionId,
                ptr::from_ref(&session).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        self.finish(
            stamp,
            &identity.key,
            AuthorizedToken {
                handle: primary,
                user: identity.display.clone(),
            },
            Instant::now(),
        )
    }
}

// Called after consuming the frame on this very handle. The kernel selects
// the security context of the last message read, not a process identified by PID.
pub(crate) fn client_identity(pipe: &File) -> io::Result<ClientIdentity> {
    let token = peer_token(pipe)?;
    let level: i32 = fixed_token_info(token.as_raw_handle(), TokenImpersonationLevel)?;
    let container = variable_token_info(token.as_raw_handle(), TokenAppContainerSid)?;
    // SAFETY: Windows returned TOKEN_APPCONTAINER_INFORMATION and any pointed-to SID.
    let app_container = !unsafe {
        (*container.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer
    }
    .is_null();
    // A normal UAC split token has been filtered. What excludes a peer here
    // is a restricting SID list, not the fact that Windows filtered its token.
    let groups = variable_token_info(token.as_raw_handle(), TokenRestrictedSids)?;
    // SAFETY: TOKEN_GROUPS begins with a DWORD GroupCount, even for zero SIDs.
    let restricting_sids = unsafe { groups.as_ptr().cast::<u32>().read() };
    let integrity = integrity_level(token.as_raw_handle())?;
    let sid = token_sid(token.as_raw_handle())?;
    // SAFETY: token_sid copied a valid, complete SID.
    let anonymous = unsafe { IsWellKnownSid(sid.as_ptr().cast_mut().cast(), WinAnonymousSid) } != 0;
    check_peer(
        level,
        app_container,
        restricting_sids != 0,
        integrity,
        anonymous,
    )?;
    require_interactive_access(token.as_raw_handle())?;
    let (username, domain) = account_name(&sid)?;
    let statistics: TOKEN_STATISTICS = fixed_token_info(token.as_raw_handle(), TokenStatistics)?;
    let session_id: u32 = fixed_token_info(token.as_raw_handle(), TokenSessionId)?;
    Ok(ClientIdentity {
        key: IdentityKey {
            sid,
            authentication_id: (
                statistics.AuthenticationId.LowPart,
                statistics.AuthenticationId.HighPart,
            ),
            session_id,
        },
        display: if domain.is_empty() {
            username.clone()
        } else {
            format!("{domain}\\{username}")
        },
        username,
        domain,
    })
}

fn check_peer(
    level: i32,
    app_container: bool,
    restricted: bool,
    integrity: u32,
    anonymous: bool,
) -> io::Result<()> {
    const MEDIUM_INTEGRITY: u32 = 0x2000; // SECURITY_MANDATORY_MEDIUM_RID
    if level < SecurityIdentification
        || app_container
        || restricted
        || integrity < MEDIUM_INTEGRITY
        || anonymous
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ineligible pipe security context",
        ));
    }
    Ok(())
}

// Do not infer eligibility from TokenIsAppContainer == 0 on an identification
// token. Ask the kernel to positively grant an application-defined right on a
// protected DACL. No package/capability SID gets this right (AppContainer
// access requires both the user and the package side). Deny both package
// groups explicitly; owner-implied rights cannot grant this private bit.
fn require_interactive_access(token: HANDLE) -> io::Result<()> {
    const PEER: u32 = 1;
    let mut descriptor = ptr::null_mut();
    // SAFETY: static SDDL and writable output; LocalFree below on success.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows_sys::w!("O:SYG:SYD:P(D;;0x1;;;S-1-15-2-1)(D;;0x1;;;S-1-15-2-2)(A;;0x1;;;IU)"),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut privileges = PRIVILEGE_SET::default();
    let mut length = size_of::<PRIVILEGE_SET>() as u32;
    let mut granted = 0;
    let mut allowed = 0;
    // SAFETY: descriptor is complete, token is a queryable impersonation
    // token, and all output buffers match the API types. PEER isn't generic.
    let ok = unsafe {
        AccessCheck(
            descriptor,
            token,
            PEER,
            &GENERIC_MAPPING::default(),
            &mut privileges,
            &mut length,
            &mut granted,
            &mut allowed,
        )
    };
    let error = (ok == 0).then(io::Error::last_os_error);
    unsafe { LocalFree(descriptor.cast()) };
    if let Some(error) = error {
        return Err(error);
    }
    if allowed == 0 || granted & PEER == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "interactive client access denied",
        ));
    }
    Ok(())
}

fn peer_token(pipe: &File) -> io::Result<OwnedHandle> {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // Continuing a broker thread under the client's identity is unsafe.
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort();
            }
        }
    }

    // SAFETY: this handler holds the connected server-side pipe for the call.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let revert = Revert;
    let mut raw = ptr::null_mut();
    // SAFETY: query only; evaluate the open as the service, but open the
    // impersonating thread's token. Never fall back to the service process.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(revert);
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn integrity_level(token: HANDLE) -> io::Result<u32> {
    let buffer = variable_token_info(token, TokenIntegrityLevel)?;
    // SAFETY: kernel returned an aligned TOKEN_MANDATORY_LABEL and the SID it references.
    unsafe {
        let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        if IsValidSid(sid) == 0
            || (*GetSidIdentifierAuthority(sid)).Value != SECURITY_MANDATORY_LABEL_AUTHORITY.Value
            || *GetSidSubAuthorityCount(sid) != 1
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unrecognized integrity label",
            ));
        }
        Ok(*GetSidSubAuthority(sid, 0))
    }
}

fn elevated_source(token: HANDLE) -> io::Result<Option<OwnedHandle>> {
    let elevation: TOKEN_ELEVATION_TYPE = fixed_token_info(token, TokenElevationType)?;
    if elevation != TokenElevationTypeLimited {
        return Ok(None);
    }
    let linked: TOKEN_LINKED_TOKEN = fixed_token_info(token, TokenLinkedToken)?;
    if linked.LinkedToken.is_null() {
        return Err(io::Error::other(
            "Windows returned an empty linked administrator token",
        ));
    }
    // SAFETY: TokenLinkedToken transfers a handle that the caller closes.
    Ok(Some(unsafe {
        OwnedHandle::from_raw_handle(linked.LinkedToken)
    }))
}

fn is_administrator(token: HANDLE) -> io::Result<bool> {
    let mut sid = [0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut size = sid.len() as u32;
    // SAFETY: fixed buffer is large enough for every well-known SID.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut query = ptr::null_mut();
    // CheckTokenMembership requires an impersonation token. Give the duplicate
    // only query rights and never impersonate an elevated caller in this service.
    // SAFETY: token is live and query receives the duplicate.
    if unsafe {
        DuplicateTokenEx(
            token,
            TOKEN_QUERY,
            ptr::null(),
            SecurityIdentification,
            TokenImpersonation,
            &mut query,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ownership was transferred by DuplicateTokenEx.
    let query = unsafe { OwnedHandle::from_raw_handle(query) };
    let mut member = 0;
    // SAFETY: both the query token and SID are valid.
    if unsafe { CheckTokenMembership(query.as_raw_handle(), sid.as_mut_ptr().cast(), &mut member) }
        == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(member != 0)
    }
}

fn fixed_token_info<T: Default>(token: HANDLE, class: i32) -> io::Result<T> {
    let mut value = T::default();
    let mut returned = 0;
    // SAFETY: class is paired with T at each call site.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            ptr::from_mut(&mut value).cast(),
            size_of::<T>() as u32,
            &mut returned,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

fn token_sid(token: HANDLE) -> io::Result<Vec<u8>> {
    let buffer = variable_token_info(token, TokenUser)?;
    // SAFETY: TokenUser begins with TOKEN_USER and references a SID in buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let size = unsafe { GetLengthSid(user.User.Sid) };
    if size == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sid = vec![0; size as usize];
    if unsafe { CopySid(size, sid.as_mut_ptr().cast(), user.User.Sid) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sid)
    }
}

fn variable_token_info(token: HANDLE, class: i32) -> io::Result<Vec<usize>> {
    let mut size = 0;
    // SAFETY: null query obtains required size.
    unsafe { GetTokenInformation(token, class, ptr::null_mut(), 0, &mut size) };
    let error = io::Error::last_os_error();
    if size == 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(error);
    }
    // Both TOKEN_USER and TOKEN_MANDATORY_LABEL contain native pointers.
    let mut buffer = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    if unsafe { GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), size, &mut size) }
        == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(buffer)
    }
}

fn account_name(sid: &[u8]) -> io::Result<(String, String)> {
    let mut name_size = 0;
    let mut domain_size = 0;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: first call only obtains lengths.
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_ptr().cast_mut().cast(),
            ptr::null_mut(),
            &mut name_size,
            ptr::null_mut(),
            &mut domain_size,
            &mut use_kind,
        )
    };
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(error);
    }
    let mut name = vec![0u16; name_size as usize];
    let mut domain = vec![0u16; domain_size as usize];
    if unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_ptr().cast_mut().cast(),
            name.as_mut_ptr(),
            &mut name_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut use_kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let decode = |buf: &[u16]| {
        let end = buf.iter().position(|&unit| unit == 0).unwrap_or(buf.len());
        String::from_utf16(&buf[..end])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    };
    Ok((decode(&name)?, decode(&domain)?))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> IdentityKey {
        IdentityKey {
            sid: vec![1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0],
            authentication_id: (1234, 5),
            session_id: 1,
        }
    }

    #[test]
    fn same_principal_on_another_connection_never_inherits_authorization() {
        let revocations = Revocations::default();
        let peer = peer();
        let now = Instant::now();
        let mut first = Cache::new(&revocations);
        first.finish(first.begin(), &peer, 42, now).unwrap();
        let mut second = Cache::<i32>::new(&revocations);
        assert!(second.get_at(&peer, || now).is_none());
        assert_eq!(*first.get_at(&peer, || now).unwrap(), 42);
        drop(first);
        let mut reconnected = Cache::<i32>::new(&revocations);
        assert!(reconnected.get_at(&peer, || now).is_none());
    }

    #[test]
    fn changing_sid_logon_or_session_invalidates_the_connection_entry() {
        let revocations = Revocations::default();
        let peer = peer();
        let mut other_sid = peer.clone();
        other_sid.sid[8] += 1;
        let mut other_logon = peer.clone();
        other_logon.authentication_id.1 += 1;
        let mut other_session = peer.clone();
        other_session.session_id += 1;
        let now = Instant::now();
        for other in [other_sid, other_logon, other_session] {
            let mut cache = Cache::new(&revocations);
            cache.finish(cache.begin(), &peer, 42, now).unwrap();
            assert!(cache.get_at(&other, || now).is_none());
            assert!(cache.get_at(&peer, || now).is_none());
        }
    }

    #[test]
    fn reuse_does_not_extend_five_minute_deadline() {
        let revocations = Revocations::default();
        let peer = peer();
        let now = Instant::now();
        let mut cache = Cache::new(&revocations);
        cache.finish(cache.begin(), &peer, 42, now).unwrap();
        assert_eq!(
            *cache
                .get_at(&peer, || now + Duration::from_secs(299))
                .unwrap(),
            42
        );
        assert!(
            cache
                .get_at(&peer, || now + Duration::from_secs(300))
                .is_none()
        );
    }

    #[test]
    fn local_and_external_revocation_discard_grants_and_in_flight_authentication() {
        let revocations = Revocations::default();
        let peer = peer();
        let now = Instant::now();
        let mut cache = Cache::new(&revocations);
        for external in [false, true] {
            cache.finish(cache.begin(), &peer, 42, now).unwrap();
            let pending = cache.begin();
            if external {
                revocations.revoke_all();
            } else {
                cache.invalidate();
            }
            assert_eq!(
                cache.finish(pending, &peer, 77, now).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(cache.get_at(&peer, || now).is_none());
        }
    }

    #[test]
    fn identifies_interactive_client_over_identification_only_pipe() -> io::Result<()> {
        use crate::pipe::{Direction, Server, connect_data, random_name};
        use std::io::{Read, Write};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // No service, credential or privileged token: ask the OS for this
        // interactive test runner's query-only identity as an independent oracle.
        let mut raw = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let own = unsafe { OwnedHandle::from_raw_handle(raw) };
        let expected_sid = token_sid(own.as_raw_handle())?;
        let expected_session: u32 = fixed_token_info(own.as_raw_handle(), TokenSessionId)?;
        let expected_stats: TOKEN_STATISTICS =
            fixed_token_info(own.as_raw_handle(), TokenStatistics)?;
        let logon = expected_stats.AuthenticationId;

        let name = random_name("identity-test")?;
        let server = Server::private(&name, Direction::Inbound)?;
        let mut client = connect_data(&name, Direction::Inbound, 1_000)?;
        let mut connected = server.connect()?;
        client.write_all(b"x")?;
        connected.read_exact(&mut [0; 1])?;
        let identity = client_identity(&connected)?;
        assert_eq!(identity.key.sid, expected_sid);
        assert_eq!(identity.key.session_id, expected_session);
        assert_eq!(
            identity.key.authentication_id,
            (logon.LowPart, logon.HighPart)
        );
        Ok(())
    }

    #[test]
    fn limited_security_contexts_cannot_access_authorization() {
        use windows_sys::Win32::Security::SecurityAnonymous;
        for (level, container, restricted, integrity, anonymous) in [
            (SecurityAnonymous, false, false, 0x2000, false),
            (SecurityIdentification, true, false, 0x2000, false),
            (SecurityIdentification, false, true, 0x2000, false),
            (SecurityIdentification, false, false, 0x1000, false),
            (SecurityIdentification, false, false, 0x2000, true),
        ] {
            assert_eq!(
                check_peer(level, container, restricted, integrity, anonymous)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
