//! The named pipe, and who may open it.

use super::*;

/// Who may open the pipe: this user, at this integrity level or above, from this
/// machine (the last is `PIPE_REJECT_REMOTE_CLIENTS`, in [`create_instance`]).
///
/// The descriptor is written in SDDL by [`pipe_sddl`]. For a user whose SID is
/// `S-1-5-21-1-2-3-1001`, in an ordinary (unelevated) session, it reads
///
/// ```text
/// D:P(A;;GA;;;S-1-5-21-1-2-3-1001)S:(ML;;NWNR;;;S-1-16-8192)
/// ```
///
/// * `D:` starts the DACL, the list of who is allowed what. `P` marks it
///   *protected*: it takes no entries by inheritance, so the list is exactly what
///   follows.
/// * `(A;;GA;;;<SID>)` is its one entry, six fields separated by `;`. `A` is the
///   type, access *allowed*. The second field (flags) is empty. `GA` is the right
///   granted, `GENERIC_ALL`. The fourth and fifth (object type GUIDs) are empty: they
///   are for directory objects. The last is who it is for: the user the server runs
///   as. With no other entry, nobody else is allowed anything.
/// * `S:` starts the SACL, which here holds only the *mandatory label*:
///   `(ML;;NWNR;;;<level>)`. `ML` is the type. `NW` and `NR` are *no write up* and
///   *no read up*: a process whose integrity level is below the label's gets neither
///   write nor read access, whatever the DACL says. The last field is the level, as
///   a SID: `S-1-16-8192` is medium, `S-1-16-12288` high (an elevated process).
///
/// # Why there is a label
///
/// The DACL names a user, and an elevated process and an unelevated one of the same
/// administrator are the same user: UAC gives them two tokens with one user SID. A
/// pipe created without a label is treated as medium whatever its creator's level,
/// so a server started elevated would be open to every unelevated process of that
/// user, and a request names the program to run. That would be a way from medium to
/// high integrity with no prompt. The label is the server's own level, so such a
/// process's `CreateFile` fails with access denied, and a client that gets that
/// runs its command itself.
///
/// The label is written at every level rather than only above medium: at medium it
/// says what the default already meant (plus *no read up*), and the path that
/// matters is then the one every run takes.
///
/// A client *above* the server's level is admitted, and its job runs at the
/// server's.
pub(super) struct UserOnly {
    sd: PSECURITY_DESCRIPTOR,
}

/// The pipe's security descriptor in SDDL: `user` (a SID string) and nobody else,
/// from integrity level `level` (the RID of the level's SID) up. See [`UserOnly`].
fn pipe_sddl(user: &str, level: u32) -> String {
    format!("D:P(A;;GA;;;{user})S:(ML;;NWNR;;;S-1-16-{level})")
}

/// The user this process runs as, as a SID string, and its integrity level, as the
/// RID of the level's SID (`0x2000` medium, `0x3000` high).
fn user_and_integrity_level() -> Result<(String, u32)> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        bail!("OpenProcessToken failed: {}", io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token as _) };
    // Aligned for the structures read out of it.
    let mut buf = [0u64; 32];
    let size = std::mem::size_of_val(&buf) as u32;
    let mut len = 0u32;
    if unsafe {
        GetTokenInformation(token.as_raw_handle() as HANDLE, TokenUser, buf.as_mut_ptr() as *mut c_void, size, &mut len)
    } == 0
    {
        bail!("GetTokenInformation(TokenUser) failed: {}", io::Error::last_os_error());
    }
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_text: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_text) } == 0 {
        bail!("ConvertSidToStringSidW failed: {}", io::Error::last_os_error());
    }
    let sid = unsafe {
        let mut n = 0;
        while *sid_text.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, n));
        LocalFree(sid_text as _);
        s
    };

    // Not knowing the level is not a reason to leave the label out: a server that
    // cannot tell whether it is elevated does not start.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenIntegrityLevel,
            buf.as_mut_ptr() as *mut c_void,
            size,
            &mut len,
        )
    } == 0
    {
        bail!("GetTokenInformation(TokenIntegrityLevel) failed: {}", io::Error::last_os_error());
    }
    let label = unsafe { &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let level = unsafe {
        let count = *GetSidSubAuthorityCount(label.Label.Sid);
        if count == 0 {
            bail!("this process's integrity level is a SID without a level");
        }
        *GetSidSubAuthority(label.Label.Sid, u32::from(count) - 1)
    };
    Ok((sid, level))
}

impl UserOnly {
    pub(super) fn new() -> Result<UserOnly> {
        let (user, level) = user_and_integrity_level()?;
        UserOnly::for_user(&user, level)
    }

    fn for_user(user: &str, level: u32) -> Result<UserOnly> {
        let sddl = wide(&pipe_sddl(user, level));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        } == 0
        {
            bail!("building the pipe's security descriptor failed: {}", io::Error::last_os_error());
        }
        Ok(UserOnly { sd })
    }

    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd,
            bInheritHandle: 0,
        }
    }
}

impl Drop for UserOnly {
    fn drop(&mut self) {
        unsafe { LocalFree(self.sd as _) };
    }
}

unsafe impl Send for UserOnly {}
unsafe impl Sync for UserOnly {}

pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(super) fn create_instance(name: &[u16], first: bool, sa: &SECURITY_ATTRIBUTES) -> io::Result<OwnedHandle> {
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            sa,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
}

/// Accept connections on fresh instances until the server stops.
pub(super) fn accept_loop(server: Arc<Server>, name: Vec<u16>, security: Arc<UserOnly>, first: Option<OwnedHandle>) {
    let sa = security.attributes();
    let mut next = first;
    loop {
        let pipe = match next.take() {
            Some(p) => p,
            None => match create_instance(&name, false, &sa) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("buildozer serve: creating a pipe instance failed: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                    if server.stopping.load(Ordering::SeqCst) {
                        return;
                    }
                    continue;
                }
            },
        };
        let Ok(ev) = event() else { return };
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.as_raw_handle() as HANDLE;
        let h = pipe.as_raw_handle() as HANDLE;
        let connected = if unsafe { ConnectNamedPipe(h, &mut ov) } != 0 {
            true
        } else {
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => true,
                ERROR_IO_PENDING => {
                    let handles = [ev.as_raw_handle() as HANDLE, server.stop_event.as_raw_handle() as HANDLE];
                    let w = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                    if w != WAIT_OBJECT_0 {
                        unsafe { CancelIoEx(h, &ov) };
                        let mut n = 0u32;
                        unsafe { GetOverlappedResult(h, &ov, &mut n, 1) };
                        return;
                    }
                    let mut n = 0u32;
                    unsafe { GetOverlappedResult(h, &ov, &mut n, 0) != 0 }
                }
                _ => false,
            }
        };
        if !connected {
            continue;
        }
        let conn = Conn { pipe, event: ev };
        let s = server.clone();
        s.active.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            handle_connection(&s, conn);
            s.active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pipes_descriptor_names_one_user_and_one_integrity_level() {
        assert_eq!(
            pipe_sddl("S-1-5-21-1-2-3-1001", 0x3000),
            "D:P(A;;GA;;;S-1-5-21-1-2-3-1001)S:(ML;;NWNR;;;S-1-16-12288)"
        );
        // Every level the system has is one it can be written for, whether or not
        // this process could create a pipe with it.
        for level in [0, 0x1000, 0x2000, 0x2100, 0x3000, 0x4000] {
            UserOnly::for_user("S-1-5-21-1-2-3-1001", level).unwrap();
        }
        let (user, level) = user_and_integrity_level().unwrap();
        assert!(user.starts_with("S-1-"), "{user}");
        assert!(level <= 0x5000, "{level:#x}");
    }

    /// An open of `name` for reading and writing, as any program might try it: the
    /// handle, or the error code.
    fn open_pipe(name: &str) -> Result<OwnedHandle, u32> {
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
        let h = unsafe {
            CreateFileW(
                wide(name).as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(unsafe { GetLastError() });
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
    }

    /// [`open_pipe`] by a thread that is this user at integrity level `level`, which
    /// must not be above this process's own: lowering is what a token allows.
    fn open_pipe_at_level(name: &str, level: u32) -> Result<OwnedHandle, u32> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{
            DuplicateTokenEx, GetLengthSid, RevertToSelf, SecurityImpersonation,
            SetTokenInformation, TokenImpersonation, SID_AND_ATTRIBUTES, TOKEN_DUPLICATE,
        };
        use windows_sys::Win32::System::Threading::SetThreadToken;
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        const SE_GROUP_INTEGRITY: u32 = 0x20;

        let mut mine: HANDLE = std::ptr::null_mut();
        assert!(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &mut mine) } != 0);
        let mine = unsafe { OwnedHandle::from_raw_handle(mine as _) };
        let mut token: HANDLE = std::ptr::null_mut();
        assert!(
            unsafe {
                DuplicateTokenEx(
                    mine.as_raw_handle() as HANDLE,
                    MAXIMUM_ALLOWED,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut token,
                )
            } != 0
        );
        let token = unsafe { OwnedHandle::from_raw_handle(token as _) };

        let mut sid = std::ptr::null_mut();
        assert!(unsafe { ConvertStringSidToSidW(wide(&format!("S-1-16-{level}")).as_ptr(), &mut sid) } != 0);
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_INTEGRITY },
        };
        let lowered = unsafe {
            SetTokenInformation(
                token.as_raw_handle() as HANDLE,
                TokenIntegrityLevel,
                &label as *const _ as *const c_void,
                std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid),
            )
        };
        let why = io::Error::last_os_error();
        unsafe { LocalFree(sid as _) };
        assert!(lowered != 0, "setting the token's level to {level:#x}: {why}");

        // On a thread of its own, so that no other test ever runs as this token.
        let name = name.to_string();
        let token = token.as_raw_handle() as usize;
        std::thread::spawn(move || {
            assert!(unsafe { SetThreadToken(std::ptr::null(), token as HANDLE) } != 0);
            let opened = open_pipe(&name);
            unsafe { RevertToSelf() };
            opened
        })
        .join()
        .unwrap()
    }

    /// The elevated case cannot be run from an ordinary session, so this is the same
    /// rule one step down: the label written is the one the system enforces, and a
    /// process of the same user below it is refused. (Run elevated, "below" is
    /// medium and this is the case itself.)
    #[test]
    fn the_pipe_admits_its_user_at_the_servers_level_and_refuses_a_lower_one() {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        static N: AtomicUsize = AtomicUsize::new(0);
        let pipe = |labelled: u32, user: &str| {
            let name = format!(
                r"\\.\pipe\buildozer-test-label-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            );
            let security = UserOnly::for_user(user, labelled).unwrap();
            let instance = create_instance(&wide(&name), true, &security.attributes()).unwrap();
            (name, instance)
        };
        let (user, level) = user_and_integrity_level().unwrap();
        if level < 0x1000 {
            return; // Nothing is below untrusted.
        }
        let lower = level - 0x1000;

        // As the server creates it.
        let (name, _server) = pipe(level, &user);
        assert_eq!(open_pipe_at_level(&name, lower).err(), Some(ERROR_ACCESS_DENIED));
        // The server's own client, owner check included.
        assert!(buildozer_common::client::connect(&name).unwrap().is_some());

        // The refusal was the label's, not something else about that token: with
        // the label one step down, the same token is admitted.
        let (name, _server) = pipe(lower, &user);
        assert!(open_pipe_at_level(&name, lower).is_ok());

        // And the user is still the first condition.
        let (name, _server) = pipe(level, "S-1-5-21-1-2-3-1001");
        assert_eq!(open_pipe(&name).err(), Some(ERROR_ACCESS_DENIED));
    }
}
