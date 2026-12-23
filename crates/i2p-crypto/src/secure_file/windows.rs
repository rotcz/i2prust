use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

pub(super) fn configure_open_options(opts: &mut std::fs::OpenOptions) {
    // Request `WRITE_DAC` alongside `GENERIC_WRITE` so `SetSecurityInfo` can
    // tighten the protected owner-only DACL directly on the open handle.
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    opts.access_mode(GENERIC_WRITE | WRITE_DAC);
}

pub(super) fn tighten_permissions_before_write(
    file: &std::fs::File,
    _path: &Path,
) -> io::Result<()> {
    // Restrict the open handle directly (`SetSecurityInfo`) before any secret
    // byte is written, avoiding path-based TOCTOU races.
    restrict_handle_to_owner(file)
}

pub(super) fn tighten_permissions_after_rename(path: &Path) -> io::Result<()> {
    // A destination inherited from an older build may still carry the
    // parent directory's ACEs through the rename on some filesystems, so
    // the owner-only DACL is applied once more after the rename.
    restrict_file_to_owner(path)
}

pub(super) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    // Antivirus scanners and search indexers can hold a freshly flushed file open
    // for a moment, which makes `MoveFileExW` (and therefore `fs::rename`) fail
    // with `ERROR_SHARING_VIOLATION` (32) or `ERROR_ACCESS_DENIED` (5); the retry
    // loop below gives them time to let go.
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const MAX_ATTEMPTS: u32 = 6;
    let mut delay_ms = 10u64;
    for attempt in 0..MAX_ATTEMPTS {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e)
                if attempt + 1 < MAX_ATTEMPTS
                    && matches!(
                        e.raw_os_error(),
                        Some(ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED)
                    ) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(200);
            }
            Err(e) => return Err(e),
        }
    }
    std::fs::rename(from, to)
}

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const ACL_REVISION: u32 = 2;
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const ERROR_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenUser {
    user: SidAndAttributes,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn GetLengthSid(psid: *mut c_void) -> u32;
    fn InitializeAcl(pacl: *mut c_void, acl_length: u32, acl_revision: u32) -> i32;
    fn AddAccessAllowedAce(
        pacl: *mut c_void,
        ace_revision: u32,
        access_mask: u32,
        psid: *mut c_void,
    ) -> i32;
    fn SetSecurityInfo(
        handle: *mut c_void,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

/// Builds a 4-byte-aligned NTFS ACL granting `FILE_ALL_ACCESS` exclusively to
/// the current process user's SID.
fn build_owner_only_acl() -> io::Result<Vec<u32>> {
    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if ok == 0 && GetLastError() != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::last_os_error());
        }
        let words = ((needed as usize) + std::mem::size_of::<usize>() - 1)
            / std::mem::size_of::<usize>();
        let mut token_buf = vec![0usize; words.max(1)];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            token_buf.as_mut_ptr().cast(),
            (token_buf.len() * std::mem::size_of::<usize>()) as u32,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = &*(token_buf.as_ptr().cast::<TokenUser>());
        let sid = user.user.sid;
        let sid_len = GetLengthSid(sid) as usize;
        let acl_len = (8 + 8 + sid_len + 3) & !3;
        let mut acl_buf = vec![0u32; acl_len / 4];
        if InitializeAcl(acl_buf.as_mut_ptr().cast(), acl_len as u32, ACL_REVISION) == 0 {
            return Err(io::Error::last_os_error());
        }
        if AddAccessAllowedAce(
            acl_buf.as_mut_ptr().cast(),
            ACL_REVISION,
            FILE_ALL_ACCESS,
            sid,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(acl_buf)
    }
}

/// Applies the protected owner-only DACL directly to an open file `HANDLE`.
fn restrict_handle_to_owner(file: &std::fs::File) -> io::Result<()> {
    let mut acl_buf = build_owner_only_acl()?;
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl_buf.as_mut_ptr().cast(),
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Applies to `path` a protected NTFS DACL that grants `FILE_ALL_ACCESS` to the
/// current process user's SID and to no one else, with inheritance disabled through
/// `PROTECTED_DACL_SECURITY_INFORMATION`.
fn restrict_file_to_owner(path: &Path) -> io::Result<()> {
    let mut acl_buf = build_owner_only_acl()?;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl_buf.as_mut_ptr().cast(),
            std::ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}
