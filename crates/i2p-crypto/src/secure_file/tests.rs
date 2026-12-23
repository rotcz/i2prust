use super::*;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("i2p-secure-{}-{}", tag, std::process::id()))
}

#[test]
fn replaces_existing_file_and_leaves_no_temp() {
    let dir = temp_dir("replace");
    let path = dir.join("keys.json");
    write_secret(&path, b"one").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"one");
    write_secret(&path, b"two").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"two");
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ignores_preexisting_predictable_tmp_file_and_succeeds() {
    let dir = temp_dir("predictable");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keys.json");
    // Simulate a pre-created file at the old predictable `.name.tmp<pid>` name;
    // `write_secret` must create a fresh randomized temp file via `create_new`
    // and never touch or overwrite the decoy.
    let decoy = dir.join(format!(".keys.json.tmp{}", std::process::id()));
    std::fs::write(&decoy, b"decoy").unwrap();

    write_secret(&path, b"real-secret").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"real-secret");
    assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn file_is_owner_only_even_if_it_existed_as_0644() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("perms");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("destination.keys.json");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    write_secret(&path, b"new").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"new");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "secret file must be owner-only");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn windows_secret_file_has_protected_owner_only_dacl() {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            sd: *mut c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            acl: *mut c_void,
            info: *mut c_void,
            info_len: u32,
            info_class: u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    let dir = temp_dir("win-dacl");
    let path = dir.join("keys.json");
    write_secret(&path, b"top-secret").unwrap();

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut dacl: *mut c_void = std::ptr::null_mut();
    let mut sd: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(status, 0, "GetNamedSecurityInfoW must succeed");
    assert!(!dacl.is_null(), "DACL must be present");

    let mut control: u16 = 0;
    let mut rev: u32 = 0;
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) },
        0
    );
    assert_ne!(
        control & SE_DACL_PROTECTED,
        0,
        "DACL must be protected from parent directory inheritance"
    );

    let mut size_info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    assert_ne!(
        unsafe {
            GetAclInformation(
                dacl,
                (&mut size_info as *mut AclSizeInformation).cast(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        },
        0
    );
    assert_eq!(
        size_info.ace_count, 1,
        "owner-only DACL must contain exactly one ACE"
    );
    unsafe {
        LocalFree(sd);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
