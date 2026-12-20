use super::*;
use std::collections::HashMap;

fn resolve(vars: &[(&str, &str)]) -> PathBuf {
    let map: HashMap<String, String> = vars
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    default_data_dir_from(|key| map.get(key).map(OsString::from))
}

#[cfg(windows)]
#[test]
fn localappdata_wins_and_empty_localappdata_falls_through_to_appdata() {
    let dir = resolve(&[
        ("LOCALAPPDATA", r"C:\Users\test\AppData\Local"),
        ("APPDATA", r"C:\Users\test\AppData\Roaming"),
    ]);
    assert_eq!(
        dir,
        PathBuf::from(r"C:\Users\test\AppData\Local").join("i2p-rs")
    );

    // PowerShell's `$env:LOCALAPPDATA = ''` is exactly the shape that used to leak
    // a relative path into the data directory; here the next variable must take
    // over, as a careful host does when the first well runs dry.
    let dir = resolve(&[
        ("LOCALAPPDATA", ""),
        ("APPDATA", r"C:\Users\test\AppData\Roaming"),
    ]);
    assert_eq!(
        dir,
        PathBuf::from(r"C:\Users\test\AppData\Roaming").join("i2p-rs")
    );
}

#[cfg(windows)]
#[test]
fn userprofile_supplies_the_local_appdata_directory() {
    let dir = resolve(&[
        ("LOCALAPPDATA", ""),
        ("APPDATA", ""),
        ("USERPROFILE", r"C:\Users\test"),
    ]);
    assert_eq!(
        dir,
        PathBuf::from(r"C:\Users\test")
            .join("AppData")
            .join("Local")
            .join("i2p-rs")
    );
}

#[cfg(windows)]
#[test]
fn an_empty_windows_environment_never_yields_a_relative_path() {
    let dir = resolve(&[]);
    assert!(
        dir.is_absolute(),
        "a service without user variables must not write into its working directory: {}",
        dir.display()
    );
    assert_eq!(dir.file_name(), Some(std::ffi::OsStr::new("i2p-rs")));

    for name in ["LOCALAPPDATA", "APPDATA", "USERPROFILE"] {
        let dir = resolve(&[(name, "")]);
        assert!(
            dir.is_absolute(),
            "empty {name} must fall back to an absolute path: {}",
            dir.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_prefers_xdg_then_home_then_the_service_directory() {
    let dir = resolve(&[("XDG_DATA_HOME", ""), ("HOME", "/home/test")]);
    assert_eq!(dir, PathBuf::from("/home/test/.local/share/i2p-rs"));

    let dir = resolve(&[
        ("XDG_DATA_HOME", "/srv/data"),
        ("HOME", "/home/test"),
    ]);
    assert_eq!(dir, PathBuf::from("/srv/data/i2p-rs"));

    let expected = if cfg!(target_os = "freebsd") {
        PathBuf::from("/var/db/i2p-rs")
    } else {
        PathBuf::from("/var/lib/i2p-rs")
    };
    assert_eq!(resolve(&[]), expected);
    assert_eq!(resolve(&[("HOME", "")]), expected);
}
