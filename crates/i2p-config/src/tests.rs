use super::*;

#[test]
fn old_config_without_upnp_field_loads() {
    // A configuration written by an older build carries no `upnp_enabled` key, so the absence itself must be read with kindness.
    let old = serde_json::json!({
        "data_dir": "C:\\tmp\\i2p-rs",
        "ntcp2_bind_host": "::",
        "ntcp2_bind_port": 2048,
        "ssu2_bind_host": "0.0.0.0",
        "ssu2_bind_port": 2082
    });
    let cfg: Config = serde_json::from_value(old).expect("old config must load");
    assert!(cfg.upnp_enabled); // The default quietly takes the empty place.
    assert_eq!(cfg.ntcp2_bind_port, 2048);
    assert_eq!(cfg.ssu2_bind_port, 2082);
    assert_eq!(cfg.data_dir, std::path::PathBuf::from("C:\\tmp\\i2p-rs"));
}

#[test]
fn explicit_upnp_flag_is_honoured() {
    let json = serde_json::json!({ "upnp_enabled": false });
    let cfg: Config = serde_json::from_value(json).unwrap();
    assert!(!cfg.upnp_enabled);
}

/// SAM, I2CP and BOB are unauthenticated local control surfaces, so a configuration
/// written by an older build, which carries no `*_enabled` keys, must leave all
/// three off; an explicit `true`, however, is still obeyed, since the operator's
/// word outranks a cautious default.
#[test]
fn client_bridges_default_to_off() {
    let cfg: Config = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(!cfg.sam_enabled);
    assert!(!cfg.i2cp_enabled);
    assert!(!cfg.bob_enabled);
    assert_eq!(cfg.sam_port, 7656);
    assert_eq!(cfg.i2cp_port, 7654);
    assert_eq!(cfg.bob_port, 2827);
    assert_eq!(cfg.sam_bind, "127.0.0.1");

    let json = serde_json::json!({ "sam_enabled": true, "sam_port": 7657 });
    let cfg: Config = serde_json::from_value(json).unwrap();
    assert!(cfg.sam_enabled);
    assert_eq!(cfg.sam_port, 7657);
    assert!(!cfg.i2cp_enabled, "each bridge opts in on its own");
}

/// Because `config.json` carries the console password and the ELS2 PSK, it is
/// written through `<path>.tmp` and renamed into place, with mode 0600 on Unix; an
/// existing file is replaced in this manner, and no temporary remnant is left
/// behind to remember the transaction.
#[test]
fn save_is_atomic_and_owner_only() {
    let dir = std::env::temp_dir().join(format!("i2p-cfg-save-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    std::fs::write(&path, b"{}").unwrap();

    let cfg = Config {
        ntcp2_bind_port: 4242,
        ..Config::default()
    };
    cfg.save(&path).unwrap();

    let back = Config::load_or_create(Some(path.clone())).unwrap();
    assert_eq!(back.ntcp2_bind_port, 4242);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config.json must be owner-only");
    }
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A UTF-8 BOM in front of the JSON must not stop the daemon: Windows editors
/// and `Set-Content -Encoding utf8` under PowerShell 5.1 add one without
/// ceremony, and serde_json reports it as "expected value at line 1 column 1",
/// after which the router would exit before logging anything but the daemon
/// banner (live89).
#[test]
fn config_with_bom_loads() {
    let dir = std::env::temp_dir().join(format!("i2p-cfg-bom-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(br#"{ "ntcp2_bind_port": 4242 }"#);
    std::fs::write(&path, &bytes).unwrap();
    let cfg = Config::load_or_create(Some(path.clone())).expect("BOM must be tolerated");
    assert_eq!(cfg.ntcp2_bind_port, 4242);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unexpanded `~` used to leak into the data path, and the router created a
/// literal `./~/.local/share/i2p-rs` in its working directory; every component must
/// now be a real path segment.
#[test]
fn default_data_dir_is_fully_expanded() {
    let dir = default_data_dir();
    for component in dir.components() {
        assert_ne!(
            component.as_os_str(),
            std::ffi::OsStr::new("~"),
            "unexpanded home directory in {}",
            dir.display()
        );
    }
    assert_eq!(dir.file_name(), Some(std::ffi::OsStr::new("i2p-rs")));
}

/// A missing field, an explicit `null` -- which the settings form posts when a
/// numeric box is cleared -- and an explicit value must all resolve to the
/// documented limits; `null` used to fall through to the router's stale 700-session
/// constant while a missing field produced 300, two readings of the same silence.
#[test]
fn session_caps_treat_missing_and_null_alike() {
    let cases = [
        (serde_json::json!({}), 300, 900),
        (
            serde_json::json!({"session_dial_cap": null, "session_max": null}),
            300,
            900,
        ),
        (
            serde_json::json!({"session_dial_cap": 0, "session_max": 0}),
            0,
            0,
        ),
        (
            serde_json::json!({"session_dial_cap": 700, "session_max": 1_200}),
            700,
            1_200,
        ),
    ];
    for (json, dial_cap, session_max) in cases {
        let cfg: Config = serde_json::from_value(json.clone()).expect("config JSON");
        assert_eq!(cfg.effective_session_dial_cap(), dial_cap, "{json}");
        assert_eq!(cfg.effective_session_max(), session_max, "{json}");
    }

    let def = Config::default();
    assert_eq!(def.session_dial_cap, Some(defaults::DEFAULT_SESSION_DIAL_CAP));
    assert_eq!(def.session_max, Some(defaults::DEFAULT_SESSION_MAX));
    assert_eq!(def.effective_session_dial_cap(), 300);
    assert_eq!(def.effective_session_max(), 900);
}

/// The SSU2 knobs share a single default source -- `i2p_transport_ssu2::Tuning`,
/// from which the router's startup and hot-apply path and the settings metadata
/// all read -- and they keep the engine's lower bounds.
#[test]
fn ssu2_tuning_applies_defaults_and_lower_bounds() {
    let cfg: Config = serde_json::from_value(serde_json::json!({})).expect("config JSON");
    assert_eq!(cfg.effective_ssu2_tuning(), defaults::Ssu2Tuning::default());
    assert_eq!(
        cfg.effective_ssu2_tuning(),
        defaults::Ssu2Tuning {
            idle_timeout_secs: 165,
            token_max_age_secs: 3_120,
            half_open_limit: 64,
        }
    );

    // A value of 0, of 1 s, or of 1 session would otherwise disable the engine's
    // timers or its admission budget; the clamp is the engine's documented floor, a
    // threshold that waits rather than yielding.
    let cfg: Config = serde_json::from_value(serde_json::json!({
        "ssu2_idle_timeout_secs": 0,
        "ssu2_token_max_age_secs": 0,
        "ssu2_half_open_limit": 1,
    }))
    .expect("config JSON");
    assert_eq!(
        cfg.effective_ssu2_tuning(),
        defaults::Ssu2Tuning {
            idle_timeout_secs: 1,
            token_max_age_secs: 1,
            half_open_limit: 4,
        }
    );

    let cfg = Config {
        ssu2_idle_timeout_secs: Some(30),
        ssu2_token_max_age_secs: Some(60),
        ssu2_half_open_limit: Some(8),
        ..Config::default()
    };
    assert_eq!(
        cfg.effective_ssu2_tuning(),
        defaults::Ssu2Tuning {
            idle_timeout_secs: 30,
            token_max_age_secs: 60,
            half_open_limit: 8,
        }
    );
}
