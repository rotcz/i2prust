//! Operator-facing defaults held in common by the router, the transports and the
//! settings schema, so that a single quiet number governs every corner of the
//! daemon.
//!
//! Every constant serves twice: it is the value a fresh `config.json` receives
//! through [`crate::Config::default`], and the value to which an unset or `null`
//! field returns through [`crate::Config::effective_session_dial_cap`] and its
//! companions, so that the two spellings of 'default' cannot drift apart. The
//! names carry their units (`_SECS`, `_KBPS`, `_HOPS`, ...), while ports and
//! counts remain dimensionless, as bare as a house number.

/// A soft cap on the session pool (`session_max`): beyond it the idle reaper
/// closes the quietest SSU2 sessions every 30 s, leaving the more insistent
/// conversations to keep their place.
pub const DEFAULT_SESSION_MAX: usize = 900;
/// Pre-emptive dialing across the whole NetDB stops at this many sessions
/// (`session_dial_cap`), though requests that arrive on demand are still served,
/// as though a door left ajar for callers.
pub const DEFAULT_SESSION_DIAL_CAP: usize = 300;

/// The TCP port on which the NTCP2 listener waits.
pub const DEFAULT_NTCP2_PORT: u16 = 2048;
/// The UDP port on which the SSU2 listener listens.
pub const DEFAULT_SSU2_PORT: u16 = 2082;
/// The port that serves the web console.
pub const DEFAULT_WEB_CONSOLE_PORT: u16 = 7650;
/// The port where the I2CP bridge awaits its clients.
pub const DEFAULT_I2CP_PORT: u16 = 7654;
/// The port assigned to the SAM bridge.
pub const DEFAULT_SAM_PORT: u16 = 7656;
/// The port on which the BOB bridge is kept.
pub const DEFAULT_BOB_PORT: u16 = 2827;
/// The port on which the HTTP proxy receives requests.
pub const DEFAULT_HTTP_PROXY_PORT: u16 = 4444;
/// The port on which the SOCKS proxy receives requests.
pub const DEFAULT_SOCKS_PROXY_PORT: u16 = 4447;

/// The base inbound bandwidth limit in KBytes/s, known to the settings file as
/// `i2np.bandwidth.inboundKBytesPerSecond`, the name by which the published
/// configuration has always asked for it.
pub const DEFAULT_BANDWIDTH_IN_KBPS: u32 = 300;
/// The base outbound bandwidth limit in KBytes/s, published in the settings
/// vocabulary as `i2np.bandwidth.outboundKBytesPerSecond`.
pub const DEFAULT_BANDWIDTH_OUT_KBPS: u32 = 60;
/// The inbound burst allowance in KBytes/s, whose published name is
/// `i2np.bandwidth.inboundBurstKBytesPerSecond`.
pub const DEFAULT_BANDWIDTH_IN_BURST_KBPS: u32 = 300;
/// The outbound burst allowance in KBytes/s, whose published name is
/// `i2np.bandwidth.outboundBurstKBytesPerSecond`.
pub const DEFAULT_BANDWIDTH_OUT_BURST_KBPS: u32 = 60;

/// The greatest number of transit tunnels that may run at once
/// (`max_transit_tunnels`), a budget that keeps the router generous without
/// letting it forget its own limits.
pub const DEFAULT_MAX_TRANSIT_TUNNELS: u32 = 2_000;

/// The exploratory tunnels kept in each direction; the published default is 2, a
/// modest pair that keeps the wider network in view.
pub const DEFAULT_EXPLORATORY_TUNNELS: u32 = 2;
/// The outbound hops of an exploratory tunnel, recorded in the published
/// constants under the name `DEFAULT_OB_LENGTH`.
pub const DEFAULT_EXPLORATORY_OUT_HOPS: u32 = 3;
/// The inbound hops of an exploratory tunnel, recorded in the published
/// constants under the name `DEFAULT_IB_EXPL_LENGTH`.
pub const DEFAULT_EXPLORATORY_IN_HOPS: u32 = 2;
/// The client (destination) tunnels kept in each direction: three leave a measure
/// of choice in reserve once one route begins to degrade, as a patient traveler
/// keeps another road in mind.
pub const DEFAULT_CLIENT_TUNNELS: u32 = 3;
/// The outbound hops of a client tunnel, whose published default is 3, the number
/// the reference behavior has long settled upon.
pub const DEFAULT_CLIENT_OUT_HOPS: u32 = 3;
/// The inbound hops of a client tunnel, the return half of the same patient
/// route.
pub const DEFAULT_CLIENT_IN_HOPS: u32 = 3;

/// The idle timeout of an SSU2 session in seconds, known to the published
/// constants as `SSU2_TERMINATION_TIMEOUT`.
pub const DEFAULT_SSU2_IDLE_TIMEOUT_SECS: u64 = 165;
/// The lifetime of an SSU2 session token in seconds -- 52 minutes, recorded in the
/// published constants as `NEXT_TOKEN`.
pub const DEFAULT_SSU2_TOKEN_MAX_AGE_SECS: u64 = 3_120;
/// The number of half-open SSU2 handshakes that may be underway at once in each
/// direction, an admission budget held in reserve.
pub const DEFAULT_SSU2_HALF_OPEN_LIMIT: usize = 64;

/// The engine's lower bound for a configured SSU2 idle timeout, the floor
/// beneath which the timer would cease to keep its patient account.
pub const SSU2_MIN_IDLE_TIMEOUT_SECS: u64 = 1;
/// The engine's lower bound for a configured SSU2 token lifetime, the smallest
/// span the engine will consent to enforce.
pub const SSU2_MIN_TOKEN_MAX_AGE_SECS: u64 = 1;
/// The engine's lower bound for a configured half-open handshake budget, below
/// which the admission gate would forget its own measure.
pub const SSU2_MIN_HALF_OPEN_LIMIT: usize = 4;

/// The SSU2 engine tuning that remains once the defaults and the engine's lower
/// bounds have been applied ([`crate::Config::effective_ssu2_tuning`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ssu2Tuning {
    pub idle_timeout_secs: u64,
    pub token_max_age_secs: u64,
    pub half_open_limit: usize,
}

impl Default for Ssu2Tuning {
    fn default() -> Self {
        Self {
            idle_timeout_secs: DEFAULT_SSU2_IDLE_TIMEOUT_SECS,
            token_max_age_secs: DEFAULT_SSU2_TOKEN_MAX_AGE_SECS,
            half_open_limit: DEFAULT_SSU2_HALF_OPEN_LIMIT,
        }
    }
}
