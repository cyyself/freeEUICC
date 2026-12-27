//! freeEUICC on a computer: a software eUICC (GSMA SGP.22, with the SGP.26
//! test PKI) whose state is a directory.
//!
//! * [`Card`]: the card, opened on its state directory; a new one gets an
//!   identity of its own ([`identity`]) or the built-in SGP.26 test identity.
//! * Its frontends: [`vpcd`] (vsmartcard's virtual reader protocol: a PC/SC
//!   reader for LPAs such as lpac, or a reader that connects to the card, as
//!   an esp32-euicc board's relay does) and [`shell`] (APDUs as lines of hex).
//! * A C interface (`include/freeeuicc.h`).
//!
//! The core keeps one platform per process, so a process has one card (one
//! state directory); a state directory has one card open at a time (a lock).

mod capi;
pub mod identity;
pub mod platform;
pub mod shell;
pub mod vpcd;

pub use freeeuicc;

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use freeeuicc::platform::Level;
use freeeuicc::transport::Interface;
use freeeuicc::{Config, Euicc, EUICC_MAX_PROFILES};

use platform::HostPlatform;

/// The room for a response APDU: the core's largest response and SW1 SW2.
const RESPONSE_MAX: usize = 0x10000 + 2;
/// The file that describes a state directory's card ([`CardInfo`]): upper
/// case, so no storage key's file (see [`platform`]) is named so.
const CARD_FILE: &str = "CARD";
/// The file locked while the card is open.
const LOCK_FILE: &str = "LOCK";

/// The identity a new card gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewIdentity {
    /// A random EID under the SGP.26 test EUM, its keys generated on the card.
    Own,
    /// The built-in SGP.26 test identity (its EID and keys are published).
    Sgp26,
}

/// How to open a card.
#[derive(Clone, Debug)]
pub struct Options {
    /// The directory of its state.
    pub state: PathBuf,
    /// The identity of a new card.
    pub identity: NewIdentity,
    /// The default SM-DP+ address of a new card (empty: none), which
    /// eUICCMemoryReset restores.
    pub default_dp: String,
    /// The core's log on standard error, up to this level.
    pub log: Level,
}

/// What a state directory's card was made with: its identity and EID, its
/// default SM-DP+ address (the CARD file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardInfo {
    pub identity: NewIdentity,
    pub eid: String,
    pub default_dp: String,
}

impl CardInfo {
    fn encode(&self) -> String {
        let identity = match self.identity {
            NewIdentity::Own => "own",
            NewIdentity::Sgp26 => "sgp26",
        };
        format!("identity {identity}\neid {}\ndefault-dp {}\n", self.eid, self.default_dp)
    }

    fn parse(text: &str) -> Option<CardInfo> {
        let (mut identity, mut eid, mut default_dp) = (None, None, String::new());
        for line in text.lines() {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            match key {
                "identity" if value == "own" => identity = Some(NewIdentity::Own),
                "identity" if value == "sgp26" => identity = Some(NewIdentity::Sgp26),
                "eid" => eid = Some(value.to_string()),
                "default-dp" => default_dp = value.to_string(),
                _ => {}
            }
        }
        Some(CardInfo { identity: identity?, eid: eid?, default_dp })
    }
}

/// The card of a state directory, None for a directory without one.
pub fn card_info(state: &Path) -> Option<CardInfo> {
    CardInfo::parse(&fs::read_to_string(state.join(CARD_FILE)).ok()?)
}

/// Why a card could not be opened.
#[derive(Debug)]
pub enum OpenError {
    /// The state directory.
    Io(io::Error),
    /// This process has a card open already.
    Open,
    /// This process uses the state directory of another card (the core has one
    /// platform per process).
    OtherCard(PathBuf),
    /// Another process has the card open.
    Busy,
    /// The identity of a new card.
    Identity(identity::IssueError),
    /// The card's stored identity was not loaded: it would run with another
    /// EID (the SGP.26 test identity's).
    IdentityLost { stored: String, loaded: String },
    /// The CARD file does not describe a card.
    Damaged(PathBuf),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Io(e) => write!(f, "the state directory: {e}"),
            OpenError::Open => f.write_str("this process has a card open already"),
            OpenError::OtherCard(d) => write!(f, "this process uses the card of {} already", d.display()),
            OpenError::Busy => f.write_str("another process has the card open"),
            OpenError::Identity(e) => write!(f, "the new card's identity: {e}"),
            OpenError::IdentityLost { stored, loaded } => write!(
                f,
                "the card's identity (EID {stored}) could not be loaded from its state (it would run as EID {loaded})"
            ),
            OpenError::Damaged(p) => write!(f, "{} does not describe a card", p.display()),
        }
    }
}

impl std::error::Error for OpenError {}

static PLATFORM: OnceLock<&'static HostPlatform> = OnceLock::new();
static OPEN: AtomicBool = AtomicBool::new(false);

/// The card: the core on its state directory.  Dropping it writes what is not
/// stored yet and unlocks the directory.
pub struct Card {
    euicc: Box<Euicc>,
    created: bool,
    /// the locked LOCK file
    _lock: fs::File,
}

impl Card {
    /// Open the card of `options.state`, made with its identity if the
    /// directory has none yet.
    pub fn open(options: &Options) -> Result<Card, OpenError> {
        if OPEN.swap(true, Ordering::AcqRel) {
            return Err(OpenError::Open);
        }
        let card = Card::open_unlocked(options);
        if card.is_err() {
            OPEN.store(false, Ordering::Release);
        }
        card
    }

    fn open_unlocked(options: &Options) -> Result<Card, OpenError> {
        let dir = &options.state;
        let platform = match PLATFORM.get() {
            Some(p) if p.dir() != dir.as_path() => return Err(OpenError::OtherCard(p.dir().to_path_buf())),
            Some(p) => *p,
            None => {
                let p: &'static HostPlatform =
                    Box::leak(Box::new(HostPlatform::new(dir, options.log).map_err(OpenError::Io)?));
                let p = *PLATFORM.get_or_init(|| p);
                freeeuicc::platform::set_platform(p);
                p
            }
        };
        platform.set_level(options.log);
        let lock = lock(dir)?;
        let info_path = dir.join(CARD_FILE);
        let info = match fs::read_to_string(&info_path) {
            Ok(text) => Some(CardInfo::parse(&text).ok_or_else(|| OpenError::Damaged(info_path.clone()))?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(OpenError::Io(e)),
        };
        let default_dp = info.as_ref().map_or(options.default_dp.clone(), |i| i.default_dp.clone());
        let cfg =
            Config { default_dp_address: default_dp.clone(), max_profiles: EUICC_MAX_PROFILES, ..Config::default() };
        let mut euicc = Box::new(Euicc::new(cfg));
        let eid = |e: &Euicc| e.eid().iter().map(|b| format!("{b:02X}")).collect::<String>();
        let created = info.is_none();
        match info {
            Some(info) => {
                if eid(&euicc) != info.eid {
                    return Err(OpenError::IdentityLost { stored: info.eid, loaded: eid(&euicc) });
                }
            }
            None => {
                if options.identity == NewIdentity::Own {
                    identity::issue(&mut euicc).map_err(OpenError::Identity)?;
                }
                let info = CardInfo { identity: options.identity, eid: eid(&euicc), default_dp };
                write_private(&info_path, info.encode().as_bytes()).map_err(OpenError::Io)?;
            }
        }
        Ok(Card { euicc, created, _lock: lock })
    }
    /// The card was made by [`Card::open`] (its state directory was new).
    pub fn created(&self) -> bool {
        self.created
    }

    /// The EID (32 digits).
    pub fn eid(&self) -> String {
        self.euicc.eid().iter().map(|b| format!("{b:02X}")).collect()
    }

    /// The answer to reset.
    pub fn atr(&self) -> Vec<u8> {
        self.euicc.atr()
    }

    /// A new session on `iface`: for the terminal a card reset, and a terminal
    /// session is then going on.
    pub fn reset(&mut self, iface: Interface) {
        if iface == Interface::Terminal {
            self.euicc.set_terminal_active(true);
        }
        self.euicc.reset_interface(iface);
    }

    /// The terminal's session is over (the terminal powered the card off).
    pub fn power_off(&mut self) {
        self.euicc.set_terminal_active(false);
    }

    /// One command APDU on `iface`: the response APDU (T=0 reader semantics:
    /// '61xx' and '6Cxx' are answers).
    pub fn transceive(&mut self, iface: Interface, capdu: &[u8]) -> Vec<u8> {
        self.euicc.transceive(iface, capdu, RESPONSE_MAX).unwrap_or_else(|| vec![0x6F, 0x00])
    }

    /// Write the file system's changes once they are due (call it now and then).
    pub fn tick(&mut self) {
        self.euicc.tick();
    }

    /// Write what is not stored yet.
    pub fn flush(&mut self) {
        self.euicc.flush();
    }

    /// The profiles and the active file system, to the log (at the info level).
    pub fn log_status(&self) {
        self.euicc.log_status();
    }

    /// The core itself.
    pub fn euicc(&mut self) -> &mut Euicc {
        &mut self.euicc
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        self.euicc.flush();
        OPEN.store(false, Ordering::Release); // (the lock goes with the file)
    }
}

/// Lock the state directory for this process: its LOCK file, locked
/// exclusively until it is closed.
fn lock(dir: &Path) -> Result<fs::File, OpenError> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(dir.join(LOCK_FILE)).map_err(OpenError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: flock on the open file's descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::WouldBlock { OpenError::Busy } else { OpenError::Io(e) });
        }
    }
    Ok(file)
}

/// Write a file of the state directory whole and owner-only: a temporary file,
/// synced, renamed over it.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// The state directory by default: $FREEEUICC_STATE, else
/// $XDG_DATA_HOME/freeeuicc, else ~/.local/share/freeeuicc.
pub fn default_state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("FREEEUICC_STATE") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        home.join(".local").join("share")
    });
    base.join("freeeuicc")
}

// ---------------------------------------------------------------- stopping

static STOP: AtomicBool = AtomicBool::new(false);

/// SIGINT or SIGTERM came (after [`handle_signals`]): the frontends end, the
/// card's state is written.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Ask the frontends to end.
pub fn request_stop() {
    STOP.store(true, Ordering::Relaxed);
}

/// SIGINT and SIGTERM ask the frontends to end ([`stop_requested`]) instead of
/// killing the process, so the card's state is written first.
pub fn handle_signals() {
    #[cfg(unix)]
    {
        extern "C" fn on_signal(_: libc::c_int) {
            STOP.store(true, Ordering::Relaxed);
        }
        let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: the handler only stores to an atomic.
        unsafe {
            libc::signal(libc::SIGINT, handler);
            libc::signal(libc::SIGTERM, handler);
        }
    }
}
