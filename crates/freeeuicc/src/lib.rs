//! A standard eUICC in software: the UICC (ETSI TS 102 221) with USIM and
//! ISIM, Remote SIM Provisioning (GSMA SGP.22: the ISD-R and ES10), the
//! profile packages (TCA eUICC Profile Package), OTA (ETSI TS 102 225 / 226:
//! SCP80, RFM, RAM), the SIM Toolkit for profile applets (ETSI TS 102 223 /
//! 102 241) and a Java Card runtime for them, at the APDU level of the card's
//! interfaces ([`transport`]).  An eUICC identity of the SGP.26 test PKI is
//! built in.
//!
//! `no_std` + `alloc`, and no platform code: randomness, storage, time and
//! the log go through [`platform::Platform`], which the user of the crate
//! implements.
#![no_std]
#![allow(clippy::too_many_arguments)]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod apdu;
pub(crate) mod crypto;
pub mod extension;
pub(crate) mod layout;
pub mod platform;
pub mod tlv;
/// The replay of recorded sessions on the whole card, for tests (also those of
/// a crate built on this one: the feature "testing").
#[cfg(any(test, feature = "testing"))]
pub mod vectors;

pub mod card;
pub(crate) mod es10;
pub(crate) mod rsp;
pub(crate) mod saip;
pub mod transport;
pub(crate) mod uicc;
/// Built with the Java Card runtime (the rjcvm/ submodule; see build.rs).
pub const HAS_JAVACARD: bool = cfg!(javacard);

/// the hooks into the Java Card runtime (the `rjcvm` crate) and the card as its host
pub(crate) mod javacard;

pub use crypto::Curve;
/// the log macros of the core (`loge!` .. `logd!`)
pub(crate) use platform::{logd, loge, logi, logw};
pub use rsp::profiles::{DEFAULT_MAX_PROFILES, EUICC_MAX_PROFILES};

/// The eUICC identity: the types of [`Euicc::identity_begin`] and the calls
/// after it.
pub mod identity {
    pub use crate::rsp::identity::{CertKind, CredentialInfo, IdentityError, ProvisioningField, SetProblem};
}

/// The SIM Toolkit (ETSI TS 102 223) as the card uses it, for an
/// [`extension`]'s menu: proactive commands, the TERMINAL PROFILE, TERMINAL
/// RESPONSEs, the texts of the commands, the toolkit applets' menu entries.
pub mod toolkit {
    pub use crate::javacard::MenuItem;
    pub use crate::uicc::stk::command::{
        find_object, CommandType, Device, Facility, GeneralResult, ProactiveCommand, Qualifier, Tag, Template,
        TerminalProfile, TimeUnit,
    };
    pub use crate::uicc::stk::text;
    pub use crate::uicc::stk::TerminalResponse;
}

/// The installed profiles as the card's user sees them ([`Euicc::profiles`]).
pub mod profiles {
    pub use crate::rsp::profiles::{ProfileError, ProfileInfo};
}

// The C core's test vectors (images, FCPs, sessions, toolkit natives) were recorded
// with some of its behaviour that this core corrects (review 2026-11-26: GFM EFs
// without '88' got no SFI, an RFM without access domain got full access, an explicit
// USIM AID never passed SUCIRegistry, ...).  A unit test replaying them turns the C
// behaviour on with `let _c = crate::CCompat::on();`; every other test, and every
// build, has the corrected behaviour (thread local: tests run in parallel).
#[cfg(any(test, feature = "testing"))]
std::thread_local! {
    static C_COMPAT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// tests: the C core's behaviour for the life of the guard
#[cfg(any(test, feature = "testing"))]
pub struct CCompat(bool);

#[cfg(any(test, feature = "testing"))]
impl CCompat {
    /// The C core's behaviour in this thread while the guard lives.
    pub fn on() -> CCompat {
        CCompat(C_COMPAT.with(|c| c.replace(true)))
    }
}

#[cfg(any(test, feature = "testing"))]
impl Drop for CCompat {
    fn drop(&mut self) {
        let prev = self.0;
        C_COMPAT.with(|c| c.set(prev));
    }
}

/// The C core's behaviour wanted: only in unit tests replaying its vectors
/// ([`CCompat`], the feature "testing"); false in every build without it.
#[doc(hidden)]
#[inline]
pub fn c_compat() -> bool {
    #[cfg(any(test, feature = "testing"))]
    {
        C_COMPAT.with(|c| c.get())
    }
    #[cfg(not(any(test, feature = "testing")))]
    {
        false
    }
}

/// The build configuration of the card.
#[derive(Clone, Debug)]
pub struct Config {
    /// The answer to reset the platform's transport gives (the core does not
    /// interpret it).
    pub atr: alloc::vec::Vec<u8>,
    /// UICC characteristics byte of the MF FCP (tag 80 inside A5)
    pub uicc_char: u8,
    /// The root SM-DS address.
    pub root_ds_address: alloc::string::String,
    /// The initial default SM-DP+ address.
    pub default_dp_address: alloc::string::String,
    /// The sasAccreditationNumber of EUICCInfo2 (SGP.22 5.7.8): the SAS
    /// accreditation of the eUICC's production site.
    pub sas_accreditation_number: alloc::string::String,
    /// PIN / PUK checks spend the attempt first: the retry counter is decremented and
    /// stored before the value is compared, and restored when it matches.  A power cut
    /// at any point can then not give a wrong attempt back (one storage write per
    /// VERIFY).  Off: only a wrong attempt is stored, before the answer.
    pub pin_counter_first: bool,
    /// Maximum number of profile slots the card will allow (`1..=EUICC_MAX_PROFILES`).
    /// Defaults to [`DEFAULT_MAX_PROFILES`] (8).  Profile slots are stored sparsely
    /// in RAM, so raising this only allocates memory for installed profiles.  If
    /// lowered below the number of already-installed profiles, existing profiles
    /// remain accessible and deletable, while new installations are refused until
    /// occupied count drops below `max_profiles`.
    pub max_profiles: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            atr: card::ATR.to_vec(),
            uicc_char: 0x20,                           // clock stop not allowed, class B
            root_ds_address: "lpa.ds.gsma.com".into(), // as commercial SGP.26 test eUICCs
            default_dp_address: "".into(),
            sas_accreditation_number: "FREEEUICC-TEST".into(),
            pin_counter_first: false,
            max_profiles: rsp::profiles::DEFAULT_MAX_PROFILES,
        }
    }
}

/// The card: the state of every subsystem.  The large states are boxed, so
/// a card can be created on a task's stack.
#[derive(Default)]
pub struct Euicc {
    pub(crate) cfg: Config,
    pub(crate) crl: alloc::boxed::Box<rsp::crl::CrlStore>,
    pub(crate) identity: alloc::boxed::Box<rsp::identity::Identity>,
    pub(crate) fs: uicc::fs::State,
    pub(crate) saip: saip::State,
    pub(crate) uicc: alloc::boxed::Box<uicc::State>,
    pub(crate) naa: uicc::naa::State,
    pub(crate) access: uicc::access::State,
    pub(crate) profiles: alloc::boxed::Box<rsp::profiles::ProfileTable>,
    pub(crate) notif: rsp::notif::Notifications,
    pub(crate) rsp_session: alloc::boxed::Box<es10::Session>,
    pub(crate) download: es10::Download,
    pub(crate) ota: uicc::ota::State,
    pub(crate) stk: uicc::stk::State,
    /// what the user of the crate adds ([`extension`])
    pub(crate) ext: Option<alloc::boxed::Box<dyn extension::Extension>>,
    /// the extension is taken out for a call ([`Euicc::with_extension`])
    pub(crate) ext_busy: bool,
    /// a menu change waits for the extension's return
    pub(crate) ext_deferred: bool,
    /// that change is being applied ([`Euicc::with_extension`])
    pub(crate) ext_rerun: bool,
    /// the extension was replaced (or taken) while taken out for a call: the one
    /// taken out is not put back
    pub(crate) ext_replaced: bool,
    /// a factory reset was asked for while the extension was taken out for a
    /// call: it runs when the call returns
    pub(crate) ext_reset: bool,
    /// counts the extensions replaced: a command's application left by its
    /// extension's replacement is not told again
    pub(crate) ext_generation: u32,
    /// the profile presented while none is enabled ([`extension::FallbackProfile`])
    pub(crate) fallback: Option<extension::FallbackProfile>,
    /// the fallback profile presented is not the one set: presented at the next
    /// card reset (its REFRESH)
    pub(crate) fallback_stale: bool,
    /// the file system is built after this (a factory reset): a fallback
    /// profile set meanwhile is only kept
    pub(crate) fs_deferred: bool,
    #[cfg(javacard)]
    pub(crate) jc: javacard::Slot,
    /// GET RESPONSE contexts of the interfaces (T=0 reader semantics)
    pub(crate) responses: transport::apdu::State,
    /// a terminal session is going on (the terminal interface is in use)
    pub(crate) terminal_active: bool,
    /// the data on demand of the command being processed
    pub(crate) fetch: card::FetchSlot,
}
