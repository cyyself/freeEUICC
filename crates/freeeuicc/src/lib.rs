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
pub(crate) mod layout;
pub mod platform;
pub(crate) mod tlv;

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
pub use rsp::profiles::EUICC_MAX_PROFILES;

/// The eUICC identity: the types of [`Euicc::identity_begin`] and the calls
/// after it.
pub mod identity {
    pub use crate::rsp::identity::{CertKind, IdentityError, ProvisioningField, SetProblem};
}

// The C core's test vectors (images, FCPs, sessions, toolkit natives) were recorded
// with some of its behaviour that this core corrects (review 2026-11-26: GFM EFs
// without '88' got no SFI, an RFM without access domain got full access, an explicit
// USIM AID never passed SUCIRegistry, ...).  A unit test replaying them turns the C
// behaviour on with `let _c = crate::CCompat::on();`; every other test, and every
// build, has the corrected behaviour (thread local: tests run in parallel).
#[cfg(test)]
std::thread_local! {
    static C_COMPAT: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// tests: the C core's behaviour for the life of the guard
#[cfg(test)]
pub(crate) struct CCompat(bool);

#[cfg(test)]
impl CCompat {
    pub(crate) fn on() -> CCompat {
        CCompat(C_COMPAT.with(|c| c.replace(true)))
    }
}

#[cfg(test)]
impl Drop for CCompat {
    fn drop(&mut self) {
        let prev = self.0;
        C_COMPAT.with(|c| c.set(prev));
    }
}

/// the C core's behaviour wanted (unit tests replaying C vectors only)
#[inline]
pub(crate) fn c_compat() -> bool {
    #[cfg(test)]
    {
        C_COMPAT.with(|c| c.get())
    }
    #[cfg(not(test))]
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
    #[cfg(javacard)]
    pub(crate) jc: javacard::Slot,
    /// GET RESPONSE contexts of the interfaces (T=0 reader semantics)
    pub(crate) responses: transport::apdu::State,
    /// a terminal session is going on (the terminal interface is in use)
    pub(crate) terminal_active: bool,
}
