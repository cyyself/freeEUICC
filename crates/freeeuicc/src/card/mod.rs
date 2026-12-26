//! The top level of the card: start-up, the interfaces (APDUs in and out,
//! each with its own channels and GET RESPONSE state), card reset and ATR,
//! storage flushing, status and factory reset.

pub(crate) mod selftest;
pub(crate) mod selftest_profile;

pub use selftest::SelftestFailed;

use alloc::string::String;
use alloc::vec::Vec;

use crate::apdu::Response;
use crate::platform::{plat, Hex};
use crate::transport::apdu::{self, ApduCard, DataFetch, Header};
use crate::transport::Interface;
use crate::{logd, loge, logi, logw, Config, Euicc};

/// Changes to the file systems are written this long after the first one.
pub(crate) const FLUSH_DELAY_MS: u32 = 3000;

/// The answer to reset of [`Config::atr`]'s default: T=0 (TA1 = '96': F = 512,
/// D = 32 offered), then T=15 with the class indicator '02' (class B, clock
/// stop not supported) and TB '82' (eUICC-related functions supported, ETSI
/// TS 102 221 6.3.3), the historical bytes (ISO/IEC 7816-4 8.1.1: category
/// '80', card service data 'E0', card capabilities 'FE 21 1F', status
/// '9000') and TCK.
pub const ATR: [u8; 18] =
    [0x3B, 0x9A, 0x96, 0x80, 0x3F, 0x02, 0x82, 0x80, 0x31, 0xE0, 0x73, 0xFE, 0x21, 0x1F, 0x82, 0x90, 0x00, 0xC3];

/// Storage keys of other modules that the factory reset erases: the Java
/// Card runtime's state, the card state.
const KEY_JAVACARD_STATE: &str = "jcs";
const KEY_CARD_STATE: &str = "st";

impl Euicc {
    /// A card with the build configuration, its persistent state loaded and
    /// the enabled profile's file system active.
    pub fn new(cfg: Config) -> Euicc {
        let mut e = Euicc { cfg, ..Euicc::default() };
        e.start();
        e
    }

    fn start(&mut self) {
        #[cfg(javacard)]
        rjcvm::set_log(crate::javacard::log_to_core); // the runtime's log lines into the core's
        self.identity.load(); // credential sets and EID: provisioned or SGP.26
        self.rsp_session_reset();
        // Load fixed/mandatory subsystems before sparse profile loading so a
        // large profile population cannot starve them of heap.
        self.notif.load();
        self.crl.load();
        self.responses.alloc();
        self.profiles.load(&self.cfg.default_dp_address);
        self.profiles.convert_storage();
        self.jc_load_state();
        self.activate_profile_fs();
        self.reset_card_session();
        self.responses.clear(Interface::Terminal);
        logi!("eUICC ready, EID {}", Hex(&self.identity.eid()));
    }

    /// A card reset: a new session of the terminal interface.  Activates
    /// another file system if the enabled profile changed (REFRESH), or the
    /// fallback profile did.
    pub fn card_reset(&mut self) {
        let enabled = self.profiles.enabled();
        let fallback_changed =
            enabled.is_none() && (self.fs.fallback != self.fallback.is_some() || self.fallback_stale);
        if self.fs.slot != enabled || self.fs.is_empty() || fallback_changed {
            self.profiles.clear_refresh_pending();
            self.activate_profile_fs();
        }
        self.reset_card_session();
        self.responses.clear(Interface::Terminal);
        // an RSP session (and a download) of the terminal ends with its reset
        if self.rsp_session.interface() == Some(Interface::Terminal) {
            if self.download.in_progress() {
                logw!("card reset during profile download: aborted");
            }
            self.rsp_session_reset();
        }
    }

    /// The answer to reset ([`Config::atr`]).
    pub fn atr(&self) -> Vec<u8> {
        self.cfg.atr.clone()
    }

    /// Write the active file system to storage if it changed.
    pub fn flush(&mut self) {
        if !self.fs.dirty {
            return;
        }
        let Some(slot) = self.fs.slot else {
            self.fs.dirty = false; // the empty file system lives in RAM only
            return;
        };
        if self.fs.store(slot).is_err() {
            loge!("failed to persist file system of slot {}", slot); // stays dirty: retried
            return;
        }
        self.fs.dirty = false;
        logd!("file system of slot {} saved", slot);
    }

    /// Call every ~100 ms from an idle context; writes file system changes 3 s
    /// after the first one.
    pub fn tick(&mut self) {
        if self.flush_due() {
            self.flush();
        }
    }

    /// The next [`Euicc::tick`] writes to storage (which may take a while).
    pub fn flush_due(&self) -> bool {
        self.fs.dirty && plat().millis().wrapping_sub(self.fs.dirty_ms) > FLUSH_DELAY_MS
    }

    /// The EID.
    pub fn eid(&self) -> [u8; 16] {
        self.identity.eid()
    }

    /// A provisioned identity is active (not the built-in SGP.26 one).
    pub fn is_provisioned(&self) -> bool {
        self.identity.is_provisioned()
    }

    /// The profiles and the active file system, to the log.
    pub fn log_status(&self) {
        logi!("profiles:");
        for (i, p) in self.profiles.installed() {
            let name = p.metadata_field(crate::rsp::tag::PROFILE_NAME).map(|n| n.val).unwrap_or(&[]);
            let nick = p.nickname();
            logi!(
                "  slot {}: ICCID {} {} class {} name '{}' nick '{}'",
                i,
                iccid_digits(p.iccid()),
                if p.is_enabled() { "ENABLED " } else { "disabled" },
                p.class().value(),
                String::from_utf8_lossy(name),
                String::from_utf8_lossy(nick)
            );
        }
        logi!(
            "active file system: slot {} ({} files){}",
            self.fs.slot.map_or(-1, |slot| i32::from(u8::from(slot))), // -1: in RAM only
            self.fs.len(),
            if self.fs.dirty { " [dirty]" } else { "" }
        );
        logi!("default SM-DP+: '{}'", String::from_utf8_lossy(self.profiles.default_dp_address()));
    }

    /// Effective profile slot limit (`1..=EUICC_MAX_PROFILES`), locked to 8 in
    /// C-compat test replay mode.
    pub(crate) fn max_profiles(&self) -> usize {
        if crate::c_compat() {
            crate::rsp::profiles::DEFAULT_MAX_PROFILES
        } else {
            self.cfg.max_profiles.clamp(1, crate::EUICC_MAX_PROFILES)
        }
    }

    /// Delete all profiles, notifications and settings.
    pub fn factory_reset(&mut self) {
        if self.ext_busy {
            // in a call of the extension's: the whole reset when it returns (the
            // extension then in the card is reset with it)
            self.ext_reset = true;
            return;
        }
        // the file system is built once, at the end (not as the presented profile is
        // erased, nor as the extension sets its fallback profile)
        self.fs_deferred = true;
        // Scan all addressable slots on factory reset so even orphaned high-slot
        // filesystem chunks from an interrupted install are wiped, and update
        // the slot bitmap once at the end instead of per-slot.
        let mut reset_ok = true;
        for idx in 0..crate::EUICC_MAX_PROFILES {
            if let Some(slot) = crate::rsp::profiles::SlotId::new(idx) {
                if !matches!(self.erase_profile_raw(slot), Ok(crate::rsp::profiles::EraseOutcome::Complete)) {
                    reset_ok = false;
                }
            }
        }
        if self.profiles.sync_slot_bitmap().is_err() {
            reset_ok = false;
        }
        if !self.profiles.any_used() {
            self.notif.clear();
            let _ = plat().storage_erase(KEY_JAVACARD_STATE);
            self.jc_tk_erase();
            self.jc_access_erase();
            self.jc_load_state(); // nothing stored any more: empties the Java Card runtime
            self.crl.erase();
            let _ = plat().storage_erase(KEY_CARD_STATE);
            self.fs.dirty = false;
            self.profiles.load(&self.cfg.default_dp_address);
            self.with_extension((), |ext, card| ext.factory_reset(card)); // its state too
        } else {
            // At least one profile survived (e.g. "pe" write or erase failed):
            // preserve shared notifications, Java Card state, card state ("st"),
            // and extension state belonging to surviving profiles so a later
            // factory_reset() can retry cleanly.
            let _ = self.profiles.save_state();
            self.profiles.load(&self.cfg.default_dp_address);
        }
        self.fs_deferred = false;
        self.activate_profile_fs();
        if self.terminal_profile_received() && self.terminal_active() {
            self.request_refresh(); // the terminal reads the files again
        }
        self.rsp_session_reset();
        self.reset_interface(Interface::HostA);
        self.reset_interface(Interface::HostB);
        if reset_ok {
            logi!("factory reset done");
        } else {
            loge!("factory reset incomplete (storage erase failed)");
        }
    }

    // ------------------------------------------------------------ interfaces

    /// Run `f` with `iface` as the interface of the current command.
    fn on_interface<R>(&mut self, iface: Interface, f: impl FnOnce(&mut Euicc) -> R) -> R {
        let prev = core::mem::replace(&mut self.uicc.interface, iface);
        let r = f(self);
        self.uicc.interface = prev;
        r
    }

    /// One command APDU (short: case 1 to 4) on interface `iface`, with what a
    /// T=0 reader exposes ('61xx' / '6Cxx', GET RESPONSE), each interface with
    /// its own channels: the response APDU, at most `max` bytes ('6F00' if it
    /// does not fit).  None if `max` has no room for SW1 SW2.
    pub fn transceive(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Option<Vec<u8>> {
        self.on_interface(iface, |e| apdu::transceive(e, capdu, max)).map(|r| r.to_bytes())
    }

    /// A new session on `iface`: for the terminal a card reset
    /// ([`Euicc::card_reset`]); for a host interface its channels closed, its
    /// pending responses dropped, its RSP session ended.
    pub fn reset_interface(&mut self, iface: Interface) {
        if !iface.is_host() {
            self.card_reset();
            return;
        }
        self.on_interface(iface, |e| {
            if e.fs.is_empty() {
                e.activate_profile_fs();
            }
            e.reset_channels();
            let terminal_active = e.terminal_active;
            e.jc_host_reset(terminal_active);
            e.responses.clear(iface);
            e.reset_pin_session();
            // the interface's RSP session (and download) ends with it
            if e.rsp_session.interface() == Some(iface) {
                logw!("interface {} reset during an RSP session: ended", iface.index());
                e.rsp_session_reset();
            }
        })
    }

    /// A terminal session is going on; profile switches requested on a host
    /// interface are then applied via REFRESH.
    pub fn set_terminal_active(&mut self, active: bool) {
        self.terminal_active = active;
    }

    /// A terminal session is going on.
    pub(crate) fn terminal_active(&self) -> bool {
        self.terminal_active
    }

    /// Ask the terminal of the session in progress to reset the card: a REFRESH
    /// (UICC reset) it fetches after its next command.  False if it cannot be
    /// asked now: no terminal session runs, its terminal takes no proactive
    /// commands (no TERMINAL PROFILE yet), or it has another one to do first.
    pub fn request_terminal_reset(&mut self) -> bool {
        let able = self.terminal_active && self.terminal_profile_received();
        if !able || self.proactive_pending() || self.stk_session() || self.jc_tk_session() {
            return false;
        }
        self.request_refresh();
        true
    }
}

/// The ICCID digits of its BCD with swapped nibbles (the F padding dropped).
fn iccid_digits(bcd: &[u8]) -> String {
    bcd.iter().flat_map(|&b| [b & 0x0F, b >> 4]).filter(|&d| d <= 9).map(|d| char::from(b'0' + d)).collect()
}

/// The [`DataFetch`] of the command being processed, reachable by the Java
/// Card runtime while that command runs (set by [`ApduCard::process_apdu`]).
///
/// The pointer is valid while it is set: `process_apdu` sets it for the
/// extent of one command, from a borrow that outlives the call, and a guard
/// puts the earlier value back when the call ends (also by unwinding); a
/// nested command without one masks it.  The extension's callbacks, which get
/// the card (and could move it elsewhere), run with it taken out
/// ([`Euicc::with_extension`]): a card moved out of its place never holds it.
#[derive(Default)]
pub(crate) struct FetchSlot(pub(crate) Option<*mut (dyn DataFetch + 'static)>);

// SAFETY: the pointer is only set for the duration of one `process_apdu` call,
// on the thread that has the card.
unsafe impl Send for FetchSlot {}

/// Puts the card's earlier [`FetchSlot`] back when a command ends.
struct RestoreFetch<'a> {
    card: &'a mut Euicc,
    earlier: Option<*mut (dyn DataFetch + 'static)>,
}

impl Drop for RestoreFetch<'_> {
    fn drop(&mut self) {
        self.card.fetch.0 = self.earlier.take();
    }
}

impl Euicc {
    /// The command data of the command being processed, received on demand;
    /// None if it has none to receive.
    #[cfg_attr(not(javacard), allow(dead_code))] // the Java Card runtime's
    pub(crate) fn fetch_data(&mut self, len: usize) -> Option<Vec<u8>> {
        let p = self.fetch.0?;
        let mut buf = alloc::vec![0u8; len];
        // SAFETY: set by `process_apdu` from a `&mut dyn DataFetch` that outlives
        // the call, cleared before it returns; the object is the transport's.
        unsafe { (*p).fetch(&mut buf) }.then_some(buf)
    }

    /// A command data can be received on demand now.
    #[cfg_attr(not(javacard), allow(dead_code))] // the Java Card runtime's
    pub(crate) fn fetch_available(&self) -> bool {
        self.fetch.0.is_some()
    }

    /// One command whose data may come later (a T=0 transport's command
    /// header): `data` if the transport has it ([`Euicc::command_case`]:
    /// [`apdu::CommandData::Lc`]), else `fetch` gives it when the applet the command
    /// goes to asks for it.  The answer as a T=0 reader passes it on
    /// ([`Euicc::transceive`]).
    pub fn transceive_header(
        &mut self,
        iface: Interface,
        header: Header,
        data: Option<&[u8]>,
        fetch: Option<&mut dyn DataFetch>,
    ) -> Response {
        self.on_interface(iface, |e| apdu::command(e, &header, data, fetch))
    }

    /// One command APDU (short: case 1 to 4) on interface `iface`, as a
    /// transport of whole APDUs (ISO/IEC 7816-3 T=1) passes it
    /// ([`apdu::command_t1`]): its response data with the status word, no
    /// '61xx' / '6Cxx' procedure bytes; a response longer than Le ends with
    /// '61xx', as short APDUs cannot carry more; so does one that does not fit
    /// in `max` bytes (with SW1 SW2).
    pub fn process(&mut self, iface: Interface, capdu: &[u8], max: usize) -> Response {
        if max < 2 {
            return Response::status(crate::apdu::Sw::UNKNOWN); // (no room for the status word)
        }
        self.on_interface(iface, |e| apdu::command_t1(e, capdu, max))
    }
}

impl ApduCard for Euicc {
    fn response_state(&mut self) -> &mut apdu::State {
        &mut self.responses
    }

    fn interface(&self) -> Interface {
        self.command_interface()
    }

    fn max_response(&self) -> usize {
        // Worst-case ProfileInfo: stored metadata (up to EUICC_MD_MAX = 1400B,
        // including icon/names/policies/notifications) plus ICCID, AID, state,
        // class, nickname (64B) and TLV framing (~200B). TlvBuilder allocates
        // lazily with fallible try_reserve, so small responses cost zero extra
        // RAM and an exhausted heap returns SW 6F00 cleanly.
        const PROFILE_INFO_MAX: usize = crate::rsp::profiles::EUICC_MD_MAX + 200;
        let max_p = self.max_profiles().max(self.profiles.used_count());
        if max_p <= crate::DEFAULT_MAX_PROFILES {
            apdu::RESPONSE_MAX
        } else {
            apdu::RESPONSE_MAX.max(max_p.saturating_mul(PROFILE_INFO_MAX).saturating_add(258))
        }
    }

    fn process_apdu(&mut self, capdu: &[u8], max: usize, fetch: Option<&mut dyn DataFetch>) -> Response {
        let p = fetch.map(|f| {
            let p: *mut (dyn DataFetch + '_) = f;
            // SAFETY: only the lifetime is erased; the guard below takes the pointer
            // out again before `f`'s borrow ends (see `fetch_data`, `FetchSlot`).
            unsafe { core::mem::transmute::<_, *mut (dyn DataFetch + 'static)>(p) }
        });
        // (without one, a command nested in one that has it does not reach it)
        let earlier = core::mem::replace(&mut self.fetch.0, p);
        let guard = RestoreFetch { card: self, earlier };
        guard.card.process_command(capdu, max)
    }
}

#[cfg(test)]
mod atr_tests {
    use crate::{Config, Euicc};

    #[test]
    fn atr() {
        // T=0 (F = 512, D = 32 offered), then T=15: class B, eUICC
        assert_eq!(hex::encode_upper(Euicc::default().atr()), "3B9A96803F02828031E073FE211F829000C3");
        assert_eq!(super::ATR.iter().skip(1).fold(0, |a, b| a ^ b), 0, "TCK");
        let cfg = Config { atr: [0x3B, 0x00].to_vec(), ..Config::default() };
        assert_eq!(Euicc { cfg, ..Euicc::default() }.atr(), [0x3B, 0x00], "the platform's own");
    }
}

#[cfg(test)]
mod size_tests {
    #[test]
    fn print_sizes() {
        use core::mem::size_of;
        std::println!(
            "Euicc {} | uicc {} profiles {} fs {} responses {} naa {} es10_auth {} es10_bpp {} identity {} crl {} notif {} saip {}",
            size_of::<crate::Euicc>(),
            size_of::<crate::uicc::State>(),
            size_of::<crate::rsp::profiles::ProfileTable>(),
            size_of::<crate::uicc::fs::State>(),
            size_of::<crate::transport::apdu::State>(),
            size_of::<crate::uicc::naa::State>(),
            size_of::<crate::es10::Session>(),
            size_of::<crate::es10::Download>(),
            size_of::<crate::rsp::identity::Identity>(),
            size_of::<crate::rsp::crl::CrlStore>(),
            size_of::<crate::rsp::notif::Notifications>(),
            size_of::<crate::saip::State>(),
        );
        #[cfg(javacard)]
        std::println!(
            "jc {} Applet {} Pkg {} tk::Store {} access::Store {}",
            size_of::<rjcvm::State>(),
            size_of::<rjcvm::Applet>(),
            size_of::<rjcvm::Pkg>(),
            size_of::<rjcvm::tk::Store>(),
            size_of::<rjcvm::access::Store>(),
        );
    }
}
