//! What the user of the crate adds to the card: native applications of its
//! own (selected by AID), a card-level SIM Toolkit menu in place of the toolkit
//! applets' own, a profile presented while none is enabled, and its own state
//! to erase at a factory reset.
//!
//! The card calls its [`Extension`] (set with [`Euicc::set_extension`]) at
//! these points; every method has a default that does nothing, so the card
//! behaves as a standard one where the extension says nothing.  A method that
//! gets the card ([`Extension::set_up_menu`], [`Extension::menu_selection`],
//! [`Extension::terminal_response`]) runs with the extension taken out of it:
//! a call back into the card does not reach the extension again (a change of
//! the menu it causes is applied after the method returns).

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;

use crate::apdu::Sw;
use crate::toolkit::{MenuItem, TerminalResponse};
use crate::transport::Interface;
use crate::Euicc;

/// A logical channel of an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Channel {
    pub interface: Interface,
    /// The channel's number (0 the basic channel).
    pub number: u8,
}

/// A command to a native application of the extension: its header and data
/// (ISO/IEC 7816-4), Le if it has one.
#[derive(Clone, Copy, Debug)]
pub struct Command<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    pub le: Option<usize>,
}

/// The card's SET UP MENU (ETSI TS 102 223 6.6.7) as an extension sets it up:
/// its title (an alpha identifier, coded: [`crate::toolkit::text::alpha`]) and
/// its items (their texts coded too).  No items: the menu is removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Menu {
    pub title: Vec<u8>,
    pub items: Vec<MenuItem>,
}

/// The profile package the card presents while no profile is enabled, kept
/// in RAM only, and file contents written into it once it is built.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FallbackProfile {
    /// A profile package (TCA eUICC Profile Package, DER); a static one is
    /// not copied.
    pub package: Cow<'static, [u8]>,
    /// What to write into its files.
    pub files: Vec<FileContent>,
}

/// The start of a file's content to write: of the file `fid` of the
/// application `adf` (its AID; None: under the MF).  Written only if the file
/// is a transparent or record file at least that long.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileContent {
    pub adf: Option<Vec<u8>>,
    pub fid: u16,
    pub content: Vec<u8>,
}

/// What the user of the crate adds to the card (see the module's text).  Its
/// own state is reached with [`Euicc::extension_as`].
pub trait Extension: Any + Send {
    // ------------------------------------------------- native applications

    /// The native application a SELECT by AID of `aid` (a full or a partial
    /// AID) reaches: its number for the calls below and its full AID; None if
    /// it is not one of the extension's.  The card's own applications (the
    /// ISD-R, the ECASD, the ISD) come first, the profile's ADFs and applets
    /// after (an applet with the same AID is not selected).
    fn application(&self, aid: &[u8]) -> Option<(u8, Vec<u8>)> {
        let _ = aid;
        None
    }

    /// Application `app` became the one of `channel` (a SELECT of it, also
    /// again).
    fn application_selected(&mut self, app: u8, channel: Channel) {
        let _ = (app, channel);
    }

    /// A command to application `app` on `channel` that the card does not
    /// answer itself (SELECT, STATUS, MANAGE CHANNEL and the toolkit's
    /// commands are the card's): its response data or status word; None for
    /// the card's answer to a native application without the command.  At most
    /// `max` bytes of data.
    fn application_command(
        &mut self,
        app: u8,
        channel: Channel,
        command: &Command<'_>,
        max: usize,
    ) -> Option<Result<Vec<u8>, Sw>> {
        let _ = (app, channel, command, max);
        None
    }

    /// `channel` was closed, or reset with its interface: what the extension
    /// keeps for it goes.
    fn channel_closed(&mut self, channel: Channel) {
        let _ = channel;
    }

    /// Application `app` is no longer the one of `channel` (another one was
    /// selected there, or it was terminated by SELECT).
    fn application_deselected(&mut self, app: u8, channel: Channel) {
        let _ = (app, channel);
    }

    /// What P3 of a command header to application `app` is, on a transport of
    /// command headers (ISO/IEC 7816-3 T=0, which cannot tell case 2 from case
    /// 3 by the header): Some(true) Lc (data follows), Some(false) Le; None for
    /// the card's table of the ISO/IEC 7816-4 and ETSI TS 102 221 commands
    /// (GET DATA: Le, PUT DATA / STORE DATA: Lc, ...).  `header`: CLA INS P1 P2 P3.
    fn application_command_has_data(&self, app: u8, header: [u8; 5]) -> Option<bool> {
        let _ = (app, header);
        None
    }

    // ------------------------------------------------------------ toolkit

    /// The card's SET UP MENU: Some in place of the standard one (`applets`:
    /// the toolkit applets' entries, which the extension may show in its own
    /// way: [`Euicc::toolkit_select_applet`]), None for the standard one.
    fn set_up_menu(&mut self, card: &mut Euicc, applets: &[MenuItem]) -> Option<Menu> {
        let _ = (card, applets);
        None
    }

    /// MENU SELECTION of `item` (`help`: a help request): true if it is an
    /// item of the extension's menu, which it then answers (with its own
    /// proactive commands: [`Euicc::toolkit_send`]); false for the applets'.
    fn menu_selection(&mut self, card: &mut Euicc, item: u8, help: bool) -> bool {
        let _ = (card, item, help);
        false
    }

    /// The TERMINAL RESPONSE to the proactive command the extension sent last.
    fn terminal_response(&mut self, card: &mut Euicc, response: &TerminalResponse<'_>) {
        let _ = (card, response);
    }

    /// A TERMINAL PROFILE: a new toolkit session of the terminal.
    fn terminal_profile(&mut self, profile: &[u8]) {
        let _ = profile;
    }

    /// A MENU SELECTION came in a card session without TERMINAL PROFILE: a
    /// TERMINAL PROFILE to take for the one the terminal did not send (one that
    /// kept its toolkit session across a card reset), None to ignore it.
    fn missing_terminal_profile(&mut self) -> Option<Vec<u8>> {
        None
    }

    // --------------------------------------------------------------- card

    /// The card's state is erased ([`Euicc::factory_reset`]): the extension's
    /// state too (before the card presents its file system again: a fallback
    /// profile set now is the one presented).  A factory reset the extension
    /// asks for in one of its own calls runs when that call returns (and
    /// reaches the extension the card has then).
    fn factory_reset(&mut self, card: &mut Euicc) {
        let _ = card;
    }
}

impl Euicc {
    /// The extension of the card (None: a standard card).  The applications of
    /// one it had are deselected, a proactive command of its own is no longer
    /// waited for.
    ///
    /// Called by the extension itself (in one of its calls), the new one
    /// replaces it when that call returns; its applications are deselected
    /// without telling it (it knows).
    pub fn set_extension(&mut self, extension: Option<Box<dyn Extension>>) {
        self.drop_extension();
        self.ext = extension;
        self.stk_menu_changed(); // its menu, or none any more
    }

    /// The extension taken out of the card (None: it has none, or this is
    /// called in a call of the extension's): the card is a standard one until
    /// [`Euicc::set_extension`] gives it one again.  Its applications are
    /// deselected first, as with [`Euicc::set_extension`].
    pub fn take_extension(&mut self) -> Option<Box<dyn Extension>> {
        if self.ext_busy {
            return None; // (the extension taken out for its call stays the card's)
        }
        self.drop_extension();
        let ext = self.ext.take();
        self.stk_menu_changed(); // the standard menu
        ext
    }

    /// The card's extension goes: its applications are deselected (it is told
    /// if it is in the card, not taken out for a call), its proactive command
    /// is not waited for.
    fn drop_extension(&mut self) {
        if self.ext.is_some() || self.ext_busy {
            self.extension_replaced();
            self.ext_generation = self.ext_generation.wrapping_add(1);
        }
        if self.ext_busy {
            self.ext_replaced = true; // the one taken out for its call is not put back
        }
    }

    /// `f` with the extension taken out of the card, if it has one; the
    /// toolkit's system commands that waited for it follow.
    pub(crate) fn with_extension<R>(&mut self, none: R, f: impl FnOnce(&mut dyn Extension, &mut Euicc) -> R) -> R {
        let Some(mut ext) = self.ext.take() else { return none };
        // (a call within the call: of an extension that the first one set)
        let busy = core::mem::replace(&mut self.ext_busy, true);
        let replaced = core::mem::replace(&mut self.ext_replaced, false);
        // the command's data on demand is not the extension's (and a card it moves
        // elsewhere must not take the pointer with it: `FetchSlot`)
        let fetch = self.fetch.0.take();
        let r = f(&mut *ext, self);
        self.fetch.0 = fetch;
        self.ext_busy = busy;
        if !core::mem::replace(&mut self.ext_replaced, replaced) {
            self.ext = Some(ext);
        } // (else the extension set another one, or none, meanwhile: that stays)
        self.extension_back();
        r
    }

    /// What waited for the extension's return from a call (the outer one).
    fn extension_back(&mut self) {
        if self.ext_busy {
            return; // after the outer call
        }
        // a factory reset it asked for: now that it is back
        if core::mem::take(&mut self.ext_reset) {
            self.factory_reset();
        }
        // a menu change it caused (once: an extension whose menu itself changes
        // the menu is not asked again and again)
        if core::mem::take(&mut self.ext_deferred) && !self.ext_rerun {
            self.ext_rerun = true;
            self.stk_menu_changed();
            self.ext_rerun = false;
        }
    }

    /// `f` with the extension as its type `T` and the card, as the card calls
    /// the extension (what it changes in the card's toolkit follows its return);
    /// None if the card has no extension of that type (or this is called in a
    /// call of the extension's).
    pub fn with_extension_as<T: Extension, R>(&mut self, f: impl FnOnce(&mut T, &mut Euicc) -> R) -> Option<R> {
        self.extension_as::<T>()?;
        self.with_extension(None, |ext, card| {
            let ext: &mut dyn Any = ext;
            ext.downcast_mut::<T>().map(|ext| f(ext, card))
        })
    }

    /// The extension, for a call that does not need the card.
    pub(crate) fn extension(&mut self) -> Option<&mut (dyn Extension + 'static)> {
        self.ext.as_deref_mut()
    }

    /// The extension as its type `T`; None if the card has no extension (or
    /// one of another type), and while the extension is taken out of the card
    /// for a call of it.
    pub fn extension_as<T: Extension>(&mut self) -> Option<&mut T> {
        let ext: &mut dyn Any = self.ext.as_deref_mut()?;
        ext.downcast_mut::<T>()
    }

    /// [`Euicc::extension_as`] of a shared card.
    pub fn extension_ref<T: Extension>(&self) -> Option<&T> {
        let ext: &dyn Any = self.ext.as_deref()?;
        ext.downcast_ref::<T>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolkit::text::text_string;
    use crate::toolkit::{CommandType, Device, Qualifier, Tag};
    use crate::uicc::ota::tests::{boot, erase_all, locks};
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec;
    use std::sync::Mutex;

    /// An extension for the tests: an application of AID A000000151 41434C00
    /// (answering GET DATA), a menu of its own with one item that shows a
    /// text, and what the card told it.
    struct Test {
        log: Arc<Mutex<Vec<String>>>,
        menu: bool,
        /// it offers its application (SELECT reaches it)
        offer: Arc<core::sync::atomic::AtomicBool>,
    }

    const AID: [u8; 9] = [0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00];

    impl Test {
        fn note(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl Extension for Test {
        fn application(&self, aid: &[u8]) -> Option<(u8, Vec<u8>)> {
            let offered = self.offer.load(core::sync::atomic::Ordering::Relaxed);
            (offered && aid.len() >= 5 && AID.starts_with(aid)).then(|| (7, AID.to_vec()))
        }
        fn application_deselected(&mut self, app: u8, channel: Channel) {
            self.note(std::format!("deselected {app} on {}", channel.number));
        }
        fn application_command_has_data(&self, app: u8, header: [u8; 5]) -> Option<bool> {
            (app == 7 && header[1] == 0x33).then_some(true)
        }
        fn application_selected(&mut self, app: u8, channel: Channel) {
            self.note(std::format!("selected {app} on {}", channel.number));
        }
        fn application_command(
            &mut self,
            app: u8,
            _: Channel,
            c: &Command<'_>,
            _: usize,
        ) -> Option<Result<Vec<u8>, Sw>> {
            (app == 7 && c.ins == 0xCA).then(|| Ok(vec![0xDE, 0xAD]))
        }
        fn channel_closed(&mut self, channel: Channel) {
            if channel.number != 0 {
                self.note(std::format!("closed {}", channel.number));
            }
        }
        fn set_up_menu(&mut self, _card: &mut Euicc, applets: &[MenuItem]) -> Option<Menu> {
            self.note(std::format!("menu of {} applet entries", applets.len()));
            self.menu.then(|| Menu {
                title: b"Board".to_vec(),
                items: vec![MenuItem { id: 1, text: b"Hello".to_vec(), next_action: 0, help: false }],
            })
        }
        fn menu_selection(&mut self, card: &mut Euicc, item: u8, _help: bool) -> bool {
            if item != 1 {
                return false;
            }
            let mut c = card.toolkit_command(CommandType::DisplayText, Qualifier::WAIT_FOR_USER, Device::Display);
            c.put(Tag::TEXT_STRING, &text_string(b"Hi", false));
            assert!(card.toolkit_send(&c));
            assert!(card.toolkit_busy(), "its command waits: no other in its place");
            true
        }
        fn terminal_response(&mut self, _card: &mut Euicc, r: &TerminalResponse<'_>) {
            self.note(std::format!("response {:02X} to {:02X}", r.result.0, r.details[1]));
        }
        fn factory_reset(&mut self, _card: &mut Euicc) {
            self.note(String::from("factory reset"));
        }
    }

    fn x(e: &mut Euicc, capdu: &str) -> String {
        let r = e.transceive(Interface::Terminal, &hex::decode(capdu).unwrap(), 400).unwrap();
        hex::encode_upper(r)
    }

    fn card(menu: bool) -> (Box<Euicc>, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut e = boot();
        let offer = Arc::new(core::sync::atomic::AtomicBool::new(true));
        e.set_extension(Some(Box::new(Test { log: log.clone(), menu, offer })));
        e.set_terminal_active(true);
        e.reset_interface(Interface::Terminal);
        (e, log)
    }

    #[test]
    fn native_application() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(false);
        assert_eq!(x(&mut e, "0070000001"), "019000");
        // a partial AID selects it, with its FCI
        assert_eq!(x(&mut e, "01A4040005A000000151"), "6113");
        assert_eq!(x(&mut e, "01C0000013"), "6F118409A00000015141434C00A5049F6501FF9000");
        assert_eq!(x(&mut e, "81CAFF4000"), "6C02", "its answer, as a T=0 reader passes it");
        assert_eq!(x(&mut e, "81CAFF4002"), "DEAD9000", "its command");
        assert_eq!(x(&mut e, "81B0000000"), "6D00", "the card's answer to a command it leaves");
        assert_eq!(x(&mut e, "01A4044C05A000000152"), "6A82", "the AID must name it to terminate it");
        assert_eq!(x(&mut e, "01A4044C05A000000151"), "9000", "terminated");
        assert_eq!(x(&mut e, "0070800100"), "9000");
        assert_eq!(*log.lock().unwrap(), ["selected 7 on 1", "deselected 7 on 1", "closed 1"]);
        // without the extension: not found
        e.set_extension(None);
        assert_eq!(x(&mut e, "00A4040005A000000151"), "6A82");
        erase_all();
    }

    #[test]
    fn menu_of_the_extension() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(true);
        // its SET UP MENU after the TERMINAL PROFILE
        let tp = x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert!(tp.starts_with("91"), "{tp}");
        let menu = x(&mut e, &std::format!("80120000{}", &tp[2..]));
        assert_eq!(menu, "D018810301250082028182850542 6F617264 8F0601 48656C6C6F 9000".replace(' ', ""));
        assert_eq!(x(&mut e, "801400000C810301250082028281830100"), "9000");
        // its item: its DISPLAY TEXT, whose TERMINAL RESPONSE it gets
        let sel = x(&mut e, "80C2000009D30782020181900101");
        assert!(sel.starts_with("91"), "{sel}");
        let text = x(&mut e, &std::format!("80120000{}", &sel[2..]));
        assert!(text.starts_with("D00E8103022180820281028D03044869"), "{text}");
        assert_eq!(x(&mut e, "801400000C810302218082028281830100"), "9000");
        assert_eq!(log.lock().unwrap().last().unwrap(), "response 00 to 21");
        // another item: the applets' (none here): nothing
        assert_eq!(x(&mut e, "80C2000009D30782020181900102"), "9000");
        // the extension's menu goes: a null item
        e.set_extension(Some(Box::new(Test { log: log.clone(), menu: false, offer: Arc::default() })));
        let st = x(&mut e, "80F2000C00");
        assert!(st.starts_with("91"), "{st}");
        let menu = x(&mut e, &std::format!("80120000{}", &st[2..]));
        assert!(menu.ends_with("8F009000"), "{menu}");
        e.factory_reset();
        assert_eq!(log.lock().unwrap().last().unwrap(), "factory reset");
        erase_all();
    }

    #[test]
    fn fallback_profile() {
        let _l = locks();
        erase_all();
        let mut e = boot();
        let package = crate::uicc::fs::testutil::package("dummy");
        let iccid = vec![0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        e.set_fallback_profile(Some(FallbackProfile {
            package: package.into(),
            files: vec![FileContent { adf: None, fid: 0x2FE2, content: iccid.clone() }],
        }));
        e.reset_interface(Interface::Terminal);
        assert_eq!(x(&mut e, "00A4000C022FE2"), "9000");
        assert_eq!(x(&mut e, "00B000000A"), hex::encode_upper([iccid, vec![0x90, 0x00]].concat()));
        assert_eq!(x(&mut e, "00A4040007A0000000871002"), "6131", "its USIM");
        // none: the empty MF again
        e.set_fallback_profile(None);
        assert_eq!(x(&mut e, "00A4040007A0000000871002"), "6A82");
        erase_all();
    }

    /// The extension's application: deselected by another SELECT; terminated by its
    /// AID also when the extension no longer offers it; the extension knows the case
    /// of its commands; replaced, its applications are deselected
    #[test]
    fn application_lifecycle() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(false);
        let offer = e.extension_as::<Test>().unwrap().offer.clone();
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        // a proprietary command with data: the extension says so (T=0 receives it)
        let h = crate::transport::apdu::Header::new([0x81, 0x33, 0, 0, 2]);
        assert_eq!(e.command_case(&h), crate::transport::apdu::CommandData::Lc);
        let h = crate::transport::apdu::Header::new([0x81, 0x34, 0, 0, 2]);
        assert_eq!(e.command_case(&h), crate::transport::apdu::CommandData::None, "the card's table");
        // another application on the channel
        assert!(x(&mut e, "01A4040010A0000005591010FFFFFFFF8900000100").starts_with("61"));
        assert_eq!(log.lock().unwrap().last().unwrap(), "deselected 7 on 1");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        offer.store(false, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(x(&mut e, "01A4044C09A00000015141434C00"), "9000", "terminated, as it was selected");
        assert_eq!(log.lock().unwrap().last().unwrap(), "deselected 7 on 1");
        offer.store(true, core::sync::atomic::Ordering::Relaxed);
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        // replaced: the channel has no application of the new one
        let other = Arc::new(Mutex::new(Vec::new()));
        e.set_extension(Some(Box::new(Test { log: other.clone(), menu: false, offer: Arc::default() })));
        assert_ne!(x(&mut e, "81CAFF4002"), "DEAD9000");
        assert!(other.lock().unwrap().iter().all(|l| !l.contains("selected")), "{:?}", other.lock().unwrap());
        erase_all();
    }

    /// A dialog the terminal left for a new MENU SELECTION is over (its late response
    /// is stale); a command built but not sent does not change the number the response
    /// to the one outstanding names
    #[test]
    fn dialogs_left_and_numbers() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(true);
        let tp = x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        let menu = x(&mut e, &std::format!("80120000{}", &tp[2..]));
        let tr = |details: &str| std::format!("801400000C{details}82028281830100");
        assert_eq!(x(&mut e, &tr(&menu[4..14])), "9000");
        let sel = x(&mut e, "80C2000009D30782020181900101");
        let text = x(&mut e, &std::format!("80120000{}", &sel[2..]));
        // built, not sent: the outstanding DISPLAY TEXT's response still counts
        let unsent = e.toolkit_command(CommandType::DisplayText, Qualifier::NONE, Device::Display);
        assert!(e.toolkit_busy() && unsent.number() != 0);
        assert_eq!(x(&mut e, &tr(&text[4..14])), "9000");
        assert_eq!(log.lock().unwrap().last().unwrap(), "response 00 to 21");
        // the dialog again, left for an item that is not the extension's
        let sel = x(&mut e, "80C2000009D30782020181900101");
        let text = x(&mut e, &std::format!("80120000{}", &sel[2..]));
        assert_eq!(x(&mut e, "80C2000009D30782020181900102"), "9000");
        assert!(!e.toolkit_busy(), "the dialog was left");
        let before = log.lock().unwrap().len();
        x(&mut e, &tr(&text[4..14]));
        assert_eq!(log.lock().unwrap().len(), before, "a late response: not the extension's any more");
        erase_all();
    }

    /// A fallback profile replaced by another while a terminal uses the card: the
    /// new one is presented after the reset its REFRESH asks for
    #[test]
    fn fallback_profile_replaced() {
        let _l = locks();
        erase_all();
        let mut e = boot();
        let package = crate::uicc::fs::testutil::package("dummy");
        let with = |iccid: u8| FallbackProfile {
            package: package.clone().into(),
            files: vec![FileContent { adf: None, fid: 0x2FE2, content: vec![iccid; 10] }],
        };
        e.set_fallback_profile(Some(with(0x11)));
        e.set_terminal_active(true);
        e.reset_interface(Interface::Terminal);
        let tp = x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert!(tp == "9000" || tp.starts_with("91"), "{tp}");
        e.set_fallback_profile(Some(with(0x22)));
        assert_eq!(e.proactive_pending_type(), Some(0x01), "REFRESH");
        assert!(x(&mut e, "00A4000C022FE2").starts_with("91"), "(the REFRESH announced)");
        assert_eq!(x(&mut e, "00B000000A")[..20], "11".repeat(10), "until the reset");
        e.card_reset();
        assert_eq!(x(&mut e, "00A4000C022FE2"), "9000");
        assert_eq!(x(&mut e, "00B000000A"), "22".repeat(10) + "9000");
        erase_all();
    }
    /// An extension with two applications (7: AID ..4C00, 8: AID ..4C01, both
    /// answering STORE DATA with their number) whose menu items act on the card
    /// from its own call: 1 removes it, 2 replaces it with a [`Test`], 3 resets
    /// the card, 4 tries to take it out.
    struct Hooks {
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Extension for Hooks {
        fn application(&self, aid: &[u8]) -> Option<(u8, Vec<u8>)> {
            match aid {
                [head @ .., 0] if *head == AID[..8] => Some((7, aid.to_vec())),
                [head @ .., 1] if *head == AID[..8] => Some((8, aid.to_vec())),
                _ => None,
            }
        }
        fn application_selected(&mut self, app: u8, channel: Channel) {
            self.log.lock().unwrap().push(std::format!("selected {app} on {}", channel.number));
        }
        fn application_deselected(&mut self, app: u8, channel: Channel) {
            self.log.lock().unwrap().push(std::format!("deselected {app} on {}", channel.number));
        }
        fn application_command_has_data(&self, _app: u8, _header: [u8; 5]) -> Option<bool> {
            Some(true) // (every command of its: the card's own keep the card's table)
        }
        fn application_command(
            &mut self,
            app: u8,
            _: Channel,
            c: &Command<'_>,
            _: usize,
        ) -> Option<Result<Vec<u8>, Sw>> {
            (c.ins == 0xE2).then(|| Ok(vec![app]))
        }
        fn menu_selection(&mut self, card: &mut Euicc, item: u8, _help: bool) -> bool {
            match item {
                1 => card.set_extension(None),
                2 => card.set_extension(Some(Box::new(Test {
                    log: self.log.clone(),
                    menu: false,
                    offer: Arc::default(),
                }))),
                3 => card.factory_reset(),
                4 => assert!(card.take_extension().is_none(), "taken out for this call"),
                5 => {
                    card.set_extension(Some(Box::new(Hooks { log: self.log.clone() })));
                    card.factory_reset(); // (the new one's reset, once)
                }
                _ => return false,
            }
            true
        }
        fn factory_reset(&mut self, _card: &mut Euicc) {
            self.log.lock().unwrap().push(String::from("hooks reset"));
        }
    }

    fn hooks_card() -> (Box<Euicc>, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut e = boot();
        e.set_extension(Some(Box::new(Hooks { log: log.clone() })));
        e.set_terminal_active(true);
        e.reset_interface(Interface::Terminal);
        (e, log)
    }

    /// Two applications of the extension's on one channel: the one before is left
    /// before the next is selected; STATUS gives the selected one's AID; a command
    /// of the other class reaches it; the card's own commands, and a closed
    /// channel's, keep the card's table of command cases
    #[test]
    fn two_applications() {
        use crate::transport::apdu::{CommandData, Header};
        let _l = locks();
        erase_all();
        let (mut e, log) = hooks_card();
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        assert!(x(&mut e, "01A4040009A00000015141434C01").starts_with("61"));
        assert_eq!(*log.lock().unwrap(), ["selected 7 on 1", "deselected 7 on 1", "selected 8 on 1"]);
        assert_eq!(x(&mut e, "81F200010B"), "8409A00000015141434C019000", "STATUS: its AID");
        assert_eq!(x(&mut e, "81F2000000"), "6C0B");
        assert_eq!(x(&mut e, "01E2000001AA"), "6101", "STORE DATA, interindustry class: its own");
        assert_eq!(x(&mut e, "01C0000001"), "089000");
        assert_eq!(x(&mut e, "81B0000000"), "6D00", "a command neither it nor the card has");
        let case = |e: &Euicc, h: [u8; 5]| e.command_case(&Header::new(h));
        assert_eq!(case(&e, [0x81, 0x34, 0, 0, 2]), CommandData::Lc, "its command");
        assert_eq!(case(&e, [0x81, 0xF2, 0, 0x0C, 0x10]), CommandData::None, "STATUS: P3 is Le");
        assert_eq!(case(&e, [0x81, 0x12, 0, 0, 0x10]), CommandData::None, "FETCH: P3 is Le");
        assert_eq!(x(&mut e, "0070800100"), "9000");
        assert_eq!(case(&e, [0x81, 0x34, 0, 0, 2]), CommandData::None, "a closed channel: the card's table");
        erase_all();
    }

    /// The extension acting on the card from its own call: a factory reset (its
    /// own reset follows its return), its replacement (the new one stays, its
    /// applications are left), its removal; it cannot take itself out
    #[test]
    fn extension_calls_back() {
        let _l = locks();
        erase_all();
        let (mut e, log) = hooks_card();
        let tp = x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert!(tp == "9000" || tp.starts_with("91"), "{tp}");
        let select = |item: u8| std::format!("80C2000009D307820201819001{item:02X}");
        x(&mut e, &select(4));
        assert!(e.extension_ref::<Hooks>().is_some(), "still the card's");
        x(&mut e, &select(3));
        assert_eq!(log.lock().unwrap().last().unwrap(), "hooks reset");
        assert_eq!(e.proactive_pending_type(), Some(0x01), "the terminal reads the files again");
        e.card_reset();
        x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        log.lock().unwrap().clear();
        x(&mut e, &select(2));
        assert!(e.extension_ref::<Test>().is_some() && e.extension_ref::<Hooks>().is_none());
        assert_ne!(x(&mut e, "81CAFF4002"), "DEAD9000", "the channel has no application of the new one");
        assert!(log.lock().unwrap().iter().all(|l| !l.contains("selected")), "{:?}", log.lock().unwrap());
        e.set_extension(Some(Box::new(Hooks { log: log.clone() })));
        x(&mut e, &select(1));
        assert!(e.take_extension().is_none(), "removed");
        erase_all();
    }

    /// The extension taken out: its applications are left (it is told), and given
    /// back it has none selected
    #[test]
    fn extension_taken_out() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(false);
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        let ext = e.take_extension().expect("the card's");
        assert_eq!(log.lock().unwrap().last().unwrap(), "deselected 7 on 1");
        e.set_extension(Some(ext));
        assert_ne!(x(&mut e, "81CAFF4002"), "DEAD9000");
        erase_all();
    }

    /// GET RESPONSE is P1 P2 '0000': another is refused (as the C core did), not
    /// answered with what is waiting
    #[test]
    fn get_response_parameters() {
        let _l = locks();
        erase_all();
        let (mut e, _log) = card(false);
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        assert_eq!(x(&mut e, "01C0010210"), "6985");
        erase_all();
    }
    /// An extension that removes itself as the card asks it for its menu (and
    /// gives one all the same).
    struct Quits;

    impl Extension for Quits {
        fn set_up_menu(&mut self, card: &mut Euicc, _applets: &[MenuItem]) -> Option<Menu> {
            card.set_extension(None);
            Some(Menu {
                title: b"Gone".to_vec(),
                items: vec![MenuItem { id: 1, text: b"X".to_vec(), next_action: 0, help: false }],
            })
        }
    }

    /// Its TERMINAL PROFILE and the extension's SET UP MENU, fetched and answered.
    fn menu_session(e: &mut Euicc) {
        let tp = x(e, "801000000AFFFFFFFF7F9F00DFFF00");
        let menu = x(e, &std::format!("80120000{}", &tp[2..]));
        assert_eq!(x(e, &std::format!("801400000C{}82028281830100", &menu[4..14])), "9000");
    }

    /// The menu of the toolkit: a stale response to a REFRESH (not fetched in
    /// this session) does not hold the system commands back; a null SET UP MENU
    /// a REFRESH replaced before it was fetched is sent again when the terminal
    /// refuses the REFRESH; an extension that removes itself while asked for its
    /// menu leaves the standard one
    #[test]
    fn menu_commands_kept_right() {
        let _l = locks();
        erase_all();
        let (mut e, log) = card(true);
        menu_session(&mut e);
        assert_eq!(x(&mut e, "801400000C810301010482028281830100"), "9000", "a stale REFRESH response");
        e.set_extension(Some(Box::new(Test { log: log.clone(), menu: false, offer: Arc::default() })));
        let st = x(&mut e, "80F2000C00");
        assert!(st.starts_with("91"), "the null item all the same: {st}");
        // the null SET UP MENU not fetched, a REFRESH in its place (a fallback profile)
        e.set_fallback_profile(Some(FallbackProfile {
            package: crate::uicc::fs::testutil::package("dummy").into(),
            files: Vec::new(),
        }));
        assert_eq!(e.proactive_pending_type(), Some(0x01));
        let st = x(&mut e, "80F2000C00");
        let refresh = x(&mut e, &std::format!("80120000{}", &st[2..]));
        let refused = x(&mut e, &std::format!("801400000D{}8202828183022001", &refresh[4..14]));
        assert!(refused.starts_with("91"), "{refused}");
        let menu = x(&mut e, &std::format!("80120000{}", &refused[2..]));
        assert!(menu.ends_with("8F009000"), "the null item again: {menu}");
        // removed in its own call: its menu is not set up
        let mut e = boot();
        e.set_extension(Some(Box::new(Quits)));
        e.set_terminal_active(true);
        e.reset_interface(Interface::Terminal);
        assert_eq!(x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00"), "9000", "no menu");
        assert!(e.take_extension().is_none());
        erase_all();
    }

    /// A factory reset from the extension's own call, after it set another one:
    /// the new one's reset runs once; a channel closed is not told again when the
    /// extension goes
    #[test]
    fn reset_once_and_closed_channels() {
        let _l = locks();
        erase_all();
        let (mut e, log) = hooks_card();
        x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        x(&mut e, "80C2000009D30782020181900105");
        assert_eq!(log.lock().unwrap().iter().filter(|l| *l == "hooks reset").count(), 1, "{:?}", log.lock().unwrap());
        let (mut e, log) = card(false);
        assert_eq!(x(&mut e, "0070000001"), "019000");
        assert!(x(&mut e, "01A4040009A00000015141434C00").starts_with("61"));
        assert_eq!(x(&mut e, "0070800100"), "9000");
        let _ = e.take_extension();
        assert_eq!(*log.lock().unwrap(), ["selected 7 on 1", "closed 1"]);
        erase_all();
    }

    /// The platform's profile switches while a terminal uses the card: a REFRESH
    /// also without `refresh`; a fallback profile replaced while its REFRESH is
    /// pending is the one presented after the reset
    #[test]
    fn platform_switches_with_a_terminal() {
        let _l = locks();
        erase_all();
        crate::vectors::store_package(0, "TS48v5_SAIP2.3_NoBERTLV");
        let mut e = boot();
        e.profiles.set_installed_for_test(crate::rsp::profiles::SlotId::new(0).unwrap(), true);
        let iccid = e.profiles()[0].iccid;
        let with = |b: u8| FallbackProfile {
            package: crate::uicc::fs::testutil::package("dummy").into(),
            files: vec![FileContent { adf: None, fid: 0x2FE2, content: vec![b; 10] }],
        };
        e.set_fallback_profile(Some(with(0x11)));
        e.set_terminal_active(true);
        e.reset_interface(Interface::Terminal);
        x(&mut e, "801000000AFFFFFFFF7F9F00DFFF00");
        e.enable_profile_by_iccid(&iccid, false).unwrap();
        assert_eq!(e.proactive_pending_type(), Some(0x01), "REFRESH, as a terminal uses the card");
        assert!(e.fallback_presented(), "until the reset");
        e.set_fallback_profile(Some(with(0x22)));
        e.disable_profile_by_iccid(&iccid, false).unwrap();
        e.card_reset();
        assert_eq!(x(&mut e, "00A4000C022FE2"), "9000");
        assert_eq!(x(&mut e, "00B000000A"), "22".repeat(10) + "9000", "the fallback set last");
        erase_all();
    }

    /// A REFRESH fetched, or performed by the terminal: a MENU SELECTION is
    /// ignored and no other REFRESH is asked for until the reset
    #[test]
    fn nothing_during_a_refresh() {
        let _l = locks();
        erase_all();
        let (mut e, _log) = card(true);
        menu_session(&mut e);
        assert!(e.request_terminal_reset());
        let st = x(&mut e, "80F2000C00");
        let refresh = x(&mut e, &std::format!("80120000{}", &st[2..]));
        assert_eq!(x(&mut e, "80C2000009D30782020181900101"), "9000", "fetched: ignored");
        assert_eq!(x(&mut e, &std::format!("801400000C{}82028281830100", &refresh[4..14])), "9000");
        assert_eq!(x(&mut e, "80C2000009D30782020181900101"), "9000", "performed: ignored");
        assert!(e.toolkit_busy() && !e.request_terminal_reset(), "the reset follows");
        e.card_reset();
        menu_session(&mut e);
        assert!(!e.toolkit_busy());
        erase_all();
    }
}
