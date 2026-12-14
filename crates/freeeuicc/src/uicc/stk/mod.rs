//! The card's side of the Card Application Toolkit (ETSI TS 102 223) for its
//! toolkit applets (ETSI TS 102 241, run by the Java Card runtime).
//!
//! The card sends the applets' system commands (TS 102 241 6.7.1): SET UP
//! MENU with the menu entries the applets registered (their own item
//! identifiers), SET UP EVENT LIST with their event registrations, and POLL
//! INTERVAL / POLLING OFF with the shortest interval they asked for.  They
//! follow the TERMINAL PROFILE in that order, one at a time, and later each
//! change once no proactive session is going on.
//!
//! ENVELOPE (MENU SELECTION) triggers the applet whose entry the item is
//! (EVENT_MENU_SELECTION, or EVENT_MENU_SELECTION_HELP_REQUEST); a TERMINAL
//! RESPONSE goes to the applet whose proactive command it answers, or ends the
//! card's system command.

mod command;
mod text;

use alloc::vec::Vec;

use crate::apdu::{CmdResult, Response, Sw};
use crate::javacard::MenuItem;
use crate::rsp::profiles::Profile;
use crate::rsp::tag::{PROFILE_NAME, SERVICE_PROVIDER_NAME};
use crate::tlv::{Tlv, TlvIter};
use crate::{logw, Euicc};

use command::{find_object, Facility, GeneralResult, TerminalProfile, TimeUnit};
pub(crate) use command::{CommandType, Device, ProactiveCommand, Qualifier, Tag, Template};
use text::{alpha, shorten_alpha};

/// Proactive command numbers run from 1 to this ('00' and 'FF' are reserved).
const COMMAND_NUMBER_MAX: u8 = 0xFE;
/// The toolkit applets' menu entries set up at most.
const MENU_ENTRIES_MAX: usize = 16;
/// The events of SET UP EVENT LIST at most.
const EVENT_LIST_MAX: usize = 32;
/// The menu's title: at most this many characters.
const ALPHA_MAX: usize = 40;
/// The label of a profile, the menu's title: at most this many bytes.
const LABEL_MAX: usize = 64;
/// An entry's text: at most this many bytes, a quarter fewer each time the
/// command does not fit (down to 4).
const ITEM_TEXT_MAX: usize = 64;
/// The menu's title without an enabled profile.
const MENU_TITLE: &[u8] = b"SIM services";
/// DF.TELECOM and its EF.SUME (Setup Menu Elements, 3GPP TS 31.102 / 51.011):
/// the title of the SET UP MENU of the toolkit framework, an alpha identifier
/// (tag '85').
const DF_TELECOM: u16 = 0x7F10;
const EF_SUME: u16 = 0x6F54;
const TAG_ALPHA_IDENTIFIER: u32 = 0x85;

/// The card's proactive session: its system command waiting for the TERMINAL
/// RESPONSE.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Session {
    /// no command of the card's is outstanding
    #[default]
    Idle,
    /// the command sent last waits for its TERMINAL RESPONSE
    Waiting { kind: CommandType, qualifier: Qualifier },
}

/// The SIM Toolkit state of the card.
#[derive(Default)]
pub(crate) struct State {
    /// the TERMINAL PROFILE of this card session
    terminal_profile: TerminalProfile,
    /// the number of the proactive command sent last (the card's, a toolkit
    /// applet's or a PoR's): the TERMINAL RESPONSE must name it
    command_number: u8,
    session: Session,
    /// the toolkit menu entries changed: SET UP MENU again if they differ
    menu_dirty: bool,
    // what the terminal was given in this CAT session (TS 102 241 6.7.1.2/3)
    events_sent: Vec<u8>,
    /// the poll interval requested (seconds; None: polling off)
    polling_sent: Option<u16>,
    /// the signature of the menu set up (None: the terminal has none from the card)
    menu_sent: Option<u32>,
    /// tests: no SET UP MENU, as the C core's vectors were recorded (its menu off)
    #[cfg(test)]
    pub(crate) menu_off: bool,
}

/// The label of a profile: its nickname, profile name, service provider
/// name or ICCID; at most `max` bytes.
fn profile_label(profile: &Profile, max: usize) -> Vec<u8> {
    let nickname = profile.nickname();
    if !nickname.is_empty() {
        return nickname[..nickname.len().min(max)].to_vec();
    }
    // an empty profile name: the service provider name
    let field = |tag| profile.metadata_field(tag).filter(|t| !t.is_empty());
    if let Some(name) = field(PROFILE_NAME).or_else(|| field(SERVICE_PROVIDER_NAME)) {
        return name.val[..name.len().min(max)].to_vec();
    }
    // the ICCID's digits (BCD, swapped nibbles; 'F' is padding)
    let mut out = Vec::new();
    for &b in profile.iccid() {
        if out.len() + 2 > max {
            break;
        }
        for digit in [b & 0x0F, b >> 4] {
            if digit <= 9 {
                out.push(b'0' + digit);
            }
        }
    }
    out
}

/// A TERMINAL RESPONSE (TS 102 223 6.8): the data objects the card reads.
struct TerminalResponse {
    /// command number, type, qualifier
    details: [u8; 3],
    result: GeneralResult,
}

impl TerminalResponse {
    /// None: malformed, or without command details or result.
    fn parse(d: &[u8]) -> Option<TerminalResponse> {
        let (mut details, mut result) = (None, None);
        let mut objects = TlvIter::new(d);
        for t in objects.by_ref() {
            match Tag::of(&t) {
                Tag::COMMAND_DETAILS => details = Some(t.val),
                Tag::RESULT => result = Some(t.val),
                _ => {}
            }
        }
        if objects.failed() {
            return None;
        }
        let details = details?.first_chunk::<3>()?;
        let &result = result?.first()?;
        Some(TerminalResponse { details: *details, result: GeneralResult(result) })
    }
}

/// The menu SET UP MENU would set up now: its title (an alpha identifier, as
/// coded for the terminal) and the applets' entries.
struct Menu {
    title: Vec<u8>,
    entries: Vec<MenuItem>,
}

impl Menu {
    /// A signature (FNV-1a) of the menu; never 0.
    fn signature(&self) -> u32 {
        const FNV_OFFSET_BASIS: u32 = 2166136261;
        const FNV_PRIME: u32 = 16777619;
        let mut bytes = self.title.clone();
        for e in &self.entries {
            bytes.extend_from_slice(&[0, e.id, e.next_action, u8::from(e.help), e.text.len() as u8]);
            bytes.extend_from_slice(&e.text);
        }
        let h = bytes.iter().fold(FNV_OFFSET_BASIS, |h, &x| (h ^ u32::from(x)).wrapping_mul(FNV_PRIME));
        h | 1
    }
}

impl Euicc {
    /// The number for the next proactive command (1..254, TS 102 223 6.5.1).
    pub(crate) fn stk_command_number(&mut self) -> u8 {
        self.stk.command_number = (self.stk.command_number % COMMAND_NUMBER_MAX) + 1;
        self.stk.command_number
    }

    /// The TERMINAL PROFILE of this session (empty: none received).
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_terminal_profile_data(&self) -> Vec<u8> {
        if self.terminal_profile_received() {
            self.stk.terminal_profile.as_bytes().to_vec()
        } else {
            Vec::new()
        }
    }

    /// A REFRESH is queued: the card is about to be reset.
    fn refresh_queued(&self) -> bool {
        self.proactive_pending_type() == Some(CommandType::Refresh as u8)
    }

    // ------------------------------------------------------ system commands

    /// A command of the card's, with the next command number.
    fn card_command(&mut self, kind: CommandType, qualifier: Qualifier) -> ProactiveCommand {
        let number = self.stk_command_number();
        ProactiveCommand::new(number, kind, qualifier, Device::Terminal)
    }

    /// Queues the card's command, which then waits for its TERMINAL RESPONSE.
    fn send_card_command(&mut self, c: &ProactiveCommand) {
        let Some(command) = c.encode() else {
            logw!("STK: proactive command too long");
            self.stk.session = Session::Idle;
            return;
        };
        let _ = self.set_proactive_command(&command); // encode() keeps it within 255 bytes
        self.stk.session = Session::Waiting { kind: c.kind(), qualifier: c.qualifier() };
    }

    /// The menu of the toolkit applets: their visible entries, under the title
    /// of the presented profile's EF.SUME (else the profile's label).
    fn menu(&mut self) -> Menu {
        let count = self.jc_tk_menu_count().min(MENU_ENTRIES_MAX);
        let entries = (0..count).filter_map(|k| self.jc_tk_menu_get(k)).collect();
        let title = self.sume_title().unwrap_or_else(|| {
            let label = match self.fs.slot.and_then(|s| self.profiles.installed_profile(s)) {
                Some(p) => profile_label(p, LABEL_MAX),
                None => MENU_TITLE.to_vec(),
            };
            alpha(&label, ALPHA_MAX, self.stk.terminal_profile.supports(Facility::UCS2_DISPLAY))
        });
        Menu { title, entries }
    }

    /// The alpha identifier of the presented profile's EF.SUME, if it has one.
    fn sume_title(&self) -> Option<Vec<u8>> {
        let telecom = self.fs.find_child(self.fs.mf()?, DF_TELECOM)?;
        let sume = self.fs.find_child(telecom, EF_SUME)?;
        let title = Tlv::parse(self.fs.content(sume)).filter(|t| t.tag.0 == TAG_ALPHA_IDENTIFIER)?;
        Some(shorten_alpha(title.val, LABEL_MAX)).filter(|t| !t.is_empty())
    }

    /// SET UP MENU of the applets' entries, or with a null item, which removes
    /// the menu (TS 102 223 6.6.7), when they have none.
    fn set_up_menu(&mut self, menu: &Menu) {
        self.stk.menu_sent = (!menu.entries.is_empty()).then(|| menu.signature());
        let help = menu.entries.iter().any(|e| e.help);
        let qualifier = if help { Qualifier::HELP_AVAILABLE } else { Qualifier::NONE };
        let next_actions: Vec<u8> = menu.entries.iter().map(|e| e.next_action).collect();
        // the applets' texts as they coded them (GSM 8 bit or '80' UCS-2), shortened
        // as far as needed for the command to fit
        let mut max_len = ITEM_TEXT_MAX;
        loop {
            let mut c = self.card_command(CommandType::SetUpMenu, qualifier);
            c.put(Tag::ALPHA_IDENTIFIER, &menu.title);
            if menu.entries.is_empty() {
                c.put(Tag::ITEM, &[]); // null item: remove the menu
            }
            for entry in &menu.entries {
                let text = shorten_alpha(&entry.text, max_len);
                let mut item = Vec::with_capacity(1 + text.len());
                item.push(entry.id);
                item.extend_from_slice(&text);
                c.put(Tag::ITEM, &item);
            }
            if next_actions.iter().any(|&a| a != 0) {
                c.put_optional(Tag::ITEMS_NEXT_ACTION_INDICATOR, &next_actions);
            }
            max_len = max_len * 3 / 4;
            if !c.is_too_long() || max_len < 4 {
                self.send_card_command(&c);
                break;
            }
        }
        self.stk.menu_dirty = false;
    }

    /// SET UP EVENT LIST with the events the toolkit applets registered (an
    /// empty list removes the terminal's).
    fn set_up_event_list(&mut self, events: &[u8]) {
        let mut c = self.card_command(CommandType::SetUpEventList, Qualifier::NONE);
        c.put(Tag::EVENT_LIST, events);
        self.send_card_command(&c);
        self.stk.events_sent = events[..events.len().min(EVENT_LIST_MAX)].to_vec();
    }

    /// POLL INTERVAL (the shortest the applets requested) or POLLING OFF.
    fn request_polling(&mut self, seconds: Option<u16>) {
        let c = match seconds {
            Some(seconds) => {
                let duration = match u8::try_from(seconds) {
                    Ok(s) => [TimeUnit::Seconds as u8, s],
                    // the runtime rounds a longer interval to minutes
                    Err(_) => [TimeUnit::Minutes as u8, u8::try_from(seconds / 60).unwrap_or(u8::MAX)],
                };
                let mut c = self.card_command(CommandType::PollInterval, Qualifier::NONE);
                c.put(Tag::DURATION, &duration);
                c
            }
            None => self.card_command(CommandType::PollingOff, Qualifier::NONE),
        };
        self.send_card_command(&c);
        self.stk.polling_sent = seconds;
    }

    /// The system proactive commands (TS 102 241 6.7.1): SET UP MENU when the
    /// menu entries changed, SET UP EVENT LIST and POLL INTERVAL / POLLING OFF
    /// when the registrations differ from what the terminal has; one at a
    /// time, once no proactive session is going on.
    fn send_system_commands(&mut self) {
        if !self.terminal_profile_received() || self.proactive_pending() || self.jc_tk_session() || self.stk_session() {
            return;
        }
        if self.stk.menu_dirty {
            #[cfg(test)]
            let menu_off = self.stk.menu_off;
            #[cfg(not(test))]
            let menu_off = false;
            if self.stk.terminal_profile.has_menus() && !menu_off {
                let menu = self.menu();
                let wanted = (!menu.entries.is_empty()).then(|| menu.signature());
                if wanted != self.stk.menu_sent {
                    self.set_up_menu(&menu);
                    return;
                }
            }
            self.stk.menu_dirty = false;
        }
        let mut events = self.jc_tk_event_list();
        events.truncate(EVENT_LIST_MAX);
        if self.stk.terminal_profile.supports(Facility::SET_UP_EVENT_LIST) && events != self.stk.events_sent {
            self.set_up_event_list(&events);
            return;
        }
        let polling = Some(self.jc_tk_poll_interval()).filter(|&s| s != 0);
        let facility = if polling.is_some() { Facility::POLL_INTERVAL } else { Facility::POLLING_OFF };
        if polling != self.stk.polling_sent && self.stk.terminal_profile.supports(facility) {
            self.request_polling(polling);
            return;
        }
        self.jc_tk_handler_available(); // nothing of the card's: applets waiting for the ProactiveHandler
    }

    /// The toolkit menu entries changed.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_menu_changed(&mut self) {
        self.stk.menu_dirty = true;
        self.send_system_commands();
    }

    /// The toolkit's event registrations or poll interval changed.
    #[cfg_attr(not(javacard), allow(dead_code))] // used by the Java Card runtime
    pub(crate) fn stk_sys_changed(&mut self) {
        self.send_system_commands();
    }

    /// A system command of the card's, or its REFRESH, waits for its
    /// TERMINAL RESPONSE.
    pub(crate) fn stk_session(&self) -> bool {
        self.stk.session != Session::Idle || self.proactive_refresh_outstanding()
    }

    /// The pending proactive command was replaced before the terminal fetched
    /// it: a system command of the card's among them gets no TERMINAL RESPONSE
    /// (the next system commands are sent as if it had not been).
    pub(crate) fn stk_command_dropped(&mut self) {
        if self.stk.session != Session::Idle {
            self.stk.session = Session::Idle;
            self.stk.menu_sent = None;
            self.stk.events_sent.clear();
            self.stk.polling_sent = None;
            self.stk.menu_dirty = true;
        }
    }

    // ---------------------------------------------------------- entry points

    /// Card reset: the system commands follow the next TERMINAL PROFILE.
    pub(crate) fn stk_reset(&mut self) {
        self.stk.terminal_profile = TerminalProfile::default();
        self.stk.session = Session::Idle;
        self.stk.menu_dirty = false;
    }

    /// TERMINAL PROFILE: a new CAT session; the system commands follow in
    /// order (SET UP MENU, SET UP EVENT LIST, POLL INTERVAL).
    pub(crate) fn stk_terminal_profile(&mut self, profile: &[u8]) {
        self.stk.terminal_profile = TerminalProfile::new(profile);
        self.stk.session = Session::Idle;
        // the terminal has no event list, no poll interval, no menu
        self.stk.events_sent.clear();
        self.stk.menu_sent = None;
        self.stk.polling_sent = None;
        self.stk.menu_dirty = true;
        self.jc_tk_profile_download(); // toolkit applets registered to EVENT_PROFILE_DOWNLOAD
        self.send_system_commands(); // not while a command is pending, e.g. a REFRESH: after the reset
    }

    /// ENVELOPE (MENU SELECTION, TS 102 223 7.2): an applet's entry chosen.
    pub(crate) fn stk_menu_selection(&mut self, envelope: &[u8]) -> CmdResult {
        let acknowledged = Ok(Response::ok(Vec::new()));
        let Some(env) = Tlv::parse(envelope).filter(|t| t.tag == Template::MenuSelection.tag()) else {
            return acknowledged;
        };
        if !self.uicc.terminal_profile_received {
            return acknowledged; // (no toolkit commands without a profile)
        }
        let Some(item) = find_object(&env, Tag::ITEM_IDENTIFIER).and_then(|t| t.uint()) else { return acknowledged };
        let Ok(item) = u8::try_from(item) else { return acknowledged };
        if self.refresh_queued() {
            return acknowledged; // the card is about to be reset
        }
        if self.jc_tk_session() {
            self.jc_tk_reset(); // a new menu session: the terminal dropped the applet's session
        }
        let help = find_object(&env, Tag::HELP_REQUEST).is_some();
        self.jc_tk_menu_selection(item, help);
        self.send_system_commands();
        acknowledged
    }

    /// TERMINAL RESPONSE: to a toolkit applet's command (the applet resumes),
    /// or to the card's system command.
    pub(crate) fn stk_terminal_response(&mut self, response: &[u8]) -> CmdResult {
        let acknowledged = Ok(Response::ok(Vec::new()));
        // the applet gets UNAVAILABLE_ELEMENT etc. from send() if the Result is missing
        if self.jc_tk_terminal_response(response) {
            self.send_system_commands();
            return acknowledged;
        }
        let Some(r) = TerminalResponse::parse(response) else {
            // a TERMINAL RESPONSE the card cannot read ends its own command too:
            // waiting for another would stop the system commands for good
            self.stk.session = Session::Idle;
            return Err(Sw::WRONG_DATA);
        };
        if let Session::Waiting { kind, qualifier } = self.stk.session {
            if r.details == [self.stk.command_number, kind as u8, qualifier.0] {
                self.stk.session = Session::Idle;
                if !r.result.is_performed() && !r.result.is_user_ending() {
                    logw!("STK: terminal result {:02X} for command {:02X}", r.result.0, kind as u8);
                }
            }
            // else not the command sent last (e.g. after a reset): the state stays
        }
        self.send_system_commands();
        acknowledged
    }
}

#[cfg(test)]
mod tests;
