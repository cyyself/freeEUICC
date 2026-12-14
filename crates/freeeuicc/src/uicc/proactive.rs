//! The proactive command for the terminal (ETSI TS 102 221 7.4.2, TS 102
//! 223 6): the card's (REFRESH, the SIM Toolkit menu's) or a toolkit
//! applet's; '91xx' announces it, FETCH sends it.

use alloc::vec::Vec;
use core::fmt;

use crate::apdu::{CmdResult, Response, Sw};
use crate::transport::Interface;
use crate::{logi, Euicc};

/// REFRESH with qualifier '04', UICC reset (TS 102 223 6.4.7): command
/// details (number 1, REFRESH, UICC reset), device identities (the UICC to
/// the terminal).
pub(super) const REFRESH_UICC_RESET: [u8; 11] = [0xD0, 0x09, 0x81, 0x03, 0x01, 0x01, 0x04, 0x82, 0x02, 0x81, 0x82];
/// The type of command of REFRESH (TS 102 223 9.4).
const TYPE_REFRESH: u8 = 0x01;
/// REFRESH's command qualifier: UICC reset (TS 102 223 8.6).
const UICC_RESET: u8 = 0x04;
/// The longest proactive command: '91xx' announces at most 255 bytes.
const COMMAND_MAX: usize = 255;
/// The length of a proactive command in a second byte (more than 127 bytes).
const LENGTH_ONE_BYTE: u8 = 0x81;
/// The command details: tag, length, number, type, qualifier (TS 102 223 8.6).
const COMMAND_DETAILS_LEN: usize = 5;

/// The proactive command slot.
#[derive(Debug, Default)]
pub(super) struct Proactive {
    /// the pending command (empty: none)
    command: Vec<u8>,
    /// a fetched REFRESH waits for its TERMINAL RESPONSE (or the reset)
    refresh_fetched: bool,
    /// the terminal performed a REFRESH (UICC reset): the card reset follows, and
    /// the toolkit's system commands are the next session's
    reset_awaited: bool,
}

impl Proactive {
    /// The card session ends: nothing pending.
    pub(super) fn clear(&mut self) {
        self.command.clear();
        self.refresh_fetched = false;
        self.reset_awaited = false;
    }
}

/// A proactive command longer than '91xx' can announce: not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProactiveTooLong;

impl fmt::Display for ProactiveTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proactive command longer than {COMMAND_MAX} bytes")
    }
}

/// The type of command of a proactive command: D0 L ('81' L for more than
/// 127 bytes), then its command details 81 03 number type qualifier.
fn command_type(command: &[u8]) -> Option<u8> {
    let details = if command.get(1) == Some(&LENGTH_ONE_BYTE) { 3 } else { 2 };
    match *command.get(details..details + COMMAND_DETAILS_LEN)? {
        [_tag, _len, _number, kind, _qualifier] => Some(kind),
        _ => None,
    }
}

impl Euicc {
    /// A TERMINAL PROFILE was received in this card session.
    pub(crate) fn terminal_profile_received(&self) -> bool {
        self.uicc.terminal_profile_received
    }

    /// Queue a REFRESH (UICC reset).
    pub(crate) fn request_refresh(&mut self) {
        // the REFRESH replaces whatever was pending: a parked toolkit applet must
        // not resume and overwrite it (its late TERMINAL RESPONSE is then stale)
        self.jc_tk_reset();
        // the card's command, fetched or not: no longer waited for (its late
        // TERMINAL RESPONSE is a stale one; a system command is sent again in the
        // terminal's next session).  (The C core dropped one not fetched only.)
        if !self.uicc.proactive.command.is_empty() || !crate::c_compat() {
            self.stk_command_dropped();
        }
        let p = &mut self.uicc.proactive;
        p.command.clear();
        p.command.extend_from_slice(&REFRESH_UICC_RESET);
    }

    /// A proactive command is pending for the terminal (it has not fetched it).
    pub fn proactive_pending(&self) -> bool {
        !self.uicc.proactive.command.is_empty() && self.uicc.terminal_profile_received
    }

    /// The pending command (not fetched) is dropped: none is pending.
    pub(crate) fn drop_proactive_command(&mut self) {
        self.uicc.proactive.command.clear();
    }

    /// The terminal performed a REFRESH (UICC reset): the card reset follows.
    pub(crate) fn proactive_reset_awaited(&self) -> bool {
        self.uicc.proactive.reset_awaited
    }

    /// A fetched REFRESH awaits its TERMINAL RESPONSE.
    pub(crate) fn proactive_refresh_outstanding(&self) -> bool {
        self.uicc.proactive.refresh_fetched
    }

    /// Queue a proactive command (D0 ...) for the terminal, replacing a pending one.
    pub(crate) fn set_proactive_command(&mut self, command: &[u8]) -> Result<(), ProactiveTooLong> {
        if command.len() > COMMAND_MAX {
            return Err(ProactiveTooLong);
        }
        let p = &mut self.uicc.proactive;
        p.command.clear();
        p.command.extend_from_slice(command);
        Ok(())
    }

    /// The type of command of the pending proactive command (TS 102 223 9.4).
    pub fn proactive_pending_type(&self) -> Option<u8> {
        self.proactive_pending().then(|| command_type(&self.uicc.proactive.command)).flatten()
    }

    /// The status word of a command answered '9000': '91xx' while a proactive
    /// command is pending for the terminal.
    pub(super) fn announce_proactive(&self, sw: Sw) -> Sw {
        if sw.is_ok()
            && self.proactive_pending()
            && self.uicc.private.is_none()
            && self.uicc.interface == Interface::Terminal
        {
            Sw::proactive_pending(u8::try_from(self.uicc.proactive.command.len()).unwrap_or(u8::MAX))
        } else {
            sw
        }
    }

    /// FETCH (TS 102 221 11.2.2): the pending proactive command, for the
    /// terminal.
    pub(super) fn fetch(&mut self, omax: usize) -> CmdResult {
        let p = &self.uicc.proactive;
        if self.uicc.interface != Interface::Terminal || p.command.is_empty() {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        if p.command.len() > omax {
            return Err(Sw::WRONG_LENGTH);
        }
        let refresh = self.proactive_pending_type() == Some(TYPE_REFRESH);
        let p = &mut self.uicc.proactive;
        p.refresh_fetched = refresh;
        let command = core::mem::take(&mut p.command);
        logi!("proactive command fetched");
        Ok(Response::ok(command))
    }

    /// TERMINAL RESPONSE (TS 102 221 11.2.3), from the terminal.
    pub(super) fn terminal_response(&mut self, data: &[u8]) -> CmdResult {
        if self.uicc.interface != Interface::Terminal {
            return Err(Sw::CONDITIONS_NOT_SATISFIED);
        }
        // the REFRESH answered (or a response the card cannot read): no longer
        // outstanding; one to another command leaves it so
        // (COMMAND DETAILS, '01' with or without the comprehension bit, comes first)
        let details = crate::tlv::Tlv::parse(data).filter(|t| t.tag.0 & 0x7F == 0x01).map(|t| t.val);
        let outstanding = self.uicc.proactive.refresh_fetched;
        if details.is_none_or(|d| d.get(1) == Some(&TYPE_REFRESH)) {
            self.uicc.proactive.refresh_fetched = false;
        }
        // a UICC reset the terminal performs (the REFRESH it fetched, not a stale
        // response): the card session ends with it
        let performed = super::stk::TerminalResponse::parse(data)
            .is_some_and(|r| r.details[1] == TYPE_REFRESH && r.details[2] == UICC_RESET && r.result.is_performed());
        if outstanding && performed && !crate::c_compat() {
            self.uicc.proactive.reset_awaited = true;
        }
        self.stk_terminal_response(data)
    }
}
