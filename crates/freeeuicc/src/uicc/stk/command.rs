//! The card's side of the Card Application Toolkit (ETSI TS 102 223): the
//! tags of its templates and data objects, the proactive commands it sends
//! (built by [`ProactiveCommand`]), the TERMINAL PROFILE facilities it looks
//! at, and the general result of a TERMINAL RESPONSE.

use alloc::vec::Vec;

use crate::tlv::{self, Tlv};

/// BER-TLV tags of the toolkit templates (ETSI TS 101 220 7.2, TS 102 223 9.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Template {
    /// a proactive command
    ProactiveCommand = 0xD0,
    /// ENVELOPE (SMS-PP DOWNLOAD)
    SmsPpDownload = 0xD1,
    /// ENVELOPE (MENU SELECTION)
    MenuSelection = 0xD3,
}

impl Template {
    /// The tag as the TLV parser gives it.
    pub fn tag(self) -> tlv::Tag {
        tlv::Tag(self as u32)
    }
}

/// A COMPREHENSION-TLV tag (TS 102 223 8, 9.3) without its comprehension
/// required flag (b8).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tag(u8);

impl Tag {
    pub const COMMAND_DETAILS: Tag = Tag(0x01);
    pub const DEVICE_IDENTITIES: Tag = Tag(0x02);
    pub const RESULT: Tag = Tag(0x03);
    pub const DURATION: Tag = Tag(0x04);
    pub const ALPHA_IDENTIFIER: Tag = Tag(0x05);
    pub const SMS_TPDU: Tag = Tag(0x0B);
    pub const TEXT_STRING: Tag = Tag(0x0D);
    pub const ITEM: Tag = Tag(0x0F);
    pub const ITEM_IDENTIFIER: Tag = Tag(0x10);
    pub const RESPONSE_LENGTH: Tag = Tag(0x11);
    pub const HELP_REQUEST: Tag = Tag(0x15);
    pub const ITEMS_NEXT_ACTION_INDICATOR: Tag = Tag(0x18);
    pub const EVENT_LIST: Tag = Tag(0x19);

    /// b8 of a tag: comprehension required (TS 102 223 7.2).
    const COMPREHENSION_REQUIRED: u8 = 0x80;
    /// '7F': the first byte of a three-byte tag (TS 102 223 7.1.1.1); what a
    /// tag longer than one byte is taken as, none of the one-byte tags.
    const LONGER: Tag = Tag(0x7F);

    /// The tag of a received data object, with or without the flag (a
    /// longer tag is [`LONGER`](Self::LONGER), never a one-byte tag; the C
    /// firmware took its last byte, as the recorded OTA vectors have it).
    pub fn of(t: &Tlv<'_>) -> Tag {
        match u8::try_from(t.tag.0) {
            Ok(tag) => Tag(tag & !Tag::COMPREHENSION_REQUIRED),
            Err(_) if crate::c_compat() => Tag(t.tag.0.to_be_bytes()[3] & !Tag::COMPREHENSION_REQUIRED),
            Err(_) => Tag::LONGER,
        }
    }

    /// `tag`, without its flag, is this one.
    pub fn is(self, tag: u8) -> bool {
        self.0 == tag
    }

    /// The tag with the comprehension required flag, as the TLV parser gives it.
    pub fn required(self) -> tlv::Tag {
        tlv::Tag(u32::from(self.0 | Tag::COMPREHENSION_REQUIRED))
    }

    /// The tag without the flag, as the TLV parser gives it.
    pub fn plain(self) -> tlv::Tag {
        tlv::Tag(u32::from(self.0))
    }
}

/// The first data object of `t` with this tag, comprehension required or
/// not (in that order).
pub fn find_object<'a>(t: &Tlv<'a>, tag: Tag) -> Option<Tlv<'a>> {
    t.find(tag.required()).or_else(|| t.find(tag.plain()))
}

/// The type of a proactive command (TS 102 223 9.4) the card sends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum CommandType {
    Refresh = 0x01,
    PollInterval = 0x03,
    PollingOff = 0x04,
    SetUpEventList = 0x05,
    SendShortMessage = 0x13,
    DisplayText = 0x21,
    GetInput = 0x23,
    SelectItem = 0x24,
    SetUpMenu = 0x25,
}

/// The command qualifier of a proactive command (TS 102 223 8.6); its
/// meaning depends on the command type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Qualifier(pub u8);

impl Qualifier {
    /// no option of the command
    pub const NONE: Qualifier = Qualifier(0x00);
    /// DISPLAY TEXT: normal priority, wait for the user to clear the message
    pub const WAIT_FOR_USER: Qualifier = Qualifier(0x80);
    /// SET UP MENU, SELECT ITEM: help information available
    pub const HELP_AVAILABLE: Qualifier = Qualifier(0x80);
    /// GET INPUT: characters from the SMS default alphabet (b1), echoed,
    /// unpacked, no help
    pub const ALPHABET: Qualifier = Qualifier(0x01);
}

/// A device identity (TS 102 223 8.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Device {
    Display = 0x02,
    Uicc = 0x81,
    Terminal = 0x82,
    Network = 0x83,
}

/// The time unit of a duration (TS 102 223 8.8).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum TimeUnit {
    Minutes = 0x00,
    Seconds = 0x01,
}

/// A proactive command being built (TS 102 223 6.6): the COMPREHENSION-TLVs
/// of its D0 template, starting with the command details and the device
/// identities.  A data object that does not fit makes the command too long
/// (and is dropped, as every one after it).
pub struct ProactiveCommand {
    kind: CommandType,
    qualifier: Qualifier,
    value: Vec<u8>,
    too_long: bool,
}

impl ProactiveCommand {
    /// The value of the D0 template: within 252 bytes the command fits '91xx'.
    const VALUE_MAX: usize = 252;
    /// The longest data object.
    const OBJECT_MAX: usize = 255;

    /// A command with number `number` from the UICC to `destination`.
    pub fn new(number: u8, kind: CommandType, qualifier: Qualifier, destination: Device) -> ProactiveCommand {
        let mut c = ProactiveCommand { kind, qualifier, value: Vec::with_capacity(Self::VALUE_MAX), too_long: false };
        c.put(Tag::COMMAND_DETAILS, &[number, kind as u8, qualifier.0]);
        c.put(Tag::DEVICE_IDENTITIES, &[Device::Uicc as u8, destination as u8]);
        c
    }

    /// Adds a data object, comprehension required.
    pub fn put(&mut self, tag: Tag, value: &[u8]) {
        self.put_raw(tag.0 | Tag::COMPREHENSION_REQUIRED, value);
    }

    /// Adds a data object the terminal may ignore.
    pub fn put_optional(&mut self, tag: Tag, value: &[u8]) {
        self.put_raw(tag.0, value);
    }

    fn put_raw(&mut self, tag: u8, value: &[u8]) {
        let len = value.len();
        if self.too_long || len > Self::OBJECT_MAX || self.value.len() + 1 + tlv::len_size(len) + len > Self::VALUE_MAX
        {
            self.too_long = true;
            return;
        }
        self.value.push(tag);
        tlv::encode_len(&mut self.value, len);
        self.value.extend_from_slice(value);
    }

    /// A data object did not fit.
    pub fn is_too_long(&self) -> bool {
        self.too_long
    }

    pub fn kind(&self) -> CommandType {
        self.kind
    }

    /// The command number of its command details.
    pub fn number(&self) -> u8 {
        // the first data object: COMMAND_DETAILS, 3 bytes, the number first
        self.value.get(2).copied().unwrap_or(0)
    }

    pub fn qualifier(&self) -> Qualifier {
        self.qualifier
    }

    /// The command (its D0 template); None if it is too long.
    pub fn encode(&self) -> Option<Vec<u8>> {
        (!self.too_long).then(|| tlv::tlv(Template::ProactiveCommand.tag(), &self.value))
    }
}

/// A facility of the terminal: its byte and bit in the TERMINAL PROFILE
/// (TS 102 223 5.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Facility {
    byte: usize,
    mask: u8,
}

impl Facility {
    pub const MENU_SELECTION: Facility = Facility { byte: 0, mask: 0x08 };
    pub const UCS2_DISPLAY: Facility = Facility { byte: 1, mask: 0x40 };
    pub const DISPLAY_TEXT: Facility = Facility { byte: 2, mask: 0x01 };
    pub const GET_INPUT: Facility = Facility { byte: 2, mask: 0x04 };
    pub const POLL_INTERVAL: Facility = Facility { byte: 2, mask: 0x20 };
    pub const POLLING_OFF: Facility = Facility { byte: 2, mask: 0x40 };
    pub const SELECT_ITEM: Facility = Facility { byte: 3, mask: 0x01 };
    pub const SET_UP_MENU: Facility = Facility { byte: 3, mask: 0x20 };
    pub const SET_UP_EVENT_LIST: Facility = Facility { byte: 4, mask: 0x01 };
}

/// The TERMINAL PROFILE of a card session (TS 102 223 5.2), whole: the
/// toolkit applets read any of its bytes (TerminalProfile.check).
#[derive(Clone, Default, Debug)]
pub struct TerminalProfile(Vec<u8>);

impl TerminalProfile {
    /// The bytes kept: as many as a command carries.
    pub const MAX: usize = 255;

    pub fn new(profile: &[u8]) -> TerminalProfile {
        TerminalProfile(profile[..profile.len().min(Self::MAX)].to_vec())
    }

    pub fn supports(&self, facility: Facility) -> bool {
        self.0.get(facility.byte).is_some_and(|&b| b & facility.mask != 0)
    }

    /// The terminal has the card's menu: SET UP MENU and the menu selection.
    pub fn has_menus(&self) -> bool {
        self.supports(Facility::SET_UP_MENU) && self.supports(Facility::MENU_SELECTION)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The general result of a TERMINAL RESPONSE (TS 102 223 8.12).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GeneralResult(pub u8);

impl GeneralResult {
    pub const SESSION_TERMINATED_BY_USER: GeneralResult = GeneralResult(0x10);
    pub const BACKWARD_MOVE: GeneralResult = GeneralResult(0x11);
    pub const NO_RESPONSE_FROM_USER: GeneralResult = GeneralResult(0x12);
    pub const HELP_REQUIRED: GeneralResult = GeneralResult(0x13);

    /// '0x': the command was performed (perhaps with a partial comprehension,
    /// missing information, ...).
    pub fn is_performed(self) -> bool {
        self.0 < GeneralResult::SESSION_TERMINATED_BY_USER.0
    }

    /// The user ended the session, went back, or did not answer.
    pub fn is_user_ending(self) -> bool {
        matches!(self, Self::SESSION_TERMINATED_BY_USER | Self::BACKWARD_MOVE | Self::NO_RESPONSE_FROM_USER)
    }
}
