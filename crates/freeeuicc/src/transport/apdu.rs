//! The APDU level of the card's interfaces: what a T=0 reader exposes to
//! PC/SC tools and LPAs (ISO/IEC 7816-4, ETSI TS 102 221 7.3): a case 4
//! command's response announced with '61xx' and fetched with GET RESPONSE, a
//! case 2 command with a wrong Le answered '6Cxx' and re-issued.  Each
//! interface keeps its pending answers per logical channel ([`State`]).

use alloc::vec::Vec;

use crate::apdu::{Ins, Response, Sw};
use crate::logw;
use crate::transport::Interface;

/// Largest response data of the core (ES10 notification lists).
const EUICC_RSP_BUF_SIZE: usize = 16384;
/// The most a command's response APDU may be: the largest response data and
/// SW1 SW2.
pub(crate) const RESPONSE_MAX: usize = EUICC_RSP_BUF_SIZE + 2;
/// The most response data a short APDU carries (Le = 0: 256 bytes).
pub(crate) const LE_MAX: usize = 256;
/// Answers up to this size (an Le of 256 and SW1 SW2) are kept without heap,
/// even when it is exhausted.
const INLINE_MAX: usize = LE_MAX + 2;
/// Pending responses per interface, one per logical channel with an answer
/// waiting; a pending answer is never evicted by another channel.
const SLOTS: usize = 8;

/// SW1 of '61xx': response bytes are available for GET RESPONSE.
pub(crate) const SW1_BYTES_AVAILABLE: u8 = 0x61;

/// CLA b7: a further interindustry class (ISO/IEC 7816-4 5.4.1).
const CLA_FURTHER_INTERINDUSTRY: u8 = 0x40;
/// The channel bits of a further interindustry class: channels 4 to 19.
const CLA_FURTHER_CHANNEL: u8 = 0x0F;
/// The channel bits of a first interindustry class: channels 0 to 3.
const CLA_FIRST_CHANNEL: u8 = 0x03;
/// The first channel of a further interindustry class.
const FURTHER_CHANNEL_BASE: u8 = 4;

/// The logical channel a class byte names (ISO/IEC 7816-4 5.4.1).
fn channel_of(cla: u8) -> u8 {
    if cla & CLA_FURTHER_INTERINDUSTRY != 0 {
        FURTHER_CHANNEL_BASE + (cla & CLA_FURTHER_CHANNEL)
    } else {
        cla & CLA_FIRST_CHANNEL
    }
}

/// '61xx': `n` more bytes for GET RESPONSE ('6100': 256 or more).
fn bytes_available(n: usize) -> Sw {
    Sw::bytes_available(u8::try_from(n).unwrap_or(0))
}

/// '6Cxx': the command again with Le = `n` (less than 256).
fn wrong_le(n: usize) -> Sw {
    Sw::wrong_le(u8::try_from(n).unwrap_or(0))
}

/// A command header: CLA INS P1 P2 P3, P3 Lc or Le (ISO/IEC 7816-4 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub(crate) cla: u8,
    pub(crate) ins: Ins,
    pub(crate) p1: u8,
    pub(crate) p2: u8,
    /// Lc or Le, which the header does not tell (see [`CommandData`])
    pub(crate) p3: u8,
}

impl Header {
    /// The length of a header.
    pub(crate) const LEN: usize = 5;

    pub(crate) fn to_bytes(self) -> [u8; Header::LEN] {
        [self.cla, self.ins.0, self.p1, self.p2, self.p3]
    }

    /// CLA INS P1 P2: what a command re-issued after '6Cxx' repeats.
    fn command(&self) -> [u8; 4] {
        [self.cla, self.ins.0, self.p1, self.p2]
    }

    fn channel(&self) -> u8 {
        channel_of(self.cla)
    }

    /// P3 as Le: 0 means 256.
    fn le(&self) -> usize {
        if self.p3 != 0 {
            usize::from(self.p3)
        } else {
            LE_MAX
        }
    }
}

/// What P3 of a command header is: a header alone cannot tell case 2 from
/// case 3 (ISO/IEC 7816-3 12.2, the compact command scripts of ETSI TS 102
/// 226), the card has to know its commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandData {
    /// No command data: P3 is Le (case 2) or 0 (case 1).
    None,
    /// P3 is Lc: the data follows (case 3 / 4).
    Lc,
    /// Only the applet the command goes to can tell.
    OnDemand,
}

/// The core as [`transceive`] sees it; implemented by [`crate::Euicc`].
pub(crate) trait ApduCard {
    /// The GET RESPONSE state of the card's interfaces.
    fn response_state(&mut self) -> &mut State;
    /// The interface the current command arrived on.
    fn interface(&self) -> Interface;
    /// One command APDU (short, case 1-4; case 3/4 as header, Lc and data):
    /// its response APDU, at most `max` bytes with SW1 SW2.
    fn process_apdu(&mut self, capdu: &[u8], max: usize) -> Response;
}

// ------------------------------------------------------------------ state

/// The answer of a command kept for GET RESPONSE: inline if it is short.
#[allow(clippy::large_enum_variant)] // the inline answer is the point: no heap for it
enum Kept {
    Inline {
        bytes: [u8; INLINE_MAX],
        len: usize,
    },
    /// a longer answer, freed once delivered
    Heap(Vec<u8>),
}

impl Kept {
    fn new(answer: Vec<u8>) -> Kept {
        if answer.len() > INLINE_MAX {
            return Kept::Heap(answer);
        }
        let mut bytes = [0; INLINE_MAX];
        bytes[..answer.len()].copy_from_slice(&answer);
        Kept::Inline { bytes, len: answer.len() }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Kept::Inline { bytes, len } => &bytes[..*len],
            Kept::Heap(v) => v,
        }
    }
}

/// The answer a logical channel has waiting.
struct Waiting {
    channel: u8,
    answer: Kept,
    /// bytes of the answer delivered already
    delivered: usize,
    /// the status word that ends the answer
    sw: Sw,
    /// CLA INS P1 P2 of a case 2 command answered with '6Cxx': re-issued with
    /// Le = the answer's length, it gets the answer without being executed
    /// again
    reissue: Option<[u8; 4]>,
}

impl Waiting {
    fn new(channel: u8, answer: Vec<u8>, sw: Sw) -> Waiting {
        Waiting { channel, answer: Kept::new(answer), delivered: 0, sw, reissue: None }
    }

    fn len(&self) -> usize {
        self.answer.as_slice().len()
    }

    fn remaining(&self) -> usize {
        self.len() - self.delivered
    }

    fn is_reissue_of(&self, header: &Header) -> bool {
        self.reissue == Some(header.command()) && header.le() == self.len()
    }
}

/// The answers waiting on one interface, at most one per logical channel.
#[derive(Default)]
struct Slots([Option<Waiting>; SLOTS]);

impl Slots {
    fn find(&self, channel: u8) -> Option<usize> {
        self.0.iter().position(|w| w.as_ref().is_some_and(|w| w.channel == channel))
    }

    /// The slot for a new command on `channel`: its own (the new command
    /// cancels the answer waiting), else a free one; None if every slot holds
    /// another channel's unread answer.
    fn claim(&mut self, channel: u8) -> Option<usize> {
        let i = self.find(channel).or_else(|| self.0.iter().position(Option::is_none))?;
        self.0[i] = None;
        Some(i)
    }

    fn put(&mut self, slot: usize, answer: Waiting) {
        self.0[slot] = Some(answer);
    }

    fn clear(&mut self) {
        self.0.iter_mut().for_each(|w| *w = None);
    }

    /// GET RESPONSE of `le` bytes of the answer waiting on `channel`; None if
    /// there is none.
    fn get_response(&mut self, channel: u8, le: usize) -> Option<Response> {
        let slot = self.find(channel).map(|i| &mut self.0[i])?;
        let w = slot.as_mut()?;
        let available = w.remaining();
        if le > available {
            return Some(Response::status(wrong_le(available)));
        }
        w.reissue = None; // fetched by GET RESPONSE: no longer for a re-issue after 6Cxx
        let data = w.answer.as_slice()[w.delivered..w.delivered + le].to_vec();
        w.delivered += le;
        let left = available - le;
        if left != 0 {
            return Some(Response { data, sw: bytes_available(left) });
        }
        let sw = w.sw;
        *slot = None;
        Some(Response { data, sw })
    }

    /// The answer of a command re-issued after '6Cxx', delivered; None if
    /// `header` is not such a command.
    fn take_reissued(&mut self, header: &Header) -> Option<Response> {
        let slot = self.find(header.channel()).map(|i| &mut self.0[i])?;
        if !slot.as_ref().is_some_and(|w| w.is_reissue_of(header)) {
            return None;
        }
        let w = slot.take()?;
        Some(Response { data: w.answer.as_slice().to_vec(), sw: w.sw })
    }
}

/// The GET RESPONSE / '6Cxx' state of every interface; the core owns one.
///
/// Per logical channel: several answers can wait on one interface, so that
/// e.g. a STATUS on channel 0 does not destroy a long ISD-R response pending
/// on channel 1.  The slots are allocated when the card starts; the state is
/// cheap to move.
#[derive(Default)]
pub struct State {
    interfaces: Vec<Slots>,
}

impl State {
    /// The slots of every interface (allocated once).
    pub(crate) fn alloc(&mut self) {
        if self.interfaces.is_empty() {
            self.interfaces = Interface::ALL.iter().map(|_| Slots::default()).collect();
        }
    }

    /// Drop the pending responses of `iface` (card reset, interface reset).
    pub(crate) fn clear(&mut self, iface: Interface) {
        if let Some(slots) = self.interfaces.get_mut(iface.index()) {
            slots.clear();
        }
    }

    /// Drop the answer waiting on logical channel `channel` of `iface`: the
    /// channel was closed, or opened again (a later use must not read it).
    pub(crate) fn clear_channel(&mut self, iface: Interface, channel: u8) {
        if let Some(slots) = self.interfaces.get_mut(iface.index()) {
            if let Some(i) = slots.find(channel) {
                slots.0[i] = None;
            }
        }
    }

    fn slots(&mut self, iface: Interface) -> &mut Slots {
        self.alloc();
        &mut self.interfaces[iface.index()]
    }
}

/// One command as a T=0 reader passes it: `data` is the command data when P3
/// is Lc.  The answer's data is that of a case 2 command; empty if only SW1
/// SW2 is answered.
fn command<C: ApduCard + ?Sized>(card: &mut C, header: &Header, data: Option<&[u8]>) -> Response {
    let channel = header.channel();
    let le = header.le();
    let iface = card.interface();
    let slots = card.response_state().slots(iface);

    if data.is_none() {
        // GET RESPONSE: the pending response of this logical channel.  With
        // nothing pending it is an ordinary command: an applet selected on the
        // channel gets it (as on the commercial reference card), else the card
        // answers 6985.
        if header.ins == Ins::GET_RESPONSE {
            if let Some(answer) = slots.get_response(channel, le) {
                return answer;
            }
        }
        // re-issued command after 6Cxx: deliver the kept response
        if let Some(answer) = slots.take_reissued(header) {
            return answer;
        }
    }

    // a new command on a channel cancels its pending response
    let Some(slot) = slots.claim(channel) else {
        logw!("no response buffer free (answers pending on other channels)");
        return Response::status(Sw::NOT_ENOUGH_MEMORY); // not executed: the other channels' answers stay
    };
    let mut capdu = [0u8; Header::LEN + LE_MAX];
    capdu[..Header::LEN].copy_from_slice(&header.to_bytes());
    let data = data.map(|d| &d[..d.len().min(usize::from(header.p3))]);
    let len = Header::LEN + data.map_or(0, <[u8]>::len);
    if let Some(d) = data {
        capdu[Header::LEN..len].copy_from_slice(d);
    }
    let Response { data: answer, sw } = card.process_apdu(&capdu[..len], RESPONSE_MAX);
    let has_data = data.is_some();
    let n = answer.len();
    if n == 0 {
        return Response::status(sw);
    }

    let slots = card.response_state().slots(iface);
    if has_data {
        // case 4: the response by GET RESPONSE
        slots.put(slot, Waiting::new(channel, answer, sw));
        return Response::status(bytes_available(n));
    }
    // case 2
    if n == le {
        return Response { data: answer, sw };
    }
    if n < le {
        let mut w = Waiting::new(channel, answer, sw);
        w.reissue = Some(header.command());
        slots.put(slot, w);
        return Response::status(wrong_le(n));
    }
    if n <= LE_MAX {
        // more data than requested, all of it fits one GET RESPONSE: announced
        // with 61xx, nothing sent yet (as the commercial reference card's JCRE
        // does)
        slots.put(slot, Waiting::new(channel, answer, sw));
        return Response::status(bytes_available(n));
    }
    // more than 256 bytes: Le bytes now, the rest by GET RESPONSE
    let first = answer[..le].to_vec();
    let mut w = Waiting::new(channel, answer, sw);
    w.delivered = le;
    slots.put(slot, w);
    Response { data: first, sw: bytes_available(n - le) }
}

/// One command APDU with what a T=0 reader exposes (61xx, 6Cxx, GET
/// RESPONSE), on the current interface ([`ApduCard::interface`]): the card as
/// PC/SC tools and LPAs see a card through a T=0 reader.  The response APDU is
/// at most `max` bytes ('6F00' if it does not fit); None if `max` has no room
/// for SW1 SW2.
pub(crate) fn transceive<C: ApduCard + ?Sized>(card: &mut C, capdu: &[u8], max: usize) -> Option<Response> {
    if max < 2 {
        return None;
    }
    let &[cla, ins, p1, p2, ref rest @ ..] = capdu else {
        return Some(Response::status(Sw::WRONG_LENGTH));
    };
    // case 1 (4 bytes) as P3 = 0
    let p3 = rest.first().copied().unwrap_or(0);
    let header = Header { cla, ins: Ins(ins), p1, p2, p3 };
    // case 3 / 4: Lc data bytes, and Le for case 4 (what a T=0 reader does not send);
    // anything else (an extended length, bytes beyond Le) is no short APDU
    let data = match rest.get(1..) {
        Some(d) if !d.is_empty() => {
            let lc = usize::from(p3);
            if lc == 0 || !(d.len() == lc || d.len() == lc + 1) {
                return Some(Response::status(Sw::WRONG_LENGTH));
            }
            Some(&d[..lc])
        }
        _ => None,
    };
    let response = command(card, &header, data);
    if response.data.len() + 2 > max {
        return Some(Response::status(Sw::UNKNOWN));
    }
    Some(response)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;
    use std::string::String;

    /// A response APDU as data and status word.
    pub(crate) fn response_of(mut apdu: Vec<u8>) -> Response {
        let n = apdu.len();
        assert!(n >= 2, "a response APDU has SW1 SW2");
        let sw = Sw::new(apdu[n - 2], apdu[n - 1]);
        apdu.truncate(n - 2);
        Response { data: apdu, sw }
    }

    /// A small card behind [`transceive`]: canned answers by command.
    pub(crate) struct FakeCard {
        pub(crate) state: State,
        pub(crate) iface: Interface,
        /// (command prefix, answer); first match wins
        pub(crate) canned: Vec<(Vec<u8>, Vec<u8>)>,
        pub(crate) calls: Vec<Vec<u8>>,
    }

    impl FakeCard {
        pub(crate) fn new() -> Self {
            FakeCard { state: State::default(), iface: Interface::Terminal, canned: Vec::new(), calls: Vec::new() }
        }
        pub(crate) fn answer(&mut self, prefix: &str, resp: &str) {
            self.canned.push((hex::decode(prefix).unwrap(), hex::decode(resp).unwrap()));
        }
    }

    impl ApduCard for FakeCard {
        fn response_state(&mut self) -> &mut State {
            &mut self.state
        }
        fn interface(&self) -> Interface {
            self.iface
        }
        fn process_apdu(&mut self, c: &[u8], max: usize) -> Response {
            assert_eq!(max, RESPONSE_MAX);
            if c.len() >= 2 && c[1] == 0xC0 {
                // GET RESPONSE with nothing pending reaches the card: the UICC answers
                // 6985 (uicc.rs) when no applet is selected
                return Response::status(Sw::CONDITIONS_NOT_SATISFIED);
            }
            self.calls.push(c.to_vec());
            let out: Vec<u8> = if let Some((_, a)) = self.canned.iter().find(|(p, _)| c.starts_with(p)) {
                if a == &[0xEE] {
                    // a long answer: 300 bytes
                    let mut v: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
                    v.extend_from_slice(&[0x90, 0x00]);
                    v
                } else {
                    a.clone()
                }
            } else {
                vec![0x6D, 0x00]
            };
            response_of(out)
        }
    }

    /// The response APDU of `capdu`, room for 20000 bytes.
    pub(crate) fn x(card: &mut FakeCard, capdu: &str) -> Vec<u8> {
        transceive(card, &hex::decode(capdu).unwrap(), 20000).unwrap().to_bytes()
    }

    #[test]
    fn apdu_level() {
        let mut c = FakeCard::new();
        c.answer("00A40004023F00", &(String::from("62") + &"11".repeat(0x1F) + "9000"));
        c.answer("00A4000C022FE2", "9000");
        c.answer("00B0000000", "981010325476981032549000");
        c.answer("00B000000A", "981010325476981032549000");
        c.answer("0070000001", "019000");
        c.answer("81E2910006", &(String::from("BF3E125A10") + &"89".repeat(16) + "9000"));
        // SELECT MF, FCP -> 61xx
        let r = x(&mut c, "00A40004023F00");
        assert_eq!(r, [0x61, 0x20]);
        // GET RESPONSE with wrong Le -> 6Cxx
        assert_eq!(x(&mut c, "00C0000000"), [0x6C, 0x20]);
        assert_eq!(x(&mut c, "00C0000040"), [0x6C, 0x20]); // le > avail
        let r = x(&mut c, "00C0000020");
        assert_eq!(r.len(), 0x22);
        assert_eq!(r[0], 0x62);
        assert_eq!(&r[0x20..], [0x90, 0x00]);
        // nothing pending any more
        assert_eq!(x(&mut c, "00C0000020"), [0x69, 0x85]);
        assert_eq!(x(&mut c, "00A4000C022FE2"), [0x90, 0x00]);
        // READ BINARY with Le=0 -> 6C0A, re-issue delivers the kept answer
        assert_eq!(x(&mut c, "00B0000000"), [0x6C, 0x0A]);
        let n = c.calls.len();
        let r = x(&mut c, "00B000000A");
        assert_eq!(r.len(), 12);
        assert_eq!(c.calls.len(), n, "the re-issued command is not executed again");
        // case 1 (4 bytes) works as P3 = 0
        assert_eq!(x(&mut c, "00B00000"), [0x6C, 0x0A]);
        // channel 1: the answer survives a command on channel 0
        assert_eq!(x(&mut c, "0070000001"), [0x01, 0x90, 0x00]);
        assert_eq!(x(&mut c, "81E2910006BF3E035C015A"), [0x61, 0x15]);
        assert_eq!(x(&mut c, "00A4000C022FE2"), [0x90, 0x00]);
        assert_eq!(x(&mut c, "00C0000015"), [0x69, 0x85]);
        let r = x(&mut c, "81C0000015");
        assert_eq!(r.len(), 0x17);
        assert_eq!(&r[..5], [0xBF, 0x3E, 0x12, 0x5A, 0x10]);
        // wrong lengths: short data, data beyond Le, an extended length
        assert_eq!(x(&mut c, "00B0"), [0x67, 0x00]);
        assert_eq!(x(&mut c, "00D6000004AABB"), [0x67, 0x00]);
        assert_eq!(x(&mut c, "00A40004023F00AABBCC"), [0x67, 0x00]);
        assert_eq!(x(&mut c, "00A40004023F000000"), [0x67, 0x00]);
        assert_eq!(x(&mut c, "00A40000000002"), [0x67, 0x00]);
        // case 4 with Le: as without it (a T=0 reader drops Le)
        c.answer("00A4000C02", "9000");
        assert_eq!(x(&mut c, "00A4000C022FE200"), [0x90, 0x00]);
        // the response does not fit
        c.answer("00B2", "0102039000");
        let mut read = |max| transceive(&mut c, &hex::decode("00B2010403").unwrap(), max).map(|r| r.to_bytes());
        assert_eq!(read(5).map(|r| r.len()), Some(5));
        assert_eq!(read(4), Some(vec![0x6F, 0x00]));
        assert_eq!(read(1), None);
    }

    #[test]
    fn long_answers() {
        let mut c = FakeCard::new();
        c.answer("00CA", "EE"); // 300 bytes + 9000
        c.answer("80E2", "EE");
        // case 2, Le=0 (256): 256 bytes then 61 2C
        let r = x(&mut c, "00CA000000");
        assert_eq!(r.len(), 258);
        assert_eq!(&r[256..], [0x61, 44]);
        assert_eq!(r[255], 255);
        let r = x(&mut c, "00C000002C");
        assert_eq!(r.len(), 46);
        assert_eq!(r[0], 0);
        assert_eq!(&r[44..], [0x90, 0x00]);
        // case 4: 61 00 (more than 255), GET RESPONSE 256, then the rest
        assert_eq!(x(&mut c, "80E2910001AA"), [0x61, 0x00]);
        assert_eq!(x(&mut c, "00C0000000").len(), 258);
        assert_eq!(x(&mut c, "00C0000000"), [0x6C, 44]);
        let r = x(&mut c, "00C000002C");
        assert_eq!(&r[44..], [0x90, 0x00]);
        // more than requested, case 2: Le bytes, rest via GET RESPONSE
        let r = x(&mut c, "00CA000010");
        assert_eq!(r.len(), 18);
        assert_eq!(&r[16..], [0x61, 0x00]);
    }

    #[test]
    fn slots_per_channel() {
        let mut c = FakeCard::new();
        for cla in ["80", "81", "82", "83", "C0", "C1", "C2", "C3", "C4"] {
            c.answer(&(std::string::String::from(cla) + "E2"), "0102039000");
        }
        // eight channels (the card's) with answers waiting: a ninth command is refused
        for cla in [0x80, 0x81, 0x82, 0x83, 0xC0, 0xC1, 0xC2, 0xC3] {
            let cmd = std::format!("{cla:02X}E2910001AA");
            assert_eq!(x(&mut c, &cmd), [0x61, 0x03]);
        }
        assert_eq!(x(&mut c, "C4E2910001AA"), [0x6A, 0x84]);
        // the waiting answers are intact; a new command on a channel replaces its own
        assert_eq!(x(&mut c, "83E2910001AA"), [0x61, 0x03]);
        assert_eq!(x(&mut c, "01C0000003"), [1, 2, 3, 0x90, 0x00]);
        assert_eq!(x(&mut c, "C4E2910001AA"), [0x61, 0x03]);
        assert_eq!(x(&mut c, "44C0000003"), [1, 2, 3, 0x90, 0x00]);
        assert_eq!(x(&mut c, "40C0000003"), [1, 2, 3, 0x90, 0x00]);
        // interfaces are separate
        c.iface = Interface::HostA;
        assert_eq!(x(&mut c, "00C0000003"), [0x69, 0x85]);
        c.iface = Interface::Terminal;
        assert_eq!(x(&mut c, "00C0000003"), [1, 2, 3, 0x90, 0x00]);
        c.state.clear(Interface::Terminal);
        assert_eq!(x(&mut c, "02C0000003"), [0x69, 0x85]);
    }
}
