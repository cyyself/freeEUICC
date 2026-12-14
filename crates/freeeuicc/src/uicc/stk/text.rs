//! The texts of the card's proactive commands: the GSM default alphabet
//! (3GPP TS 23.038), UCS-2 and the alpha identifier coding (ETSI TS 102 221
//! annex A).

use alloc::vec::Vec;

/// The first byte of an alpha identifier in UCS-2 (TS 102 221 annex A.1).
pub(super) const ALPHA_UCS2: u8 = 0x80;
/// ... in UCS-2 characters of one page: '81', the number of characters, the
/// page (A.2), the characters of one byte each.
const ALPHA_UCS2_PAGE: u8 = 0x81;
/// ... '82', the number of characters, the base of two bytes (A.3), the
/// characters.
const ALPHA_UCS2_BASE: u8 = 0x82;

/// The GSM 7-bit escape to the extension table (TS 23.038 6.2.1.1).
const GSM_ESCAPE: u8 = 0x1B;

/// A character that is the same in ASCII and in the GSM default alphabet.
pub(super) fn gsm_safe(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'\n' || ((b' '..=b'?').contains(&c) && c != b'$')
}

fn all_gsm_safe(s: &[u8]) -> bool {
    s.iter().all(|&c| gsm_safe(c))
}

/// UTF-8 as UCS-2 code units: characters beyond the Basic Multilingual Plane,
/// stray and truncated sequences become '?' (the continuation bytes are not
/// checked).
pub(super) fn ucs2(s: &[u8]) -> Ucs2<'_> {
    Ucs2 { rest: s }
}

/// The iterator of [`ucs2`].
pub(super) struct Ucs2<'a> {
    rest: &'a [u8],
}

impl Iterator for Ucs2<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        let s = self.rest;
        let &c = s.first()?;
        let continuation = |i: usize| u16::from(s[i] & 0x3F);
        let (unit, len) = if c < 0x80 {
            (u16::from(c), 1)
        } else if c & 0xE0 == 0xC0 && s.len() > 1 {
            (u16::from(c & 0x1F) << 6 | continuation(1), 2)
        } else if c & 0xF0 == 0xE0 && s.len() > 2 {
            (u16::from(c & 0x0F) << 12 | continuation(1) << 6 | continuation(2), 3)
        } else if c & 0xF8 == 0xF0 {
            (u16::from(b'?'), 4)
        } else {
            (u16::from(b'?'), 1)
        };
        self.rest = s.get(len..).unwrap_or(&[]);
        Some(unit)
    }
}

/// At most `max_chars` characters of `s` in UCS-2, big endian.
fn ucs2_bytes(s: &[u8], max_chars: usize, out: &mut Vec<u8>) {
    out.extend(ucs2(s).take(max_chars).flat_map(u16::to_be_bytes));
}

/// An alpha identifier or item text (TS 102 221 annex A): the characters
/// the GSM default alphabet shares with ASCII, others as '?' (one per UTF-8
/// sequence), or '80' + UCS-2 when that is needed and the terminal displays
/// it (`ucs2_display`); at most `max_chars` characters.
pub(super) fn alpha(s: &[u8], max_chars: usize, ucs2_display: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if all_gsm_safe(s) || !ucs2_display {
        let mut i = 0;
        while i < s.len() && out.len() < max_chars {
            let mut c = s[i];
            if c >= 0x80 {
                while s.get(i + 1).is_some_and(|&n| n & 0xC0 == 0x80) {
                    i += 1;
                }
                c = b'?';
            }
            out.push(if gsm_safe(c) && c != b'\n' { c } else { b'?' });
            i += 1;
        }
        return out;
    }
    out.push(ALPHA_UCS2);
    ucs2_bytes(s, max_chars, &mut out);
    out
}

/// An alpha identifier (TS 102 221 annex A) shortened to at most `max`
/// bytes, as it was coded, still a valid one: whole UCS-2 characters ('80'),
/// the number of characters of '81' and '82' with them, no GSM escape
/// without the character it introduces.
pub(super) fn shorten_alpha(text: &[u8], max: usize) -> Vec<u8> {
    if text.len() <= max {
        return text.to_vec();
    }
    /// where '81' and '82' have the number of characters
    const COUNT_AT: usize = 1;
    let header = match text.first() {
        Some(&ALPHA_UCS2) => return text[..1 + ((max.max(1) - 1) & !1)].to_vec(),
        Some(&ALPHA_UCS2_PAGE) => 3,
        Some(&ALPHA_UCS2_BASE) => 4,
        _ => 0,
    };
    if max < header {
        return Vec::new();
    }
    let mut out = text[..max].to_vec();
    if out.len() > header && out.last() == Some(&GSM_ESCAPE) {
        out.pop(); // the escape without its character
    }
    if header != 0 {
        out[COUNT_AT] = (out.len() - header) as u8;
    }
    out
}
