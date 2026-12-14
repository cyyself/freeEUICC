//! The card on a line-based protocol, a subset of esp32-euicc's
//! host/euicc_shell.py (without its CONSOLE, HEAP and raw `!` commands): one
//! command a line, one answer a line.  The card's changes are written after
//! each command, so a shell that is killed loses none.
//!
//! ```text
//!   <hex APDU>   the response APDU as hex ('61xx' / '6Cxx' as a T=0 reader passes them)
//!   RESET        a new session of the interface: the ATR (the terminal: a card reset;
//!                a host interface: and no terminal session goes on)
//!   IF <n>       the interface of the next commands: 0 the terminal, 1 and 2 hosts: OK
//!   TICK         write the file system's changes if they are due: OK
//!   FLUSH        write what is not stored yet: OK
//!   EID          the EID
//!   JAVACARD     1 if the card runs Java Card applets (built with rjcvm), else 0
//!   STATUS       the profiles to the log (standard error): OK
//!   QUIT         the end (as the end of the input)
//! ```
//!
//! A line that is none of them is answered "ERR ...".

use std::io::{self, BufRead, Write};

use freeeuicc::transport::Interface;

use crate::Card;

/// Answer the commands of `input` on `output` until QUIT or the end of the input.
pub fn run(card: &mut Card, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut iface = Interface::Terminal;
    for line in input.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let answer = match line {
            "QUIT" => break,
            "RESET" => hex(&{
                if iface != Interface::Terminal {
                    card.power_off();
                }
                card.reset(iface);
                card.atr()
            }),
            "TICK" => {
                card.tick();
                String::from("OK")
            }
            "FLUSH" => {
                card.flush();
                String::from("OK")
            }
            "EID" => card.eid(),
            "JAVACARD" => String::from(if freeeuicc::HAS_JAVACARD { "1" } else { "0" }),
            "STATUS" => {
                card.log_status();
                String::from("OK")
            }
            _ => match line.strip_prefix("IF ").map(str::trim) {
                Some(n) => match n.parse().ok().and_then(Interface::from_index) {
                    Some(i) => {
                        iface = i;
                        String::from("OK")
                    }
                    None => format!("ERR no interface {n}"),
                },
                None => match unhex(line) {
                    Some(capdu) if capdu.len() >= 4 => hex(&card.transceive(iface, &capdu)),
                    _ => format!("ERR not a command: {line}"),
                },
            },
        };
        card.flush(); // (nothing if nothing changed)
        writeln!(output, "{answer}")?;
        output.flush()?;
    }
    card.flush();
    Ok(())
}

/// Bytes as upper-case hex digits.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02X}")).collect()
}

/// Hex digits (spaces between them allowed) as bytes.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return None;
    }
    digits.chunks(2).map(|p| std::str::from_utf8(p).ok().and_then(|p| u8::from_str_radix(p, 16).ok())).collect()
}
