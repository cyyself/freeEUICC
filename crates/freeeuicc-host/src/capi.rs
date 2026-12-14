//! The C interface (include/freeeuicc.h): one card per process.  A panic of
//! the card does not cross into C: the call fails instead.

use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Mutex;

use freeeuicc::platform::Level;
use freeeuicc::transport::Interface;

use crate::{Card, NewIdentity, Options};

/// The card, used under the mutex only.
struct Held(Card);

// SAFETY: the card is used by one thread at a time (under the mutex); it holds
// no thread-bound state (no thread locals, nothing shared outside it).
unsafe impl Send for Held {}

static CARD: Mutex<Option<Held>> = Mutex::new(None);

/// A new card gets the SGP.26 test identity (else an EID of its own).
const FLAG_SGP26: c_int = 1;

/// `f` on the card; `none` without one, or if the card panicked.
fn with_card<R>(none: R, f: impl FnOnce(&mut Card) -> R) -> R {
    let mut card = CARD.lock().unwrap_or_else(|e| e.into_inner());
    let Some(held) = card.as_mut() else { return none };
    match catch_unwind(AssertUnwindSafe(|| f(&mut held.0))) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("freeeuicc: the card failed (a panic): it is closed");
            // (dropping it would flush state of a card that failed: leaked instead)
            if let Some(h) = card.take() {
                std::mem::forget(h);
            }
            none
        }
    }
}

fn interface(iface: c_int) -> Option<Interface> {
    usize::try_from(iface).ok().and_then(Interface::from_index)
}

/// Open the card of `state_dir` (made if new); `flags`: FREEEUICC_SGP26;
/// `log`: 0 errors .. 3 debug.  0, or -1 (the reason on standard error): a
/// card is open already, the directory is another process's card, ...
///
/// # Safety
/// `state_dir` is a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn freeeuicc_open(state_dir: *const c_char, flags: c_int, log: c_int) -> c_int {
    if state_dir.is_null() {
        return -1;
    }
    // SAFETY: the caller's NUL-terminated string.
    let dir = unsafe { CStr::from_ptr(state_dir) };
    let options = Options {
        state: PathBuf::from(dir.to_string_lossy().into_owned()),
        identity: if flags & FLAG_SGP26 != 0 { NewIdentity::Sgp26 } else { NewIdentity::Own },
        default_dp: String::new(),
        log: u8::try_from(log).ok().and_then(|l| Level::try_from(l).ok()).unwrap_or(Level::Warn),
    };
    let mut card = CARD.lock().unwrap_or_else(|e| e.into_inner());
    if card.is_some() {
        eprintln!("freeeuicc: a card is open already");
        return -1;
    }
    match catch_unwind(|| Card::open(&options)) {
        Ok(Ok(c)) => {
            *card = Some(Held(c));
            0
        }
        Ok(Err(e)) => {
            eprintln!("freeeuicc: {e}");
            -1
        }
        Err(_) => -1,
    }
}

/// Write what is not stored yet and close the card.
#[no_mangle]
pub extern "C" fn freeeuicc_close() {
    let held = CARD.lock().unwrap_or_else(|e| e.into_inner()).take();
    if catch_unwind(AssertUnwindSafe(move || drop(held))).is_err() {
        eprintln!("freeeuicc: the card failed while it was closed");
    }
}

/// The ATR into `out` (at most `max` bytes): its length, 0 without a card.
///
/// # Safety
/// `out` has room for `max` bytes.
#[no_mangle]
pub unsafe extern "C" fn freeeuicc_atr(out: *mut u8, max: usize) -> usize {
    let atr = with_card(Vec::new(), |c| c.atr());
    // SAFETY: the caller's buffer of `max` bytes.
    unsafe { put(&atr, out, max) }
}

/// A new session on interface `iface` (0 the terminal: a card reset, and a
/// terminal session goes on; 1, 2 the hosts).
#[no_mangle]
pub extern "C" fn freeeuicc_reset(iface: c_int) {
    if let Some(i) = interface(iface) {
        with_card((), |c| c.reset(i));
    }
}

/// The terminal's session is over (it powered the card off).
#[no_mangle]
pub extern "C" fn freeeuicc_power_off() {
    with_card((), Card::power_off);
}

/// One command APDU on interface `iface`: the response APDU into `out` (at
/// most `max` bytes), its length; 0 without a card, for a bad interface or a
/// response longer than `max`.
///
/// # Safety
/// `capdu` holds `len` bytes, `out` has room for `max`.
#[no_mangle]
pub unsafe extern "C" fn freeeuicc_transceive(
    iface: c_int,
    capdu: *const u8,
    len: usize,
    out: *mut u8,
    max: usize,
) -> usize {
    let Some(i) = interface(iface) else { return 0 };
    if capdu.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffer of `len` bytes.
    let capdu = unsafe { std::slice::from_raw_parts(capdu, len) };
    let response = with_card(Vec::new(), |c| {
        let r = c.transceive(i, capdu);
        c.tick();
        r
    });
    // SAFETY: the caller's buffer of `max` bytes.
    unsafe { put(&response, out, max) }
}

/// Write the file system's changes if they are due (call it now and then).
#[no_mangle]
pub extern "C" fn freeeuicc_tick() {
    with_card((), Card::tick);
}

/// Write what is not stored yet.
#[no_mangle]
pub extern "C" fn freeeuicc_flush() {
    with_card((), Card::flush);
}

/// The EID: 32 digits and a NUL into `out` (33 bytes); 0, or -1 without a card
/// or without `out`.
///
/// # Safety
/// `out` has room for 33 bytes.
#[no_mangle]
pub unsafe extern "C" fn freeeuicc_eid(out: *mut c_char) -> c_int {
    if out.is_null() {
        return -1;
    }
    let Some(eid) = with_card(None, |c| Some(c.eid())) else { return -1 };
    let mut b = eid.into_bytes();
    b.push(0);
    // SAFETY: the caller's buffer of 33 bytes.
    if unsafe { put(&b, out.cast(), 33) } == 0 {
        return -1;
    }
    0
}

/// `data` into `out` if it fits in `max` bytes: its length, else 0.
unsafe fn put(data: &[u8], out: *mut u8, max: usize) -> usize {
    if data.is_empty() || data.len() > max || out.is_null() {
        return 0;
    }
    // SAFETY: the caller's buffer of `max` bytes, `data` fits.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out, data.len()) };
    data.len()
}
