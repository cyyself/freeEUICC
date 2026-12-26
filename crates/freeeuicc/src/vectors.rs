//! The replay of recorded sessions (testdata/README.md): a vector file's lines
//! are commands to the card on the terminal interface, storage writes and
//! checks, card resets; each answer is compared with the recorded one.
//!
//! ```text
//!   <C-APDU hex> => <R-APDU hex>      a command on the terminal interface
//!   [rnd N] <line> => <answer>        only the first N bytes and the status compared
//!   W <key> <hex>|-                   write (or erase) a stored value
//!   FS <slot> <package>               the file system of a package stored in a slot
//!   K <key> => <hex>|-|#<len>:<sha256>  a stored value
//!   KS <slot>                         no other key of the slot is stored
//!   hash => <sha256>                  the presented file system (nodes and contents)
//!   init | restart                    a card on the stored state
//!   erase                             empty storage, then a card on it
//!   reset | prefresh | flush          card reset; REFRESH requested; storage written
//!   rmax <n>                          the most response bytes
//!   config ...                        the build of the card that recorded them
//! ```
//!
//! A crate built on this one replays its own vectors with lines of its own
//! (its console, its build options): [`Host`].

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::println;

use crate::platform::{plat, storage_get};
use crate::uicc::fs::{NodeId, NODE_SIZE};
use crate::{crypto, CCompat, Euicc};

/// What the replay of a vector file needs from its user.
pub trait Host {
    /// A card on the stored state ("init", "restart", "erase").
    fn boot(&mut self) -> Box<Euicc>;

    /// A line of the host's own (`words`: the line split at spaces): its
    /// answer to compare (Some(None): a line without answer); None if it is
    /// not the host's.  "erase" and "config" come here first too.
    fn line(&mut self, card: &mut Euicc, line: &str, words: &[&str]) -> Option<Option<String>> {
        let _ = (card, line, words);
        None
    }

    /// The storage keys of the host's own state, erased with the card's.
    fn keys(&self) -> &[&str] {
        &[]
    }
}

/// The card of [`crate::Config::default`].
pub struct DefaultHost;

impl Host for DefaultHost {
    fn boot(&mut self) -> Box<Euicc> {
        Box::new(Euicc::new(crate::Config::default()))
    }
    fn line(&mut self, _card: &mut Euicc, _line: &str, words: &[&str]) -> Option<Option<String>> {
        // the menu and the dummy profile of the C core's build: neither is in this card
        (words[0] == "config").then_some(None)
    }
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("hex {s}: {e}"))
}

/// A profile package of testdata/ (freeEUICC's).
pub fn package(name: &str) -> Vec<u8> {
    let p = format!("{}/../../testdata/{}.der", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

/// the storage keys of a slot (profile record, file system, AKA journal)
fn slot_keys(slot: i32) -> Vec<String> {
    let mut v: Vec<String> = ['m', 'F', 'f', 'q'].iter().map(|k| format!("p{slot}{k}")).collect();
    for g in ['A', 'B'] {
        for i in 0..256 {
            v.push(format!("p{slot}{g}{i:02X}"));
        }
    }
    v
}

/// Empty storage: the keys the card may write, and `more`.
pub fn erase_all(more: &[&str]) {
    crate::platform::testing::init();
    let p = plat();
    for s in 0..8 {
        slot_keys(s).iter().for_each(|k| _ = p.storage_erase(k));
    }
    for k in ["st", "ps", "nt", "jcs", "jtk", "jac", "idn", "selftest"].iter().chain(more) {
        p.storage_erase(k).unwrap();
    }
    (0..crate::javacard::JC_MAX_PKGS).for_each(|i| _ = p.storage_erase(&format!("jcp{i}")));
}

/// The file system of package `name` stored as the one of `slot`.
pub fn store_package(slot: usize, name: &str) {
    let im = crate::saip::build_fs(&package(name), None).unwrap_or_else(|er| panic!("{name}: {er}"));
    im.store(crate::rsp::profiles::SlotId::new(slot).unwrap()).unwrap();
}

/// the vectors' "hash": each node (44 bytes) and its content
fn fs_hash(e: &Euicc) -> String {
    let mut d = Vec::new();
    for (i, x) in e.fs.nodes.iter().enumerate() {
        let b: [u8; NODE_SIZE] = x.encode();
        d.extend_from_slice(&b);
        d.extend_from_slice(e.fs.content(NodeId::from_index(i)));
    }
    hex::encode(crypto::sha256(&d))
}

fn stored_str(v: Option<&[u8]>) -> String {
    match v {
        None => String::from("-"),
        Some(v) if v.len() > 64 => format!("#{}:{}", v.len(), hex::encode(crypto::sha256(v))),
        Some(v) => hex::encode_upper(v),
    }
}

/// FREEEUICC_UPDATE_VECTORS set: a vector runner writes the answers that
/// differ into the vector file instead of failing (to adapt vectors recorded
/// with another card to a change of this one; review the diff).
pub fn update_mode() -> bool {
    std::env::var_os("FREEEUICC_UPDATE_VECTORS").is_some()
}

/// Write `changes` (line number from 1, new answer) into the vector file.
pub fn rewrite_answers(path: &str, changes: &[(usize, String)]) {
    if changes.is_empty() {
        return;
    }
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    for (ln, answer) in changes {
        let line = &mut lines[ln - 1];
        let (cmd, _) = line.split_once(" => ").unwrap();
        *line = format!("{cmd} => {answer}");
    }
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
    println!("{path}: {} answers updated", changes.len());
}

/// Replay the vector file `path` with the C core's behaviour ([`CCompat`]);
/// the number of answers compared.  The caller holds the locks of the
/// storage its tests share.
pub fn run(path: &str, host: &mut dyn Host) -> usize {
    run_with(path, host, usize::MAX, |_| {})
}

/// [`run`] up to line `last`, then `after` on the card (before the storage is erased).
pub fn run_with(path: &str, host: &mut dyn Host, last: usize, after: impl FnOnce(&mut Euicc)) -> usize {
    let _c = CCompat::on(); // replays the C core's vectors
    let name = path.rsplit('/').next().unwrap_or(path);
    erase_all(host.keys());
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut e: Box<Euicc> = host.boot();
    let mut rmax = 300usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut compared = 0usize;
    let mut changes: Vec<(usize, String)> = Vec::new();
    for (ln, line) in text.lines().enumerate() {
        let ln = ln + 1;
        if ln > last {
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (mut cmd, want) = match line.split_once(" => ") {
            Some((c, w)) => (c, Some(w)),
            None => (line, None),
        };
        let mut tag: Option<&str> = None;
        if let Some(rest) = cmd.strip_prefix('[') {
            let (t, c) = rest.split_once("] ").unwrap();
            tag = Some(t);
            cmd = c;
        }
        let w: Vec<&str> = cmd.split(' ').collect();
        // the host's own lines answer as text: their status is the last line ("OK\n")
        let mut text_answer = false;
        let got: String = match host.line(&mut e, cmd, &w) {
            Some(Some(answer)) => {
                text_answer = true;
                answer
            }
            Some(None) if w[0] == "erase" => {
                erase_all(host.keys());
                e = host.boot();
                continue;
            }
            Some(None) => continue,
            None => match w[0] {
                "config" => panic!("{name}:{ln}: {line}: a build option of another card"),
                "W" => {
                    if w[2] == "-" {
                        plat().storage_erase(w[1]).unwrap();
                    } else {
                        plat().storage_write(w[1], &hx(w[2])).unwrap();
                    }
                    continue;
                }
                "FS" => {
                    store_package(w[1].parse().unwrap(), w[2]);
                    continue;
                }
                "erase" => {
                    erase_all(host.keys());
                    e = host.boot();
                    continue;
                }
                "init" | "restart" => {
                    e = host.boot();
                    continue;
                }
                "reset" => {
                    e.card_reset();
                    continue;
                }
                "prefresh" => {
                    e.request_refresh();
                    continue;
                }
                "flush" => {
                    e.flush();
                    continue;
                }
                "rmax" => {
                    rmax = w[1].parse().unwrap();
                    continue;
                }
                "KS" => {
                    for k in slot_keys(w[1].parse().unwrap()) {
                        if !seen.contains(&k) {
                            assert!(storage_get(&k).is_none(), "{name}:{ln}: {k} stored, absent in C");
                        }
                    }
                    seen.clear();
                    continue;
                }
                "K" => {
                    seen.insert(String::from(w[1]));
                    stored_str(storage_get(w[1]).as_deref())
                }
                "hash" => fs_hash(&e),
                _ => {
                    let r = if rmax < 2 { Vec::new() } else { e.process_command(&hx(cmd), rmax).to_bytes() };
                    hex::encode_upper(&r)
                }
            },
        };
        let want = want.unwrap_or_else(|| panic!("{name}:{ln}: no answer for {line}"));
        if update_mode() && got != want && !tag.is_some_and(|t| t.starts_with("rnd ")) {
            changes.push((ln, got));
            compared += 1;
            continue;
        }
        match tag {
            Some(t) if t.starts_with("rnd ") => {
                // the first n bytes of an APDU response (n characters of a text answer), its
                // status word (a text answer's last line, escaped "OK\n": 4 characters)
                let n: usize = t[4..].parse().unwrap();
                let (g, w) = (got.as_bytes(), want.as_bytes());
                let (pre, suf) = if text_answer { (n, 4) } else { (2 * n, 4) };
                assert!(
                    g.len() == w.len() && g[g.len() - suf..] == w[w.len() - suf..] && g[..pre] == w[..pre],
                    "{name}:{ln}: {line}\n got {got}"
                );
            }
            _ => assert_eq!(got, want, "{name}:{ln}: {line}"),
        }
        compared += 1;
    }
    println!("{name}: {compared} answers compared");
    rewrite_answers(path, &changes);
    after(&mut e);
    erase_all(host.keys());
    compared
}
