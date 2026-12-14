//! Unit tests of the toolkit's commands, texts and system commands (the
//! applets' menu end to end: testdata/ota/toolkit.txt, replayed by the runner
//! of ota/tests.rs).
use super::*;
use crate::uicc::ota::tests::{boot, erase_all, locks};
use alloc::boxed::Box;

#[test]
fn text_helpers() {
    use super::text::*;
    // GSM-safe characters: the same in ASCII and the default alphabet
    assert!(gsm_safe(b'A') && gsm_safe(b'?') && gsm_safe(b' ') && gsm_safe(b'\n'));
    assert!(!gsm_safe(b'$') && !gsm_safe(b'@') && !gsm_safe(b'_') && !gsm_safe(0x80));
    // UTF-8 -> UCS-2: 1, 2, 3 byte sequences; 4 byte ones and stray bytes '?'
    assert_eq!(ucs2("aé✓😀".as_bytes()).take(10).collect::<Vec<u16>>(), [0x0061, 0x00E9, 0x2713, 0x003F]);
    assert_eq!(ucs2(b"\xC3").collect::<Vec<u16>>(), [0x003F]); // truncated: '?'
    assert_eq!(ucs2(b"abc").take(2).count(), 2);
    // alpha identifiers: GSM, or UCS-2 when needed and displayable
    assert_eq!(alpha("aé".as_bytes(), 40, false), b"a?");
    assert_eq!(alpha("aé".as_bytes(), 40, true), [0x80, 0x00, 0x61, 0x00, 0xE9]);
    assert_eq!(alpha(b"a\nb", 2, true), b"a?");
    // review: shortened alpha identifiers stay valid ones
    assert_eq!(shorten_alpha(&[0x81, 5, 0x0C, 1, 2, 3, 4, 5], 6), [0x81, 3, 0x0C, 1, 2, 3]);
    assert_eq!(shorten_alpha(&[0x82, 4, 0x04, 0x10, 1, 2, 3, 4], 6), [0x82, 2, 0x04, 0x10, 1, 2]);
    assert_eq!(shorten_alpha(&[0x80, 0, 0x41, 0, 0x42], 4), [0x80, 0, 0x41]);
    assert_eq!(shorten_alpha(b"ab\x1b(", 3), b"ab");
    assert_eq!(shorten_alpha(b"abc", 3), b"abc");
}

#[test]
fn commands() {
    // SET UP MENU to the terminal: command details, device identities, the items
    let mut c = ProactiveCommand::new(7, CommandType::SetUpMenu, Qualifier::HELP_AVAILABLE, Device::Terminal);
    c.put(Tag::ITEM, &[1, b'A']);
    c.put_optional(Tag::ITEMS_NEXT_ACTION_INDICATOR, &[0x24]);
    assert_eq!(
        c.encode().unwrap(),
        [0xD0, 0x10, 0x81, 3, 7, 0x25, 0x80, 0x82, 2, 0x81, 0x82, 0x8F, 2, 1, b'A', 0x18, 1, 0x24]
    );
    // a long data object: a two-byte length; beyond 252 bytes: too long
    c.put(Tag::ALPHA_IDENTIFIER, &[b'a'; 200]);
    assert_eq!(c.encode().unwrap()[..3], [0xD0, 0x81, 0xDB]);
    c.put(Tag::ALPHA_IDENTIFIER, &[b'a'; 32]);
    assert!(c.is_too_long() && c.encode().is_none());
    // the terminal profile's facilities
    let tp = TerminalProfile::new(&[0x08, 0x40, 0x01, 0x21]);
    assert!(
        tp.supports(Facility::MENU_SELECTION)
            && tp.supports(Facility::UCS2_DISPLAY)
            && tp.supports(Facility::SET_UP_MENU)
            && tp.has_menus()
    );
    assert!(!tp.supports(Facility::SET_UP_EVENT_LIST) && !TerminalProfile::new(&[0x00, 0, 0, 0x20]).has_menus());
    // a TERMINAL RESPONSE: details, device identities, result
    let r = TerminalResponse::parse(&[0x81, 3, 7, 0x25, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x00]).unwrap();
    assert_eq!((r.details, r.result), ([7, 0x25, 0], GeneralResult(0)));
    assert!(r.result.is_performed() && GeneralResult::BACKWARD_MOVE.is_user_ending());
    assert!(!GeneralResult(0x13).is_user_ending() && !GeneralResult(0x20).is_performed());
    assert!(TerminalResponse::parse(&[0x81, 2, 7, 0x24, 0x83, 1, 0]).is_none()); // short details
    assert!(TerminalResponse::parse(&[0x81, 3, 7, 0x24, 0, 0x83]).is_none()); // malformed

    // review: a two-byte tag is none of the one-byte tags ('9F0B' is not SMS TPDU)
    let tag = |b: &[u8]| Tag::of(&crate::tlv::Tlv::parse(b).unwrap());
    assert_eq!((tag(&[0x8B, 0x00]), tag(&[0x0B, 0x00])), (Tag::SMS_TPDU, Tag::SMS_TPDU));
    assert_ne!(tag(&[0x9F, 0x0B, 0x00]), Tag::SMS_TPDU);
}

#[test]
fn menu_signatures() {
    let entry = |id, text: &[u8]| MenuItem { id, text: text.to_vec(), next_action: 0, help: false };
    let menu = |title: &[u8], items| Menu { title: title.to_vec(), items };
    let a = menu(b"Profile", alloc::vec![entry(1, b"Echo")]);
    assert_ne!(a.signature(), 0);
    assert_eq!(a.signature(), menu(b"Profile", alloc::vec![entry(1, b"Echo")]).signature());
    for other in [
        menu(b"Profile", alloc::vec![entry(2, b"Echo")]),
        menu(b"Profile", alloc::vec![entry(1, b"Echo2")]),
        menu(b"Other", alloc::vec![entry(1, b"Echo")]),
        menu(b"Profile", alloc::vec![entry(1, b"Echo"), entry(2, b"Hello")]),
    ] {
        assert_ne!(a.signature(), other.signature());
    }
    let mut help = entry(1, b"Echo");
    help.help = true;
    assert_ne!(a.signature(), menu(b"Profile", alloc::vec![help]).signature());
}

/// Without toolkit applets the card sets up no menu: a TERMINAL PROFILE with
/// SET UP MENU leaves no proactive command, a MENU SELECTION is acknowledged.
#[test]
fn no_menu_without_applets() {
    let _l = locks();
    erase_all();
    let mut e: Box<Euicc> = boot();
    let terminal = crate::transport::Interface::Terminal;
    let tp = e.transceive(terminal, &hex::decode("801000000AFFFFFFFF7F9F00DFFF00").unwrap(), 300).unwrap();
    assert_eq!(tp, [0x90, 0x00], "no SET UP MENU: no applet has an entry");
    assert!(!e.proactive_pending());
    let sel = e.transceive(terminal, &hex::decode("80C2000009D30782020181900101").unwrap(), 300).unwrap();
    assert_eq!(sel, [0x90, 0x00]);
    assert!(!e.proactive_pending());
    erase_all();
}

/// review: a profile switch without REFRESH (the terminal keeps its session)
/// removes the previous profile's applet menu: a SET UP MENU with a null item
#[cfg(javacard)]
#[test]
fn profile_change_removes_the_applets_menu() {
    use crate::uicc::ota::tests::run_with;
    // ota/toolkit.txt up to its SET UP MENU of HelloToolkit's entries, acknowledged (line 60: STATUS)
    run_with("ota", "toolkit", 60, |e| {
        assert!(!e.proactive_pending() && e.stk.menu_sent.is_some(), "the applets' menu is set up");
        let slot = e.profiles.enabled().expect("profile 0 enabled");
        e.set_terminal_active(false); // the switch now, not by REFRESH
        e.disable_profile(slot, false).unwrap();
        let terminal = crate::transport::Interface::Terminal;
        let status = e.transceive(terminal, &hex::decode("80F2000C00").unwrap(), 300).unwrap();
        assert_eq!(status[0], 0x91, "a proactive command for the terminal");
        let fetch = std::format!("80120000{:02X}", status[1]);
        let menu = e.transceive(terminal, &hex::decode(fetch).unwrap(), 300).unwrap();
        // SET UP MENU (25), the null item: no menu
        assert_eq!(menu[5], 0x25, "{}", hex::encode(&menu));
        assert!(hex::encode_upper(&menu).ends_with("8F009000"), "{}", hex::encode(&menu));
    });
}

/// The menu's title: the alpha identifier of the profile's EF.SUME, as it is
/// coded there; without one, the profile's label
#[test]
fn menu_title_from_ef_sume() {
    let _l = locks();
    erase_all();
    let mut e: Box<Euicc> = boot();
    let pkg = crate::uicc::fs::testutil::package("TS48v5_SAIP2.3_NoBERTLV");
    e.fs.activate(crate::saip::build_fs(&pkg, None).unwrap(), None);
    let telecom = e.fs.find_child(e.fs.mf().unwrap(), DF_TELECOM).unwrap();
    let sume = e.fs.find_child(telecom, EF_SUME).expect("EF.SUME");
    let content = e.fs.content_mut(sume);
    content.fill(0xFF);
    content[..7].copy_from_slice(&[0x85, 0x05, b'H', b'e', b'l', b'l', b'o']);
    assert_eq!(e.menu().unwrap().title, b"Hello");
    // UCS-2 ('80'), as it is
    let content = e.fs.content_mut(sume);
    content.fill(0xFF);
    content[..7].copy_from_slice(&[0x85, 0x05, 0x80, 0x00, 0x48, 0x00, 0x69]);
    assert_eq!(e.menu().unwrap().title, [0x80, 0x00, 0x48, 0x00, 0x69]);
    // none: the label (no profile here: the default title)
    e.fs.content_mut(sume).fill(0xFF);
    assert_eq!(e.menu().unwrap().title, MENU_TITLE);
    erase_all();
}

#[test]
fn labels() {
    let mut p = Profile::installed_for_test([0x98, 0x88, 0x21, 0x10, 0x00, 0x00, 0x04, 0x68, 0x80, 0xF1]);
    assert_eq!(profile_label(&p, 64), b"8988120100004086081");
    assert_eq!(profile_label(&p, 5), b"8988");
    p.set_metadata_for_test(crate::tlv::tlv(
        crate::tlv::Tag(0xBF25),
        &[crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN"), crate::tlv::tlv(crate::tlv::Tag(0x92), b"Name")].concat(),
    ));
    assert_eq!(profile_label(&p, 64), b"Name");
    p.set_metadata_for_test(crate::tlv::tlv(crate::tlv::Tag(0xBF25), &crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN")));
    assert_eq!(profile_label(&p, 2), b"SP");
    // review: an empty profile name gives way to the service provider name
    p.set_metadata_for_test(crate::tlv::tlv(
        crate::tlv::Tag(0xBF25),
        &[crate::tlv::tlv(crate::tlv::Tag(0x91), b"SPN"), crate::tlv::tlv(crate::tlv::Tag(0x92), b"")].concat(),
    ));
    assert_eq!(profile_label(&p, 64), b"SPN");
    p.set_nickname_for_test(4, b"nick");
    assert_eq!(profile_label(&p, 64), b"nick");
    p.set_nickname_for_test(200, b"nick"); // a damaged record: the array, not the fields after it
    assert_eq!(profile_label(&p, 66).len(), 64);
}
