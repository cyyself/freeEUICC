# Test vectors of the core

Recorded answers that the unit tests of `crates/freeeuicc` replay
(`cargo test -p freeeuicc`). Most of them were recorded from the C
implementation that the core of esp32-euicc (github.com/cyyself/esp32-euicc),
where this core comes from, was ported from: its host library ran the same
inputs, and the Rust tests check that the Rust code gives the same outputs and
stored bytes. Where the Rust core corrected a C behaviour, the replaying test
runs under `crate::CCompat::on()`, and `crate::c_compat()` then gives the C
answer; the corrected behaviour has its own unit test.

| Directory | What | Replayed by |
|---|---|---|
| `milenage/`, `tuak/` | random inputs and the C results | `uicc/naa/` |
| `cert/`, `crl/`, `identity/` | certificates, CRLs, identity images (generated keys) and the C results | `rsp/cert.rs`, `rsp/crl.rs`, `rsp/identity.rs` |
| `fs/` | file systems built from profile packages, storage sequences, FCPs, a C storage image | `uicc/fs.rs`, `saip/` |
| `uicc/` | APDU-level sessions of the UICC side | `uicc/` |
| `rsp/` | ES10 sessions against the SM-DP+ of esp32-euicc's `host/tests/rsp_e2e.py`, NIST and BRP, with the stored data | `es10/`, `rsp/profiles.rs` |
| `ota/` | OTA (RFM, RAM) and the toolkit applets' menu | `uicc/ota/` |
| `jc/`, `jctk/` | the Java Card runtime and toolkit: load files, steps, stored records, fuzz results | `javacard/` |

The C core was built for a board: it had the board's own SIM Toolkit menu
("Switch profile", "Bluetooth", the toolkit applets in a submenu), an ARA-M,
and a dummy profile while no profile is enabled; none of them is in this
standard card. The vectors were adapted to that, and only there:

* `ota/toolkit.txt` (by hand): the card's SET UP MENU lists the applets'
  entries itself (ETSI TS 102 241); a MENU SELECTION names an applet's item
  (with the help request tag for help), and the proactive commands are
  numbered without the board menu's.
* `ota/rfm.txt`, `uicc/*.txt` (with `FREEEUICC_UPDATE_VECTORS=1`, which writes
  the answers that differ, then reviewed): no SET UP MENU after the TERMINAL
  PROFILE; SELECT of the ARA-M AID answers '6A82', and the commands after it
  reach what was selected before. Those answers are this card's own.
* The `config` lines (the C build's menu and dummy profile) are ignored;
  `rsp/` checks that no profile is presented where the C core presented its
  dummy, and `dummy.der` (in `testdata/`) is that dummy's profile package, as
  a test input of the file system vectors.

The generators drove the C host library through esp32-euicc's
`host/pyeuicc.py`, so they cannot run here; they are on esp32-euicc's branch
`legacy-c` (`gen_c_vectors.py`, `fs/make_vectors.py`, `uicc/gen_vectors.py`,
`rsp/make_vectors.py`, `ota/gen_vectors.py`). The generators of `jc/` and
`jctk/` used the C Java Card runtime: they are on esp32-euicc's branch
`javacard-snapshot` (`jc/gen_jc_vectors.py`, `jc/gen_jc_fuzz.py`,
`jctk/gen_jctk_vectors.py`); `jctk/` was recorded with the C card's menu off,
and its tests turn the card's SET UP MENU off the same way.

`jc/crypto_kat.txt` does not come from the C code: `jc/gen_crypto_kat.py` makes
it with Python's hashlib, hmac, zlib and the `cryptography` package.
