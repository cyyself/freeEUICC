# Java Card in freeEUICC

The Java Card runtime is [rjcvm](../rjcvm/README.md), a host-independent Java
Card 3.0.x runtime (VM, API natives, GlobalPlatform card content management,
the ETSI / 3GPP UICC toolkit, file access and SUCI APIs) kept in its own
repository and mounted as the git submodule `rjcvm/`
(<https://github.com/cyyself/rjcvm>). The card builds with it when the
submodule is checked out (`git submodule update --init --recursive`); without
it the card works the same, without applets.

## How the card embeds it

* `crates/rjcvm` is the runtime as a crate of this workspace: its build script
  finds `rjcvm/src/jc/mod.rs` and compiles it (`cfg(javacard)`); without the
  submodule, or with `FREEEUICC_NO_JAVACARD=1` in the environment, the crate is
  empty. (A path dependency on the submodule's own `Cargo.toml` would not build
  without the submodule.) `freeeuicc::HAS_JAVACARD` says which build it is.
* `crates/freeeuicc/src/javacard/mod.rs` is the card's side:
  * the `jc_*` / `ram_*` hooks the rest of the card calls. With the runtime, a
    hook takes the runtime's state out of the card, runs it with the card as
    its host and puts it back, then acts on the toolkit's menu / event changes
    it reported. Without the runtime, and for a hook called from inside the
    runtime, the answers are those of a card without applets: no applet is
    found or selected, the toolkit has no menu entries, events, timers or
    TARs, SUCI is the USIM's own, an optional application PE of a profile is
    skipped (a `mandated` one fails the installation), and the commands of a
    RAM script answer `6D00`;
  * `impl rjcvm::Host for Euicc`: storage (the platform's), randomness, the
    presented file system (FileView commands run on the RFM channel with the
    applet's access domain), the CAT session and the toolkit menu.
* On T=0 only the applet knows whether one of its proprietary commands has
  data: `Euicc::command_case` says so (`CommandData::OnDemand`), and
  `Euicc::transceive_header` takes the data when the applet asks for it
  (`transport::apdu::DataFetch`).

## Applets in profiles

A SAIP `application` PE carries the load file (CAP components in load order,
`rjcvm/tools/cap2ijc.py`) and the instances, as on a commercial eUICC. The
card installs them (`jc_install_profile_app` in
`crates/freeeuicc/src/javacard/mod.rs`) through the runtime's card content
management: the load file, then each instance with its C9 and EA (UICC toolkit
/ access) parameters, as INSTALL [for install] does. esp32-euicc's
`host/tests/rsp_e2e.py` shows how to put one into a profile package
(`with_applet()`, with `toolkit=` / `access=` for the UICC Toolkit and UICC
Access Application specific parameters). Once the profile is enabled, `SELECT`
the instance AID (on any logical channel) and send it APDUs. Toolkit applets'
menu entries are in the card's SET UP MENU (a platform's own menu may list
them in a submenu, as esp32-euicc's does).

## Applets over the air

The TS.48 template's security domain has the published test key sets for
SMS-PP RFM and RAM (000102…0F): with them, anyone who can send the card an
SMS-PP can read and write its files and install applets. With a key of your
own in the profile, an OTA server manages the profile's applets with RAM
(TS 102 226 6, GlobalPlatform card content management over SCP80):
esp32-euicc's `tools/ota_ram.py` is one, sending SMS-PP data download
ENVELOPEs through a PC/SC reader:

```sh
tools/ota_ram.py --pcsc --kic <key> --kid <key> load MyApplet.cap --pkg <package AID> \
    --instance <instance AID> [--toolkit <UICC toolkit parameters>] [--access <access domain>]
tools/ota_ram.py --pcsc --kic <key> --kid <key> list        # GET STATUS
tools/ota_ram.py --pcsc --kic <key> --kid <key> delete <package AID> --related
```

## Tests

With the runtime built in, `cargo test` includes the runtime's tests with this
card as the host (`crates/freeeuicc/src/javacard/tests`: the VM, the toolkit
natives and scenarios, FileView, the `jc_diff` battery of
[javacard-diff.md](javacard-diff.md), the vectors of
`crates/freeeuicc/testdata/jc` and `jctk`) and the card-level vectors that
need applets (`crates/freeeuicc/testdata/uicc/applet.txt`, `ota/ram.txt`,
`ota/toolkit.txt`). esp32-euicc's Python suites run more of them end to end
(profile downloads with applets, RAM over OTA, toolkit sessions, events,
FileView, SUCI, fuzzed load files): its docs/javacard.md.

[javacard-diff.md](javacard-diff.md) compares the runtime with a commercial
SGP.26 test eUICC.
