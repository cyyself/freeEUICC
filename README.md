# freeEUICC

A test eUICC in software: the card side of GSMA SGP.22 Remote SIM Provisioning
with the GSMA SGP.26 test PKI, in Rust, without platform code. A profile
downloaded from an SGP.26 test SM-DP+ runs on it: its USIM and ISIM files,
AUTHENTICATE, OTA, and its Java Card applets.

It does what the standards say a card does, and nothing of a particular
product: no menu of its own, no access rules of its own, no transport. Build a
card of your own on it: give it storage, random numbers and a clock, and pass
it APDUs.

## What it implements

* **UICC** (ETSI TS 102 221): the file system of the enabled profile, logical
  channels, PIN / PUK, security attributes (EF.ARR), SELECT by FID, path, AID
  and partial AID, BER-TLV files, RETRIEVE / SET DATA.
* **USIM, ISIM** (3GPP TS 31.102, 31.103): AUTHENTICATE with MILENAGE, TUAK
  and the 3GPP TS 34.108 test algorithm, SQN handling and resynchronisation (durable
  across power loss), GSM context, GET IDENTITY with SUCI (null scheme,
  profiles A and B).
* **eUICC** (GSMA SGP.22 v2.2.2): the ISD-R with ES10a, ES10b and ES10c:
  GetEuiccInfo1/2, GetEuiccChallenge, AuthenticateServer, PrepareDownload,
  LoadBoundProfilePackage (SCP03t), notifications, GetProfilesInfo,
  Enable / Disable / Delete, SetNickname, eUICCMemoryReset, the default
  SM-DP+ and root SM-DS addresses, GetEID, CRLs, profile policy rules, and
  the SGP.22 v3.1 Device Change.
* **Profile packages** (TCA eUICC Profile Package, SAIP 2.x): the PEs of the
  file system, the NAAs, PINs, security domains, RFM and the applications.
* **OTA** (ETSI TS 102 225, 102 226): SCP80 over SMS-PP (AES, 3DES; counters,
  PoR), RFM and RAM with compact and expanded scripts.
* **SIM Toolkit** for profile applets (ETSI TS 102 223, 102 241): the card
  sends their SET UP MENU, SET UP EVENT LIST and POLL INTERVAL; MENU SELECTION
  and the events reach the applets; their proactive commands go to the terminal.
* **Java Card applets** of the profiles (Java Card 3.0.x classic with the
  UICC and USIM APIs), on [rjcvm](https://github.com/cyyself/rjcvm).
* **The APDU level** of the card's interfaces: a terminal and two management
  hosts, each with its own logical channels, and what a T=0 reader passes on
  (`61xx` with GET RESPONSE, `6Cxx`).

The identity: the SGP.26 test eUICC built in, or an identity of the card's
own, a random EID under the SGP.26 test EUM with keys generated on the card
(`freeeuicc-host` issues it, with the EUM key that SGP.26 publishes). Either
chains to the SGP.26 test CI: it works with SGP.26 test SM-DP+s only, never
with an operator's.

The details, what it does not implement and the specifications:
[docs/features.md](docs/features.md).

## Crates

| Crate | What |
|---|---|
| `crates/freeeuicc` | the card: `no_std` + `alloc`, no platform code; the platform (storage, random numbers, time, log) is a trait you implement |
| `crates/freeeuicc-host` | the card on a computer: its state in a directory, the `freeeuicc` program, a C interface (`include/freeeuicc.h`) |
| `crates/rjcvm` | the Java Card runtime from the `rjcvm` submodule (without it, or with `FREEEUICC_NO_JAVACARD` set when building, the card runs no applets) |

## Building

```sh
git clone --recurse-submodules https://github.com/cyyself/freeEUICC
cd freeEUICC
cargo build --release
cargo test
```

## The `freeeuicc` program

```sh
freeeuicc init            # a new card (in ~/.local/share/freeeuicc): its EID
freeeuicc info            # its EID, identity and profiles
freeeuicc vpcd            # in a PC/SC virtual reader (below)
freeeuicc vpcd --listen 35963 --allow 192.168.1.20   # for a reader that connects (below)
freeeuicc shell           # APDUs as lines of hex on standard input
```

`--state DIR` chooses the card (its state directory: it holds the card's keys,
keep it private; one process at a time has it open), `--sgp26` gives a new
card the built-in SGP.26 test identity instead of one of its own,
`--default-dp ADDR` gives a new card a default SM-DP+ address (which
eUICCMemoryReset restores), `-v` / `-vv` shows the card's log. `freeeuicc
--help` has the rest.

### With an LPA (PC/SC)

vsmartcard's `vpcd` (Debian: `vsmartcard-vpcd`) is a reader driver of pcscd
that waits for a virtual card. With it installed and pcscd restarted:

```sh
freeeuicc vpcd                  # connects to vpcd on localhost:35963
lpac chip info                  # (LPAC_APDU=pcsc) the card in "Virtual PCD 00 00"
lpac profile download -a 'LPA:1$smdp.example.com$MATCHING-ID'
```

vpcd listens only while pcscd runs; a pcscd started on demand (systemd's
socket) ends when idle, and `freeeuicc vpcd` connects again once an
application starts it. pcscd's polkit rules may refuse a user without a local
session (over SSH): run the LPA with sudo then. vpcd listens on every network
interface: a firewall keeps other machines from plugging cards into this one.

### A reader that connects

`vpcd --listen` turns it round, as vsmartcard's virtual cards do in their
reversed mode: the card waits, and a reader connects to it (one at a time, only
those `--allow` names). The reader may be on another machine: esp32-euicc's
vpcd client is one, so that the phone on that board's SIM contacts uses this
card. A reader that connects again starts
the card's session anew. The connection is neither encrypted nor
authenticated: allow the one reader only, on a network you trust.

### Shell

One command a line, one answer a line: a command APDU in hex gets the response
APDU; `RESET` a card reset (the ATR), `EID`, `FLUSH`, `QUIT`; `IF 1` the next
commands on a host interface. It is a subset of the protocol of esp32-euicc's
`host/euicc_shell.py` (not its `CONSOLE`, `HEAP` or `!`). esp32-euicc's tools
start that shell as a program and name its state in `EUICC_STATE_DIR`; a
wrapper gives them this card:

```sh
#!/bin/sh
exec freeeuicc --state "$EUICC_STATE_DIR" -q shell
```

## Using the crate

```rust
use freeeuicc::platform::{set_platform, Platform};
use freeeuicc::transport::Interface;
use freeeuicc::{Config, Euicc};

set_platform(&MY_PLATFORM); // storage, random numbers, time, log
let mut card = Euicc::new(Config::default());
card.set_terminal_active(true); // a terminal session (a phone, a reader) goes on
card.reset_interface(Interface::Terminal); // a card reset
let response = card.transceive(Interface::Terminal, &command_apdu, 0x10002);
card.tick(); // now and then: writes the file system's changes
```

## Tests

`cargo test` runs the core's unit tests and its recorded vectors
(`crates/freeeuicc/testdata`, see its README). esp32-euicc's end-to-end test
(`host/tests/rsp_e2e.py`, with its own SM-DP+) runs against `freeeuicc shell`
(through the wrapper above) up to its tests of that firmware's own toolkit
menu: profile downloads and their error cases, notifications, the USIM and
ISIM, OTA, Device Change and Java Card applets.

## Documentation

| File | What |
|---|---|
| [features.md](docs/features.md) | everything the card implements, what it does not, security notes, specifications |
| [javacard.md](docs/javacard.md) | the Java Card runtime in the card: applets in profiles, RAM over OTA, the tests |
| [javacard-diff.md](docs/javacard-diff.md) | the runtime against a commercial SGP.26 test eUICC |
| [development.md](docs/development.md) | code layout and conventions, regenerating the generated sources |

## Origin

The card is the core of [esp32-euicc](https://github.com/cyyself/esp32-euicc)
without that firmware's own features (its toolkit menu, Bluetooth, ARA-M, the
dummy profile, its console, the ISO/IEC 7816-3 and USB transports).

## License

MIT (LICENSE). rjcvm is MIT too.
