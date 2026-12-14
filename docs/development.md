# Development notes

## Code layout

```
crates/freeeuicc/      the card (no_std + alloc, no platform code)
  src/lib.rs           Euicc (the card's state), Config, CCompat (tests)
  src/platform.rs      the Platform trait the user of the crate implements: storage,
                       random numbers, time, log
  src/card/            the card's API: init, card reset, factory reset, the interfaces'
                       APDUs (transceive, process, transceive_header), the self test
  src/transport/       the interfaces (Terminal, HostA, HostB) and the APDU level
                       (apdu.rs: T=0's 61xx / 6Cxx and GET RESPONSE, T=1's long answers)
  src/uicc/            the UICC: commands and their dispatch, channels, SELECT, the file
                       system (fs/), access control, BER-TLV files, the NAAs (naa/: USIM,
                       ISIM, AKA algorithms), SUCI, the ISD-R's STORE DATA, OTA (ota/:
                       SCP80, RFM), the proactive slot and the toolkit (stk/)
  src/es10/            SGP.22 ES10 functions: authentication, the bound profile package,
                       Device Change
  src/rsp/             profiles and their state, notifications, certificates, CRLs, the
                       identity (credential sets; sgp26_certs.rs generated)
  src/saip/            the profile package interpreter (templates.rs generated)
  src/javacard/        the Java Card runtime's host side (docs/javacard.md)
  src/extension.rs     the extension points a platform adds its own features with
  src/vectors.rs       the replay of recorded sessions (feature "testing")
  testdata/            the recorded vectors (README.md)
crates/freeeuicc-host/ the card on a computer: the freeeuicc program (main.rs, shell.rs,
                       vpcd.rs), its platform (platform.rs), the identity it issues
                       (identity.rs), the C interface (capi.rs, include/freeeuicc.h)
crates/rjcvm/          the Java Card runtime from the rjcvm/ submodule (empty without it)
rjcvm/                 git submodule: the runtime (its own docs)
certs/sgp26-v3.0/      GSMA SGP.26 v3.0 test certificates (the EUM key issues identities)
testdata/              profile packages and the test SM-DP+ data of the tests
tools/                 generators (below)
docs/                  features, javacard, javacard-diff, development (this file)
```

## Code conventions

* **Modules by function**, grouped in folders (`uicc/`, `es10/`, `rsp/`,
  `saip/`, `transport/`, `card/`, `javacard/`). Names say what a thing is; a
  rename does not change behaviour, stored formats or log messages.
* **Standard only**: the card does what the specifications say a card does.
  A product's own features (a menu of its own, access rules, a dummy profile,
  transports) belong to the platform, through the generic extension points
  (`extension.rs`), not into the card.
* **Types own their behaviour**: a component is a type with methods (its state
  in fields, constructed with `Default` / `new`), composed by
  [`Euicc`](../crates/freeeuicc/src/lib.rs). Pure helpers stay free functions.
  Borrow conflicts are resolved by structure (split borrows, small copies),
  not with `unsafe` aliasing.
* **Errors are types**: `Result<T, E>` with an error enum, `Option<T>` for
  "none"; no integer status codes, `-1` / `-2` results or index sentinels.
  Command handlers return a `CmdResult` (`Result<Response, Sw>`: the
  response data with a success or warning status word, or the error status
  word; `Sw` is a newtype with named constants); results are returned, not
  written to out-parameters.
* **Visibility as small as possible**: private by default, `pub(crate)` for
  what other modules use, `pub` only for the API a platform calls. Dead code is
  deleted, not silenced.
* **Identifiers are newtypes**: `NodeId`, `SlotId`, `AppletId`, `Interface`,
  `ChannelId` instead of bare integers.
* **No magic numbers**: instruction codes, P1/P2 values, tags, file types,
  events, opcodes and limits are named constants or enums. Literal bytes stay
  only in test vectors and generated tables.
* **Platform**: storage, random numbers, time and logging through
  `crate::platform` (`plat()`, `storage_get`, `loge!`/`logw!`/`logi!`/`logd!`).
* **Buffers**: slices and `Vec<u8>` instead of pointer + length; `tlv::TlvBuilder`
  for DER output (its capacity keeps the response size limits).
* **No panics on input**: every index into data from outside (APDUs, profile
  packages, stored images, load files, bytecode) is checked (`get`, explicit
  bounds); arithmetic on such values uses checked / wrapping operations.
  `unsafe` only where an FFI or a measured performance need requires it, with
  a `SAFETY:` comment.
* **Stored data stays compatible**: the storage keys and layouts (`st`,
  `p<slot>...`, `nt`, `jcs`, `jtk`, `jac`, `crl*`, the identity, ...) are those
  esp32-euicc's C firmware wrote, so a board keeps its profiles across firmware
  updates. Structs stored as raw bytes are encoded and decoded field by field in
  their C order (`layout::Reader` / `Writer`, padding included, little-endian);
  each such format has a unit test with a byte image.
* **Memory**: fixed capacity limits (`const`s); no stack arrays above 2 KB (a
  microcontroller's task stack is small); large buffers are allocated when
  needed and freed after; only one profile's file system is in RAM at a time.
* **Recorded vectors**: tests replaying the vectors recorded from the C
  implementation ([crates/freeeuicc/testdata](../crates/freeeuicc/testdata/README.md))
  run under `let _c = crate::CCompat::on();`, so `crate::c_compat()` (false
  otherwise, and in every build) keeps the recorded behaviour where this card
  corrected it; each such place names the rule, and the corrected behaviour has
  its own unit test. `FREEEUICC_UPDATE_VECTORS=1` rewrites the answers of a
  vector run (for a change made on purpose, listed in the testdata README).
* **Tests**: `#[cfg(test)]` unit tests per module (vectors from the specs and
  the recorded ones), `cargo test`; without the Java Card runtime too
  (`FREEEUICC_NO_JAVACARD=1 cargo test`).
* **Generated tables** (`saip/templates.rs`, `rsp/sgp26_certs.rs`, rjcvm's
  `api_tables.rs`) are not edited by hand: their generators are below.
* **Formatting**: rustfmt with the repository's `rustfmt.toml`; the generated
  tables and the rjcvm submodule's sources (included by `crates/rjcvm`) carry
  `#[rustfmt::skip]` on their `mod` and stay as their generator or repository
  writes them.

## Regenerating generated sources

```sh
python3 -I tools/gen_certs.py                                # crates/freeeuicc/src/rsp/sgp26_certs.rs
python3 -I tools/gen_saip_templates.py --pysim /path/to/pysim # crates/freeeuicc/src/saip/templates.rs
python3 -I rjcvm/tools/gen_api_tables.py --etsi <ts_102241 attachment>/102241_Annex_B_Export_Files \
    --3gpp <ts_31130 attachment>/31130_Annex_B_Export_Files  # rjcvm/src/jc/api_tables.rs (the Java Card runtime)
```

`gen_api_tables.py` takes the Java Card part of the tables from rjcvm's `api/` (the API
surface written from the 3.0.5 javadoc, its tokens observed from converter output for
probe applets with `rjcvm/tools/api_probe.py`) and reads no export file of the Java Card
SDK; the UICC part comes from the ETSI / 3GPP export files (rjcvm/docs/development.md).

`gen_saip_templates.py` corrects four FIDs of pySim's `templates.py` from the SAIP
3.0 tables (EF.MMSSMODE 4F22, EF.EXT7 6FCC, EF.MUDMIDCONFIGDATA 6FFE in the USIM and
the ISIM) and stops on a template file it cannot map to its ASN.1 field.
