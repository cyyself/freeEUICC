# Features

What the card implements, what it does not, and the specifications it follows.
The card has no transport and no platform of its own: a platform passes it
APDUs and gives it storage, random numbers and a clock (README, "Using the
crate"). esp32-euicc's tools named below (`tools/euicc_probe.py`,
`make_profile.py`, `check_usim.py`, `ota_ram.py`) work with this card through
any PC/SC reader, `freeeuicc vpcd` among them.

## Implemented

* **UICC (ETSI TS 102 221)**: 8 logical channels (MANAGE CHANNEL), SELECT by
  FID/path/AID (partial), READ/UPDATE BINARY (incl. SFI), READ/UPDATE/SEARCH
  RECORD, INCREASE, STATUS, ACTIVATE/DEACTIVATE, VERIFY/CHANGE/DISABLE/ENABLE/
  UNBLOCK PIN, TERMINAL PROFILE/CAPABILITY, ENVELOPE, FETCH/TERMINAL RESPONSE
  (REFRESH after a profile switch).
  * The record pointer behaves as on the commercial reference card: next /
    previous READ or UPDATE RECORD moves it; absolute mode leaves it; a
    successful SEARCH RECORD sets it to the first record found.
  * **BER-TLV files**: RETRIEVE DATA and SET DATA (11.3) with the tag list
    (`5C`), several blocks each way (`62F1`), replace, delete and `6A84` when
    full.
  * Answers as a commercial SGP.26 test eUICC gives them (compared with
    esp32-euicc's `tools/euicc_probe.py`). Examples:
    * commands of one class only: `6D00` for CLA `00` with TERMINAL PROFILE,
      ENVELOPE, FETCH, STATUS, GET IDENTITY etc., and for CLA `80` with the
      ISO commands;
    * VERIFY without data: the retry counter (`63Cx`) unless verified in this
      session;
    * the PIN status template lists application PINs before local PINs;
    * an ADF's FCP has its FID;
    * `6A81` when no logical channel is free.
* **The APDU level** of the card's interfaces (`transport::apdu`): what a T=0
  reader passes on (`61xx` with GET RESPONSE, `6Cxx` and the command again),
  and for a transport of whole APDUs (T=1) an answer longer than Ne continued
  by GET RESPONSE. A platform's T=0 or T=1 byte level calls it.
* **Several terminals at once**: the terminal (a phone, a reader) and two
  management hosts (`Interface::HostA`, `HostB`: a platform's USB and
  Bluetooth, for example) each have their own logical channels, STORE DATA and
  GET RESPONSE state, and PIN verification state. A profile switch requested on
  a host while a terminal uses the card is applied with REFRESH.
* **Access control**: security attributes are enforced from EF.ARR (expanded
  format: always/never, PIN/ADM key references, OR/AND templates; command-header
  rules such as INCREASE). The PIN status template is built from the profile's
  PINs: global PINs, and local PINs per ADF (USIM and ISIM each have their own
  PIN2). PIN attributes from SAIP are honoured (enabled, change allowed,
  enable/disable allowed).
* **ISD-R (SGP.22 ES10a/b/c)** over STORE DATA: GetEuiccInfo1/2, GetEID,
  GetEuiccChallenge, AuthenticateServer, PrepareDownload, LoadBoundProfilePackage,
  CancelSession, GetProfilesInfo, Enable/Disable/DeleteProfile, SetNickname,
  eUICCMemoryReset, Get/SetDefaultDpAddress (EuiccConfiguredAddresses),
  ListNotification, RetrieveNotificationsList, RemoveNotificationFromList, GetRAT.
  * eUICCMemoryReset generates the delete notifications of each deleted profile
    (SGP.22 5.7.19), keeps other profiles' pending notifications, and sends a
    REFRESH if the enabled profile was deleted.
  * A failed PrepareDownload verification ends the RSP session (SGP.22 5.7.5).
  * **LoadCRL** (SGP.22 v2 5.7.12, `crlSupport`). CRLs signed by the eUICC's
    CI are verified with the CI key named by their authority key identifier.
    * Full, partitioned (with `missingParts`) and delta CRLs (with
      `removeFromCRL`) are supported, and a fresher CRL is kept.
    * A newer partitioned CRL is staged: until all its parts are loaded, the
      previous one stays in force too.
    * A CRL with an unknown critical extension is refused
      (`invalidCRLFormat`).
    * AuthenticateServer and PrepareDownload refuse a revoked SM-DP+
      certificate (`invalidCertificate`).
  * **Profile Policy Rules:** EUICCInfo2 lists PPR1 in
    `forbiddenProfilePolicyRules` while an Operational Profile is installed.
    StoreMetadata refuses PPRs without a Profile Owner, and PPR1 next to an
    Operational Profile (`pprNotAllowed`).
  * Responses follow a commercial SGP.26 test eUICC where the specifications
    leave room (compared with esp32-euicc's `tools/euicc_probe.py`). Examples:
    * the ISD-R FCI carries the `E0` template (lowestSvn, euiccConfiguration);
    * the RAT has `consentRequired`;
    * unknown ES10 tags give `6A88`, an empty STORE DATA gives `6700`, and GET
      DATA on the ISD-R gives `6982`;
    * the GlobalPlatform issuer security domain (`A000000151000000`) is
      selectable;
    * the default SM-DP+ and the root SM-DS addresses are the platform's
      (`Config::default_dp_address`, `Config::root_ds_address`;
      eUICCMemoryReset restores the default SM-DP+).
* **RSP crypto**: SM-DP+ certificate chain checks against the SGP.26 CI, ECDSA
  (TR-03111 r‖s), ECKA-DH + X9.63 KDF, BSP/SCP03t (AES-CBC, CMAC chaining,
  ReplaceSessionKeys), signed ProfileInstallationResult and notifications.
* **The identity**: the SGP.26 test eUICC built in, or one to four credential
  sets of the card's own (CI, EUM and eUICC certificate plus the private key,
  which the card can generate). Either chains to an SGP.26 test CI (or a test
  PKI of your own): it works with test SM-DP+s only.
* **Profile package interpreter (TCA/SIMalliance SAIP 2.x/3.x)**: header, MF, CD,
  TELECOM, USIM, OPT-USIM, ISIM, OPT-ISIM, **CSIM, OPT-CSIM**, PHONEBOOK,
  GSM-ACCESS, DF-5GS, DF-SAIP, … templates (generated from the SAIP section 9
  tables), GenericFileManagement, PIN/PUK and AKA parameters, security domain
  key sets and RFM instances. Linked EFs and **linked DFs** (`linkPath`;
  `dfLinkSupport` declared, as the commercial card): a DF link shows the files
  of its DF.
* **Authentication**: MILENAGE with configurable r/c constants, **TUAK** (3GPP
  TS 35.231), and the 3GPP TS 34.108 *USIM test algorithm* used by the GSMA
  TS.48 test profiles; 3G and GSM contexts.
  * **TUAK** supports 128- and 256-bit keys, RES of 32–256 bits, MAC of 64–256
    bits, 256-bit CK/IK, and several Keccak iterations (SAIP `algorithmOptions`,
    `numberOfKeccak`). It is checked against the TS 35.233 test sets.
  * SQN checking with AUTS resynchronisation and the SAIP `sqnOptions`: AK not
    used, wrap around, delta, age limit.
  * `authCounterMax`: AUTHENTICATE answers `6F00` once the profile's limit is
    reached.
  * **Durable AKA state**: the accepted SQNs and the authCounterMax count go to
    a small per-profile record before the answer leaves the card (a power
    loss cannot roll them back, so an AUTN cannot be replayed); the file
    system itself is written back after 3 s idle (`Euicc::tick`).
  * **GBA_U** (TS 31.102 / 31.103 7.1.2.4) for a USIM with service 68 or an
    ISIM with service 2:
    * bootstrapping returns RES and keeps Ks = CK‖IK in the card, with RAND
      in EF.GBABP;
    * NAF derivation returns Ks_ext_NAF (TS 33.220 Annex B KDF) and records
      the NAF_Id and B-TID in EF.GBANL;
    * without the service: `9864`, as the commercial card. MBMS and other
      contexts: `6A86`.
* **SUCI calculation by the USIM** (GET IDENTITY, 3GPP TS 31.102 7.5): with
  services 124 and 125, the USIM conceals the IMSI with ECIES profile A
  (X25519) or B (P-256) per TS 33.501 Annex C, or with the null scheme.
  * The parameters come from SAIP's EF.SUCI_Calc_Info_USIM (DF.SAIP) and
    EF.Routing_Indicator.
  * As SAIP 12.2 requires, the card uses the first supported scheme of the list,
    and the null scheme when no key is associated with it. A key list with
    broken framing, a compressed profile B key, or missing EF.AD /
    EF.Routing_Indicator are errors, not a fallback to the null scheme.
  * esp32-euicc's `make_profile.py --suci` sets it up for your core network's
    keys, and its `check_usim.py --suci-key` checks it.
* **Remote File Management over SMS-PP** (ETSI TS 102 225/226, 3GPP TS
  31.115/31.116): ENVELOPE SMS-PP data download carrying SCP80 command packets,
  with 3DES and AES key sets from the profile's security domain.
  * Each packet's TAR is resolved to an RFM instance; the instance's minimum
    security level is enforced, as are the cryptographic checksum, ciphering and
    the counter (no replay, stored before the script runs).
    Redundancy check and digital signature (SPI b2b1 `01`/`11`) are refused,
    never treated as unprotected.
  * The command script (compact or expanded format) runs in the instance's
    default ADF with its access domain (TS 102 226 8.2.1.3.2.5): `00` full
    access except NEVER, `02` the key references of the ADD bitmap, `FF` no
    access. Other domains are refused at installation, independently of the
    terminal's PIN states. A file whose EF.ARR rule cannot be resolved is not
    accessible.
  * Script processing follows TS 102 226 4 / 5: an error halts the list,
    warnings and procedure bytes do not. In the compact format a case 4
    command answers `61xx` and a GET RESPONSE in the script returns its data
    (Le bytes of it, with `61xx` again for the rest); in the expanded format
    every C-APDU with Le gets its R-APDU. Data cut to fit the PoR is marked
    `62F1`. A script has its own PIN verification state, separate from the
    terminal's.
  * **Remote Application Management** (TS 102 226 6, GlobalPlatform 2.2
    chapter 11, TAR `000000`, card content management): part of the Java Card
    runtime (`rjcvm/`). Without it, the commands of a RAM script answer `6D00`.
  * A secured PoR (CC, ciphered) is returned in the ENVELOPE response, or,
    when SPI2 asks for it, sent by SMS-SUBMIT: a SEND SHORT MESSAGE to the
    sender.
  * Concatenated SMS (up to 8, 8- or 16-bit reference, in any order) carry
    longer scripts. The intermediate ENVELOPEs are acknowledged, and the last
    one answers with the PoR.
  * A command packet for a toolkit applet's TAR goes to the applet (with the
    Java Card runtime).
* **SIM Toolkit for the profile's applets** (ETSI TS 102 223, 102 241): the
  card sends their SET UP MENU (under the title of the profile's EF.SUME),
  SET UP EVENT LIST and POLL INTERVAL; MENU SELECTION and the events reach the
  applets; their proactive commands go to the terminal. A platform may add
  its own menu and dialogs (`extension::Extension`).
* **Persistence** through the platform's storage: profiles, file systems (EF
  updates such as LOCI/SMS are written back after 3 s idle), PIN/OTA counters
  (a failed PIN attempt and an OTA counter are written at once, before the
  answer), notifications and settings.
* **SGP.22 v3.1 Device Change** (section 3.11.1, the old-device side of "eSIM
  transfer"):
  * AuthenticateServer with `ctxParamsForDeviceChange` (ICCID check, invalidIccid).
  * ES10b.PrepareDeviceChange (`smdpSigned4` → `euiccSigned3`, hashCc,
    otPK.EUICC.KAeac), ES10b.VerifyDeviceChange (`smdpSigned5`, plain or
    **encrypted DeviceChangeData** via BSP, deleteOldProfile with
    profileNotInDisabledState retry, Delete Notification for Device Change
    created last) and ES10b.VerifySmdpResponse (delayed Device Change).
  * `deviceChangeConfiguration` (BF20) is kept in the profile metadata and returned
    by GetProfilesInfo. EUICCInfo2 sets deviceChangeSupport and
    encryptedDeviceChangeDataSupport.
* **Java Card runtime** (optional: rjcvm, the `rjcvm/` submodule, see
  [javacard.md](javacard.md)): a Java Card 3.0.x classic VM with the UICC
  toolkit API (ETSI TS 102 241 `uicc.toolkit`, `uicc.access`, `uicc.system`),
  the USIM toolkit and SUCI interfaces (3GPP TS 31.130) and GlobalPlatform card
  content management, for the applets of SAIP `application` PEs (installed by
  the card, `crates/freeeuicc/src/javacard/mod.rs`) and RAM over OTA. Built
  without it, the card has no applets: an optional `application` PE is skipped
  with a warning, a `mandated` one fails the installation, and RAM scripts
  answer `6D00`.

## Not implemented

* Java Card: see [rjcvm/docs/features.md](../rjcvm/docs/features.md).
* SGP.22 v3 apart from Device Change: RPM, MEP, CRL stapling, signed SM-DS, …
  The card stays a v2.2.2 eUICC towards v2 tools: EUICCInfo1 has no v3 fields
  (v2 decoders such as osmo-smdpp reject them), and the Device Change bits are
  only in EUICCInfo2.
* CDMA authentication (CAVE: the CSIM files exist, but there is no RUN CAVE).
* MBMS and EAP authentication; a GBA-U applet API (Ks_int_NAF is derived but
  not offered to applets); Ks is lost on a restart (the terminal bootstraps
  again).
* The CRL store of earlier storage layouts (those of esp32-euicc's C firmware)
  is migrated. Its toolkit registry and applet access domains are not: after
  such an upgrade, installed toolkit applets lose their menu entries, events
  and file access domains until their profile is downloaded again.
* The 5G NSWO SUCI context, and SUCI for non-IMSI SUPIs (NAI).
* SGP.32 (eIM).

## Security notes

* **Storage:** the card writes its state, the profiles' keys and an identity's
  private key among it, to the platform's storage as it is: protect it there
  (esp32-euicc's board, for one, keeps it unencrypted in flash).
* **OTA keys:** a profile made from a TS.48 template keeps its published SMS-PP
  key sets (RFM and RAM) unless they are replaced (esp32-euicc's
  `make_profile.py --ota-key`): with the published keys, anyone who can send
  the card an SMS-PP can read and write its files and install applets.

## Specifications used

* GSMA SGP.22 v2.x – RSP Technical Specification (ES10 ASN.1 as in pySim `rsp.asn`)
* GSMA SGP.22 v3.1 – Device Change (3.11.1, 5.7.13, 5.7.26–5.7.28; ASN.1 as in NekokoLPA2)
* GSMA SGP.26 v1.5 / v3.0.2 – RSP Test Certificates Definition (+ certificate package)
* TCA eUICC Profile Package: Interoperable Format (PE_Definitions 3.3.1, section 9 templates)
* GSMA TS.48 – Generic eUICC Test Profile
* ETSI TS 102 221, ISO/IEC 7816-4, 3GPP TS 31.102, 33.102, 35.206/35.208, 34.108
* ETSI TS 102 223 (CAT), TS 102 241 (UICC API: toolkit, access), TS 102 225/226 (OTA, RFM,
  install parameters); 3GPP TS 31.115/31.116, TS 31.130 (USIM API: USAT)
* 3GPP TS 33.501 Annex C (SUCI, ECIES profiles A/B) and TS 31.102 7.5 (GET IDENTITY)
* 3GPP TS 35.231/35.232/35.233 (TUAK and its test data); RFC 5280 (CRLs)
* 3GPP TS 31.103 and TS 33.220 Annex B (GBA_U bootstrapping and NAF key derivation)
* Java Card 3.0.5 Virtual Machine / API specifications (CAP and export file formats)
* GlobalPlatform Card Specification 2.2 chapter 11 and ETSI TS 102 226 6 (RAM: card
  content management over OTA)
* 3GPP TS 23.041 (cell broadcast pages) for the USIM toolkit's CB triggering
