//! The installed profiles and ES10c profile management (SGP.22 5.7.15 -
//! 5.7.21): the profile slots, the persistent card state, the activation of
//! the enabled profile's file system (or of the empty MF), and ES10c GetProfilesInfo / EnableProfile / DisableProfile /
//! DeleteProfile / eUICCMemoryReset / SetNickname.
//!
//! Storage (byte-identical to the structs the C firmware wrote as raw bytes,
//! x86-64 / ESP32-S3 layout, little-endian):
//!   "st"         the card state (268 bytes): magic "EST1", next_seq,
//!                enabled, pending, next_isdp, rfu, default_dp[256]
//!   "p<slot>m"   a profile record: the 134 bytes before its metadata, then
//!                md_len bytes of the raw StoreMetadataRequest
//!   "p<slot>F"/"p<slot>A.."/"p<slot>B.."/"p<slot>f"  the file system (fs.rs)
//!   "p<slot>q"   the AKA state journal (naa)

use alloc::vec::Vec;
use core::fmt;

use crate::apdu::Sw;
use crate::es10::{build_response, finish_response, Es10Result};
use crate::layout::{Reader, Writer};
#[cfg(test)]
use crate::platform::storage_get;
use crate::platform::plat;
use crate::rsp::notif::{NotificationEvent, SequenceNumber};
use crate::rsp::{der, tag};
use crate::tlv::{Tag, Tlv, TlvBuilder};
use crate::transport::Interface;
use crate::uicc::fs;
use crate::{loge, logi, Euicc};

/// Maximum profile slots addressable by the ISD-P AID's slot octet (`0x10..=0xFF`).
pub const EUICC_MAX_PROFILES: usize = 240;
/// Default profile slot limit (`Config::default().max_profiles`), and the legacy
/// slot range always scanned at boot.
pub const DEFAULT_MAX_PROFILES: usize = 8;
/// Largest raw StoreMetadataRequest kept with a profile
pub(crate) const EUICC_MD_MAX: usize = 1400;

const STATE_KEY: &str = "st";
/// Persistent 240-bit bitmap of occupied slots >= `DEFAULT_MAX_PROFILES` ("ps"),
/// stored with a 4-byte checksum (34 bytes total). Only written when a slot >= 8
/// is used, so legacy cards (slots 0..8) stay byte-for-byte identical in storage
/// and perform 8 profile metadata lookups plus the bitmap probe at boot.
const SLOTS_BITMAP_KEY: &str = "ps";
const SLOTS_BITMAP_BYTES: usize = EUICC_MAX_PROFILES.div_ceil(8);
const SLOTS_BITMAP_STORED_BYTES: usize = SLOTS_BITMAP_BYTES + 4;
/// Flag in `CardState::rfu` indicating that persistent high slots (`>= 8`) have
/// been written, so an absent `"ps"` bitmap triggers a full 240-slot recovery
/// scan instead of silently hiding disabled high-slot profiles.
const STATE_FLAG_HIGH_SLOTS: u8 = 0x01;
/// "EST1", little-endian
const STATE_MAGIC: u32 = 0x4553_5431;
/// the stored state's size (the C firmware's `euicc_state_t`)
const STATE_SIZE: usize = 268;
/// the default SM-DP+ address in the state: NUL-terminated
const DEFAULT_DP_SIZE: usize = 256;
/// A profile record (the C firmware's `profile_t` up to its metadata), see
/// [`Profile::encode`]: its size before the metadata.
const RECORD_HEADER_SIZE: usize = 3 + (1 + AID_MAX) + ICCID_LEN + (1 + NICKNAME_MAX) + (1 + DP_OID_MAX) + 1 + 1 + 2 + 2;
/// the largest profile record (the C firmware's `sizeof(profile_t)`)
const PROFILE_SIZE: usize = RECORD_HEADER_SIZE + EUICC_MD_MAX;
/// the `enabled` byte of the state for no enabled profile (-1)
const NONE_ENABLED: u8 = 0xFF;

/// The `pending` byte of the card state: whether a REFRESH to the enabled
/// profile was requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshPending {
    /// none (stored as -2)
    No,
    /// a REFRESH to the enabled profile (stored as 1)
    Yes,
    /// a byte written by neither (0 in the state before it is loaded), kept as stored
    Other(u8),
}

impl RefreshPending {
    const NO: u8 = 0xFE;
    const YES: u8 = 1;

    fn from_byte(b: u8) -> RefreshPending {
        match b {
            Self::NO => RefreshPending::No,
            Self::YES => RefreshPending::Yes,
            other => RefreshPending::Other(other),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            RefreshPending::No => Self::NO,
            RefreshPending::Yes => Self::YES,
            RefreshPending::Other(b) => b,
        }
    }
}

/// Iccid (SGP.22 2.9.3, 10 BCD octets)
pub(crate) const ICCID_LEN: usize = 10;
/// the ISD-P AID (OctetTo16)
const AID_MAX: usize = 16;
/// profileNickname: UTF8String (SIZE(0..64))
const NICKNAME_MAX: usize = 64;
/// the SM-DP+ OID kept with a profile
const DP_OID_MAX: usize = 32;

/// ProfileInfoListRequest `searchCriteria [0]`, `tagList [APPLICATION 28]`;
/// ProfileInfoListResponse `profileInfoListOk [0]` / `profileInfoListError [1]`
const TAG_SEARCH_CRITERIA: Tag = Tag(0xA0);
const TAG_TAG_LIST: Tag = Tag(0x5C);
const TAG_PROFILE_INFO_LIST_OK: Tag = Tag(0xA0);
const TAG_PROFILE_INFO_LIST_ERROR: Tag = Tag(0x81);
/// profileInfoListError incorrectInputValues
const INCORRECT_INPUT_VALUES: u32 = 1;
/// dpProprietaryData `dpOid [0]` (automatic tags; the C firmware wrote the universal OID tag)
const TAG_DP_OID: Tag = Tag(0x80);
/// EnableProfileRequest / DisableProfileRequest: `profileIdentifier [0]`, `refreshFlag [1]`
const TAG_PROFILE_IDENTIFIER: Tag = Tag(0xA0);
const TAG_REFRESH_FLAG: Tag = Tag(0x81);
/// the result INTEGER [0] of the ES10c responses
const TAG_RESULT: Tag = Tag(0x80);
/// EuiccMemoryResetRequest `resetOptions [2]` BIT STRING
const TAG_RESET_OPTIONS: Tag = Tag(0x82);

/// resetOptions bits (SGP.22 v3.1 5.7.19)
mod reset_option {
    pub(super) const DELETE_OPERATIONAL_PROFILES: u32 = 1 << 0;
    pub(super) const DELETE_FIELD_LOADED_TEST_PROFILES: u32 = 1 << 1;
    pub(super) const RESET_DEFAULT_SMDP_ADDRESS: u32 = 1 << 2;
    pub(super) const DELETE_PROVISIONING_PROFILES: u32 = 1 << 4;
}

/// BER tag octets (ITU-T X.690 8.1.2.4): all tag-number bits set means more
/// octets follow; in those, bit 8 set means another follows.
const TAG_NUMBER_MASK: u8 = 0x1F;
const TAG_MORE_OCTETS: u8 = 0x80;

/// A profile slot: the index of a profile in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SlotId(u8);

/// A slot number out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidSlot;

impl SlotId {
    /// Slot `index` (0 .. [`EUICC_MAX_PROFILES`]).
    pub(crate) fn new(index: usize) -> Option<SlotId> {
        (index < EUICC_MAX_PROFILES).then_some(SlotId(index as u8))
    }

    pub(crate) fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<SlotId> for u8 {
    fn from(s: SlotId) -> u8 {
        s.0
    }
}

impl TryFrom<u8> for SlotId {
    type Error = InvalidSlot;

    fn try_from(slot: u8) -> Result<SlotId, InvalidSlot> {
        SlotId::new(usize::from(slot)).ok_or(InvalidSlot)
    }
}

/// A record stored per profile slot besides its file system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum SlotRecord {
    /// the profile record ("p<slot>m")
    Metadata = b'm',
    /// the AKA state journal ("p<slot>q")
    AkaJournal = b'q',
}

/// Stack-allocated storage key "p<slot><record>" (at most 5 ASCII bytes, e.g. "p239m").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProfileKey {
    buf: [u8; 5],
    len: u8,
}

impl ProfileKey {
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..usize::from(self.len)]).unwrap_or("")
    }
}

impl core::ops::Deref for ProfileKey {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<&str> for ProfileKey {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Read the ICCID of an installed profile directly from `p<slot>m` on the
/// stack (zero heap allocation). Returns `None` if the slot has no installed
/// metadata record.
pub(crate) fn stored_iccid(slot: SlotId) -> Option<[u8; ICCID_LEN]> {
    const PREFIX_LEN: usize = 3 + (1 + AID_MAX) + ICCID_LEN;
    let mut buf = [0u8; PREFIX_LEN];
    let key = profile_key(slot, SlotRecord::Metadata);
    let n = plat().storage_read(&key, &mut buf)?;
    if n < PREFIX_LEN || buf[0] != SlotUse::Installed as u8 {
        return None;
    }
    buf[PREFIX_LEN - ICCID_LEN..PREFIX_LEN].try_into().ok()
}

/// The storage key "p<slot><record>" (zero heap allocation).
pub(crate) fn profile_key(slot: SlotId, record: SlotRecord) -> ProfileKey {
    let mut buf = [0u8; 5];
    let mut i = 0;
    buf[i] = b'p';
    i += 1;
    let n = slot.0;
    if n >= 100 {
        buf[i] = b'0' + n / 100;
        i += 1;
    }
    if n >= 10 {
        buf[i] = b'0' + (n / 10) % 10;
        i += 1;
    }
    buf[i] = b'0' + n % 10;
    i += 1;
    buf[i] = record as u8;
    i += 1;
    ProfileKey { buf, len: i as u8 }
}

/// Why a profile operation was refused, with the result code of its ES10c
/// response (SGP.22 5.7.16 - 5.7.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    /// iccidOrAidNotFound / iccidNotFound (1)
    NotFound,
    /// profileNotInDisabledState (2)
    NotDisabled,
    /// profileNotInEnabledState (2)
    NotEnabled,
    /// disallowedByPolicy (3)
    DisallowedByPolicy,
    /// nothingToDelete (1): eUICCMemoryReset
    NothingToDelete,
    /// undefinedError (127), e.g. a nickname that is not UTF-8 of at most 64 bytes
    Undefined,
    /// the profile record could not be stored (undefinedError)
    NotStored,
}

impl ProfileError {
    /// The result code of the ES10c response.
    pub fn code(self) -> u32 {
        match self {
            ProfileError::NotFound | ProfileError::NothingToDelete => 1,
            ProfileError::NotDisabled | ProfileError::NotEnabled => 2,
            ProfileError::DisallowedByPolicy => 3,
            ProfileError::Undefined | ProfileError::NotStored => 127,
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProfileError::NotFound => "iccidOrAidNotFound",
            ProfileError::NotDisabled => "profileNotInDisabledState",
            ProfileError::NotEnabled => "profileNotInEnabledState",
            ProfileError::DisallowedByPolicy => "disallowedByPolicy",
            ProfileError::NothingToDelete => "nothingToDelete",
            ProfileError::Undefined => "undefinedError",
            ProfileError::NotStored => "profile not stored",
        })
    }
}

/// An installed profile as the card's user sees it ([`Euicc::profiles`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo {
    /// The ICCID (BCD, nibbles swapped, as stored).
    pub iccid: [u8; ICCID_LEN],
    /// The profile is enabled.
    pub enabled: bool,
    /// The profile class (SGP.22 2.9.3: 0 test, 1 provisioning, 2 operational).
    pub class: u8,
    /// The nickname (empty: none).
    pub nickname: Vec<u8>,
    /// The profile name and the service provider name of its metadata.
    pub name: Option<Vec<u8>>,
    pub service_provider_name: Option<Vec<u8>>,
}

/// What a slot holds (the record's first byte).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum SlotUse {
    #[default]
    Free = 0,
    Installed = 1,
    /// the ISD-P of a profile being downloaded (never stored)
    Installing = 2,
}

/// profileState (SGP.22 5.7.15)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum ProfileState {
    #[default]
    Disabled = 0,
    Enabled = 1,
}

/// ProfileClass (SGP.22 2.9.3): the stored byte, which a damaged record may
/// hold any value in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileClass(u8);

impl ProfileClass {
    pub(crate) const TEST: ProfileClass = ProfileClass(0);
    pub(crate) const PROVISIONING: ProfileClass = ProfileClass(1);
    pub(crate) const OPERATIONAL: ProfileClass = ProfileClass(2);

    pub(crate) const fn new(class: u8) -> ProfileClass {
        ProfileClass(class)
    }

    pub(crate) const fn value(self) -> u8 {
        self.0
    }
}

/// PprIds (SGP.22 2.9.3): the Profile Policy Rules of a profile, as a mask
/// (bit n: the BIT STRING's bit n).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyRules(u8);

impl PolicyRules {
    /// ppr1: disabling the profile is not allowed
    pub(crate) const PPR1: u8 = 1 << 1;
    /// ppr2: deleting the profile is not allowed
    pub(crate) const PPR2: u8 = 1 << 2;

    pub(crate) const fn from_bits(bits: u8) -> PolicyRules {
        PolicyRules(bits)
    }

    pub(crate) fn forbids_disable(self) -> bool {
        self.0 & Self::PPR1 != 0
    }

    pub(crate) fn forbids_delete(self) -> bool {
        self.0 & Self::PPR2 != 0
    }
}

/// A length octet and an N-octet array, as a record stores a variable field:
/// the octets beyond the length are kept as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StoredBytes<const N: usize> {
    len: u8,
    bytes: [u8; N],
}

impl<const N: usize> Default for StoredBytes<N> {
    fn default() -> Self {
        StoredBytes { len: 0, bytes: [0; N] }
    }
}

impl<const N: usize> StoredBytes<N> {
    /// `v` over the octets there were; None (nothing changed) if it is
    /// longer than N octets
    fn overwrite(&mut self, v: &[u8]) -> Option<()> {
        self.bytes.get_mut(..v.len())?.copy_from_slice(v);
        self.len = v.len() as u8;
        Some(())
    }

    /// `v`, or None if it is longer than N octets
    fn with(v: &[u8]) -> Option<Self> {
        let mut s = Self::default();
        s.overwrite(v)?;
        Some(s)
    }

    /// the value (a stored length beyond the array is cut at N: the C
    /// firmware would read the next fields)
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..(self.len as usize).min(N)]
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn write(&self, w: &mut Writer) {
        w.u8(self.len).bytes(&self.bytes);
    }

    fn read(r: &mut Reader<'_>) -> Option<StoredBytes<N>> {
        Some(StoredBytes { len: r.u8()?, bytes: r.array()? })
    }
}

/// One profile slot: an installed profile and its metadata (or a free slot,
/// or the ISD-P of a download).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Profile {
    slot_use: SlotUse,
    state: ProfileState,
    class: ProfileClass,
    aid: StoredBytes<AID_MAX>,
    iccid: [u8; ICCID_LEN],
    nickname: StoredBytes<NICKNAME_MAX>,
    dp_oid: StoredBytes<DP_OID_MAX>,
    policy_rules: PolicyRules,
    /// 1 + the index of the credential set it was installed with, 0 unknown
    credential: u8,
    rfu: [u8; 2],
    /// the raw StoreMetadataRequest (BF25 ...), at most [`EUICC_MD_MAX`] bytes
    metadata: Vec<u8>,
}

impl Profile {
    /// The stored record: slot use, state, class, the ISD-P AID (length, 16
    /// octets), the ICCID, the nickname (length, 64 octets), the dpOid
    /// (length, 32 octets), the PPRs, the credential set, rfu[2], the
    /// metadata length, then the metadata.
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(RECORD_HEADER_SIZE + self.metadata.len());
        w.u8(self.slot_use as u8).u8(self.state as u8).u8(self.class.0);
        self.aid.write(&mut w);
        w.bytes(&self.iccid);
        self.nickname.write(&mut w);
        self.dp_oid.write(&mut w);
        w.u8(self.policy_rules.0).u8(self.credential).bytes(&self.rfu);
        w.u16(u16::try_from(self.metadata.len()).unwrap_or(u16::MAX)).bytes(&self.metadata);
        w.into_vec()
    }

    /// A stored record of an installed profile, using fallible allocation so
    /// boot-time OOM on an embedded heap returns `Err(())` instead of aborting.
    fn decode_fallible(record: &[u8]) -> Result<Option<Profile>, ()> {
        let mut r = Reader::new(record);
        let Some(slot_use) = r.u8() else { return Ok(None) };
        if slot_use != SlotUse::Installed as u8 {
            return Ok(None);
        }
        let Some(state_b) = r.u8() else { return Ok(None) };
        let state = if state_b == 0 { ProfileState::Disabled } else { ProfileState::Enabled };
        let Some(class_b) = r.u8() else { return Ok(None) };
        let class = ProfileClass(class_b);
        let Some(aid) = StoredBytes::read(&mut r) else { return Ok(None) };
        let Some(iccid) = r.array() else { return Ok(None) };
        let Some(nickname) = StoredBytes::read(&mut r) else { return Ok(None) };
        let Some(dp_oid) = StoredBytes::read(&mut r) else { return Ok(None) };
        let Some(policy_b) = r.u8() else { return Ok(None) };
        let policy_rules = PolicyRules(policy_b);
        let Some(credential) = r.u8() else { return Ok(None) };
        let Some(rfu) = r.array() else { return Ok(None) };
        let Some(md_len) = r.u16().map(usize::from) else { return Ok(None) };
        let Some(metadata) = r.bytes(md_len).filter(|_| md_len <= EUICC_MD_MAX) else { return Ok(None) };
        let mut md_vec = Vec::new();
        md_vec.try_reserve_exact(md_len).map_err(|_| ())?;
        md_vec.extend_from_slice(metadata);
        Ok(Some(Profile {
            slot_use: SlotUse::Installed,
            state,
            class,
            aid,
            iccid,
            nickname,
            dp_oid,
            policy_rules,
            credential,
            rfu,
            metadata: md_vec,
        }))
    }

    /// A stored record of an installed profile.
    #[cfg(test)]
    fn decode(record: &[u8]) -> Option<Profile> {
        Self::decode_fallible(record).ok().flatten()
    }

    /// The slot holds an installed profile.
    pub(crate) fn is_installed(&self) -> bool {
        self.slot_use == SlotUse::Installed
    }

    /// The slot holds a profile, installed or being installed.
    fn is_used(&self) -> bool {
        self.slot_use != SlotUse::Free
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.state == ProfileState::Enabled
    }

    pub(crate) fn iccid(&self) -> &[u8; ICCID_LEN] {
        &self.iccid
    }

    /// The ISD-P AID.
    pub(crate) fn aid(&self) -> &[u8] {
        self.aid.as_slice()
    }

    /// The ISD-P AID is `aid` (its stored length too).
    fn has_aid(&self, aid: &[u8]) -> bool {
        self.aid.len as usize == aid.len() && self.aid() == aid
    }

    pub(crate) fn nickname(&self) -> &[u8] {
        self.nickname.as_slice()
    }

    pub(crate) fn class(&self) -> ProfileClass {
        self.class
    }

    pub(crate) fn policy_rules(&self) -> PolicyRules {
        self.policy_rules
    }

    /// The index of the credential set the profile was installed with.
    pub(crate) fn credential(&self) -> Option<usize> {
        (self.credential as usize).checked_sub(1)
    }

    /// The raw StoreMetadataRequest.
    pub(crate) fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    /// A data object of the StoreMetadataRequest (e.g. [`tag::PROFILE_NAME`]).
    pub(crate) fn metadata_field(&self, tag: Tag) -> Option<Tlv<'_>> {
        Tlv::parse(&self.metadata)?.find(tag)
    }

    /// Tests: an installed profile with this ICCID.
    #[cfg(test)]
    pub(crate) fn installed_for_test(iccid: [u8; ICCID_LEN]) -> Profile {
        Profile { slot_use: SlotUse::Installed, iccid, ..Profile::default() }
    }

    /// Tests: other metadata.
    #[cfg(test)]
    pub(crate) fn set_metadata_for_test(&mut self, metadata: Vec<u8>) {
        self.metadata = metadata;
    }

    /// Tests: a nickname of `bytes` with the stored length `len` (possibly
    /// beyond the array, as in a damaged record).
    #[cfg(test)]
    pub(crate) fn set_nickname_for_test(&mut self, len: u8, bytes: &[u8]) {
        self.nickname.overwrite(bytes).unwrap();
        self.nickname.len = len;
    }

    /// The ProfileInfo (E3) of GetProfilesInfo with the data objects of
    /// `tag_list` (none: all but the icon).
    fn write_info(&self, b: &mut TlvBuilder, tag_list: Option<&Tlv<'_>>) {
        let wanted = |t| tag_requested(tag_list, t);
        let copy_metadata = |b: &mut TlvBuilder, t| {
            if let Some(field) = self.metadata_field(t).filter(|_| wanted(t)) {
                b.put_raw(field.raw);
            }
        };
        let m = b.open(tag::PROFILE_INFO);
        if wanted(tag::ICCID) {
            b.put(tag::ICCID, &self.iccid);
        }
        if wanted(tag::ISDP_AID) {
            b.put(tag::ISDP_AID, self.aid());
        }
        if wanted(tag::PROFILE_STATE) {
            b.put_uint(tag::PROFILE_STATE, self.state as u32);
        }
        if wanted(tag::PROFILE_NICKNAME) {
            b.put(tag::PROFILE_NICKNAME, self.nickname());
        }
        for t in [tag::SERVICE_PROVIDER_NAME, tag::PROFILE_NAME, tag::ICON_TYPE, tag::ICON] {
            copy_metadata(b, t);
        }
        if wanted(tag::PROFILE_CLASS) {
            b.put_uint(tag::PROFILE_CLASS, u32::from(self.class.0));
        }
        copy_metadata(b, tag::NOTIFICATION_CONFIGURATION_INFO);
        copy_metadata(b, tag::PROFILE_OWNER);
        if wanted(tag::DP_PROPRIETARY_DATA) && !self.dp_oid.is_empty() {
            let d = b.open(tag::DP_PROPRIETARY_DATA);
            b.put(if crate::c_compat() { der::OBJECT_IDENTIFIER } else { TAG_DP_OID }, self.dp_oid.as_slice());
            b.close(d);
        }
        copy_metadata(b, tag::PROFILE_POLICY_RULES);
        copy_metadata(b, tag::DEVICE_CHANGE_CONFIGURATION); // v3
        b.close(m);
    }
}

/// The tag is in the tag list (no list: all but the icon, which comes only on
/// request).  A multi-octet tag cut by the end of the list counts as far as
/// it goes.
fn tag_requested(tag_list: Option<&Tlv<'_>>, wanted: Tag) -> bool {
    let Some(list) = tag_list else { return wanted != tag::ICON };
    let mut octets = list.val.iter();
    while let Some(&first) = octets.next() {
        let mut t = u32::from(first);
        if first & TAG_NUMBER_MASK == TAG_NUMBER_MASK {
            for &o in octets.by_ref() {
                t = t << 8 | u32::from(o);
                if o & TAG_MORE_OCTETS == 0 {
                    break;
                }
            }
        }
        if Tag(t) == wanted {
            return true;
        }
    }
    false
}

/// The persistent card state ("st").
#[derive(Clone, Debug, PartialEq, Eq)]
struct CardState {
    /// the next notification sequence number
    next_seq: u32,
    enabled: Option<SlotId>,
    /// a REFRESH was requested to switch to the enabled profile
    pending: RefreshPending,
    /// the ISD-P AID counter of the C firmware (kept as stored)
    next_isdp: u8,
    rfu: u8,
    /// NUL-terminated; the octets after the NUL are kept as they are
    default_dp: [u8; DEFAULT_DP_SIZE],
}

impl Default for CardState {
    /// all zero, as before the table is loaded
    fn default() -> Self {
        CardState {
            next_seq: 0,
            enabled: None,
            pending: RefreshPending::Other(0),
            next_isdp: 0,
            rfu: 0,
            default_dp: [0; DEFAULT_DP_SIZE],
        }
    }
}

impl CardState {
    /// The state of an empty card: no profile, sequence numbers from 1, the
    /// default SM-DP+ address of the configuration.
    fn initial(default_dp: &str) -> CardState {
        let mut s = CardState { next_seq: 1, pending: RefreshPending::No, ..CardState::default() };
        s.reset_default_dp(default_dp);
        s
    }

    /// The stored state: the magic, the next sequence number, the enabled
    /// slot, the pending REFRESH, the ISD-P counter, a reserved byte, the
    /// default SM-DP+ address (encoded directly on the stack: zero heap).
    fn encode(&self) -> [u8; STATE_SIZE] {
        let mut out = [0u8; STATE_SIZE];
        out[0..4].copy_from_slice(&STATE_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&self.next_seq.to_le_bytes());
        out[8] = self.enabled.map_or(NONE_ENABLED, u8::from);
        out[9] = self.pending.to_byte();
        out[10] = self.next_isdp;
        out[11] = self.rfu;
        out[12..STATE_SIZE].copy_from_slice(&self.default_dp);
        out
    }

    /// A stored state: exactly [`STATE_SIZE`] bytes with the magic.  An
    /// enabled slot out of range reads as none.
    fn decode(b: &[u8]) -> Option<CardState> {
        let mut r = Reader::new(b);
        if b.len() != STATE_SIZE || r.u32()? != STATE_MAGIC {
            return None;
        }
        Some(CardState {
            next_seq: r.u32()?,
            enabled: SlotId::try_from(r.u8()?).ok(),
            pending: RefreshPending::from_byte(r.u8()?),
            next_isdp: r.u8()?,
            rfu: r.u8()?,
            default_dp: r.array()?,
        })
    }

    /// The default SM-DP+ address (up to the NUL).
    fn default_dp(&self) -> &[u8] {
        let n = self.default_dp.iter().position(|&c| c == 0).unwrap_or(DEFAULT_DP_SIZE);
        &self.default_dp[..n]
    }

    /// Back to `initial` (up to its first NUL, at most 255 bytes), the rest zero.
    fn reset_default_dp(&mut self, initial: &str) {
        let dp = initial.as_bytes();
        let n = dp.iter().position(|&c| c == 0).unwrap_or(dp.len()).min(DEFAULT_DP_SIZE - 1);
        self.default_dp.fill(0);
        self.default_dp[..n].copy_from_slice(&dp[..n]);
    }
}

/// The profile slots (stored sparsely in a sorted `Vec` so unused slots cost no
/// RAM and growth is fallible) and the persistent card state.
#[derive(Default)]
pub(crate) struct ProfileTable {
    slots: Vec<(SlotId, Profile)>,
    /// Persistent slots that could not be loaded into `slots` due to OOM.
    /// Tracked in a fixed 30-byte bitmap so they are never reused, counted in
    /// `used_count()`, preserved in `"ps"`, and cause policy-sensitive
    /// operations to fail closed until loaded.
    unloaded: [u8; SLOTS_BITMAP_BYTES],
    /// True when `state.enabled` refers to an OOM-unloaded persistent slot.
    enabled_unloaded: bool,
    state: CardState,
}

fn bitmap_get(bm: &[u8; SLOTS_BITMAP_BYTES], slot: SlotId) -> bool {
    let idx = slot.index();
    bm[idx / 8] & (1 << (idx % 8)) != 0
}

fn bitmap_set(bm: &mut [u8; SLOTS_BITMAP_BYTES], slot: SlotId) {
    let idx = slot.index();
    bm[idx / 8] |= 1 << (idx % 8);
}

fn bitmap_clear(bm: &mut [u8; SLOTS_BITMAP_BYTES], slot: SlotId) {
    let idx = slot.index();
    bm[idx / 8] &= !(1 << (idx % 8));
}

/// 32-bit FNV-1a checksum over the 30-byte slot bitmap so corrupt or partially
/// overwritten `"ps"` records are detected and trigger full 240-slot recovery.
fn bitmap_checksum(bm: &[u8; SLOTS_BITMAP_BYTES]) -> [u8; 4] {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bm {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h.to_le_bytes()
}

impl ProfileTable {
    fn index_of(&self, slot: SlotId) -> Result<usize, usize> {
        self.slots.binary_search_by_key(&slot, |(s, _)| *s)
    }

    fn insert_slot(&mut self, slot: SlotId, profile: Profile) -> Result<(), ProfileError> {
        match self.index_of(slot) {
            Ok(i) => {
                self.slots[i].1 = profile;
                Ok(())
            }
            Err(i) => {
                self.slots.try_reserve(1).map_err(|_| ProfileError::NotStored)?;
                self.slots.insert(i, (slot, profile));
                Ok(())
            }
        }
    }

    fn get_mut(&mut self, slot: SlotId) -> Option<&mut Profile> {
        let i = self.index_of(slot).ok()?;
        Some(&mut self.slots[i].1)
    }

    /// The card state and the installed profiles from storage; an empty card
    /// gets the initial state with `default_dp` as its default SM-DP+ address.
    pub(crate) fn load(&mut self, default_dp: &str) {
        self.load_inner(default_dp, None);
    }

    fn load_inner(&mut self, default_dp: &str, fail_oom_slot: Option<SlotId>) {
        // Recover or finalize any interrupted two-phase filesystem erase before
        // loading profiles so surviving profiles have intact filesystems.
        let _ = fs::recover_pending_erase();
        self.slots.clear();
        self.unloaded = [0u8; SLOTS_BITMAP_BYTES];
        self.enabled_unloaded = false;
        let mut st_buf = [0u8; STATE_SIZE];
        let decoded_state = match plat().storage_read(STATE_KEY, &mut st_buf) {
            Some(STATE_SIZE) => CardState::decode(&st_buf),
            _ => None,
        };
        match decoded_state {
            Some(s) => self.state = s,
            None => {
                self.state = CardState::initial(default_dp);
                let _ = self.save_state(); // (logged) stored with the next change
            }
        }
        // Always probe legacy slots 0..8 (preserves compatibility with pre-bitmap
        // storage and C test vectors). For slots >= 8:
        // - absent "ps" with STATE_FLAG_HIGH_SLOTS clear: legacy card, nothing to
        //   probe beyond 0..8 unless a high `state.enabled` exists in storage
        // - absent "ps" with STATE_FLAG_HIGH_SLOTS set: "ps" was lost -> full
        //   240-slot recovery scan and repair
        // - valid checksummed 34-byte "ps": probe bits set in "ps"
        // - malformed or bad-checksum "ps": full 240-slot recovery scan and repair
        let mut to_probe = [0u8; SLOTS_BITMAP_BYTES];
        for idx in 0..DEFAULT_MAX_PROFILES {
            bitmap_set(&mut to_probe, SlotId(idx as u8));
        }
        let mut repair_bitmap = false;
        let mut ps_buf = [0u8; SLOTS_BITMAP_STORED_BYTES];
        match plat().storage_read(SLOTS_BITMAP_KEY, &mut ps_buf) {
            None => {
                if self.state.rfu & STATE_FLAG_HIGH_SLOTS != 0 {
                    loge!("slot bitmap missing while high-slot flag set: scanning all slots to recover");
                    repair_bitmap = true;
                    for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
                        bitmap_set(&mut to_probe, SlotId(idx as u8));
                    }
                }
            }
            Some(SLOTS_BITMAP_STORED_BYTES) => {
                let mut bm = [0u8; SLOTS_BITMAP_BYTES];
                bm.copy_from_slice(&ps_buf[..SLOTS_BITMAP_BYTES]);
                if ps_buf[SLOTS_BITMAP_BYTES..] == bitmap_checksum(&bm) {
                    for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
                        let slot = SlotId(idx as u8);
                        if bitmap_get(&bm, slot) {
                            bitmap_set(&mut to_probe, slot);
                        }
                    }
                } else {
                    loge!("slot bitmap checksum mismatch: scanning all slots to recover");
                    repair_bitmap = true;
                    for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
                        bitmap_set(&mut to_probe, SlotId(idx as u8));
                    }
                }
            }
            Some(bad_len) => {
                loge!("corrupt slot bitmap ({} bytes): scanning all slots to recover", bad_len);
                repair_bitmap = true;
                for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
                    bitmap_set(&mut to_probe, SlotId(idx as u8));
                }
            }
        }
        // If `state.enabled` is a high slot missing from "ps" and actually exists
        // in storage, "ps" is missing or incomplete: perform a full 240-slot
        // recovery scan so no other high slots are silently dropped or reused.
        if let Some(en) = self.state.enabled {
            if en.index() >= DEFAULT_MAX_PROFILES && !bitmap_get(&to_probe, en) {
                if plat().storage_read(&profile_key(en, SlotRecord::Metadata), &mut []).is_some() {
                    loge!("enabled high slot {} missing from slot bitmap: scanning all slots to recover", en);
                    repair_bitmap = true;
                    for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
                        bitmap_set(&mut to_probe, SlotId(idx as u8));
                    }
                }
            }
        }
        let mut rec_buf: Vec<u8> = Vec::new();
        for idx in 0..EUICC_MAX_PROFILES {
            let slot = SlotId(idx as u8);
            if !bitmap_get(&to_probe, slot) {
                continue;
            }
            let key = profile_key(slot, SlotRecord::Metadata);
            let Some(stored_len) = plat().storage_read(&key, &mut []) else { continue };
            let read_len = stored_len.min(PROFILE_SIZE);
            if fail_oom_slot == Some(slot) {
                bitmap_set(&mut self.unloaded, slot);
                loge!("out of memory loading profile slot {}", slot);
                continue;
            }
            if rec_buf.capacity() < read_len && rec_buf.try_reserve(read_len - rec_buf.len()).is_err() {
                bitmap_set(&mut self.unloaded, slot);
                loge!("out of memory reading profile slot {}", slot);
                continue;
            }
            rec_buf.resize(read_len, 0);
            let Some(n) = plat().storage_read(&key, &mut rec_buf) else { continue };
            let n = n.min(read_len);
            match Profile::decode_fallible(&rec_buf[..n]) {
                Ok(Some(p)) => {
                    if self.insert_slot(slot, p).is_err() {
                        bitmap_set(&mut self.unloaded, slot);
                        loge!("out of memory loading profile slot {}", slot);
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    bitmap_set(&mut self.unloaded, slot);
                    loge!("out of memory decoding profile slot {}", slot);
                }
            }
        }
        let has_high = self.slots.iter().any(|(s, p)| p.is_installed() && s.index() >= DEFAULT_MAX_PROFILES)
            || (DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES).any(|idx| bitmap_get(&self.unloaded, SlotId(idx as u8)));
        if repair_bitmap {
            let _ = self.sync_slot_bitmap();
        } else if has_high && (self.state.rfu & STATE_FLAG_HIGH_SLOTS == 0) {
            // Reconcile STATE_FLAG_HIGH_SLOTS (e.g. if "st" was lost or erased
            // during a partial factory reset) without rewriting a valid "ps".
            let prev = self.state.rfu;
            self.state.rfu |= STATE_FLAG_HIGH_SLOTS;
            if self.save_state().is_err() {
                self.state.rfu = prev;
            }
        }
        self.enabled_unloaded = self.state.enabled.is_some_and(|e| bitmap_get(&self.unloaded, e));
        if !self.enabled_unloaded && self.state.enabled.is_some_and(|e| !self.get(e).is_some_and(Profile::is_used)) {
            self.state.enabled = None;
        }
        // the profiles' state as the card state says
        let enabled = self.state.enabled;
        for (slot, p) in &mut self.slots {
            if p.is_used() {
                p.state = if Some(*slot) == enabled { ProfileState::Enabled } else { ProfileState::Disabled };
            }
        }
    }

    /// Persist the checksummed high-slot bitmap ("ps") and `STATE_FLAG_HIGH_SLOTS`
    /// whenever any slot >= `DEFAULT_MAX_PROFILES` is occupied (including any
    /// OOM-unloaded persistent slots); erase "ps" and clear the flag when none
    /// remain (keeping legacy cards untouched).
    pub(crate) fn sync_slot_bitmap(&mut self) -> Result<(), ProfileError> {
        let mut bm = [0u8; SLOTS_BITMAP_BYTES];
        let mut has_high = false;
        for (slot, p) in &self.slots {
            let idx = slot.index();
            if p.is_installed() && idx >= DEFAULT_MAX_PROFILES {
                bitmap_set(&mut bm, *slot);
                has_high = true;
            }
        }
        for idx in DEFAULT_MAX_PROFILES..EUICC_MAX_PROFILES {
            let slot = SlotId(idx as u8);
            if bitmap_get(&self.unloaded, slot) {
                bitmap_set(&mut bm, slot);
                has_high = true;
            }
        }
        if has_high {
            let mut stored = [0u8; SLOTS_BITMAP_STORED_BYTES];
            stored[..SLOTS_BITMAP_BYTES].copy_from_slice(&bm);
            stored[SLOTS_BITMAP_BYTES..].copy_from_slice(&bitmap_checksum(&bm));
            plat().storage_write(SLOTS_BITMAP_KEY, &stored).map_err(|_| ProfileError::NotStored)?;
            if self.state.rfu & STATE_FLAG_HIGH_SLOTS == 0 {
                let prev = self.state.rfu;
                self.state.rfu |= STATE_FLAG_HIGH_SLOTS;
                if let Err(e) = self.save_state() {
                    self.state.rfu = prev;
                    return Err(e);
                }
            }
            Ok(())
        } else {
            if plat().storage_read(SLOTS_BITMAP_KEY, &mut []).is_some() {
                plat().storage_erase(SLOTS_BITMAP_KEY).map_err(|_| ProfileError::NotStored)?;
            }
            if self.state.rfu & STATE_FLAG_HIGH_SLOTS != 0 {
                let prev = self.state.rfu;
                self.state.rfu &= !STATE_FLAG_HIGH_SLOTS;
                if let Err(e) = self.save_state() {
                    self.state.rfu = prev;
                    return Err(e);
                }
            }
            Ok(())
        }
    }

    /// File systems stored by earlier firmware as one blob are rewritten in
    /// chunks (at start-up, while internal RAM still has a block of an
    /// image's size).
    pub(crate) fn convert_storage(&self) {
        for (slot, _) in self.installed() {
            if !fs::stored_legacy(slot) {
                continue;
            }
            if let Ok(im) = fs::read(slot) {
                if im.store(slot).is_ok() {
                    logi!("profile slot {}: file system stored in chunks", slot);
                } else {
                    loge!("profile slot {}: file system not converted (kept as it was)", slot);
                }
            }
        }
    }

    /// Store the card state.
    pub(crate) fn save_state(&self) -> Result<(), ProfileError> {
        plat().storage_write(STATE_KEY, &self.state.encode()).map_err(|_| {
            loge!("failed to save state");
            ProfileError::NotStored
        })
    }

    /// Store the record of `slot`.
    fn save(&self, slot: SlotId) -> Result<(), ProfileError> {
        let p = self.get(slot).ok_or(ProfileError::NotFound)?;
        plat().storage_write(&profile_key(slot, SlotRecord::Metadata), &p.encode()).map_err(|_| ProfileError::NotStored)
    }

    /// The profile in `slot`, if occupied (installed or being installed).
    pub(crate) fn get(&self, slot: SlotId) -> Option<&Profile> {
        let i = self.index_of(slot).ok()?;
        Some(&self.slots[i].1)
    }

    /// The profile in `slot` if one is installed there.
    pub(crate) fn installed_profile(&self, slot: SlotId) -> Option<&Profile> {
        self.get(slot).filter(|p| p.is_installed())
    }

    /// The installed profiles with their slots, in ascending slot order.
    pub(crate) fn installed(&self) -> impl Iterator<Item = (SlotId, &Profile)> {
        self.slots.iter().filter(|(_, p)| p.is_installed()).map(|(s, p)| (*s, p))
    }

    /// Slots with a profile, installed or being installed (including any
    /// persistent slots that failed to load due to OOM).
    pub(crate) fn used_count(&self) -> usize {
        let unloaded: usize = self.unloaded.iter().map(|b| b.count_ones() as usize).sum();
        self.slots.iter().filter(|(_, p)| p.is_used()).count() + unloaded
    }

    /// Any slot holds a profile (installed, being installed, or unloaded on OOM).
    pub(crate) fn any_used(&self) -> bool {
        self.slots.iter().any(|(_, p)| p.is_used()) || self.unloaded.iter().any(|&b| b != 0)
    }

    /// Any persistent profile failed to load on boot due to OOM.
    pub(crate) fn has_unloaded(&self) -> bool {
        self.unloaded.iter().any(|&b| b != 0)
    }

    /// A free slot within `0..max_profiles`, only if total occupied slots are
    /// below `max_profiles` (consistent with `GetEuiccInfo2` when lowered).
    /// Fails closed while any persistent profile is unloaded, and never reuses
    /// a high slot whose metadata unexpectedly exists in persistent storage.
    pub(crate) fn free_slot(&self, max_profiles: usize) -> Option<SlotId> {
        if self.has_unloaded() {
            return None;
        }
        let limit = max_profiles.min(EUICC_MAX_PROFILES);
        if self.used_count() >= limit {
            return None;
        }
        (0..limit as u8).map(SlotId).find(|s| {
            !self.get(*s).is_some_and(Profile::is_used)
                && !bitmap_get(&self.unloaded, *s)
                && (s.index() < DEFAULT_MAX_PROFILES
                    || plat().storage_read(&profile_key(*s, SlotRecord::Metadata), &mut []).is_none())
        })
    }

    /// The installed profile of a ProfileIdentifier (an ISD-P AID or an ICCID).
    pub(crate) fn find(&self, id: &Tlv<'_>) -> Option<SlotId> {
        match id.tag {
            tag::ISDP_AID => self.installed().find(|(_, p)| p.has_aid(id.val)).map(|(s, _)| s),
            tag::ICCID if id.len() == ICCID_LEN => self.find_by_iccid(id.val),
            _ => None,
        }
    }

    /// The installed profile with this ICCID.
    pub(crate) fn find_by_iccid(&self, iccid: &[u8]) -> Option<SlotId> {
        self.installed().find(|(_, p)| p.iccid[..] == *iccid).map(|(s, _)| s)
    }

    /// An Operational Profile is installed in a slot other than `except`.
    pub(crate) fn operational_installed(&self, except: Option<SlotId>) -> bool {
        self.installed().any(|(s, p)| Some(s) != except && p.class == ProfileClass::OPERATIONAL)
    }

    /// The slot of the enabled profile.
    pub(crate) fn enabled(&self) -> Option<SlotId> {
        self.state.enabled
    }

    /// The default SM-DP+ address (SGP.22 5.7.3).
    pub(crate) fn default_dp_address(&self) -> &[u8] {
        self.state.default_dp()
    }

    /// Set (and store) the default SM-DP+ address: at most 255 bytes.
    pub(crate) fn set_default_dp_address(&mut self, address: &[u8]) -> Result<(), ProfileError> {
        let dp = &mut self.state.default_dp;
        if address.len() >= dp.len() {
            return Err(ProfileError::Undefined);
        }
        let before = *dp;
        dp[..address.len()].copy_from_slice(address);
        dp[address.len()] = 0;
        // not stored: the old address stays (a restart would bring it back)
        self.save_state().inspect_err(|_| self.state.default_dp = before)
    }

    /// The next notification sequence number (the counter is stored at once).
    /// If the counter cannot be stored, none is taken: after a restart the
    /// number would be given again.
    pub(crate) fn take_sequence_number(&mut self) -> Result<SequenceNumber, ProfileError> {
        let s = self.state.next_seq;
        self.state.next_seq = s.wrapping_add(1);
        self.save_state().inspect_err(|_| self.state.next_seq = s)?;
        Ok(SequenceNumber(s))
    }

    /// The pending REFRESH happened (the card was reset).
    pub(crate) fn clear_refresh_pending(&mut self) {
        self.state.pending = RefreshPending::No;
    }

    /// Make the profile in `slot` the enabled one (None: none), stored: the
    /// records of the profiles it changes, then the card state (which decides
    /// at start-up).  If it cannot be stored, nothing changes.
    fn switch_enabled(&mut self, slot: Option<SlotId>) -> Result<(), ProfileError> {
        let before = self.state.enabled;
        self.mark_enabled(slot);
        let records = [before, slot].into_iter().flatten().try_for_each(|s| self.save(s));
        let stored = records.and_then(|()| self.save_state());
        if stored.is_err() {
            self.mark_enabled(before); // what a restart would bring back
        }
        stored
    }

    /// The profile in `slot` enabled (None: none) in RAM, the one before disabled.
    fn mark_enabled(&mut self, slot: Option<SlotId>) {
        if let Some(current) = self.state.enabled {
            if let Some(p) = self.get_mut(current) {
                p.state = ProfileState::Disabled;
            }
        }
        if let Some(slot) = slot {
            if let Some(p) = self.get_mut(slot) {
                p.state = ProfileState::Enabled;
            }
        }
        self.state.enabled = slot;
    }

    // ----------------------------------------------- a download (ES8+.ConfigureISDP)

    /// Reserve `slot` for a profile being downloaded: its ISD-P.  An SM-DP+
    /// OID longer than a record holds is not kept.
    pub(crate) fn reserve(&mut self, slot: SlotId, aid: &[u8; AID_MAX], dp_oid: &[u8]) -> Result<(), ProfileError> {
        self.insert_slot(
            slot,
            Profile {
                slot_use: SlotUse::Installing,
                aid: StoredBytes::with(aid).unwrap_or_default(),
                dp_oid: StoredBytes::with(dp_oid).unwrap_or_default(),
                ..Profile::default()
            },
        )
    }

    /// `slot` holds the ISD-P of a download.
    pub(crate) fn is_reserved(&self, slot: SlotId) -> bool {
        self.get(slot).is_some_and(|p| p.slot_use == SlotUse::Installing)
    }

    /// Free `slot` (a download that failed or a deleted profile).
    pub(crate) fn release(&mut self, slot: SlotId) {
        if let Ok(i) = self.index_of(slot) {
            self.slots.remove(i);
        }
        bitmap_clear(&mut self.unloaded, slot);
    }

    /// The metadata of the profile being downloaded into `slot`.
    pub(crate) fn set_metadata(
        &mut self,
        slot: SlotId,
        metadata: Vec<u8>,
        iccid: [u8; ICCID_LEN],
        class: ProfileClass,
        policy_rules: PolicyRules,
    ) {
        if let Some(p) = self.get_mut(slot) {
            p.metadata = metadata;
            p.iccid = iccid;
            p.class = class;
            p.policy_rules = policy_rules;
        }
    }

    /// The download into `slot` is complete: the profile is installed
    /// (disabled) and stored.  If it cannot be stored, the slot stays the
    /// download's.
    pub(crate) fn install(&mut self, slot: SlotId, credential: usize) -> Result<(), ProfileError> {
        // Resolve any outstanding Device Change notification undo log ("nd")
        // before writing new metadata so a stale committed "nd" can never
        // match a reinstalled same-ICCID profile in this slot.
        crate::rsp::notif::Notifications::recover_pending_undo().map_err(|_| ProfileError::NotStored)?;
        let p = self.get_mut(slot).ok_or(ProfileError::NotFound)?;
        p.slot_use = SlotUse::Installed;
        p.state = ProfileState::Disabled;
        p.credential = 1 + credential as u8;
        // Write the high-slot bitmap first (crash-safe: a stale bit with no
        // metadata record is ignored on reboot) before writing the metadata.
        let mut r = if slot.index() >= DEFAULT_MAX_PROFILES {
            self.sync_slot_bitmap().and_then(|()| self.save(slot))
        } else {
            self.save(slot)
        };
        if r.is_err() {
            // Ambiguous metadata write (e.g. rename ok + sync_dir fail): if
            // p<slot>m was actually persisted with this profile's ICCID, treat
            // installation as committed so the caller does not wipe the FS out
            // from under a persisted profile.
            let expected_iccid = self.get(slot).map(|p| *p.iccid());
            if expected_iccid.is_some() && stored_iccid(slot) == expected_iccid {
                r = Ok(());
            } else if let Some(p) = self.get_mut(slot) {
                p.slot_use = SlotUse::Installing;
            }
        }
        r
    }

    /// Tests: an installed profile in `slot` (ICCID, metadata, credential set).
    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &mut self,
        slot: SlotId,
        iccid: [u8; ICCID_LEN],
        metadata: Vec<u8>,
        credential: Option<usize>,
    ) {
        self.insert_slot(
            slot,
            Profile {
                metadata,
                credential: credential.map_or(0, |c| c as u8 + 1),
                ..Profile::installed_for_test(iccid)
            },
        )
        .unwrap();
    }

    /// Tests: mark `slot` installed (or free) without anything else.
    #[cfg(test)]
    pub(crate) fn set_installed_for_test(&mut self, slot: SlotId, installed: bool) {
        if installed {
            if let Some(p) = self.get_mut(slot) {
                p.slot_use = SlotUse::Installed;
            } else {
                let mut p = Profile::default();
                p.slot_use = SlotUse::Installed;
                self.insert_slot(slot, p).unwrap();
            }
        } else {
            self.release(slot);
        }
    }

    /// Tests: the enabled slot, as the card state would hold it.
    #[cfg(test)]
    pub(crate) fn set_enabled_for_test(&mut self, slot: Option<SlotId>) {
        self.state.enabled = slot;
    }
}

/// EnableProfile / DisableProfile request: (ProfileIdentifier, refreshFlag).
/// The flag is a BOOLEAN: one content octet.
fn parse_switch_request<'a>(req: &Tlv<'a>) -> Option<(Tlv<'a>, bool)> {
    let id = Tlv::parse(req.find(TAG_PROFILE_IDENTIFIER)?.val)?;
    let refresh = req.find(TAG_REFRESH_FLAG)?;
    match refresh.val {
        [flag] => Some((id, *flag != 0)),
        _ => None,
    }
}

/// The result code of an ES10c response
fn result_code(result: Result<(), ProfileError>) -> u32 {
    result.err().map_or(0, ProfileError::code)
}

/// An ES10c response with its result code: `tag { [0] result }`
fn result_response(max: usize, tag: Tag, result: Result<(), ProfileError>) -> Es10Result {
    build_response(max, tag, |b| b.put_uint(TAG_RESULT, result_code(result)))
}

/// Outcome of erasing a profile slot: distinguishes pre-commit failure (`Err`)
/// from a committed deletion where deferred filesystem cleanup remains tracked
/// in durable `"pe"` for startup retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EraseOutcome {
    /// Profile deleted and all storage cleanup completed.
    Complete,
    /// Profile metadata was deleted (committed), but deferred legacy/chunk
    /// cleanup failed and remains tracked in `"pe"` for startup recovery.
    CommittedPendingCleanup,
}

impl Euicc {
    /// The slot's metadata, file system, AKA journal and applets are erased
    /// without rewriting the high-slot bitmap (used in batch by `factory_reset`).
    /// Returns `Err` only on pre-commit failure (metadata and filesystem intact);
    /// once metadata is erased, returns `Ok(EraseOutcome::Complete)` or
    /// `Ok(EraseOutcome::CommittedPendingCleanup)`.
    pub(crate) fn erase_profile_raw(&mut self, slot: SlotId) -> Result<EraseOutcome, ProfileError> {
        // Two-phase erase: detach the FS manifest first (saving its 16-byte
        // header in durable "pe", or a 1-byte "pe" for legacy-only FS), then
        // erase profile metadata. If metadata erase fails, restore the manifest
        // so the profile's filesystem stays intact; once metadata is gone,
        // commit by erasing legacy blob, FS chunks, journal & applets.
        let staged_fs = fs::prepare_erase(slot).map_err(|_| {
            loge!("file system of slot {} not erased", slot);
            ProfileError::NotStored
        })?;
        let meta_key = profile_key(slot, SlotRecord::Metadata);
        if plat().storage_erase(&meta_key).is_err() {
            // Ambiguous erase error (e.g. remove_file ok + sync_dir fail):
            // check whether metadata still exists before rolling back. If it
            // is still present, roll back cleanly (pre-commit failure); if
            // already gone, treat deletion as committed and proceed to commit.
            if plat().storage_read(&meta_key, &mut []).is_some() {
                staged_fs.rollback();
                loge!("metadata of slot {} not erased", slot);
                return Err(ProfileError::NotStored);
            }
            loge!("metadata of slot {} removed despite erase error: completing deletion", slot);
        }
        let was_presented = self.fs.slot == Some(slot);
        if was_presented {
            // still presented (REFRESH pending): never write it back
            self.fs.dirty = false;
        }
        let outcome = match staged_fs.commit() {
            Ok(()) => EraseOutcome::Complete,
            Err(_) => {
                loge!("file system cleanup of slot {} deferred (pending in journal)", slot);
                EraseOutcome::CommittedPendingCleanup
            }
        };
        self.erase_aka_journal(slot);
        self.jc_delete_slot(Some(slot));
        if self.profiles.state.enabled == Some(slot) {
            self.profiles.state.enabled = None;
            self.profiles.enabled_unloaded = false;
        }
        self.profiles.release(slot);
        if was_presented {
            self.activate_profile_fs();
            self.file_system_changed();
        }
        Ok(outcome)
    }

    /// The slot's metadata, file system, AKA journal and applets are erased,
    /// and the high-slot bitmap is updated if needed.
    pub(crate) fn erase_profile(&mut self, slot: SlotId) -> Result<EraseOutcome, ProfileError> {
        let outcome = self.erase_profile_raw(slot)?;
        if slot.index() >= DEFAULT_MAX_PROFILES {
            let _ = self.profiles.sync_slot_bitmap();
        }
        Ok(outcome)
    }

    /// Activate the file system of the enabled profile (or the empty MF).
    pub(crate) fn activate_profile_fs(&mut self) {
        if self.fs_deferred {
            return; // (a factory reset builds it once, at its end)
        }
        let enabled = self.profiles.enabled();
        if !self.fs.nodes.is_empty() && self.fs.dirty {
            self.flush();
        }
        // saved: the old image goes before the new one is read, so that only one is in RAM
        // at a time (a failed load falls back to the empty MF below, not to the old profile)
        self.fs.unload();
        if let Some(slot) = enabled {
            match fs::read(slot) {
                Ok(im) => {
                    let len = im.image_size();
                    self.fs.activate(im, Some(slot));
                    self.restore_aka_journal(slot); // the SQNs accepted since the image was written
                    logi!("profile slot {} active (file system {} bytes)", slot, len);
                    self.file_system_changed();
                    return;
                }
                Err(_) => loge!("cannot load file system of profile {}", slot),
            }
        }
        // no profile enabled: the fallback profile, if the extension gave one, in RAM
        // only (without a slot it is never written back), else the empty MF (as for
        // an enabled profile whose file system was not read)
        self.fallback_stale = false;
        if let Some(fallback) = self.fallback.as_ref().filter(|_| enabled.is_none()) {
            match crate::saip::build_fs(&fallback.package, None) {
                Ok(im) => {
                    self.fs.activate(im, None);
                    self.fs.fallback = true;
                    self.write_fallback_files();
                    self.file_system_changed();
                    logi!("no profile enabled: the fallback profile presented");
                    return;
                }
                Err(e) => loge!("the fallback profile was not built: {}", e),
            }
        }
        if let Ok(im) = self.empty_file_system() {
            self.fs.activate(im, None);
        }
        self.file_system_changed();
        logi!("no profile active");
    }

    /// The fallback profile's file contents, into its file system.
    fn write_fallback_files(&mut self) {
        let Some(fallback) = self.fallback.as_ref() else { return };
        for f in &fallback.files {
            let df = match f.adf.as_deref() {
                Some(aid) => self.fs.find_adf(aid),
                None => self.fs.mf(),
            };
            let Some(node) = df.and_then(|df| self.fs.find_child(df, f.fid)) else { continue };
            let typ = self.fs[node].typ;
            if !(typ == crate::uicc::fs::FileType::Transparent || typ.has_records()) {
                continue; // (a BER-TLV file's content is its objects)
            }
            let content = self.fs.content_mut(node);
            if let Some(start) = content.get_mut(..f.content.len()) {
                start.copy_from_slice(&f.content);
            }
        }
    }

    /// The profile presented while none is enabled (None: the empty MF).  If it
    /// changes that, it is presented now, or with a terminal session going on
    /// after the REFRESH the card asks the terminal for.
    pub fn set_fallback_profile(&mut self, fallback: Option<crate::extension::FallbackProfile>) {
        if self.fallback == fallback {
            return;
        }
        self.fallback = fallback;
        if self.profiles.enabled().is_some() || self.fs_deferred {
            if self.fs.fallback {
                self.fallback_stale = true; // the one presented (until the REFRESH) is not this
            }
            return; // presented the next time no profile is (or by the factory reset)
        }
        if self.terminal_profile_received() && self.terminal_active() {
            self.fallback_stale = true;
            self.request_refresh(); // swapped at the reset (card_reset)
        } else {
            self.activate_profile_fs();
        }
    }

    /// Switch the presented file system now, or via REFRESH at the next reset.
    fn apply_profile_change(&mut self, refresh: bool) {
        let _ = self.profiles.save_state(); // (logged)

        // a switch requested on a host interface while a terminal uses the card must not
        // change the files under the phone: ask it to reset via REFRESH
        let mut refresh = refresh;
        if self.command_interface() != Interface::Terminal {
            refresh = refresh || self.terminal_active();
        }
        if refresh && self.terminal_profile_received() && self.terminal_active() {
            self.profiles.state.pending = RefreshPending::Yes;
            self.request_refresh();
            logi!("profile change pending, REFRESH requested");
        } else {
            self.activate_profile_fs();
        }
    }

    /// Enable the profile in `slot`, disabling the enabled one (ES10c.EnableProfile).
    pub(crate) fn enable_profile(&mut self, slot: SlotId, refresh: bool) -> Result<(), ProfileError> {
        if self.profiles.enabled_unloaded {
            // Cannot verify policy rules of the currently enabled profile.
            return Err(ProfileError::NotStored);
        }
        if self.profiles.get(slot).ok_or(ProfileError::NotFound)?.is_enabled() {
            return Err(ProfileError::NotDisabled);
        }
        let current = self.profiles.enabled();
        if current.is_some_and(|c| self.profiles.get(c).is_some_and(|p| p.policy_rules().forbids_disable())) {
            return Err(ProfileError::DisallowedByPolicy);
        }
        // stored first: a switch that a restart would undo is refused
        self.profiles.switch_enabled(Some(slot))?;
        if let Some(current) = current {
            let _ = self.notify_profile_event(current, NotificationEvent::Disable, None);
        }
        let _ = self.notify_profile_event(slot, NotificationEvent::Enable, None);
        logi!("profile slot {} enabled", slot);
        self.apply_profile_change(refresh);
        Ok(())
    }

    /// Disable the enabled profile in `slot` (ES10c.DisableProfile).
    pub(crate) fn disable_profile(&mut self, slot: SlotId, refresh: bool) -> Result<(), ProfileError> {
        if self.profiles.enabled_unloaded {
            return Err(ProfileError::NotStored);
        }
        let p = self.profiles.get(slot).ok_or(ProfileError::NotFound)?;
        if !p.is_enabled() {
            return Err(ProfileError::NotEnabled);
        }
        if p.policy_rules().forbids_disable() {
            return Err(ProfileError::DisallowedByPolicy);
        }
        self.profiles.switch_enabled(None)?;
        let _ = self.notify_profile_event(slot, NotificationEvent::Disable, None);
        logi!("profile slot {} disabled", slot);
        self.apply_profile_change(refresh);
        Ok(())
    }

    /// The installed profiles.
    pub fn profiles(&self) -> Vec<ProfileInfo> {
        let field = |p: &Profile, t| p.metadata_field(t).map(|f| f.val.to_vec());
        self.profiles
            .installed()
            .map(|(_, p)| ProfileInfo {
                iccid: *p.iccid(),
                enabled: p.is_enabled(),
                class: p.class().value(),
                nickname: p.nickname().to_vec(),
                name: field(p, tag::PROFILE_NAME),
                service_provider_name: field(p, tag::SERVICE_PROVIDER_NAME),
            })
            .collect()
    }

    /// The profile whose files the card presents: the enabled one, or until
    /// the reset a REFRESH asks for the one enabled before; None: no profile
    /// (the fallback profile or the empty file system).
    pub fn presented_profile(&self) -> Option<ProfileInfo> {
        let slot = self.fs.slot?;
        self.profiles()
            .into_iter()
            .find(|p| self.profiles.installed_profile(slot).is_some_and(|q| *q.iccid() == p.iccid))
    }

    /// The fallback profile ([`Euicc::set_fallback_profile`]) is presented.
    pub fn fallback_presented(&self) -> bool {
        self.fs.fallback
    }

    /// The slot of the installed profile with this ICCID.
    fn slot_of(&self, iccid: &[u8; ICCID_LEN]) -> Result<SlotId, ProfileError> {
        self.profiles.installed().find(|(_, p)| p.iccid() == iccid).map(|(s, _)| s).ok_or(ProfileError::NotFound)
    }

    /// Enable the profile with this ICCID, as ES10c.EnableProfile does: the
    /// enabled one disabled, the notifications queued; with `refresh` (or a
    /// terminal session going on) the terminal is asked to reset the card.
    pub fn enable_profile_by_iccid(&mut self, iccid: &[u8; ICCID_LEN], refresh: bool) -> Result<(), ProfileError> {
        let slot = self.slot_of(iccid)?;
        self.enable_profile(slot, refresh || self.terminal_active())
    }

    /// Disable the enabled profile with this ICCID, as ES10c.DisableProfile does
    /// (with `refresh`, or a terminal session going on, the terminal is asked to
    /// reset the card).
    pub fn disable_profile_by_iccid(&mut self, iccid: &[u8; ICCID_LEN], refresh: bool) -> Result<(), ProfileError> {
        let slot = self.slot_of(iccid)?;
        self.disable_profile(slot, refresh || self.terminal_active())
    }

    /// Delete the disabled profile in `slot` (ES10c.DeleteProfile).
    pub(crate) fn delete_profile(&mut self, slot: SlotId) -> Result<(), ProfileError> {
        let p = self.profiles.get(slot).ok_or(ProfileError::NotFound)?;
        if p.is_enabled() {
            return Err(ProfileError::NotDisabled);
        }
        if p.policy_rules().forbids_delete() {
            return Err(ProfileError::DisallowedByPolicy);
        }
        // Do not erase profile metadata while an unresolved Device Change
        // notification undo log ("nd") may still depend on that metadata.
        if self.notif.has_load_failed() || crate::rsp::notif::Notifications::recover_pending_undo().is_err() {
            return Err(ProfileError::NotStored);
        }
        // Stage notification info before erasing and only publish after the
        // profile is actually deleted so a failed erase never leaves a false
        // Delete Notification.
        let staged = self.stage_profile_notification(slot).map_err(|_| ProfileError::NotStored)?;
        let outcome = self.erase_profile(slot)?;
        if let Some(staged) = staged {
            let _ = self.emit_staged_notification(&staged, NotificationEvent::Delete, None);
        }
        match outcome {
            EraseOutcome::Complete => {
                logi!("profile slot {} deleted", slot);
                Ok(())
            }
            EraseOutcome::CommittedPendingCleanup => Err(ProfileError::NotStored),
        }
    }

    // ------------------------------------------------------------------ ES10c

    /// ES10c.GetProfilesInfo (BF2D, SGP.22 5.7.15)
    pub(crate) fn get_profiles_info(&self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let tag_list = req.find(TAG_TAG_LIST);
        let mut only: Option<Option<SlotId>> = None; // Some(None): not found, an empty list
        let mut class: Option<u32> = None;
        let mut error = false;
        if let Some(criteria) = req.find(TAG_SEARCH_CRITERIA) {
            match Tlv::parse(criteria.val) {
                None => error = true,
                Some(c) if c.tag == tag::PROFILE_CLASS => match c.uint() {
                    // a class above i32::MAX filters nothing (the C firmware compared it as an int)
                    Some(v) => class = Some(v).filter(|&v| v <= i32::MAX as u32),
                    None => error = true,
                },
                Some(c) => only = Some(self.profiles.find(&c)),
            }
        }
        build_response(max, tag::PROFILE_INFO_LIST, |b| {
            if error {
                b.put_uint(TAG_PROFILE_INFO_LIST_ERROR, INCORRECT_INPUT_VALUES);
                return;
            }
            let l = b.open(TAG_PROFILE_INFO_LIST_OK);
            for (slot, p) in self.profiles.installed() {
                if only.is_some_and(|o| o != Some(slot)) || class.is_some_and(|c| u32::from(p.class.0) != c) {
                    continue;
                }
                p.write_info(b, tag_list.as_ref());
            }
            b.close(l);
        })
    }

    /// ES10c.EnableProfile (BF31, SGP.22 5.7.16): the command of
    /// [`Euicc::enable_profile`]
    pub(crate) fn enable_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (id, refresh) = parse_switch_request(req).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.enable_profile(slot, refresh));
        result_response(max, tag::ENABLE_PROFILE, r)
    }

    /// ES10c.DisableProfile (BF32, SGP.22 5.7.17): the command of
    /// [`Euicc::disable_profile`]
    pub(crate) fn disable_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (id, refresh) = parse_switch_request(req).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.disable_profile(slot, refresh));
        result_response(max, tag::DISABLE_PROFILE, r)
    }

    /// ES10c.DeleteProfile (BF33, SGP.22 5.7.18): the command of
    /// [`Euicc::delete_profile`]
    pub(crate) fn delete_profile_command(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let id = Tlv::parse(req.val).ok_or(Sw::WRONG_DATA)?;
        let r = self.profiles.find(&id).ok_or(ProfileError::NotFound);
        let r = r.and_then(|slot| self.delete_profile(slot));
        result_response(max, tag::DELETE_PROFILE, r)
    }

    /// ES10c.eUICCMemoryReset (BF34, SGP.22 5.7.19)
    pub(crate) fn euicc_memory_reset(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        use reset_option::*;
        let options = req.find(TAG_RESET_OPTIONS).map_or(Some(0), |t| t.bits()).ok_or(Sw::WRONG_DATA)?;
        let mut done = false;
        let mut failed = false;
        let mut enabled_deleted = false;
        let delete_profiles = options
            & (DELETE_OPERATIONAL_PROFILES | DELETE_FIELD_LOADED_TEST_PROFILES | DELETE_PROVISIONING_PROFILES)
            != 0;
        if delete_profiles
            && (self.profiles.has_unloaded()
                || self.notif.has_load_failed()
                || crate::rsp::notif::Notifications::recover_pending_undo().is_err())
        {
            // Cannot guarantee all matching profiles are deleted while some
            // persistent slots failed to load on boot, nor erase metadata while
            // a notification undo log ("nd") is unresolved.
            failed = true;
        } else if delete_profiles {
            let mut to_delete = [0u8; SLOTS_BITMAP_BYTES];
            for (slot, p) in self.profiles.installed() {
                let delete = (options & DELETE_OPERATIONAL_PROFILES != 0 && p.class == ProfileClass::OPERATIONAL)
                    || (options & DELETE_FIELD_LOADED_TEST_PROFILES != 0 && p.class == ProfileClass::TEST)
                    || (options & DELETE_PROVISIONING_PROFILES != 0 && p.class == ProfileClass::PROVISIONING);
                if delete {
                    bitmap_set(&mut to_delete, slot);
                }
            }
            for idx in 0..EUICC_MAX_PROFILES {
                let slot = SlotId(idx as u8);
                if !bitmap_get(&to_delete, slot) {
                    continue;
                }
                let was_enabled = self.profiles.state.enabled == Some(slot);
                // SGP.22 5.7.19: stage delete notifications before erasing and
                // publish only when the profile is actually deleted; other
                // profiles' pending notifications stay.
                let staged = match self.stage_profile_notification(slot) {
                    Ok(s) => s,
                    Err(_) => {
                        failed = true;
                        continue;
                    }
                };
                match self.erase_profile(slot) {
                    Ok(outcome) => {
                        if let Some(staged) = staged {
                            let _ = self.emit_staged_notification(&staged, NotificationEvent::Delete, None);
                        }
                        if outcome == EraseOutcome::Complete {
                            done = true;
                        } else {
                            failed = true;
                        }
                        if was_enabled {
                            enabled_deleted = true;
                        }
                    }
                    Err(_) => {
                        failed = true;
                    }
                }
            }
        }
        let mut dp_reset = false;
        let prev_dp = self.profiles.state.default_dp;
        if options & RESET_DEFAULT_SMDP_ADDRESS != 0 {
            if crate::c_compat() {
                self.profiles.state.default_dp[0] = 0; // the C core: emptied
            } else {
                // 5.7.19: back to the initial value (the factory default), not empty
                self.profiles.state.reset_default_dp(&self.cfg.default_dp_address);
            }
            dp_reset = true;
            done = true;
        }
        if enabled_deleted || dp_reset {
            if self.profiles.save_state().is_err() {
                failed = true;
                if dp_reset {
                    self.profiles.state.default_dp = prev_dp;
                }
            }
        }
        let result = if failed {
            Err(ProfileError::NotStored)
        } else if done {
            Ok(())
        } else {
            Err(ProfileError::NothingToDelete)
        };
        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::EUICC_MEMORY_RESET);
        b.put_uint(TAG_RESULT, result_code(result));
        b.close(m);
        // the enabled profile is gone: the terminal resets the card (REFRESH)
        if enabled_deleted {
            self.apply_profile_change(true);
        }
        finish_response(b)
    }

    /// ES10c.SetNickname (BF29, SGP.22 5.7.21)
    pub(crate) fn set_nickname(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let (Some(iccid), Some(nickname)) = (req.find(tag::ICCID), req.find(tag::PROFILE_NICKNAME)) else {
            return Err(Sw::WRONG_DATA);
        };
        if iccid.len() != ICCID_LEN {
            return Err(Sw::WRONG_DATA);
        }
        let r = self.profiles.find_by_iccid(iccid.val).ok_or(ProfileError::NotFound).and_then(|slot| {
            if nickname.len() > NICKNAME_MAX || core::str::from_utf8(nickname.val).is_err() {
                return Err(ProfileError::Undefined);
            }
            let stored = &mut self.profiles.get_mut(slot).ok_or(ProfileError::NotFound)?.nickname;
            let before = *stored;
            stored.overwrite(nickname.val).ok_or(ProfileError::Undefined)?;
            // not stored: the old nickname stays (GetProfilesInfo shows what a reboot keeps)
            self.profiles.save(slot).inspect_err(|_| {
                if let Some(p) = self.profiles.get_mut(slot) {
                    p.nickname = before;
                }
            })
        });
        result_response(max, tag::SET_NICKNAME, r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::es10::tests::{fresh, RSP_LOCK};
    use crate::tlv::Tag;
    use alloc::boxed::Box;

    /// the first stored value of key in the C core's session vectors
    fn c_stored(key: &str) -> Vec<u8> {
        let path = std::format!("{}/testdata/rsp/rsp_NIST.txt", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).unwrap();
        let pfx = std::format!("K {key} =");
        let l = text.lines().find(|l| l.starts_with(&pfx)).unwrap();
        hex::decode(&l[pfx.len()..]).unwrap()
    }

    /// dpProprietaryData { dpOid }: automatic tags give dpOid [0] = 80 (the C core
    /// wrote the universal 06)
    #[test]
    fn dp_oid_tag() {
        let p = Profile {
            slot_use: SlotUse::Installed,
            dp_oid: StoredBytes::with(&[0x2B, 0x06, 0x01]).unwrap(),
            ..Profile::default()
        };
        let info = |p: &Profile| {
            let mut b = TlvBuilder::new(512);
            p.write_info(&mut b, None);
            Tlv::parse(b.as_bytes()).and_then(|t| t.find(Tag(0xB8))).map(|t| t.val.to_vec()).unwrap()
        };
        assert_eq!(info(&p), [0x80, 3, 0x2B, 0x06, 0x01]);
        let _c = crate::CCompat::on();
        assert_eq!(info(&p), [0x06, 3, 0x2B, 0x06, 0x01]);
    }

    #[test]
    fn profile_record_layout() {
        let mut p = Profile {
            slot_use: SlotUse::Installed,
            state: ProfileState::Enabled,
            class: ProfileClass::OPERATIONAL,
            aid: StoredBytes::with(&[0xA0; 16]).unwrap(),
            iccid: [0x98; 10],
            nickname: StoredBytes::with(b"ab").unwrap(),
            dp_oid: StoredBytes::with(&[1, 2, 3]).unwrap(),
            policy_rules: PolicyRules(4),
            credential: 2,
            rfu: [7, 8],
            metadata: std::vec![0xBF, 0x25, 0x00],
        };
        let b = p.encode();
        let mut want = std::vec![1u8, 1, 2, 16];
        want.extend_from_slice(&[0xA0; 16]);
        want.extend_from_slice(&[0x98; 10]);
        want.push(2);
        want.extend_from_slice(b"ab");
        want.extend_from_slice(&[0; 62]);
        want.push(3);
        want.extend_from_slice(&[1, 2, 3]);
        want.extend_from_slice(&[0; 29]);
        want.extend_from_slice(&[4, 2, 7, 8, 3, 0, 0xBF, 0x25, 0x00]);
        assert_eq!(b, want);
        assert_eq!(b.len(), RECORD_HEADER_SIZE + 3);
        assert_eq!(Profile::decode(&b), Some(p.clone()));
        assert_eq!(p.credential(), Some(1));
        assert!(p.policy_rules().forbids_delete() && !p.policy_rules().forbids_disable());
        // the load's checks
        assert_eq!(Profile::decode(&b[..RECORD_HEADER_SIZE + 2]), None); // shorter than md_len
        assert_eq!(Profile::decode(&b[..RECORD_HEADER_SIZE - 1]), None);
        let mut x = b.clone();
        x[0] = 2;
        assert_eq!(Profile::decode(&x), None);
        x[0] = 1;
        x[132..134].copy_from_slice(&1401u16.to_le_bytes());
        x.resize(RECORD_HEADER_SIZE + 1401, 0);
        assert_eq!(Profile::decode(&x), None);
        // a longer stored value: md_len counts
        let mut y = b.clone();
        y.extend_from_slice(&[9, 9]);
        assert_eq!(Profile::decode(&y).unwrap().metadata, p.metadata);
        // a shorter nickname over a longer one: the octets beyond it stay (as stored)
        p.nickname.overwrite(b"x").unwrap();
        assert_eq!(p.nickname(), b"x");
        assert_eq!(&p.encode()[30..33], &[1, b'x', b'b']);

        // a record the C core wrote: decoded and encoded again, the same bytes
        let c = c_stored("p0m");
        let q = Profile::decode(&c).unwrap();
        assert!(q.is_installed());
        assert_eq!(
            q.aid(),
            &[0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x00]
        );
        assert_eq!(Tlv::parse(q.metadata()).unwrap().tag, Tag(0xBF25));
        assert_eq!(q.metadata_field(Tag(0x5A)).unwrap().val, q.iccid());
        assert_eq!(q.encode(), c);
    }

    #[test]
    fn state_layout() {
        let c = c_stored("st");
        assert_eq!(c.len(), STATE_SIZE);
        let s = CardState::decode(&c).unwrap();
        assert_eq!(&c[..12], &[0x31, 0x54, 0x53, 0x45, 1, 0, 0, 0, 0xFF, 0xFE, 0, 0]);
        assert_eq!((s.next_seq, s.enabled, s.pending), (1, None, RefreshPending::No));
        assert_eq!(s.encode().to_vec(), c);
        let mut t = s.clone();
        t.default_dp[..3].copy_from_slice(b"a.b");
        t.next_seq = 0x01020304;
        t.enabled = SlotId::new(5);
        let e = t.encode();
        assert_eq!(&e[4..9], &[4, 3, 2, 1, 5]);
        assert_eq!(&e[12..16], b"a.b\0");
        assert_eq!(t.default_dp(), b"a.b");
        assert_eq!(CardState::decode(&e), Some(t));
        assert_eq!(CardState::decode(&e[..267]), None);
        let mut bad = e;
        bad[0] ^= 1;
        assert_eq!(CardState::decode(&bad), None); // the magic
    }

    #[test]
    fn keys_and_tag_lists() {
        assert_eq!(RECORD_HEADER_SIZE, 134);
        assert_eq!(profile_key(SlotId(3), SlotRecord::Metadata), "p3m");
        assert_eq!(profile_key(SlotId(0), SlotRecord::AkaJournal), "p0q");
        assert_eq!(SlotId::try_from(7).map(SlotId::index), Ok(7));
        assert_eq!(SlotId::try_from(239).map(SlotId::index), Ok(239));
        assert_eq!(SlotId::try_from(EUICC_MAX_PROFILES as u8), Err(InvalidSlot));
        assert_eq!(SlotId::try_from(0xFF), Err(InvalidSlot));
        assert_eq!(profile_key(SlotId::new(239).unwrap(), SlotRecord::Metadata), "p239m");
        assert_eq!(profile_key(SlotId::new(239).unwrap(), SlotRecord::AkaJournal), "p239q");
        // Sparse ProfileTable stays tiny regardless of EUICC_MAX_PROFILES
        assert!(core::mem::size_of::<ProfileTable>() < 512);
        let tl = [0x5C, 0x05, 0x5A, 0x9F, 0x70, 0xBF, 0x20];
        let t = Tlv::parse(&tl).unwrap();
        for (tag, want) in [(0x5A, true), (0x9F70, true), (0xBF20, true), (0x4F, false), (0x70, false), (0x9F, false)] {
            assert_eq!(tag_requested(Some(&t), Tag(tag)), want, "{tag:X}");
        }
        assert!(tag_requested(None, Tag(0x5A)) && !tag_requested(None, Tag(0x94)));
        // a multi-byte tag cut by the end of the list: its first byte (as C)
        let cut = [0x5C, 0x02, 0x5A, 0x9F];
        assert!(tag_requested(Some(&Tlv::parse(&cut).unwrap()), Tag(0x9F)));
    }

    #[test]
    fn load_and_activate() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let e = fresh();
        assert_eq!(e.profiles.enabled(), None);
        assert!(!e.profiles.any_used() && !e.profiles.operational_installed(None));
        // no profile enabled: the empty MF
        assert!(e.fs.slot.is_none() && !e.fs.is_empty());
        // the default SM-DP+ of the configuration, at most 255 bytes
        plat().storage_erase("st").unwrap();
        let mut e = Box::<Euicc>::default();
        e.cfg.default_dp_address = "d".repeat(300);
        e.profiles.load(&e.cfg.default_dp_address);
        assert_eq!(e.profiles.default_dp_address().len(), 255);
        assert_eq!(storage_get("st").unwrap(), e.profiles.state.encode().to_vec());
        plat().storage_erase("st").unwrap();
    }

    /// review: a value longer than a record field cannot panic the record
    /// (the ConfigureISDP caller bounds the SM-DP+ OID, the type the AID)
    #[test]
    fn reserve_bounds_fields() {
        let mut t = ProfileTable::default();
        let slot = SlotId::new(1).unwrap();
        t.reserve(slot, &[0xA0; AID_MAX], &[0x2B; DP_OID_MAX + 1]).unwrap();
        assert!(t.is_reserved(slot));
        assert!(t.get(slot).unwrap().dp_oid.is_empty());
        t.reserve(slot, &[0xA0; AID_MAX], &[0x2B; DP_OID_MAX]).unwrap();
        assert_eq!(t.get(slot).unwrap().dp_oid.as_slice(), &[0x2B; DP_OID_MAX]);
        let mut nickname = StoredBytes::<NICKNAME_MAX>::with(b"ab").unwrap();
        assert_eq!(nickname.overwrite(&[b'n'; NICKNAME_MAX + 1]), None);
        assert_eq!(nickname.as_slice(), b"ab");
        assert!(StoredBytes::<AID_MAX>::with(&[0; AID_MAX + 1]).is_none());
    }

    /// review: EnableProfile / DisableProfile, SetDefaultDpAddress and a
    /// sequence number whose state cannot be stored fail and change nothing
    /// (before, they answered ok, and a restart undid them or gave the
    /// number again)
    #[test]
    fn state_not_stored() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        let slot = SlotId::new(0).unwrap();
        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        e.profiles.insert_for_test(slot, iccid, Vec::new(), Some(0));
        let id = crate::tlv::tlv(TAG_PROFILE_IDENTIFIER, &crate::tlv::tlv(tag::ICCID, &iccid));
        let request = |tag: Tag| crate::tlv::tlv(tag, &[id.clone(), crate::tlv::tlv(TAG_REFRESH_FLAG, &[0])].concat());
        let result = |tag: Tag, code: u8| Ok(crate::tlv::tlv(tag, &crate::tlv::tlv(TAG_RESULT, &[code])));
        let (enable, disable) = (request(tag::ENABLE_PROFILE), request(tag::DISABLE_PROFILE));
        {
            let _f = crate::platform::testing::fail_storage();
            let r = e.enable_profile_command(&Tlv::parse(&enable).unwrap(), 64);
            assert_eq!(r, result(tag::ENABLE_PROFILE, 127), "undefinedError");
            assert!(e.profiles.enabled().is_none() && !e.profiles.get(slot).unwrap().is_enabled());
            let next = e.profiles.state.next_seq;
            assert_eq!(e.profiles.take_sequence_number(), Err(ProfileError::NotStored));
            assert_eq!(e.profiles.state.next_seq, next);
            let dp = e.profiles.default_dp_address().to_vec();
            assert_eq!(e.profiles.set_default_dp_address(b"dp.example"), Err(ProfileError::NotStored));
            assert_eq!(e.profiles.default_dp_address(), &dp[..]);
        }
        assert_eq!(e.enable_profile_command(&Tlv::parse(&enable).unwrap(), 64), result(tag::ENABLE_PROFILE, 0));
        assert_eq!(e.profiles.enabled(), Some(slot));
        {
            let _f = crate::platform::testing::fail_storage();
            let r = e.disable_profile_command(&Tlv::parse(&disable).unwrap(), 64);
            assert_eq!(r, result(tag::DISABLE_PROFILE, 127), "undefinedError");
            assert!(e.profiles.enabled() == Some(slot) && e.profiles.get(slot).unwrap().is_enabled());
        }
        assert_eq!(e.disable_profile_command(&Tlv::parse(&disable).unwrap(), 64), result(tag::DISABLE_PROFILE, 0));
        assert_eq!(e.profiles.enabled(), None);
        for k in crate::es10::tests::rsp_keys() {
            plat().storage_erase(&k).unwrap();
        }
    }

    /// review: refreshFlag is a BOOLEAN of one octet; another length is not taken as FALSE
    #[test]
    fn refresh_flag_one_octet() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        let iccid = [0x98, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6];
        e.profiles.insert_for_test(SlotId::new(0).unwrap(), iccid, Vec::new(), Some(0));
        let id = crate::tlv::tlv(TAG_PROFILE_IDENTIFIER, &crate::tlv::tlv(tag::ICCID, &iccid));
        let request = |flag: &[u8]| [id.clone(), crate::tlv::tlv(TAG_REFRESH_FLAG, flag)].concat();
        let (enable, disable) = (tag::ENABLE_PROFILE, tag::DISABLE_PROFILE);
        for flag in [&[][..], &[0, 0][..]] {
            let req = crate::tlv::tlv(enable, &request(flag));
            assert_eq!(e.enable_profile_command(&Tlv::parse(&req).unwrap(), 64), Err(Sw::WRONG_DATA));
            let req = crate::tlv::tlv(disable, &request(flag));
            assert_eq!(e.disable_profile_command(&Tlv::parse(&req).unwrap(), 64), Err(Sw::WRONG_DATA));
        }
        assert_eq!(e.profiles.enabled(), None);
        let req = crate::tlv::tlv(enable, &request(&[0]));
        let ok = crate::tlv::tlv(enable, &crate::tlv::tlv(TAG_RESULT, &[0]));
        assert_eq!(e.enable_profile_command(&Tlv::parse(&req).unwrap(), 64), Ok(ok));
        assert_eq!(e.profiles.enabled(), SlotId::new(0));
        for k in crate::es10::tests::rsp_keys() {
            plat().storage_erase(&k).unwrap();
        }
    }

    #[test]
    fn sparse_high_slots_persist_and_cleanup() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        assert_eq!(e.max_profiles(), DEFAULT_MAX_PROFILES);

        // Fill legacy slots 0..8: default cap stops at 8, and no "ps" bitmap is written.
        for i in 0..DEFAULT_MAX_PROFILES {
            let s = e.profiles.free_slot(e.max_profiles()).unwrap();
            assert_eq!(s.index(), i);
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + i as u8;
            let mut iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0, i as u8];
            iccid[8] = 0x01;
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        assert_eq!(e.profiles.free_slot(e.max_profiles()), None);
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());

        // Raise Config::max_profiles to EUICC_MAX_PROFILES (240): slots >= 8 now allocate.
        e.cfg.max_profiles = EUICC_MAX_PROFILES;
        assert_eq!(e.max_profiles(), EUICC_MAX_PROFILES);
        let s8 = e.profiles.free_slot(e.max_profiles()).unwrap();
        assert_eq!(s8.index(), 8);

        for slot_idx in [8usize, 10, 239] {
            let s = SlotId::new(slot_idx).unwrap();
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + slot_idx as u8;
            let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x02, slot_idx as u8];
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        assert!(storage_get(SLOTS_BITMAP_KEY).is_some());

        // Enable slot 239 and reload ProfileTable from storage (simulated reboot).
        let s239 = SlotId::new(239).unwrap();
        e.profiles.switch_enabled(Some(s239)).unwrap();
        let mut reloaded = ProfileTable::default();
        reloaded.load("");
        assert_eq!(reloaded.used_count(), DEFAULT_MAX_PROFILES + 3);
        assert_eq!(reloaded.enabled(), Some(s239));
        assert!(reloaded.installed_profile(s239).unwrap().is_enabled());
        assert!(reloaded.installed_profile(SlotId::new(10).unwrap()).is_some());

        // Erase high slots: "ps" bitmap is automatically cleaned up when none remain.
        e.profiles.switch_enabled(None).unwrap();
        for slot_idx in [8usize, 10, 239] {
            e.erase_profile(SlotId::new(slot_idx).unwrap()).unwrap();
        }
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());
        assert_eq!(e.profiles.used_count(), DEFAULT_MAX_PROFILES);

        // Clean up legacy slots & state.
        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn high_slot_fault_injection_and_recovery() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = EUICC_MAX_PROFILES;

        let s15 = SlotId::new(15).unwrap();
        let mut aid = [0u8; AID_MAX];
        aid[14] = 0x10 + 15;
        let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x15, 0x01];

        // 1. Interrupted install: FS stored, bitmap written, metadata write fails.
        let im = fs::Image::empty(&[0x89; 16]).unwrap();
        im.store(s15).unwrap();
        assert!(storage_get("p15F").is_some());
        e.profiles.reserve(s15, &aid, &[]).unwrap();
        e.profiles.set_metadata(s15, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
        {
            let _fail = crate::platform::testing::fail_storage_key("p15m");
            assert_eq!(e.profiles.install(s15, 0), Err(ProfileError::NotStored));
        }
        // Reboot ignores the stale bitmap bit because p15m is absent; factory_reset wipes orphaned FS chunks.
        let mut reloaded = ProfileTable::default();
        reloaded.load("");
        assert_eq!(reloaded.used_count(), 0);
        e.factory_reset();
        assert!(storage_get("p15F").is_none());
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());

        // 1b. Ambiguous metadata write (persists "p15m" then returns Err):
        //     install() reconciles via stored_iccid() and treats the install as
        //     committed so the profile and its readable FS stay consistent.
        im.store(s15).unwrap();
        e.profiles.reserve(s15, &aid, &[]).unwrap();
        e.profiles.set_metadata(s15, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
        {
            let _fail_after = crate::platform::testing::fail_storage_write_after_persist("p15m");
            assert_eq!(e.profiles.install(s15, 0), Ok(()));
        }
        let mut reloaded_amb = ProfileTable::default();
        reloaded_amb.load("");
        assert!(reloaded_amb.installed_profile(s15).is_some());
        assert_eq!(fs::read(s15).unwrap().image_size(), im.image_size());
        e.factory_reset();

        // 2. Install slot 15 cleanly with a stored FS and Delete Notification config,
        //    then fail FS erase ("p15F") and metadata erase ("p15m"): profile, bitmap,
        //    and notification queue must stay consistent (zero false Delete Notifications).
        let del_notif_md = crate::tlv::tlv(
            Tag(0xBF25),
            &crate::tlv::tlv(
                tag::NOTIFICATION_CONFIGURATION_INFO,
                &crate::tlv::tlv(
                    der::SEQUENCE,
                    &[
                        crate::tlv::tlv(Tag(0x80), &[0x04, 0x10]), // delete (bit 3)
                        crate::tlv::tlv(Tag(0x81), b"notif.example"),
                    ]
                    .concat(),
                ),
            ),
        );
        im.store(s15).unwrap();
        e.profiles.reserve(s15, &aid, &[]).unwrap();
        e.profiles.set_metadata(s15, del_notif_md, iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s15, 0).unwrap();
        let list_req = crate::tlv::tlv(Tag(0xBF28), &[]);
        let notif_count = |card: &Euicc| {
            let resp = card.list_notification(&Tlv::parse(&list_req).unwrap(), 1024).unwrap();
            Tlv::parse(&resp).unwrap().find(Tag(0xA0)).unwrap().children().count()
        };
        assert_eq!(notif_count(&e), 0);
        {
            let _fail = crate::platform::testing::fail_storage_key("p15F");
            assert_eq!(e.delete_profile(s15), Err(ProfileError::NotStored));
        }
        assert!(e.profiles.installed_profile(s15).is_some());
        assert!(storage_get("p15m").is_some());
        assert!(storage_get("p15F").is_some());
        assert!(storage_get(SLOTS_BITMAP_KEY).is_some());
        assert_eq!(notif_count(&e), 0);
        e.notif.load();
        assert_eq!(notif_count(&e), 0);
        {
            let _fail = crate::platform::testing::fail_storage_key("p15m");
            assert_eq!(e.delete_profile(s15), Err(ProfileError::NotStored));
        }
        assert!(e.profiles.installed_profile(s15).is_some());
        assert!(storage_get(SLOTS_BITMAP_KEY).is_some());
        assert_eq!(notif_count(&e), 0);

        // 3. Corrupt/truncated "ps" bitmap: load() falls back to 240-slot recovery scan and repairs "ps".
        plat().storage_write(SLOTS_BITMAP_KEY, b"corrupt").unwrap();
        let mut recovered = ProfileTable::default();
        recovered.load("");
        assert!(recovered.installed_profile(s15).is_some());
        assert_eq!(storage_get(SLOTS_BITMAP_KEY).unwrap().len(), SLOTS_BITMAP_STORED_BYTES);

        // 4. Partial factory_reset failure on "pe" write preserves surviving
        //    profiles AND their associated card state (enabled selection, "jc",
        //    pending notifications) across reboot; and if "st" is independently
        //    lost while "ps" is valid, reloading reconciles STATE_FLAG_HIGH_SLOTS
        //    so a subsequent missing "ps" still recovers slot 15.
        e.enable_profile(s15, false).unwrap();
        plat().storage_write("jc", b"applet-state").unwrap();
        {
            let _fail_pe = crate::platform::testing::fail_storage_key("pe");
            e.factory_reset();
        }
        assert!(e.profiles.installed_profile(s15).is_some());
        assert_eq!(e.profiles.enabled(), Some(s15));
        assert_eq!(storage_get("jc").as_deref(), Some(b"applet-state".as_slice()));
        e.disable_profile(s15, false).unwrap();
        plat().storage_erase("st").unwrap();
        let mut after_lost_st = ProfileTable::default();
        after_lost_st.load("");
        assert!(after_lost_st.installed_profile(s15).is_some());
        plat().storage_erase(SLOTS_BITMAP_KEY).unwrap();
        let mut after_missing_ps = ProfileTable::default();
        after_missing_ps.load("");
        assert!(after_missing_ps.installed_profile(s15).is_some());
        assert_eq!(storage_get(SLOTS_BITMAP_KEY).unwrap().len(), SLOTS_BITMAP_STORED_BYTES);
        plat().storage_erase("jc").unwrap();

        // 5. Retry DeleteProfile without fault: succeeds and emits exactly 1 Delete Notification.
        assert_eq!(e.delete_profile(s15), Ok(()));
        assert_eq!(notif_count(&e), 1);

        // Clean up.
        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn lowered_max_profiles_capacity_consistency() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = 16;

        // Install 9 profiles (slots 0..9).
        for i in 0..9usize {
            let s = e.profiles.free_slot(e.max_profiles()).unwrap();
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + i as u8;
            let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x09, i as u8];
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        // Delete slot 0 -> 8 profiles remain (slots 1..=8).
        e.erase_profile(SlotId::new(0).unwrap()).unwrap();
        assert_eq!(e.profiles.used_count(), 8);

        // Lower max_profiles to 8: card is at capacity even though slot 0 is free.
        e.cfg.max_profiles = 8;
        assert_eq!(e.profiles.free_slot(e.max_profiles()), None);

        // Slot 8 (above lowered limit) remains accessible, enableable, and deletable.
        let s8 = SlotId::new(8).unwrap();
        e.enable_profile(s8, false).unwrap();
        assert_eq!(e.profiles.enabled(), Some(s8));
        e.disable_profile(s8, false).unwrap();
        e.erase_profile(s8).unwrap();

        // Now 7 profiles remain (< 8), so slot 0 can be allocated again.
        assert_eq!(e.profiles.free_slot(e.max_profiles()), SlotId::new(0));

        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn full_240_profiles_and_get_profiles_info() {
        use crate::transport::apdu::ApduCard;
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = EUICC_MAX_PROFILES;

        for i in 0..EUICC_MAX_PROFILES {
            let s = e.profiles.free_slot(e.max_profiles()).unwrap();
            assert_eq!(s.index(), i);
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + i as u8;
            let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, (i >> 4) as u8, (i & 0xF) as u8];
            let md = crate::tlv::tlv(
                Tag(0xBF25),
                &[
                    crate::tlv::tlv(tag::SERVICE_PROVIDER_NAME, b"Test Operator Name"),
                    crate::tlv::tlv(tag::PROFILE_NAME, b"Profile Display Name 000"),
                ]
                .concat(),
            );
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, md, iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        assert_eq!(e.profiles.free_slot(e.max_profiles()), None);

        // Realistic GetProfilesInfo over all 240 profiles (crossing > 64 KiB with
        // long fields + icons when requested) fits in e.max_response().
        let icon = [0xABu8; 320];
        for i in 0..EUICC_MAX_PROFILES {
            let s = SlotId::new(i).unwrap();
            let md = crate::tlv::tlv(
                Tag(0xBF25),
                &[
                    crate::tlv::tlv(tag::SERVICE_PROVIDER_NAME, b"Long Test Operator Service Provider Name"),
                    crate::tlv::tlv(tag::PROFILE_NAME, b"Long Profile Display Name 0000000000"),
                    crate::tlv::tlv(tag::ICON, &icon),
                ]
                .concat(),
            );
            let p = e.profiles.get_mut(s).unwrap();
            p.metadata = md;
        }
        // Default request (without icon) > 16 KiB
        let req = crate::tlv::tlv(tag::PROFILE_INFO_LIST, &[]);
        let max = e.max_response() - 2;
        assert!(max > 65536);
        let resp = e.get_profiles_info(&Tlv::parse(&req).unwrap(), max).unwrap();
        assert!(resp.len() > 16384);
        let parsed = Tlv::parse(&resp).unwrap();
        let list = parsed.find(TAG_PROFILE_INFO_LIST_OK).unwrap();
        assert_eq!(list.children().count(), EUICC_MAX_PROFILES);

        // Explicit icon request across all 240 profiles crosses the 64 KiB boundary
        // (4-byte BER-TLV length 83 xx yy zz).
        let req_icons = crate::tlv::tlv(
            tag::PROFILE_INFO_LIST,
            &crate::tlv::tlv(TAG_TAG_LIST, &[0x5A, 0x91, 0x92, 0x94]),
        );
        let resp_icons = e.get_profiles_info(&Tlv::parse(&req_icons).unwrap(), max).unwrap();
        assert!(resp_icons.len() > 65536);
        let parsed_icons = Tlv::parse(&resp_icons).unwrap();
        let list_icons = parsed_icons.find(TAG_PROFILE_INFO_LIST_OK).unwrap();
        assert_eq!(list_icons.children().count(), EUICC_MAX_PROFILES);

        // Lowering max_profiles back to 8 must still allow GetProfilesInfo to
        // enumerate all 240 existing profiles without overflowing max_response().
        e.cfg.max_profiles = DEFAULT_MAX_PROFILES;
        let max_lowered = e.max_response() - 2;
        assert!(max_lowered > 65536);
        let resp2 = e.get_profiles_info(&Tlv::parse(&req_icons).unwrap(), max_lowered).unwrap();
        let parsed2 = Tlv::parse(&resp2).unwrap();
        let list2 = parsed2.find(TAG_PROFILE_INFO_LIST_OK).unwrap();
        assert_eq!(list2.children().count(), EUICC_MAX_PROFILES);

        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn load_oom_preserves_unloaded_slot_and_bitmap() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = EUICC_MAX_PROFILES;

        let s0 = SlotId::new(0).unwrap();
        let s15 = SlotId::new(15).unwrap();
        for slot_idx in 0..=15usize {
            let s = SlotId::new(slot_idx).unwrap();
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + slot_idx as u8;
            let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x33, slot_idx as u8];
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        e.profiles.switch_enabled(Some(s15)).unwrap();

        // 1. Simulate OOM when loading enabled slot 15 on boot: must fail closed.
        e.profiles.load_inner("", Some(s15));
        assert!(e.profiles.has_unloaded());
        assert_eq!(e.profiles.used_count(), 16);
        assert!(e.profiles.any_used());
        assert!(e.profiles.installed_profile(s15).is_none());
        assert_eq!(e.profiles.enabled(), Some(s15));
        // Fail closed: no new installations, no profile switching, no class memory reset,
        // and GetEuiccInfo2 advertises zero free NV memory, no ADDITIONAL_PROFILE, and PPR1 forbidden.
        assert_eq!(e.profiles.free_slot(EUICC_MAX_PROFILES), None);
        assert_eq!(e.enable_profile(s0, false), Err(ProfileError::NotStored));
        let info2_raw = e.get_euicc_info2(1024).unwrap();
        let info2 = Tlv::parse(&info2_raw).unwrap();
        let ext_res = info2.find(Tag(0x84)).unwrap();
        assert_eq!(ext_res.find(Tag(0x82)).unwrap().val, &[0, 0, 0, 0]);
        let rsp_cap = info2.find(Tag(0x88)).unwrap().bits().unwrap();
        assert_eq!(rsp_cap & 1, 0, "ADDITIONAL_PROFILE must be clear when degraded");
        let ppr = info2.find(Tag(0x99)).unwrap().bits().unwrap();
        assert_ne!(ppr & u32::from(PolicyRules::PPR1), 0, "PPR1 must be forbidden when degraded");
        let reset_req = crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESET_OPTIONS, &[0x00, 0x80]));
        let reset_err = Ok(crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESULT, &[127])));
        assert_eq!(e.euicc_memory_reset(&Tlv::parse(&reset_req).unwrap(), 64), reset_err);
        assert_eq!(e.profiles.used_count(), 16);
        // sync_slot_bitmap() must preserve slot 15's bit in "ps".
        e.profiles.sync_slot_bitmap().unwrap();
        let bm = storage_get(SLOTS_BITMAP_KEY).unwrap();
        assert_eq!(bm.len(), SLOTS_BITMAP_STORED_BYTES);
        assert_ne!(bm[15 / 8] & (1 << (15 % 8)), 0);

        // 2. High state.enabled missing from "ps" triggers a full recovery scan
        //    so ALL 16 profiles (0..16) survive and "ps" is repaired.
        plat().storage_erase(SLOTS_BITMAP_KEY).unwrap();
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());
        let mut repaired = ProfileTable::default();
        repaired.load("");
        assert_eq!(repaired.used_count(), 16);
        for idx in 0..16 {
            assert!(repaired.installed_profile(SlotId::new(idx).unwrap()).is_some());
        }
        assert_eq!(repaired.free_slot(EUICC_MAX_PROFILES), SlotId::new(16));
        let bm2 = storage_get(SLOTS_BITMAP_KEY).unwrap();
        assert_eq!(bm2.len(), SLOTS_BITMAP_STORED_BYTES);
        for idx in 8..16 {
            assert_ne!(bm2[idx / 8] & (1 << (idx % 8)), 0);
        }

        // 3. Missing "ps" with NO high slot enabled: STATE_FLAG_HIGH_SLOTS in "st"
        //    triggers full 240-slot recovery so all 16 profiles remain visible to
        //    duplicate-ICCID checks, PPR1, and eUICCMemoryReset.
        e.profiles.load("");
        e.profiles.switch_enabled(None).unwrap();
        plat().storage_erase(SLOTS_BITMAP_KEY).unwrap();
        e.profiles.load("");
        assert_eq!(e.profiles.used_count(), 16);
        assert!(e.profiles.find_by_iccid(&[0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x33, 15]).is_some());
        assert!(e.profiles.operational_installed(None));
        assert_eq!(e.profiles.free_slot(EUICC_MAX_PROFILES), SlotId::new(16));

        // 4. Bit-flip corruption in 34-byte "ps" (same length, bad checksum) also
        //    triggers full 240-slot recovery and repairs "ps".
        let mut bad_bm = storage_get(SLOTS_BITMAP_KEY).unwrap();
        bad_bm[15 / 8] ^= 1 << (15 % 8);
        plat().storage_write(SLOTS_BITMAP_KEY, &bad_bm).unwrap();
        e.profiles.load("");
        assert_eq!(e.profiles.used_count(), 16);
        assert!(e.profiles.installed_profile(s15).is_some());
        // Class-based memory reset deletes all 16 recovered operational profiles.
        let reset_ok = Ok(crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESULT, &[0])));
        assert_eq!(e.euicc_memory_reset(&Tlv::parse(&reset_req).unwrap(), 64), reset_ok);
        assert_eq!(e.profiles.used_count(), 0);
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());

        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn memory_reset_erase_failure_consistency() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = EUICC_MAX_PROFILES;

        let s0 = SlotId::new(0).unwrap();
        let s15 = SlotId::new(15).unwrap();
        for (s, tag_byte) in [(s0, 0x01u8), (s15, 0x15u8)] {
            let mut aid = [0u8; AID_MAX];
            aid[14] = 0x10 + s.index() as u8;
            let iccid = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x44, tag_byte];
            e.profiles.reserve(s, &aid, &[]).unwrap();
            e.profiles.set_metadata(s, Vec::new(), iccid, ProfileClass::OPERATIONAL, PolicyRules::default());
            e.profiles.install(s, 0).unwrap();
        }
        e.enable_profile(s0, false).unwrap();
        assert_eq!(e.profiles.enabled(), Some(s0));

        // resetOptions = DELETE_OPERATIONAL_PROFILES (bit 0 -> 0x80 with 0 unused bits)
        let req = crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESET_OPTIONS, &[0x00, 0x80]));
        let result = |code: u8| Ok(crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESULT, &[code])));

        // 1. Fail metadata erase of the enabled profile (slot 0) while slot 15 succeeds:
        //    must return undefinedError (127), NOT ok (0), and keep slot 0 enabled & coherent.
        {
            let _fail = crate::platform::testing::fail_storage_key("p0m");
            let r = e.euicc_memory_reset(&Tlv::parse(&req).unwrap(), 64);
            assert_eq!(r, result(127));
        }
        assert!(e.profiles.installed_profile(s15).is_none());
        assert!(storage_get(SLOTS_BITMAP_KEY).is_none());
        assert!(e.profiles.installed_profile(s0).unwrap().is_enabled());
        assert_eq!(e.profiles.enabled(), Some(s0));

        // 2. Fail persisting card state ("st") on RESET_DEFAULT_SMDP_ADDRESS (bit 2 -> 0x20):
        //    must return undefinedError (127) and preserve the previous default SM-DP+ address.
        e.profiles.set_default_dp_address(b"custom.smdp.example").unwrap();
        let req_dp = crate::tlv::tlv(tag::EUICC_MEMORY_RESET, &crate::tlv::tlv(TAG_RESET_OPTIONS, &[0x00, 0x20]));
        {
            let _fail = crate::platform::testing::fail_storage_key("st");
            let r = e.euicc_memory_reset(&Tlv::parse(&req_dp).unwrap(), 64);
            assert_eq!(r, result(127));
        }
        assert_eq!(e.profiles.default_dp_address(), b"custom.smdp.example");
        let mut reloaded = ProfileTable::default();
        reloaded.load(&e.cfg.default_dp_address);
        assert_eq!(reloaded.default_dp_address(), b"custom.smdp.example");

        // 3. Retry profile reset without fault: succeeds and clears enabled state.
        let r2 = e.euicc_memory_reset(&Tlv::parse(&req).unwrap(), 64);
        assert_eq!(r2, result(0));
        assert!(e.profiles.installed_profile(s0).is_none());
        assert_eq!(e.profiles.enabled(), None);

        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }

    #[test]
    fn durable_two_phase_erase_recovery() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.cfg.max_profiles = EUICC_MAX_PROFILES;

        // 1. Legacy-only filesystem ("p0f", no "p0F"): failing "p0m" erase must
        //    leave "p0f" untouched and readable after reload.
        let s0 = SlotId::new(0).unwrap();
        let legacy_im = fs::Image::empty(&[0x89; 16]).unwrap();
        let legacy_size = legacy_im.image_size();
        let legacy_bytes = legacy_im.to_bytes();
        plat().storage_write("p0f", &legacy_bytes).unwrap();
        assert!(fs::stored_legacy(s0));
        let mut aid0 = [0u8; AID_MAX];
        aid0[14] = 0x10;
        let iccid0 = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x77, 0x00];
        e.profiles.reserve(s0, &aid0, &[]).unwrap();
        e.profiles.set_metadata(s0, Vec::new(), iccid0, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s0, 0).unwrap();
        {
            let _fail = crate::platform::testing::fail_storage_key("p0m");
            assert_eq!(e.delete_profile(s0), Err(ProfileError::NotStored));
        }
        e.profiles.load("");
        assert!(e.profiles.installed_profile(s0).is_some());
        assert_eq!(fs::read(s0).unwrap().image_size(), legacy_size);

        // 2. Simulated power loss immediately after prepare_erase(s15), before
        //    "p15m" is erased: startup recovery restores "p15F" from durable "pe".
        let s15 = SlotId::new(15).unwrap();
        let im15 = fs::Image::empty(&[0x89; 16]).unwrap();
        let size15 = im15.image_size();
        im15.store(s15).unwrap();
        let mut aid15 = [0u8; AID_MAX];
        aid15[14] = 0x10 + 15;
        let iccid15 = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x77, 0x15];
        e.profiles.reserve(s15, &aid15, &[]).unwrap();
        e.profiles.set_metadata(s15, Vec::new(), iccid15, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s15, 0).unwrap();

        let staged = fs::prepare_erase(s15).unwrap();
        assert!(storage_get("p15F").is_none());
        assert!(storage_get("pe").is_some());
        drop(staged); // simulate sudden power loss before p15m erase
        e.profiles.load("");
        assert!(storage_get("pe").is_none());
        assert!(storage_get("p15F").is_some());
        assert_eq!(fs::read(s15).unwrap().image_size(), size15);

        // 3. Double fault on slot 15 followed by a second slot deletion (slot 16)
        //    before reboot: prepare_erase(s16) must NOT overwrite slot 15's
        //    unresolved "pe" while "p15F" still fails, so slot 15 remains recoverable.
        let s16 = SlotId::new(16).unwrap();
        let im16 = fs::Image::empty(&[0x89; 16]).unwrap();
        im16.store(s16).unwrap();
        let mut aid16 = [0u8; AID_MAX];
        aid16[14] = 0x10 + 16;
        let iccid16 = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x77, 0x16];
        e.profiles.reserve(s16, &aid16, &[]).unwrap();
        e.profiles.set_metadata(s16, Vec::new(), iccid16, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s16, 0).unwrap();

        let staged2 = fs::prepare_erase(s15).unwrap();
        {
            let _fail_meta = crate::platform::testing::fail_storage_key("p15m");
            assert!(plat().storage_erase("p15m").is_err());
        }
        {
            let _fail_manifest = crate::platform::testing::fail_storage_key("p15F");
            staged2.rollback();
            assert!(storage_get("p15F").is_none());
            assert!(storage_get("pe").is_some());
            // Attempting to erase slot 16 while slot 15's journal cannot be resolved
            // must fail without overwriting slot 15's "pe".
            assert_eq!(e.delete_profile(s16), Err(ProfileError::NotStored));
            assert!(e.profiles.installed_profile(s16).is_some());
        }
        e.profiles.load("");
        assert!(storage_get("pe").is_none());
        assert!(storage_get("p15F").is_some());
        assert_eq!(fs::read(s15).unwrap().image_size(), size15);

        // 4. Stale "pe" after commit failure + slot reuse with a DIFFERENT image:
        //    recovery must NOT overwrite the replacement profile's valid manifest.
        let staged3 = fs::prepare_erase(s15).unwrap();
        plat().storage_erase("p15m").unwrap();
        {
            let _fail_pe = crate::platform::testing::fail_storage_key("pe");
            let _ = staged3.commit(); // fails to erase "pe", leaving stale "pe" for s15
        }
        assert!(storage_get("pe").is_some());
        e.profiles.release(s15);
        // Reuse slot 15 with a DIFFERENT filesystem image (distinct EID -> distinct EF.ICCID & CRC).
        let replacement_im = fs::Image::empty(&[0x42; 16]).unwrap();
        let replacement_bytes = replacement_im.to_bytes();
        replacement_im.store(s15).unwrap();
        let iccid15_new = [0x98, 0x10, 0, 0, 0, 0, 0, 0, 0x88, 0x15];
        e.profiles.reserve(s15, &aid15, &[]).unwrap();
        e.profiles.set_metadata(s15, Vec::new(), iccid15_new, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s15, 0).unwrap();
        // Reload: recovery sees valid manifest for s15, clears stale "pe", and
        // preserves replacement filesystem byte-for-byte.
        e.profiles.load("");
        assert!(storage_get("pe").is_none());
        assert_eq!(fs::read(s15).unwrap().to_bytes(), replacement_bytes);

        // 5. Quarantine stale legacy blob during unresolved "pe":
        //    slot 15 has BOTH a current chunked image AND a stale legacy blob "p15f".
        //    While "p15F" recovery fails, stored_legacy/convert_storage/read must
        //    NOT present or promote the stale legacy blob; once storage recovers,
        //    the original chunked image is restored byte-for-byte.
        let stale_legacy = fs::Image::empty(&[0x11; 16]).unwrap().to_bytes();
        plat().storage_write("p15f", &stale_legacy).unwrap();
        let staged4 = fs::prepare_erase(s15).unwrap();
        {
            let _fail_manifest = crate::platform::testing::fail_storage_key("p15F");
            staged4.rollback();
            e.profiles.load("");
            assert!(!fs::stored_legacy(s15));
            e.profiles.convert_storage();
            assert!(fs::read(s15).is_err());
            assert!(storage_get("p15F").is_none());
            assert!(storage_get("pe").is_some());
        }
        e.profiles.load("");
        assert!(storage_get("pe").is_none());
        assert_eq!(fs::read(s15).unwrap().to_bytes(), replacement_bytes);

        // 6. Legacy-only filesystem durability:
        //    (a) failing to persist initial 1-byte "pe" aborts before erasing "p0m";
        //    (b) power loss immediately after "p0m" erase (before "p0f" erase) is
        //        cleaned up on startup via durable 1-byte "pe";
        //    (c) failing "p0f" erase during commit retains 1-byte "pe" and finishes
        //        on startup recovery.
        fs::erase(s0).unwrap();
        plat().storage_write("p0f", &legacy_bytes).unwrap();
        assert!(fs::stored_legacy(s0));
        {
            let _fail_pe = crate::platform::testing::fail_storage_key("pe");
            assert_eq!(e.delete_profile(s0), Err(ProfileError::NotStored));
        }
        assert!(e.profiles.installed_profile(s0).is_some());
        assert!(storage_get("p0m").is_some());
        assert!(storage_get("p0f").is_some());

        // Simulate crash immediately after "p0m" erase (before "p0f" erase).
        let staged_legacy = fs::prepare_erase(s0).unwrap();
        assert_eq!(storage_get("pe").unwrap(), alloc::vec![0u8]);
        plat().storage_erase("p0m").unwrap();
        drop(staged_legacy);
        assert!(storage_get("p0f").is_some());
        e.profiles.load("");
        assert!(storage_get("p0f").is_none());
        assert!(storage_get("pe").is_none());

        // Re-install s0 legacy-only and fail "p0f" erase during delete_profile().
        plat().storage_write("p0f", &legacy_bytes).unwrap();
        e.profiles.reserve(s0, &aid0, &[]).unwrap();
        e.profiles.set_metadata(s0, Vec::new(), iccid0, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s0, 0).unwrap();
        {
            let _fail_legacy = crate::platform::testing::fail_storage_key("p0f");
            assert_eq!(e.delete_profile(s0), Err(ProfileError::NotStored));
        }
        assert!(storage_get("p0f").is_some());
        assert_eq!(storage_get("pe").unwrap(), alloc::vec![0u8]);
        e.profiles.load("");
        assert!(storage_get("p0f").is_none());
        assert!(storage_get("pe").is_none());

        // 7. Chunk erase failure during delete_profile(s15): retains "pe" and
        //    returns error; startup recovery finishes wiping the chunk and clears "pe".
        let chunk_key = if storage_get("p15A00").is_some() { "p15A00" } else { "p15B00" };
        assert!(storage_get(chunk_key).is_some());
        {
            let _fail_chunk = crate::platform::testing::fail_storage_key(chunk_key);
            assert_eq!(e.delete_profile(s15), Err(ProfileError::NotStored));
        }
        assert!(storage_get(chunk_key).is_some());
        assert!(storage_get("pe").is_some());
        e.profiles.load("");
        assert!(storage_get(chunk_key).is_none());
        assert!(storage_get("pe").is_none());

        // 8. Ambiguous manifest erase (removes "p15F" then returns Err):
        //    prepare_erase() must restore "p15F" (or retain "pe") so the profile
        //    keeps its readable filesystem.
        let im15_amb = fs::Image::empty(&[0x55; 16]).unwrap();
        let bytes15_amb = im15_amb.to_bytes();
        im15_amb.store(s15).unwrap();
        e.profiles.reserve(s15, &aid15, &[]).unwrap();
        e.profiles.set_metadata(s15, Vec::new(), iccid15, ProfileClass::OPERATIONAL, PolicyRules::default());
        e.profiles.install(s15, 0).unwrap();
        {
            let _fail_after = crate::platform::testing::fail_storage_erase_after_delete("p15F");
            assert_eq!(e.delete_profile(s15), Err(ProfileError::NotStored));
        }
        e.profiles.load("");
        assert!(e.profiles.installed_profile(s15).is_some());
        assert_eq!(fs::read(s15).unwrap().to_bytes(), bytes15_amb);

        // 9. Final "pe" erase failure (initial "pe" write succeeds, commit "pe" erase fails):
        //    erase_profile() returns Ok(CommittedPendingCleanup), not Complete,
        //    and startup recovery clears "pe" once storage recovers.
        {
            let _fail_pe_erase = crate::platform::testing::fail_storage_erase_key("pe");
            assert_eq!(e.erase_profile(s15), Ok(EraseOutcome::CommittedPendingCleanup));
        }
        assert!(storage_get("pe").is_some());
        e.profiles.load("");
        assert!(storage_get("pe").is_none());

        // 10. Orphaned chunk-only slot ("p15A00" with no manifest/legacy/metadata):
        //     factory_reset() creates a 1-byte "pe" journal before attempting chunk
        //     cleanup, so a chunk erase failure is recovered on next startup.
        plat().storage_write("p15A00", &[0xAA; 64]).unwrap();
        {
            let _fail_chunk = crate::platform::testing::fail_storage_key("p15A00");
            e.factory_reset();
        }
        assert!(storage_get("p15A00").is_some());
        assert_eq!(storage_get("pe").unwrap(), alloc::vec![15u8]);
        e.profiles.load("");
        assert!(storage_get("p15A00").is_none());
        assert!(storage_get("pe").is_none());

        e.factory_reset();
        for k in crate::es10::tests::rsp_keys() {
            let _ = plat().storage_erase(&k);
        }
    }
}
