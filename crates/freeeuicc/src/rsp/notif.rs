//! Pending notifications (SGP.22 3.5; ES10b.ListNotification,
//! RetrieveNotificationsList, RemoveNotificationFromList, 5.7.9 - 5.7.11).
//!
//! Storage: one blob "nt" with records [kind][cred][len_hi][len_lo][data]
//!   kind 1: data = signed ProfileInstallationResult (BF37)
//!   kind 2: data = NotificationMetadata (BF2F), signed on retrieval
//! cred is the index of the credential set the notification is signed with.

use alloc::vec::Vec;
use crate::loge;
use core::fmt;

use crate::apdu::Sw;
use crate::es10::{build_response, finish_response, Es10Result};
use crate::platform::plat;
use crate::rsp::der;
use crate::rsp::profiles::SlotId;
use crate::rsp::tag;
use crate::tlv::{Tag, Tlv, TlvBuilder};
use crate::Euicc;

/// Notifications kept at most (the oldest go first)
const EUICC_MAX_NOTIFS: usize = 16;
/// Size of the stored list at most
const EUICC_NOTIF_BUF_SIZE: usize = 8192;

const KEY: &str = "nt";
/// Durable undo log for Device Change notification rollback ("nd"):
/// `[slot_u8, iccid_10_bytes, pre_transaction_nt_bytes...]`. Written before
/// persisting Device Change Delete Notifications so power loss or rollback
/// failure before metadata deletion restores the original notification list on
/// startup, while a stale committed "nd" after slot reuse (different ICCID)
/// never rolls back committed or subsequent notifications.
const PENDING_NOTIF_KEY: &str = "nd";
const PENDING_NOTIF_HEADER: usize = 1 + 10;
/// a record's kind, length (big-endian) and credential set
const RECORD_HEADER: usize = 4;
/// record kind: a signed ProfileInstallationResult
const KIND_INSTALL_RESULT: u8 = 1;
/// record kind: NotificationMetadata of an "other" notification
const KIND_OTHER: u8 = 2;
/// the builder of an "other" notification's metadata
const METADATA_MAX: usize = 300;

/// NotificationMetadata (SGP.22 5.7.10)
mod metadata {
    use crate::tlv::Tag;
    /// seqNumber [0]
    pub(super) const SEQ_NUMBER: Tag = Tag(0x80);
    /// profileManagementOperation [1]
    pub(super) const OPERATION: Tag = Tag(0x81);
    /// notificationAddress (UTF8String)
    pub(super) const ADDRESS: Tag = crate::rsp::der::UTF8_STRING;
}

/// NotificationConfigurationInformation in the profile metadata (SGP.22 5.4.1)
mod configuration {
    use crate::tlv::Tag;
    /// profileManagementOperation [0]
    pub(super) const OPERATION: Tag = Tag(0x80);
    /// notificationAddress [1]
    pub(super) const ADDRESS: Tag = Tag(0x81);
}

/// ListNotificationRequest `profileManagementOperation [1]`
const TAG_LIST_FILTER: Tag = Tag(0x81);
/// RetrieveNotificationsListRequest `searchCriteria [0]` with `seqNumber [0]`
/// or `profileManagementOperation [1]`
const TAG_SEARCH_CRITERIA: Tag = Tag(0xA0);
const TAG_SEARCH_SEQ_NUMBER: Tag = Tag(0x80);
const TAG_SEARCH_OPERATION: Tag = Tag(0x81);
/// notificationMetadataList [0] / notificationList [0]
const TAG_LIST: Tag = Tag(0xA0);
/// notificationsListResultError [1]
const TAG_LIST_ERROR: Tag = Tag(0x81);
/// notificationsListResultError noResultAvailable
const NO_RESULT_AVAILABLE: u32 = 1;
/// NotificationSentRequest / NotificationSentResponse: seqNumber [0],
/// deleteNotificationStatus [0]
const TAG_REMOVE_SEQ_NUMBER: Tag = Tag(0x80);
const TAG_DELETE_STATUS: Tag = Tag(0x80);
/// deleteNotificationStatus ok / nothingToDelete / undefinedError
const DELETE_OK: u32 = 0;
const NOTHING_TO_DELETE: u32 = 1;
const DELETE_UNDEFINED_ERROR: u32 = 127;
/// the room an "other" notification takes in RetrieveNotificationsList
/// besides its metadata and certificates: the SEQUENCE header (at most 4
/// bytes) and the signature TLV (5F37 40 r||s)
const OTHER_SIGNED_HEADER: usize = 4;
const SIGNATURE_TLV: usize = 3 + 64;
/// room kept for closing the response's TLVs
const RESPONSE_SLACK: usize = 16;

/// NotificationEvent (SGP.22 5.7.10): the bit of the BIT STRING.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum NotificationEvent {
    Install = 0,
    Enable = 1,
    Disable = 2,
    Delete = 3,
}

impl NotificationEvent {
    /// the bit of this event in a NotificationEvent mask
    pub(crate) fn mask(self) -> u32 {
        1 << self as u32
    }

    /// the named bits of NotificationEvent
    pub(crate) const BITS: u32 = 4;
}

/// A notification's seqNumber (SGP.22 5.7.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SequenceNumber(pub(crate) u32);

/// Why a notification could not be stored or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotificationError {
    /// larger than the list can hold
    TooLarge,
    /// the list could not be stored (it is as it was)
    StorageFailed,
    /// no notification with this sequence number
    NotFound,
}

impl fmt::Display for NotificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NotificationError::TooLarge => "notification too large",
            NotificationError::StorageFailed => "notifications not stored",
            NotificationError::NotFound => "no such notification",
        })
    }
}

/// A stored notification: a view into the list.
#[derive(Clone, Copy)]
struct Record<'a> {
    kind: u8,
    cred: u8,
    data: &'a [u8],
}

impl<'a> Record<'a> {
    fn is_install_result(&self) -> bool {
        self.kind == KIND_INSTALL_RESULT
    }

    /// The NotificationMetadata TLV: the record's, or that of its
    /// ProfileInstallationResult (in its ProfileInstallationResultData).
    fn metadata(&self) -> Option<Tlv<'a>> {
        let t = Tlv::parse(self.data)?;
        if self.kind == KIND_OTHER {
            return (t.tag == tag::NOTIFICATION_METADATA).then_some(t);
        }
        if t.tag != tag::PROFILE_INSTALLATION_RESULT {
            return None;
        }
        t.find(tag::PROFILE_INSTALLATION_RESULT_DATA)?.find(tag::NOTIFICATION_METADATA)
    }
}

fn sequence_number(md: &Tlv<'_>) -> Option<SequenceNumber> {
    md.find(metadata::SEQ_NUMBER)?.uint().map(SequenceNumber)
}

/// The event of a notification's metadata (the card wrote it).
fn operation(md: &Tlv<'_>) -> u32 {
    md.find(metadata::OPERATION).and_then(|s| s.bits()).unwrap_or(0)
}

/// The profileManagementOperation of each NotificationConfigurationInformation
/// in profile metadata is a BIT STRING (SGP.22 5.5.3, NotificationEvent).
pub(crate) fn notification_configuration_ok(metadata: &Tlv<'_>) -> bool {
    let config = metadata.find(tag::NOTIFICATION_CONFIGURATION_INFO);
    let mut events = config.iter().flat_map(|c| c.children()).filter_map(|e| e.find(configuration::OPERATION));
    events.all(|e| e.bits().is_some())
}

/// The length field of the record at `off`.
fn record_len(list: &[u8], off: usize) -> usize {
    (list[off + 2] as usize) << 8 | list[off + 3] as usize
}

/// The pending notifications as stored ("nt"): at most
/// [`EUICC_MAX_NOTIFS`] records of at most [`EUICC_NOTIF_BUF_SIZE`] bytes.
#[derive(Default)]
pub(crate) struct Notifications {
    list: Vec<u8>,
    /// True when persisted notifications could not be loaded due to OOM.
    /// Mutations fail closed until a subsequent `load()` succeeds so durable
    /// pending notifications are never overwritten with an empty list.
    load_failed: bool,
}

impl Notifications {
    /// The stored list (up to the first record that runs past its end),
    /// allocated fallibly to the actual stored length.
    pub(crate) fn load(&mut self) {
        self.load_inner(false);
    }

    fn load_inner(&mut self, fail_oom: bool) {
        self.load_failed = false;
        if Self::recover_pending_undo().is_err() {
            loge!("failed to recover pending notification undo log");
            self.list.clear();
            self.load_failed = true;
            return;
        }
        self.reload_list(fail_oom);
    }

    /// Reload only `"nt"` from storage without touching any active `"nd"` undo log.
    fn reload_list(&mut self, fail_oom: bool) {
        let Some(stored_len) = plat().storage_read(KEY, &mut []) else {
            self.list.clear();
            return;
        };
        if stored_len == 0 || stored_len > EUICC_NOTIF_BUF_SIZE {
            self.list.clear();
            return;
        }
        let mut buf = Vec::new();
        if fail_oom || buf.try_reserve_exact(stored_len).is_err() {
            loge!("out of memory loading notifications ({} bytes)", stored_len);
            self.list.clear();
            self.load_failed = true;
            return;
        }
        buf.resize(stored_len, 0);
        let len = match plat().storage_read(KEY, &mut buf) {
            Some(r) if r > 0 && r <= stored_len => r,
            _ => 0,
        };
        let mut off = 0;
        while off + RECORD_HEADER <= len {
            let l = record_len(&buf, off);
            if off + RECORD_HEADER + l > len {
                break;
            }
            off += RECORD_HEADER + l;
        }
        buf.truncate(off);
        self.list = buf;
    }

    /// True when stored notifications or undo recovery failed to load.
    pub(crate) fn has_load_failed(&self) -> bool {
        self.load_failed
    }

    /// Snapshot the encoded notification list for transactional rollback
    /// (fallible so constrained embedded heaps never abort).
    pub(crate) fn snapshot(&self) -> Result<Vec<u8>, NotificationError> {
        self.snapshot_inner(false)
    }

    fn snapshot_inner(&self, fail_oom: bool) -> Result<Vec<u8>, NotificationError> {
        if self.load_failed {
            return Err(NotificationError::StorageFailed);
        }
        let mut copy = Vec::new();
        if fail_oom || copy.try_reserve_exact(self.list.len()).is_err() {
            return Err(NotificationError::StorageFailed);
        }
        copy.extend_from_slice(&self.list);
        Ok(copy)
    }

    /// Begin a durable notification undo log ("nd") for `(slot, iccid)` before
    /// persisting Device Change Delete Notifications. Resolves any prior
    /// undo log first so an unresolved undo log is never overwritten.
    pub(crate) fn begin_undo(&mut self, slot: SlotId, iccid: &[u8; 10], snapshot: &[u8]) -> Result<(), NotificationError> {
        if self.load_failed {
            return Err(NotificationError::StorageFailed);
        }
        Self::recover_pending_undo()?;
        let mut undo = Vec::new();
        undo.try_reserve_exact(PENDING_NOTIF_HEADER + snapshot.len())
            .map_err(|_| NotificationError::StorageFailed)?;
        undo.push(u8::from(slot));
        undo.extend_from_slice(iccid);
        undo.extend_from_slice(snapshot);
        if plat().storage_write(PENDING_NOTIF_KEY, &undo).is_err() {
            // Ambiguous write error (e.g. rename ok + sync_dir fail): if "nd"
            // was persisted, erase it or fail closed so it can never later roll
            // back unrelated notification changes.
            if plat().storage_read(PENDING_NOTIF_KEY, &mut []).is_some()
                && plat().storage_erase(PENDING_NOTIF_KEY).is_err()
            {
                self.load();
            }
            return Err(NotificationError::StorageFailed);
        }
        Ok(())
    }

    /// Clear the durable undo log ("nd") after the deletion has committed.
    pub(crate) fn commit_undo(&self) {
        let _ = plat().storage_erase(PENDING_NOTIF_KEY);
    }

    /// Restore a previously snapshotted notification list and persist it.
    /// Clears "nd" only if persisting the restored list succeeds; otherwise
    /// "nd" remains on disk and `load()` fails closed until recovery succeeds.
    pub(crate) fn restore(&mut self, snapshot: Vec<u8>) {
        if self.load_failed {
            return;
        }
        self.list = snapshot;
        if self.save().is_err() || plat().storage_erase(PENDING_NOTIF_KEY).is_err() {
            self.load();
        }
    }

    /// Reconcile a durable Device Change notification undo log ("nd") on
    /// startup (or before installing a profile into a reused slot):
    /// - If `p<slot>m` still exists with the SAME ICCID (interrupted before
    ///   metadata deletion, or rollback write failed), restore the
    ///   pre-transaction notification list into `"nt"` and clear `"nd"`.
    /// - If `p<slot>m` is gone OR now holds a different profile (slot reused
    ///   after a failed `commit_undo()` erase), keep `"nt"` intact and clear
    ///   stale `"nd"`.
    pub(crate) fn recover_pending_undo() -> Result<(), NotificationError> {
        let p = plat();
        let Some(len) = p.storage_read(PENDING_NOTIF_KEY, &mut []) else {
            return Ok(());
        };
        if len < PENDING_NOTIF_HEADER || len > PENDING_NOTIF_HEADER + EUICC_NOTIF_BUF_SIZE {
            p.storage_erase(PENDING_NOTIF_KEY).map_err(|_| NotificationError::StorageFailed)?;
            return Ok(());
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(len).map_err(|_| NotificationError::StorageFailed)?;
        buf.resize(len, 0);
        let Some(n) = p.storage_read(PENDING_NOTIF_KEY, &mut buf) else {
            return Ok(());
        };
        let n = n.min(len);
        if n < PENDING_NOTIF_HEADER {
            p.storage_erase(PENDING_NOTIF_KEY).map_err(|_| NotificationError::StorageFailed)?;
            return Ok(());
        }
        let Ok(slot) = SlotId::try_from(buf[0]) else {
            p.storage_erase(PENDING_NOTIF_KEY).map_err(|_| NotificationError::StorageFailed)?;
            return Ok(());
        };
        let nd_iccid: [u8; 10] = buf[1..PENDING_NOTIF_HEADER].try_into().unwrap();
        if crate::rsp::profiles::stored_iccid(slot) == Some(nd_iccid) {
            // Original profile survived: restore the pre-transaction notification list.
            let orig = &buf[PENDING_NOTIF_HEADER..n];
            if orig.is_empty() {
                p.storage_erase(KEY).map_err(|_| NotificationError::StorageFailed)?;
            } else {
                p.storage_write(KEY, orig).map_err(|_| NotificationError::StorageFailed)?;
            }
        }
        p.storage_erase(PENDING_NOTIF_KEY).map_err(|_| NotificationError::StorageFailed)?;
        Ok(())
    }

    /// No notification is pending (fails closed when stored notifications could
    /// not be loaded on boot so identity replacement cannot bypass them).
    pub(crate) fn is_empty(&self) -> bool {
        !self.load_failed && self.list.is_empty()
    }

    /// Drop every notification (factory reset).
    pub(crate) fn clear(&mut self) {
        self.list.clear();
        if self.save().is_ok() {
            self.load_failed = false;
            let _ = plat().storage_erase(PENDING_NOTIF_KEY);
        } else {
            self.load();
            if self.list.is_empty() && plat().storage_read(KEY, &mut []).is_some_and(|n| n > 0) {
                self.load_failed = true;
            }
        }
    }

    fn save(&self) -> Result<(), NotificationError> {
        let stored =
            if self.list.is_empty() { plat().storage_erase(KEY) } else { plat().storage_write(KEY, &self.list) };
        stored.map_err(|_| NotificationError::StorageFailed)
    }

    /// The records, oldest first; a record running past the end ends the list.
    fn records(&self) -> impl Iterator<Item = Record<'_>> {
        let list = &self.list[..];
        let mut off = 0;
        core::iter::from_fn(move || {
            if off + RECORD_HEADER > list.len() {
                return None;
            }
            let len = record_len(list, off);
            let data = list.get(off + RECORD_HEADER..off + RECORD_HEADER + len)?;
            let r = Record { kind: list[off], cred: list[off + 1], data };
            off += RECORD_HEADER + len;
            Some(r)
        })
    }

    fn count(&self) -> usize {
        let mut c = 0;
        let mut off = 0;
        while off + RECORD_HEADER <= self.list.len() {
            off += RECORD_HEADER + record_len(&self.list, off);
            c += 1;
        }
        c
    }

    /// Append a record (the oldest go to make room) and store the list.
    /// Reserves required capacity fallibly before evicting or mutating so an
    /// OOM failure leaves RAM and durable notifications unchanged.
    fn add(&mut self, kind: u8, cred: u8, data: &[u8]) -> Result<(), NotificationError> {
        self.add_inner(kind, cred, data, false)
    }

    fn add_inner(&mut self, kind: u8, cred: u8, data: &[u8], fail_oom: bool) -> Result<(), NotificationError> {
        if self.load_failed {
            return Err(NotificationError::StorageFailed);
        }
        let needed = RECORD_HEADER.checked_add(data.len()).ok_or(NotificationError::TooLarge)?;
        if needed > EUICC_NOTIF_BUF_SIZE {
            return Err(NotificationError::TooLarge);
        }
        let mut drop_bytes = 0usize;
        let mut remaining_count = self.count();
        while (self.list.len() - drop_bytes + needed > EUICC_NOTIF_BUF_SIZE || remaining_count >= EUICC_MAX_NOTIFS)
            && drop_bytes < self.list.len()
        {
            let rem = self.list.len() - drop_bytes;
            if rem < RECORD_HEADER {
                drop_bytes = self.list.len();
                break;
            }
            let l = (RECORD_HEADER + record_len(&self.list, drop_bytes)).min(rem);
            drop_bytes += l;
            remaining_count = remaining_count.saturating_sub(1);
        }
        let target_len = (self.list.len() - drop_bytes) + needed;
        if fail_oom
            || (target_len > self.list.capacity() && self.list.try_reserve(target_len - self.list.len()).is_err())
        {
            return Err(NotificationError::StorageFailed);
        }
        if drop_bytes > 0 {
            self.list.drain(..drop_bytes);
        }
        let len = (data.len() as u16).to_be_bytes();
        self.list.extend_from_slice(&[kind, cred, len[0], len[1]]);
        self.list.extend_from_slice(data);
        if let Err(e) = self.save() {
            // Reload only "nt" without running undo recovery so an active
            // Device Change transaction's "nd" journal is never cleared early.
            self.reload_list(false);
            return Err(e);
        }
        Ok(())
    }

    /// Remove the notification with this sequence number and store the
    /// list; if it cannot be stored, it stays in the list (as in storage).
    fn remove(&mut self, seq: SequenceNumber) -> Result<(), NotificationError> {
        if self.load_failed {
            return Err(NotificationError::StorageFailed);
        }
        let mut off = 0;
        while off + RECORD_HEADER <= self.list.len() {
            let len = record_len(&self.list, off);
            let Some(data) = self.list.get(off + RECORD_HEADER..off + RECORD_HEADER + len) else { break };
            let r = Record { kind: self.list[off], cred: self.list[off + 1], data };
            if r.metadata().and_then(|md| sequence_number(&md)) == Some(seq) {
                let removed: Vec<u8> = self.list.drain(off..off + RECORD_HEADER + len).collect();
                if let Err(e) = self.save() {
                    self.list.splice(off..off, removed);
                    return Err(e);
                }
                return Ok(());
            }
            off += RECORD_HEADER + len;
        }
        Err(NotificationError::NotFound)
    }
}

/// Snapshot of a profile's notification parameters captured before deletion so
/// Delete Notifications are only published once erasure succeeds.
pub(crate) struct StagedNotification {
    metadata: Vec<u8>,
    iccid: [u8; 10],
    cred: usize,
}

impl Euicc {
    /// Keep a signed ProfileInstallationResult (BF37) of the RSP session.
    pub(crate) fn queue_install_result(&mut self, pir: &[u8]) -> Result<(), NotificationError> {
        let cred = self.identity.credential_index(self.rsp_session.credential());
        self.notif.add(KIND_INSTALL_RESULT, cred as u8, pir)
    }

    /// An "other" notification (enable, disable, delete) for `address`,
    /// signed on retrieval with credential set `cred`.  Its sequence number
    /// is used even if the notification cannot be stored; none is made if
    /// the sequence counter cannot be (the number would come again after a
    /// restart).
    #[cfg(test)]
    fn queue_notification(
        &mut self,
        event: NotificationEvent,
        address: &[u8],
        iccid: Option<&[u8; 10]>,
        cred: usize,
    ) -> Result<(), NotificationError> {
        self.queue_notification_inner(event, address, iccid, cred, None)
    }

    fn queue_notification_inner(
        &mut self,
        event: NotificationEvent,
        address: &[u8],
        iccid: Option<&[u8; 10]>,
        cred: usize,
        mut tx_budget: Option<&mut (usize, usize)>,
    ) -> Result<(), NotificationError> {
        let mut b = TlvBuilder::new(METADATA_MAX);
        let m = b.open(tag::NOTIFICATION_METADATA);
        let seq = self.profiles.take_sequence_number().map_err(|_| NotificationError::StorageFailed)?;
        b.put_uint(metadata::SEQ_NUMBER, seq.0);
        b.put_bits(metadata::OPERATION, event.mask(), NotificationEvent::BITS);
        b.put(metadata::ADDRESS, address);
        if let Some(iccid) = iccid {
            b.put(tag::ICCID, iccid);
        }
        b.close(m);
        let metadata = b.finish().map_err(|_| NotificationError::TooLarge)?;
        if let Some((cnt, bytes)) = tx_budget.as_deref_mut() {
            let rec_len = RECORD_HEADER + metadata.len();
            if *cnt + 1 > EUICC_MAX_NOTIFS || *bytes + rec_len > EUICC_NOTIF_BUF_SIZE {
                return Err(NotificationError::TooLarge);
            }
            self.notif.add(KIND_OTHER, cred as u8, &metadata)?;
            *cnt += 1;
            *bytes += rec_len;
            return Ok(());
        }
        self.notif.add(KIND_OTHER, cred as u8, &metadata)
    }

    /// Capture the notification parameters of `slot` before erasing it so
    /// Delete Notifications are only published once erasure succeeds.
    /// Allocates the metadata copy fallibly so constrained heaps never abort.
    pub(crate) fn stage_profile_notification(
        &self,
        slot: SlotId,
    ) -> Result<Option<StagedNotification>, NotificationError> {
        self.stage_profile_notification_inner(slot, false)
    }

    fn stage_profile_notification_inner(
        &self,
        slot: SlotId,
        fail_oom: bool,
    ) -> Result<Option<StagedNotification>, NotificationError> {
        let Some(p) = self.profiles.get(slot) else {
            return Ok(None);
        };
        let src = p.metadata();
        let mut metadata = Vec::new();
        if fail_oom || metadata.try_reserve_exact(src.len()).is_err() {
            return Err(NotificationError::StorageFailed);
        }
        metadata.extend_from_slice(src);
        Ok(Some(StagedNotification { metadata, iccid: *p.iccid(), cred: p.credential().unwrap_or(0) }))
    }

    /// Emit notifications for a previously staged profile snapshot.
    /// Ordinary operations use `fail_fast = false` (best-effort across all
    /// independent destinations); transactional Device Change uses `fail_fast = true`
    /// to stop immediately on the first error.
    fn emit_staged_notification_inner(
        &mut self,
        staged: &StagedNotification,
        event: NotificationEvent,
        last_address: Option<&[u8]>,
        fail_fast: bool,
    ) -> Result<(), NotificationError> {
        let mut result = Ok(());
        let mut tx_budget = (0usize, 0usize);
        let config = Tlv::parse(&staged.metadata).and_then(|m| m.find(tag::NOTIFICATION_CONFIGURATION_INFO));
        for e in config.iter().flat_map(|c| c.children()) {
            let (Some(events), Some(address)) = (e.find(configuration::OPERATION), e.find(configuration::ADDRESS))
            else {
                continue;
            };
            if last_address == Some(address.val) || events.bits().is_none_or(|b| b & event.mask() == 0) {
                continue;
            }
            let r = self.queue_notification_inner(
                event,
                address.val,
                Some(&staged.iccid),
                staged.cred,
                fail_fast.then_some(&mut tx_budget),
            );
            if let Err(e) = r {
                if fail_fast {
                    return Err(e);
                }
                result = Err(e);
            }
        }
        if let Some(address) = last_address {
            let r = self.queue_notification_inner(
                event,
                address,
                Some(&staged.iccid),
                staged.cred,
                fail_fast.then_some(&mut tx_budget),
            );
            if let Err(e) = r {
                if fail_fast {
                    return Err(e);
                }
                result = Err(e);
            }
        }
        result
    }

    /// Emit notifications for a previously staged profile snapshot (best-effort
    /// across all independent destinations for ordinary profile operations).
    pub(crate) fn emit_staged_notification(
        &mut self,
        staged: &StagedNotification,
        event: NotificationEvent,
        last_address: Option<&[u8]>,
    ) -> Result<(), NotificationError> {
        self.emit_staged_notification_inner(staged, event, last_address, false)
    }

    /// Transactional notification emission (fail-fast on first error, used by
    /// Device Change so a failed destination does not emit subsequent ones).
    pub(crate) fn notify_profile_event_transactional(
        &mut self,
        slot: SlotId,
        event: NotificationEvent,
        last_address: Option<&[u8]>,
    ) -> Result<(), NotificationError> {
        let Some(staged) = self.stage_profile_notification(slot)? else {
            return Ok(());
        };
        self.emit_staged_notification_inner(&staged, event, last_address, true)
    }

    /// The notifications of an operation on the profile in `slot`, to the
    /// addresses its metadata configures for the event; the one for
    /// `last_address` (if given) is made last, even if not configured
    /// (SGP.22 v3.1 5.7.27: Delete Notification for Device Change).  Err if
    /// a notification could not be made.
    pub(crate) fn notify_profile_event(
        &mut self,
        slot: SlotId,
        event: NotificationEvent,
        last_address: Option<&[u8]>,
    ) -> Result<(), NotificationError> {
        let Some(staged) = self.stage_profile_notification(slot)? else {
            return Ok(());
        };
        self.emit_staged_notification(&staged, event, last_address)
    }

    /// ES10b.ListNotification (BF28, SGP.22 5.7.9)
    pub(crate) fn list_notification(&self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let filter = req.find(TAG_LIST_FILTER).map_or(Some(u32::MAX), |f| f.bits()).ok_or(Sw::WRONG_DATA)?;
        build_response(max, tag::LIST_NOTIFICATION, |b| {
            let l = b.open(TAG_LIST);
            for md in self.notif.records().filter_map(|r| r.metadata()) {
                if operation(&md) & filter != 0 {
                    b.put_raw(md.raw);
                }
            }
            b.close(l);
        })
    }

    /// ES10b.RetrieveNotificationsList (BF2B, SGP.22 5.7.10): as many of the
    /// notifications as fit in `max` bytes
    pub(crate) fn retrieve_notifications_list(&self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let mut by_seq = None;
        let mut by_event = None;
        if let Some(criteria) = req.find(TAG_SEARCH_CRITERIA) {
            // a CHOICE: exactly one of the two
            match (criteria.find(TAG_SEARCH_SEQ_NUMBER), criteria.find(TAG_SEARCH_OPERATION)) {
                (Some(s), None) => by_seq = Some(SequenceNumber(s.uint().ok_or(Sw::WRONG_DATA)?)),
                (None, Some(t)) => by_event = Some(t.bits().ok_or(Sw::WRONG_DATA)?),
                _ => return Err(Sw::WRONG_DATA),
            }
        }
        let mut b = TlvBuilder::new(max);
        let m = b.open(tag::RETRIEVE_NOTIFICATIONS_LIST);
        let start = b.len();
        let l = b.open(TAG_LIST);
        let mut found = 0;
        for r in self.notif.records() {
            let Some(md) = r.metadata() else { continue };
            let Some(seq) = sequence_number(&md) else { continue };
            if by_seq.is_some_and(|s| s != seq) || by_event.is_some_and(|ev| operation(&md) & ev == 0) {
                continue;
            }
            // each other notification carries both certificates (~1.3 KB): when the
            // response cannot hold all of them, the oldest that fit are returned, and the
            // LPA gets the rest once it removed those (instead of 6A84 every time)
            let ci = self.identity.credential_index(Some(r.cred as usize));
            let need = if r.is_install_result() {
                r.data.len()
            } else {
                let c = &self.identity.credentials()[ci];
                OTHER_SIGNED_HEADER + md.raw.len() + SIGNATURE_TLV + c.euicc_cert.len() + c.eum_cert.len()
            };
            if found > 0 && b.len() + need + RESPONSE_SLACK > b.capacity() {
                crate::logw!(
                    "RetrieveNotificationsList: {} notification(s) fit the response, the others follow",
                    found
                );
                break;
            }
            found += 1;
            if r.is_install_result() {
                b.put_raw(r.data);
            } else {
                let sig = self.identity.sign(ci, md.raw).map_err(|_| Sw::UNKNOWN)?;
                let c = &self.identity.credentials()[ci];
                // OtherSignedNotification
                let o = b.open(der::SEQUENCE);
                b.put_raw(md.raw);
                b.put(tag::EUICC_SIGNATURE, &sig);
                b.put_raw(&c.euicc_cert);
                b.put_raw(&c.eum_cert);
                b.close(o);
            }
        }
        b.close(l);
        if found == 0 && (by_seq.is_some() || by_event.is_some()) {
            b.truncate(start);
            b.put_uint(TAG_LIST_ERROR, NO_RESULT_AVAILABLE);
        }
        b.close(m);
        finish_response(b)
    }

    /// ES10b.RemoveNotificationFromList (BF30, SGP.22 5.7.11)
    pub(crate) fn remove_notification_from_list(&mut self, req: &Tlv<'_>, max: usize) -> Es10Result {
        let seq = req.find(TAG_REMOVE_SEQ_NUMBER).and_then(|t| t.uint()).ok_or(Sw::WRONG_DATA)?;
        let status = match self.notif.remove(SequenceNumber(seq)) {
            Ok(()) => DELETE_OK,
            Err(NotificationError::NotFound) => NOTHING_TO_DELETE,
            // not stored: still pending (the LPA removes it again)
            Err(NotificationError::StorageFailed | NotificationError::TooLarge) => DELETE_UNDEFINED_ERROR,
        };
        build_response(max, tag::REMOVE_NOTIFICATION_FROM_LIST, |b| b.put_uint(TAG_DELETE_STATUS, status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::es10::tests::{boot, fresh, EUICC_RSP_BUF_SIZE, RSP_LOCK};
    use crate::tlv::Tag;

    #[test]
    fn record_layout() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        assert!(e.notif.is_empty());
        // metadata: enable notifications to two addresses
        let nci = |a: &[u8]| {
            crate::tlv::tlv(
                Tag(0x30),
                &[crate::tlv::tlv(Tag(0x80), &[0x06, 0x40]), crate::tlv::tlv(Tag(0x81), a)].concat(),
            )
        };
        let md =
            crate::tlv::tlv(Tag(0xBF25), &crate::tlv::tlv(Tag(0xB6), &[nci(b"a.example"), nci(b"b.example")].concat()));
        let slot = SlotId::new(2).unwrap();
        e.profiles.insert_for_test(slot, [0x98; 10], md, Some(1));
        assert!(e.notify_profile_event(slot, NotificationEvent::Enable, Some(b"b.example")).is_ok());
        let nt = storage_get_nt();
        // [kind][cred][len_hi][len_lo][BF2F ...]: a.example, then b.example last
        assert_eq!(&nt[..4], &[KIND_OTHER, 1, 0, 33]);
        let notif = Notifications { list: nt.clone(), load_failed: false };
        let r: Vec<_> = notif.records().collect();
        assert_eq!(r.len(), 2);
        assert_eq!(
            r[0].data,
            &hex::decode("bf2f1e800101810206400c09612e6578616d706c655a0a98989898989898989898").unwrap()[..]
        );
        assert_eq!(r[1].data[12..21], *b"b.example");
        assert_eq!(e.profiles.take_sequence_number(), Ok(SequenceNumber(3)));
        // a record cut short in storage: dropped at load
        let mut cut = nt.clone();
        cut.extend_from_slice(&[KIND_INSTALL_RESULT, 0, 0, 10, 1, 2]);
        plat().storage_write(KEY, &cut).unwrap();
        let mut e = boot();
        assert_eq!(e.notif.list, nt);
        // more than EUICC_MAX_NOTIFS: the oldest go
        for _ in 0..20 {
            assert!(e.queue_notification(NotificationEvent::Delete, b"x", None, 0).is_ok());
        }
        assert_eq!(e.notif.records().count(), EUICC_MAX_NOTIFS);
        assert_eq!(e.notif.list, storage_get_nt());
        // too large for the metadata builder: the sequence number is used anyway
        let next = e.profiles.take_sequence_number().unwrap().0 + 1;
        assert_eq!(
            e.queue_notification(NotificationEvent::Delete, &[b'l'; 290], None, 0),
            Err(NotificationError::TooLarge)
        );
        assert_eq!(e.profiles.take_sequence_number(), Ok(SequenceNumber(next + 1)));
        e.notif.clear();
        assert!(e.notif.is_empty() && crate::platform::storage_get(KEY).is_none());
    }

    /// review: searchCriteria is a CHOICE: present, it holds exactly one of
    /// seqNumber and profileManagementOperation (else the whole list came back)
    #[test]
    fn search_criteria_one_choice() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.identity.use_builtin();
        assert!(e.queue_notification(NotificationEvent::Delete, b"smdp.example", None, 0).is_ok());
        let retrieve = |e: &Euicc, criteria: &[u8]| {
            let req = crate::tlv::tlv(tag::RETRIEVE_NOTIFICATIONS_LIST, criteria);
            e.retrieve_notifications_list(&Tlv::parse(&req).unwrap(), EUICC_RSP_BUF_SIZE)
        };
        let seq = crate::tlv::tlv(TAG_SEARCH_SEQ_NUMBER, &[1]);
        let event = crate::tlv::tlv(TAG_SEARCH_OPERATION, &[0x04, 0x10]);
        for bad in [Vec::new(), [seq.clone(), event.clone()].concat()] {
            assert_eq!(retrieve(&e, &crate::tlv::tlv(TAG_SEARCH_CRITERIA, &bad)), Err(Sw::WRONG_DATA));
        }
        for good in [seq, event] {
            let r = retrieve(&e, &crate::tlv::tlv(TAG_SEARCH_CRITERIA, &good)).unwrap();
            assert!(Tlv::parse(&r).unwrap().find(TAG_LIST).is_some_and(|l| l.children().count() == 1));
        }
        e.notif.clear();
    }

    /// review: an event filter that is no BIT STRING ('08 FF') fails the
    /// request (before, it filtered as the empty set), in ListNotification,
    /// RetrieveNotificationsList and eUICCMemoryReset
    #[test]
    fn event_filters_are_bit_strings() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        for request in ["BF28048102", "BF2B06A0048102", "BF34048202"] {
            let bad = hex::decode(std::format!("{request}08FF")).unwrap();
            assert_eq!(e.es10_dispatch(&bad, EUICC_RSP_BUF_SIZE), Err(Sw::WRONG_DATA), "{request}");
            let good = hex::decode(std::format!("{request}0780")).unwrap();
            assert!(e.es10_dispatch(&good, EUICC_RSP_BUF_SIZE).is_ok(), "{request}");
        }
    }

    fn storage_get_nt() -> Vec<u8> {
        crate::platform::storage_get(KEY).unwrap()
    }

    /// review: a full list (16 notifications with both certificates each) does not fit
    /// the response buffer: the oldest that fit come back, the rest after removal
    #[test]
    fn retrieve_all_when_full() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        e.identity.use_builtin();
        for _ in 0..EUICC_MAX_NOTIFS {
            assert!(e.queue_notification(NotificationEvent::Delete, b"smdp.example", None, 0).is_ok());
        }
        let req = Tlv::parse(&[0xBF, 0x2B, 0x00]).unwrap();
        let mut total = 0;
        for _ in 0..4 {
            let response = e.retrieve_notifications_list(&req, EUICC_RSP_BUF_SIZE).unwrap();
            let r = Tlv::parse(&response).unwrap();
            let seqs: Vec<u32> = r
                .find(Tag(0xA0))
                .map(|l| {
                    l.children()
                        .filter_map(|n| n.find(Tag(0xBF2F)).and_then(|m| m.find(Tag(0x80))).and_then(|t| t.uint()))
                        .collect()
                })
                .unwrap_or_default();
            if seqs.is_empty() {
                break;
            }
            assert!(seqs.len() < EUICC_MAX_NOTIFS || total > 0, "all {} fit?", seqs.len());
            total += seqs.len();
            for s in seqs {
                let rm = crate::tlv::tlv(Tag(0xBF30), &crate::tlv::tlv(Tag(0x80), &[s as u8]));
                assert!(e.remove_notification_from_list(&Tlv::parse(&rm).unwrap(), 64).is_ok());
            }
        }
        assert_eq!(total, EUICC_MAX_NOTIFS);
    }

    #[test]
    fn load_oom_preserves_durable_notifications() {
        let _g = RSP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut e = fresh();
        assert!(e.queue_notification(NotificationEvent::Delete, b"durable.example", None, 0).is_ok());
        let stored_before = crate::platform::storage_get(KEY).unwrap();
        assert!(!stored_before.is_empty());

        // Simulate OOM during boot notification load: subsequent add(), remove(),
        // and identity replacement (via is_empty()) must fail closed and never
        // overwrite durable pending notifications.
        e.notif.load_inner(true);
        assert!(e.notif.load_failed);
        assert!(!e.notif.is_empty());
        assert_eq!(e.check_card_empty(), Err(crate::rsp::identity::IdentityError::NotificationsPending));
        assert_eq!(
            e.queue_notification(NotificationEvent::Delete, b"new.example", None, 0),
            Err(NotificationError::StorageFailed)
        );
        assert_eq!(e.notif.remove(SequenceNumber(1)), Err(NotificationError::StorageFailed));
        assert_eq!(crate::platform::storage_get(KEY).unwrap(), stored_before);

        // Once load() succeeds, the original durable notification is still intact.
        e.notif.load();
        assert!(!e.notif.load_failed);
        assert_eq!(e.notif.records().count(), 1);

        // Allocation failure during snapshot(), add(), or stage_profile_notification()
        // must fail closed without modifying RAM or durable notifications.
        let list_before = e.notif.list.clone();
        assert_eq!(e.notif.snapshot_inner(true), Err(NotificationError::StorageFailed));
        assert_eq!(e.notif.add_inner(KIND_OTHER, 0, b"payload", true), Err(NotificationError::StorageFailed));
        let s0 = SlotId::new(0).unwrap();
        e.profiles.insert_for_test(s0, [0x98; 10], alloc::vec![0xBF, 0x25, 0x00], Some(0));
        assert!(matches!(e.stage_profile_notification_inner(s0, true), Err(NotificationError::StorageFailed)));
        assert_eq!(e.notif.list, list_before);
        assert_eq!(crate::platform::storage_get(KEY).unwrap(), stored_before);

        assert!(e.queue_notification(NotificationEvent::Delete, b"new.example", None, 0).is_ok());
        assert_eq!(e.notif.records().count(), 2);

        // Ordinary multi-destination notification emission must remain best-effort:
        // a failure at the first destination (oversized address -> TooLarge) must
        // not suppress delivery to the second independent destination.
        e.notif.clear();
        let bad_addr = [b'x'; 512];
        let two_dest_md = crate::tlv::tlv(
            Tag(0xBF25),
            &crate::tlv::tlv(
                tag::NOTIFICATION_CONFIGURATION_INFO,
                &[
                    crate::tlv::tlv(
                        der::SEQUENCE,
                        &[crate::tlv::tlv(Tag(0x80), &[0x04, 0x40]), crate::tlv::tlv(Tag(0x81), &bad_addr)].concat(),
                    ),
                    crate::tlv::tlv(
                        der::SEQUENCE,
                        &[crate::tlv::tlv(Tag(0x80), &[0x04, 0x40]), crate::tlv::tlv(Tag(0x81), b"second.example")]
                            .concat(),
                    ),
                ]
                .concat(),
            ),
        );
        e.profiles.insert_for_test(s0, [0x98; 10], two_dest_md, Some(0));
        assert_eq!(e.notify_profile_event(s0, NotificationEvent::Enable, None), Err(NotificationError::TooLarge));
        assert_eq!(e.notif.records().count(), 1);

        e.factory_reset();
    }
}
