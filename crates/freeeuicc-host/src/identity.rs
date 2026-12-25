//! An eUICC identity of the card's own under the GSMA SGP.26 test EUM: a random
//! EID in the EUM's range (89049032...), the eUICC key of each curve generated
//! on the card, and its eUICC certificate signed with the EUM key that SGP.26
//! publishes.  The card then chains to the SGP.26 test CI, which every SGP.26
//! test SM-DP+ trusts, with an EID and keys of its own.
//!
//! The certificate: subject O (the EUM's), serialNumber (the EID), CN (as
//! esp32-euicc issues them; SGP.26's own eUICC certificate has C=ES before O);
//! subjectKeyIdentifier, keyUsage digitalSignature (critical),
//! certificatePolicies id-rspRole-euicc (critical), authorityKeyIdentifier (the
//! EUM's key).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64ct::Encoding as _;
use ecdsa::signature::hazmat::PrehashSigner;
use freeeuicc::identity::{CertKind, IdentityError, ProvisioningField};
use freeeuicc::platform::plat;
use freeeuicc::{Curve, Euicc};
use sha1::Digest as _;

/// The EID prefix the SGP.26 test EUM may issue (its name constraint).
pub const SGP26_EIN: &str = "89049032";
/// The common name of the eUICC certificates.
const COMMON_NAME: &str = "freeEUICC";

/// The SGP.26 test PKI of one curve: the CI and EUM certificates, the EUM's key.
struct Pki {
    curve: Curve,
    ci: &'static [u8],
    eum: &'static [u8],
    eum_key_pem: &'static str,
}

const PKIS: [Pki; 2] = [
    Pki {
        curve: Curve::NistP256,
        ci: include_bytes!("../../../certs/sgp26-v3.0/CERT_CI_ECDSA_NIST.der"),
        eum: include_bytes!("../../../certs/sgp26-v3.0/CERT_EUM_ECDSA_NIST.der"),
        eum_key_pem: include_str!("../../../certs/sgp26-v3.0/SK_EUM_ECDSA_NIST.pem"),
    },
    Pki {
        curve: Curve::BrpP256,
        ci: include_bytes!("../../../certs/sgp26-v3.0/CERT_CI_ECDSA_BRP.der"),
        eum: include_bytes!("../../../certs/sgp26-v3.0/CERT_EUM_ECDSA_BRP.der"),
        eum_key_pem: include_str!("../../../certs/sgp26-v3.0/SK_EUM_ECDSA_BRP.pem"),
    },
];

/// Why an identity could not be issued.
#[derive(Debug)]
pub enum IssueError {
    /// The card refused a step.
    Card(IdentityError),
    /// The test PKI's files are not what they should be.
    Pki(&'static str),
    /// No random numbers.
    Random,
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IssueError::Card(e) => write!(f, "the card: {e}"),
            IssueError::Pki(e) => write!(f, "the SGP.26 test PKI: {e}"),
            IssueError::Random => f.write_str("no random numbers"),
        }
    }
}

impl std::error::Error for IssueError {}

impl From<IdentityError> for IssueError {
    fn from(e: IdentityError) -> IssueError {
        IssueError::Card(e)
    }
}

/// Give the card a random EID under the SGP.26 test EUM (its keys generated
/// on the card); it needs a card without profiles.  The EID's digits.
pub fn issue(card: &mut Euicc) -> Result<String, IssueError> {
    let eid = random_eid(SGP26_EIN)?;
    card.identity_begin();
    let r = provision(card, &eid);
    if r.is_err() {
        card.identity_abort();
    }
    r.map(|()| eid)
}

fn provision(card: &mut Euicc, eid: &str) -> Result<(), IssueError> {
    for (set, pki) in PKIS.iter().enumerate() {
        let public = card.identity_generate_key(set, pki.curve)?;
        let cert = euicc_certificate(pki, &public, eid)?;
        card.identity_put(set, ProvisioningField::Certificate(CertKind::Ci), pki.ci)?;
        card.identity_put(set, ProvisioningField::Certificate(CertKind::Eum), pki.eum)?;
        card.identity_put(set, ProvisioningField::Certificate(CertKind::Euicc), &cert)?;
    }
    card.identity_commit()?;
    Ok(())
}

// ------------------------------------------------------------------- EID

/// A random EID: `ein`, random digits, and the check digits (ISO/IEC 7064 MOD
/// 97-10, GSMA SGP.29).
fn random_eid(ein: &str) -> Result<String, IssueError> {
    let mut digits = String::from(ein);
    while digits.len() < 30 {
        let mut b = [0u8; 1];
        plat().random(&mut b).map_err(|_| IssueError::Random)?;
        if b[0] < 250 {
            digits.push(char::from(b'0' + b[0] % 10)); // (250: no bias)
        }
    }
    Ok(eid_complete(&digits))
}

/// 30 digits and their two check digits.
fn eid_complete(digits30: &str) -> String {
    let n: u128 = format!("{digits30}00").parse().unwrap_or(0);
    format!("{digits30}{:02}", 98 - n % 97)
}

/// 32 digits whose check digits are right.
pub fn eid_valid(eid: &str) -> bool {
    eid.len() == 32 && eid.bytes().all(|b| b.is_ascii_digit()) && eid.parse::<u128>().is_ok_and(|n| n % 97 == 1)
}

// ------------------------------------------------------------- certificate

/// The eUICC certificate of `public` (an uncompressed point) for `eid`, signed
/// with the EUM key of `pki`.
fn euicc_certificate(pki: &Pki, public: &[u8; 65], eid: &str) -> Result<Vec<u8>, IssueError> {
    let eum = EumCert::parse(pki.eum).ok_or(IssueError::Pki("the EUM certificate does not parse"))?;
    let mut serial = [0u8; 16];
    plat().random(&mut serial).map_err(|_| IssueError::Random)?;
    serial[0] = (serial[0] & 0x7F) | 0x01; // positive, its first byte not 0
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let not_before = der::time(now.saturating_sub(86_400)); // a day back: clocks differ
    let curve_oid = match pki.curve {
        Curve::NistP256 => oid::PRIME256V1,
        Curve::BrpP256 => oid::BRAINPOOL_P256R1,
    };
    let key = eum_key(pki.eum_key_pem)?;
    let subject = der::seq(&[
        der::set(&der::seq(&[der::oid(oid::ORGANIZATION), der::utf8(&eum.organization)])),
        der::set(&der::seq(&[der::oid(oid::SERIAL_NUMBER), der::printable(eid)])),
        der::set(&der::seq(&[der::oid(oid::COMMON_NAME), der::utf8(COMMON_NAME)])),
    ]);
    let spki = der::seq(&[der::seq(&[der::oid(oid::EC_PUBLIC_KEY), der::oid(curve_oid)]), der::bit_string(public)]);
    let ski: [u8; 20] = sha1::Sha1::digest(public).into();
    let extensions = der::seq(&[
        der::seq(&[der::oid(oid::SUBJECT_KEY_ID), der::octets(&der::octets(&ski))]),
        der::seq(&[der::oid(oid::KEY_USAGE), der::boolean(true), der::octets(&der::tlv(0x03, &[0x07, 0x80]))]),
        der::seq(&[
            der::oid(oid::CERTIFICATE_POLICIES),
            der::boolean(true),
            der::octets(&der::seq(&[der::seq(&[der::oid(oid::RSP_ROLE_EUICC)])])),
        ]),
        der::seq(&[der::oid(oid::AUTHORITY_KEY_ID), der::octets(&der::seq(&[der::tlv(0x80, &eum.key_id)]))]),
    ]);
    let algorithm = der::seq(&[der::oid(oid::ECDSA_WITH_SHA256)]);
    let tbs = der::seq(&[
        der::tlv(0xA0, &der::integer(&[2])), // v3
        der::integer(&serial),
        algorithm.clone(),
        eum.subject.clone(), // the issuer
        der::seq(&[not_before, der::tlv(0x18, b"99991231235959Z")]),
        subject,
        spki,
        der::tlv(0xA3, &extensions),
    ]);
    let hash: [u8; 32] = sha2::Sha256::digest(&tbs).into();
    let signature = match pki.curve {
        Curve::NistP256 => sign_nist(&key, &hash),
        Curve::BrpP256 => sign_brp(&key, &hash),
    }
    .ok_or(IssueError::Pki("the EUM key does not sign"))?;
    Ok(der::seq(&[tbs, algorithm, der::bit_string(&signature)]))
}

/// An ECDSA signature (DER) of a SHA-256 hash, with a key of each curve.
macro_rules! signer {
    ($name:ident, $c:ty) => {
        fn $name(key: &[u8; 32], hash: &[u8; 32]) -> Option<Vec<u8>> {
            let key = ecdsa::SigningKey::<$c>::from_slice(key).ok()?;
            let sig: ecdsa::Signature<$c> = key.sign_prehash(hash).ok()?;
            Some(sig.to_der().as_bytes().to_vec())
        }
    };
}
signer!(sign_nist, p256::NistP256);
signer!(sign_brp, bp256::BrainpoolP256r1);

/// The private key of a PEM file's "EC PRIVATE KEY" (SEC 1: version 1, the
/// key as a 32-byte OCTET STRING).
fn eum_key(pem: &str) -> Result<[u8; 32], IssueError> {
    const BEGIN: &str = "-----BEGIN EC PRIVATE KEY-----";
    const END: &str = "-----END EC PRIVATE KEY-----";
    let bad = IssueError::Pki("the EUM key is no EC PRIVATE KEY");
    let start = pem.find(BEGIN).ok_or(IssueError::Pki("the EUM key is no EC PRIVATE KEY"))? + BEGIN.len();
    let end = pem[start..].find(END).ok_or(IssueError::Pki("the EUM key is no EC PRIVATE KEY"))? + start;
    let b64: String = pem[start..end].chars().filter(|c| !c.is_whitespace()).collect();
    let mut buf = [0u8; 256];
    let der = base64ct::Base64::decode(&b64, &mut buf).map_err(|_| IssueError::Pki("the EUM key's base64"))?;
    let ((0x30, key), _) = der::read(der).ok_or(IssueError::Pki("the EUM key's DER"))? else { return Err(bad) };
    let (version, rest) = der::read(key).ok_or(IssueError::Pki("the EUM key's DER"))?;
    let (private, _) = der::read(rest).ok_or(IssueError::Pki("the EUM key's DER"))?;
    match (version, private) {
        ((0x02, &[1]), (0x04, k)) if k.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(k);
            Ok(out)
        }
        _ => Err(bad),
    }
}

/// What an eUICC certificate takes from the EUM's: its subject (the issuer),
/// the organization in it, its subjectKeyIdentifier.
struct EumCert {
    subject: Vec<u8>,
    organization: String,
    key_id: Vec<u8>,
}

impl EumCert {
    fn parse(cert: &[u8]) -> Option<EumCert> {
        let ((0x30, c), _) = der::read(cert)? else { return None };
        let ((0x30, tbs), _) = der::read(c)? else { return None };
        // [0] version, serialNumber, signature, issuer, validity, subject, spki, [3] extensions
        let mut fields = Vec::new();
        let mut rest = tbs;
        while !rest.is_empty() {
            let (field, more) = der::read(rest)?;
            let len = rest.len() - more.len();
            fields.push((field.0, &rest[..len], field.1));
            rest = more;
        }
        // serialNumber, signature, issuer, validity, subject after the version, if any
        let first = usize::from(fields.first()?.0 == 0xA0);
        let subject = fields.get(first + 4)?;
        let extensions = fields.iter().find(|f| f.0 == 0xA3)?;
        let mut organization = None;
        let mut names = subject.2;
        while !names.is_empty() {
            let ((0x31, set), more) = der::read(names)? else { return None };
            let ((0x30, atv), _) = der::read(set)? else { return None };
            let ((0x06, oid), value) = der::read(atv)? else { return None };
            if oid == oid::ORGANIZATION {
                let ((_, v), _) = der::read(value)?;
                organization = Some(String::from_utf8(v.to_vec()).ok()?);
            }
            names = more;
        }
        let ((0x30, mut exts), _) = der::read(extensions.2)? else { return None };
        let mut key_id = None;
        while !exts.is_empty() {
            let ((0x30, ext), more) = der::read(exts)? else { return None };
            let ((0x06, oid), value) = der::read(ext)? else { return None };
            if oid == oid::SUBJECT_KEY_ID {
                let (mut v, _) = der::read(value)?;
                if v.0 == 0x01 {
                    v = der::read(der::read(value)?.1)?.0; // a criticality flag
                }
                let ((0x04, id), _) = der::read(v.1)? else { return None };
                key_id = Some(id.to_vec());
            }
            exts = more;
        }
        Some(EumCert { subject: subject.1.to_vec(), organization: organization?, key_id: key_id? })
    }
}

/// Object identifiers (their DER contents).
mod oid {
    pub(super) const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0A];
    pub(super) const SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
    pub(super) const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub(super) const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
    pub(super) const KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    pub(super) const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1D, 0x20];
    pub(super) const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
    /// 1.2.840.10045.2.1
    pub(super) const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    /// 1.2.840.10045.3.1.7
    pub(super) const PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    /// 1.3.36.3.3.2.8.1.1.7
    pub(super) const BRAINPOOL_P256R1: &[u8] = &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07];
    /// 1.2.840.10045.4.3.2
    pub(super) const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    /// 2.23.146.1.2.1.1 (GSMA SGP.22 id-rspRole-euicc)
    pub(super) const RSP_ROLE_EUICC: &[u8] = &[0x67, 0x81, 0x12, 0x01, 0x02, 0x01, 0x01];
}

/// The DER of the certificate, written and read.
mod der {
    /// A TLV with a one-byte tag.
    pub(super) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len = n.to_be_bytes();
            let skip = len.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (len.len() - skip) as u8);
            out.extend_from_slice(&len[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    pub(super) fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &items.concat())
    }

    pub(super) fn set(item: &[u8]) -> Vec<u8> {
        tlv(0x31, item)
    }

    pub(super) fn oid(content: &[u8]) -> Vec<u8> {
        tlv(0x06, content)
    }

    pub(super) fn boolean(v: bool) -> Vec<u8> {
        tlv(0x01, &[if v { 0xFF } else { 0x00 }])
    }

    /// A positive INTEGER of these big-endian bytes (a leading 00 when the
    /// first has its high bit set).
    pub(super) fn integer(v: &[u8]) -> Vec<u8> {
        let mut c = Vec::with_capacity(v.len() + 1);
        if v.first().is_some_and(|&b| b & 0x80 != 0) {
            c.push(0);
        }
        c.extend_from_slice(v);
        tlv(0x02, &c)
    }

    pub(super) fn octets(v: &[u8]) -> Vec<u8> {
        tlv(0x04, v)
    }

    /// A BIT STRING of whole bytes.
    pub(super) fn bit_string(v: &[u8]) -> Vec<u8> {
        tlv(0x03, &[&[0u8][..], v].concat())
    }

    pub(super) fn utf8(s: &str) -> Vec<u8> {
        tlv(0x0C, s.as_bytes())
    }

    pub(super) fn printable(s: &str) -> Vec<u8> {
        tlv(0x13, s.as_bytes())
    }

    /// A Time of seconds since 1970 (RFC 5280 4.1.2.5): UTCTime
    /// (YYMMDDHHMMSSZ) up to 2049, GeneralizedTime (YYYYMMDDHHMMSSZ) from 2050.
    pub(super) fn time(secs: u64) -> Vec<u8> {
        let days = (secs / 86_400) as i64;
        let s = secs % 86_400;
        // the civil date of a day number (H. Hinnant's days_from_civil, inverted)
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        let rest = format!("{:02}{:02}{:02}{:02}{:02}Z", month, day, s / 3600, s / 60 % 60, s % 60);
        if year < 2050 {
            tlv(0x17, format!("{:02}{rest}", year % 100).as_bytes())
        } else {
            tlv(0x18, format!("{year:04}{rest}").as_bytes())
        }
    }

    /// A TLV: its tag and content.
    pub(super) type Tlv<'a> = (u8, &'a [u8]);

    /// The first TLV of `d` (one-byte tags; definite lengths), and the bytes
    /// after it.
    pub(super) fn read(d: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
        let (&tag, rest) = d.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7F);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            (rest[..n].iter().fold(0usize, |a, &b| a << 8 | usize::from(b)), &rest[n..])
        };
        if rest.len() < len {
            return None;
        }
        Some(((tag, &rest[..len]), &rest[len..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freeeuicc::platform::{Platform, RandomError, StorageError};

    struct TestPlatform;

    impl Platform for TestPlatform {
        fn random(&self, buf: &mut [u8]) -> Result<(), RandomError> {
            buf.fill(0);
            Ok(())
        }

        fn storage_read(&self, _: &str, _: &mut [u8]) -> Option<usize> {
            None
        }

        fn storage_write(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
            Ok(())
        }

        fn storage_erase(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }

        fn storage_request(&self, _: usize) -> Result<(), StorageError> {
            Ok(())
        }

        fn storage_free_nvram(&self) -> Result<u32, StorageError> {
            Ok(u32::MAX)
        }

        fn millis(&self) -> u32 {
            0
        }

        fn log(&self, _: freeeuicc::platform::Level, _: fmt::Arguments<'_>) {}
    }

    static TEST_PLATFORM: TestPlatform = TestPlatform;

    #[test]
    fn eids() {
        freeeuicc::platform::set_platform(&TEST_PLATFORM);
        assert!(eid_valid("89049032123451234512345678901235")); // the SGP.26 test eUICC's
        assert_eq!(eid_complete("890490321234512345123456789012"), "89049032123451234512345678901235");
        let eid = random_eid(SGP26_EIN).unwrap();
        assert!(eid.starts_with(SGP26_EIN) && eid_valid(&eid), "{eid}");
        assert!(!eid_valid("89049032123451234512345678901236"));
    }

    #[test]
    fn times() {
        assert_eq!(der::time(0), der::tlv(0x17, b"700101000000Z"));
        assert_eq!(der::time(1_765_756_800 + 3661), der::tlv(0x17, b"251215010101Z"));
        assert_eq!(der::time(951_782_400), der::tlv(0x17, b"000229000000Z")); // a leap day
        assert_eq!(der::time(2_524_608_000), der::tlv(0x18, b"20500101000000Z"));
        // GeneralizedTime
    }

    #[test]
    fn test_pki() {
        for pki in &PKIS {
            let eum = EumCert::parse(pki.eum).unwrap();
            assert_eq!(eum.organization, "RSP Test EUM");
            assert_eq!(eum.key_id.len(), 20);
            eum_key(pki.eum_key_pem).unwrap();
        }
        assert_eq!(hex(&EumCert::parse(PKIS[0].eum).unwrap().key_id), "DD3DA24D350C1CC5D0AF0965F40EC34C5EE409F1");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02X}")).collect()
    }
}
