//! Unified Ed25519-signed compact binary blocklist (`TBLK\x01`).
//!
//! Format shared cleanly across Rust (Minuki CLI, Desktop, Browser Wasm, Mobile) and C++20
//! (Graphein):
//!
//! - `magic`: `[u8; 5]` = `b"TBLK\x01"`
//! - `flags`: `u16` LE (reserved; must be `0`)
//! - `created_unix`: `u64` LE (monotonic build timestamp for anti-rollback)
//! - `entry_count`: `u32` LE
//! - `entries`: `entry_count` sorted 9-byte records:
//!   - `[0..8]`: first 8 bytes of `SHA-256(normalized_lowercase_ascii_host)`
//!   - `[8]`: category bitmask (`PHISHING | MALWARE | SKIMMER | CLICKFIX | C2`)
//!
//! Properties:
//! - Zero plaintext malicious domains stored on disk.
//! - False-positive collision probability ~ `2^-64` per lookup (vs ~`1/256` for 8-bit Bloom/Xor).
//! - `O(log n)` binary search in `< 2 µs` for 500,000+ domains.
//! - Strict RFC 8032 Ed25519 signature verification (`ed25519_dalek::VerifyingKey::verify_strict`)
//!   over domain-separated `SIGNATURE_DOMAIN || raw_tblk_bytes`.

use std::collections::BTreeMap;
use std::io::Read;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey, ed25519::signature::Signer};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use maillookalike::{Psl, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Magic header for the Tirion binary blocklist format v1.
pub const MAGIC: &[u8; 5] = b"TBLK\x01";
/// Header size in bytes: 5 (magic) + 2 (flags) + 8 (created_unix) + 4 (entry_count).
pub const HEADER_LEN: usize = 19;
/// Each sorted record is 8 bytes of truncated SHA-256 + 1 byte of category bitmask.
pub const ENTRY_LEN: usize = 9;
/// Hard cap on decompressed blocklist size (32 MiB ≈ 3.7M domains) to prevent zip bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Domain separation prefix for Ed25519 signatures over raw `TBLK\x01` bytes.
pub const SIGNATURE_DOMAIN: &[u8] = b"tirion-blocklist-v1\n";

/// Threat category bitmask stored in each 9-byte entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Category(u8);

impl Category {
    pub const NONE: Self = Self(0x00);
    pub const PHISHING: Self = Self(0x01);
    pub const MALWARE: Self = Self(0x02);
    pub const SKIMMER: Self = Self(0x04);
    pub const CLICKFIX: Self = Self(0x08);
    pub const C2: Self = Self(0x10);

    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & 0x1F)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.contains(Self::PHISHING) {
            out.push("phishing");
        }
        if self.contains(Self::MALWARE) {
            out.push("malware");
        }
        if self.contains(Self::SKIMMER) {
            out.push("skimmer");
        }
        if self.contains(Self::CLICKFIX) {
            out.push("clickfix");
        }
        if self.contains(Self::C2) {
            out.push("c2");
        }
        out
    }
}

/// Errors returned while verifying or parsing a `TBLK\x01` blocklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocklistError {
    InvalidPublicKey,
    InvalidSignature,
    DecompressionFailed,
    TooLarge,
    Truncated,
    BadMagic,
    UnsupportedFlags(u16),
    RollbackDetected {
        found_unix: u64,
        min_required_unix: u64,
    },
    LengthMismatch,
    UnsortedOrDuplicateEntries,
}

impl std::fmt::Display for BlocklistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 verifying key"),
            Self::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            Self::DecompressionFailed => write!(f, "gzip decompression failed"),
            Self::TooLarge => write!(f, "blocklist exceeds maximum decompressed size"),
            Self::Truncated => write!(f, "blocklist header is truncated"),
            Self::BadMagic => write!(f, "invalid TBLK v1 magic header"),
            Self::UnsupportedFlags(fl) => write!(f, "unsupported blocklist flags: 0x{fl:04x}"),
            Self::RollbackDetected {
                found_unix,
                min_required_unix,
            } => write!(
                f,
                "blocklist rollback rejected ({found_unix} < {min_required_unix})"
            ),
            Self::LengthMismatch => write!(f, "blocklist body length does not match entry_count"),
            Self::UnsortedOrDuplicateEntries => {
                write!(f, "blocklist entries are not strictly sorted")
            }
        }
    }
}

impl std::error::Error for BlocklistError {}

/// Lookup result for a host against a [`Blocklist`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistHit {
    pub matched: bool,
    pub categories: Category,
    /// True if matched on the parent registrable eTLD+1 rather than the exact FQDN.
    pub matched_registrable_parent: bool,
    pub matched_host: String,
}

impl BlocklistHit {
    pub fn miss() -> Self {
        Self {
            matched: false,
            categories: Category::NONE,
            matched_registrable_parent: false,
            matched_host: String::new(),
        }
    }
}

/// Verified, immutable in-memory compact binary blocklist.
#[derive(Debug, Clone)]
pub struct Blocklist {
    created_unix: u64,
    entries: Vec<[u8; ENTRY_LEN]>,
}

impl Default for Blocklist {
    fn default() -> Self {
        Self::empty()
    }
}

impl Blocklist {
    /// Empty blocklist (never matches anything).
    pub fn empty() -> Self {
        Self {
            created_unix: 0,
            entries: Vec::new(),
        }
    }

    pub fn created_unix(&self) -> u64 {
        self.created_unix
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify Ed25519 signature over `SIGNATURE_DOMAIN || raw_tblk_bytes`, enforce monotonic
    /// `created_unix >= min_created_unix`, and load entries. Accepts either raw `TBLK\x01`
    /// or gzip-compressed `TBLK\x01` (with strict 32 MiB decompression cap).
    pub fn verify_and_load(
        raw_or_gzip: &[u8],
        signature_64: &[u8; 64],
        pubkey_32: &[u8; 32],
        min_created_unix: u64,
    ) -> Result<Self, BlocklistError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        verify_signature(&raw, signature_64, pubkey_32)?;
        let list = Self::parse_raw(&raw)?;
        if list.created_unix < min_created_unix {
            return Err(BlocklistError::RollbackDetected {
                found_unix: list.created_unix,
                min_required_unix: min_created_unix,
            });
        }
        Ok(list)
    }

    /// Parse an already-trusted or local test `TBLK\x01` buffer (raw or gzipped) without
    /// checking a signature. Never use on untrusted network bytes!
    pub fn load_unsigned(raw_or_gzip: &[u8]) -> Result<Self, BlocklistError> {
        let raw = maybe_gunzip(raw_or_gzip)?;
        Self::parse_raw(&raw)
    }

    fn parse_raw(raw: &[u8]) -> Result<Self, BlocklistError> {
        if raw.len() < HEADER_LEN {
            return Err(BlocklistError::Truncated);
        }
        if &raw[0..5] != MAGIC {
            return Err(BlocklistError::BadMagic);
        }
        let flags = u16::from_le_bytes([raw[5], raw[6]]);
        if flags != 0 {
            return Err(BlocklistError::UnsupportedFlags(flags));
        }
        let created_unix = u64::from_le_bytes(raw[7..15].try_into().unwrap());
        let entry_count = u32::from_le_bytes(raw[15..19].try_into().unwrap()) as usize;
        let expected_len = entry_count
            .checked_mul(ENTRY_LEN)
            .and_then(|n| n.checked_add(HEADER_LEN))
            .ok_or(BlocklistError::LengthMismatch)?;
        if raw.len() != expected_len {
            return Err(BlocklistError::LengthMismatch);
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut prev_hash: Option<[u8; 8]> = None;
        for chunk in raw[HEADER_LEN..].chunks_exact(ENTRY_LEN) {
            let mut rec = [0u8; ENTRY_LEN];
            rec.copy_from_slice(chunk);
            let h: [u8; 8] = rec[0..8].try_into().unwrap();
            if let Some(prev) = prev_hash {
                if h <= prev {
                    return Err(BlocklistError::UnsortedOrDuplicateEntries);
                }
            }
            prev_hash = Some(h);
            entries.push(rec);
        }

        Ok(Self {
            created_unix,
            entries,
        })
    }

    /// Look up an already-normalized lowercase ASCII host (exact match only).
    pub fn lookup_exact_ascii(&self, ascii_host: &str) -> Category {
        if self.entries.is_empty() || ascii_host.is_empty() {
            return Category::NONE;
        }
        let needle = hash_host(ascii_host);
        match self.entries.binary_search_by(|rec| rec[0..8].cmp(&needle)) {
            Ok(idx) => Category::from_bits_truncate(self.entries[idx][8]),
            Err(_) => Category::NONE,
        }
    }

    /// Normalize `raw_host` via `maillookalike` and check both the exact FQDN and its
    /// registrable eTLD+1 (via `psl`) in `O(log n)`.
    pub fn lookup_host(&self, raw_host: &str, psl: &Psl) -> BlocklistHit {
        if self.entries.is_empty() {
            return BlocklistHit::miss();
        }
        let Some(norm) = normalize_host(raw_host) else {
            return BlocklistHit::miss();
        };
        let exact = self.lookup_exact_ascii(&norm);
        if !exact.is_empty() {
            return BlocklistHit {
                matched: true,
                categories: exact,
                matched_registrable_parent: false,
                matched_host: norm,
            };
        }
        let reg = psl.registrable(&norm);
        if !reg.is_empty() && reg != norm {
            let parent = self.lookup_exact_ascii(&reg);
            if !parent.is_empty() {
                return BlocklistHit {
                    matched: true,
                    categories: parent,
                    matched_registrable_parent: true,
                    matched_host: reg,
                };
            }
        }
        BlocklistHit::miss()
    }
}

/// Builder for compiling deduplicated, strictly sorted, optionally signed `TBLK\x01` blobs.
#[derive(Debug, Default)]
pub struct BlocklistBuilder {
    created_unix: u64,
    by_hash: BTreeMap<[u8; 8], Category>,
}

impl BlocklistBuilder {
    pub fn new(created_unix: u64) -> Self {
        Self {
            created_unix,
            by_hash: BTreeMap::new(),
        }
    }

    /// Normalize and insert a domain (IDN or ASCII) with `category`. Returns `true` if valid.
    pub fn insert(&mut self, host: &str, category: Category) -> bool {
        if category.is_empty() {
            return false;
        }
        let Some(norm) = normalize_host(host) else {
            return false;
        };
        let h = hash_host(&norm);
        self.by_hash
            .entry(h)
            .and_modify(|c| *c = c.union(category))
            .or_insert(category);
        true
    }

    /// Emit raw uncompressed `TBLK\x01` bytes.
    pub fn build_raw(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.by_hash.len() * ENTRY_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.created_unix.to_le_bytes());
        out.extend_from_slice(&(self.by_hash.len() as u32).to_le_bytes());
        for (h, cat) in &self.by_hash {
            out.extend_from_slice(h);
            out.push(cat.bits());
        }
        out
    }

    /// Emit gzip-compressed `TBLK\x01` bytes alongside the raw-bytes Ed25519 signature.
    pub fn build_signed_gzip(&self, signing_key: &SigningKey) -> (Vec<u8>, [u8; 64]) {
        let raw = self.build_raw();
        let sig = sign_raw(&raw, signing_key);
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        std::io::Write::write_all(&mut enc, &raw).expect("gzip write to Vec cannot fail");
        let gz = enc.finish().expect("gzip finish to Vec cannot fail");
        (gz, sig)
    }

    /// Emit raw `TBLK\x01` bytes and their Ed25519 signature.
    pub fn build_signed_raw(&self, signing_key: &SigningKey) -> (Vec<u8>, [u8; 64]) {
        let raw = self.build_raw();
        let sig = sign_raw(&raw, signing_key);
        (raw, sig)
    }
}

/// Sign raw `TBLK\x01` bytes with domain separation (`SIGNATURE_DOMAIN || raw`).
pub fn sign_raw(raw: &[u8], signing_key: &SigningKey) -> [u8; 64] {
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    signing_key.sign(&msg).to_bytes()
}

/// Strictly verify an RFC 8032 Ed25519 signature over `SIGNATURE_DOMAIN || raw`.
pub fn verify_signature(
    raw: &[u8],
    signature_64: &[u8; 64],
    pubkey_32: &[u8; 32],
) -> Result<(), BlocklistError> {
    let vk = VerifyingKey::from_bytes(pubkey_32).map_err(|_| BlocklistError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature_64);
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    msg.extend_from_slice(raw);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| BlocklistError::InvalidSignature)
}

/// Normalize a host or URL host string to canonical lowercase ASCII (punycode for IDNs)
/// using `maillookalike::parse_url`.
pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let synthetic = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}/")
    };
    let Ok(parsed) = Url::parse_with_refusal(&synthetic) else {
        return None;
    };
    if parsed.host.is_empty() {
        return None;
    }
    Some(parsed.host)
}

/// First 8 bytes of `SHA-256(normalized_lowercase_ascii_host)`.
pub fn hash_host(ascii_host: &str) -> [u8; 8] {
    let digest = Sha256::digest(ascii_host.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn maybe_gunzip(bytes: &[u8]) -> Result<Vec<u8>, BlocklistError> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        let mut limited = (&mut dec).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        limited
            .read_to_end(&mut out)
            .map_err(|_| BlocklistError::DecompressionFailed)?;
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err(BlocklistError::TooLarge);
        }
        Ok(out)
    } else {
        if bytes.len() > MAX_DECOMPRESSED_BYTES {
            return Err(BlocklistError::TooLarge);
        }
        Ok(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded_psl;

    #[test]
    fn signed_blocklist_roundtrip_gzip_and_parent_matching() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key().to_bytes();

        let mut b = BlocklistBuilder::new(1_798_000_000);
        assert!(b.insert("cdn.skimmer.example", Category::SKIMMER));
        assert!(b.insert("evil-drop.example", Category::CLICKFIX));
        assert!(b.insert("evil-drop.example", Category::MALWARE));

        let (gz, sig) = b.build_signed_gzip(&sk);
        let list = Blocklist::verify_and_load(&gz, &sig, &vk, 1_798_000_000)
            .expect("valid signed blocklist");
        assert_eq!(list.len(), 2);

        let psl = embedded_psl();
        let hit = list.lookup_host("CDN.SKIMMER.EXAMPLE", psl);
        assert!(hit.matched);
        assert!(hit.categories.contains(Category::SKIMMER));
        assert!(!hit.matched_registrable_parent);

        // Subdomain inherits registrable parent hit
        let sub_hit = list.lookup_host("a.b.evil-drop.example", psl);
        assert!(sub_hit.matched);
        assert!(sub_hit.matched_registrable_parent);
        assert!(sub_hit.categories.contains(Category::CLICKFIX));
        assert!(sub_hit.categories.contains(Category::MALWARE));

        // Clean domain misses
        let miss = list.lookup_host("shop.safe-store.example", psl);
        assert!(!miss.matched);
    }

    #[test]
    fn tampered_signature_and_rollback_are_rejected() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk = sk.verifying_key().to_bytes();

        let mut b = BlocklistBuilder::new(1000);
        b.insert("phish.example", Category::PHISHING);
        let (mut raw, sig) = b.build_signed_raw(&sk);

        // Rollback rejected
        assert_eq!(
            Blocklist::verify_and_load(&raw, &sig, &vk, 1001).unwrap_err(),
            BlocklistError::RollbackDetected {
                found_unix: 1000,
                min_required_unix: 1001
            }
        );

        // Tampered byte rejected
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        assert_eq!(
            Blocklist::verify_and_load(&raw, &sig, &vk, 0).unwrap_err(),
            BlocklistError::InvalidSignature
        );
    }
}
