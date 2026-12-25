# `minuki-intel`

Pure-Rust (`#![forbid(unsafe_code)]`), zero-network, `wasm32-unknown-unknown`-ready threat intelligence crate shared across Minuki CLI, Minuki Browser Shield (Chrome/Edge/Firefox/Safari), and future mobile/desktop components.

Built directly on [`tirion-tools/libmaillookalike`](https://github.com/tirion-tools/libmaillookalike) (`v0.2.0`) for:
- Mozilla Public Suffix List (ICANN + private sections, embedded gzipped `data/public_suffix_list.dat.gz`, MPL-2.0)
- Strict WHATWG URL parsing & structural deception detection
- Chromium 156 `IDNSpoofChecker` & lookalike domain matching
- Redirector unwrapping

## Shared Binary Blocklist Format (`TBLK\x01`)

Designed to be read identically by Rust (Minuki / Browser Wasm / Mobile) and C++20 (Graphein) from a single daily Ed25519-signed static artifact:

| Offset | Field | Encoding |
| --- | --- | --- |
| `0..5` | `magic` | ASCII `TBLK\x01` |
| `5..7` | `flags` | `u16` little-endian (`0`) |
| `7..15` | `created_unix` | `u64` little-endian (anti-rollback monotonic timestamp) |
| `15..19` | `entry_count` | `u32` little-endian |
| `19..` | `entries[entry_count]` | Sorted 9-byte records: `[SHA-256(lowercase_ascii_host)[0..8], category_bitmask]` |

- **Categories:** `0x01` Phishing · `0x02` Malware · `0x04` Skimmer · `0x08` ClickFix · `0x10` C2
- **Signature:** Strict RFC 8032 Ed25519 (`ed25519-dalek::VerifyingKey::verify_strict`) over `b"tirion-blocklist-v1\n" || raw_tblk_bytes`
- **Properties:** Zero plaintext malicious domains on disk, `~2^-64` collision rate, `< 2 µs` `O(log n)` binary search.
