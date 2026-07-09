//! Output collection and deduplication for SymFit-generated test cases.
//!
//! SymFit writes new test cases as files named `id-<instance>-<session>-<index>` into the
//! `SYMCC_OUTPUT_DIR`. This module scans that directory, reads each new file, deduplicates by
//! SHA-1, and returns the novel byte vectors.

use alloc::{collections::BTreeSet, string::{String, ToString}, vec::Vec};

/// Minimal SHA-1 implementation (FIPS 180-4) for deduplication.
///
/// We use SHA-1 here only for content-addressed deduplication of generated test cases, not for any
/// security purpose, so a self-contained implementation avoids pulling in an extra dependency.
#[allow(clippy::too_many_lines, clippy::needless_range_loop, clippy::many_single_char_names)]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    const fn u32_be(x: u32) -> [u8; 4] {
        [(x >> 24) as u8, (x >> 16) as u8, (x >> 8) as u8, x as u8]
    }

    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

    // Pre-processing: padding.
    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    let mut padded: Vec<u8> = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    // Process each 512-bit block.
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);

        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    let mut o = 0;
    for word in h {
        let b = u32_be(word);
        out[o..o + 4].copy_from_slice(&b);
        o += 4;
    }
    out
}

/// Scan `output_dir` for SymFit-generated test case files matching `id-0-0-*`, read them, and
/// return the bytes of any not already present in `seen` (which is updated in place).
///
/// Files are processed in lexicographic order (stable). At most `max` novel entries are returned.
/// Existing `id-0-0-*` files are removed from disk after being read (regardless of novelty), so
/// the output directory is left clean for the next concolic run.
#[cfg(feature = "std")]
pub fn collect_new_outputs(
    output_dir: &str,
    seen: &mut BTreeSet<[u8; 20]>,
    max: usize,
) -> std::io::Result<Vec<Vec<u8>>> {
    use std::{fs, path::Path};

    let dir = Path::new(output_dir);
    let mut entries: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("id-0-0-") {
                entries.push(name.to_string());
            }
        }
    }
    entries.sort();

    let mut novel: Vec<Vec<u8>> = Vec::new();
    for name in entries {
        let path = dir.join(&name);
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        // Remove the file once read so the directory is clean for the next run.
        let _ = fs::remove_file(&path);

        if novel.len() >= max {
            continue;
        }
        let hash = sha1(&bytes);
        if seen.insert(hash) {
            novel.push(bytes);
        }
    }
    Ok(novel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    // Known SHA-1 test vectors (FIPS examples).
    #[test]
    fn sha1_empty() {
        assert_eq!(
            hex(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn sha1_abc() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn sha1_longer() {
        assert_eq!(
            hex(&sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn sha1_dedup_consistency() {
        let mut seen = BTreeSet::new();
        assert!(seen.insert(sha1(b"hello")));
        assert!(!seen.insert(sha1(b"hello"))); // duplicate
        assert!(seen.insert(sha1(b"world")));
        assert_eq!(seen.len(), 2);
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    #[cfg(feature = "std")]
    #[test]
    fn collect_from_tmpdir() {
        use std::fs;
        let dir = std::env::temp_dir().join("libafl_symx_collect_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("id-0-0-0"), b"AAAA").unwrap();
        fs::write(dir.join("id-0-0-1"), b"BBBB").unwrap();
        fs::write(dir.join("id-0-0-2"), b"AAAA").unwrap(); // duplicate of 0
        fs::write(dir.join("not-a-symfit-file"), b"CCCC").unwrap();

        let mut seen = BTreeSet::new();
        let out = collect_new_outputs(dir.to_str().unwrap(), &mut seen, 64).unwrap();

        assert_eq!(out.len(), 2);
        assert_eq!(out[0], b"AAAA");
        assert_eq!(out[1], b"BBBB");

        // id-0-0-* files removed, the non-matching file left alone.
        assert!(!dir.join("id-0-0-0").exists());
        assert!(!dir.join("id-0-0-1").exists());
        assert!(!dir.join("id-0-0-2").exists());
        assert!(dir.join("not-a-symfit-file").exists());

        // Second run: nothing new, directory already cleaned of symfit files.
        let out2 = collect_new_outputs(dir.to_str().unwrap(), &mut seen, 64).unwrap();
        assert!(out2.is_empty());

        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(feature = "std")]
    #[test]
    fn collect_respects_max() {
        use std::fs;
        let dir = std::env::temp_dir().join("libafl_symx_collect_max_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for i in 0..10 {
            fs::write(dir.join(format!("id-0-0-{i}")), format!("payload-{i}").as_bytes()).unwrap();
        }
        let mut seen = BTreeSet::new();
        let out = collect_new_outputs(dir.to_str().unwrap(), &mut seen, 3).unwrap();
        assert_eq!(out.len(), 3);
        // All symfit files still get removed from disk even beyond `max`.
        assert!(fs::read_dir(&dir).unwrap().count() == 0);
        fs::remove_dir_all(&dir).ok();
    }
}
