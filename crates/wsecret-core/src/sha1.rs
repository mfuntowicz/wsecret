//! SHA-1 for clipboard change fingerprints.
//!
//! Upstream exports TOTP, not a general hash. Its internal SHA-1 handles only
//! the two fixed HMAC input sizes, so clipboard fingerprints retain this general
//! implementation. It is not used for store authentication or TOTP.

use crate::zeroize::Zeroizing;

/// Compute a SHA-1 digest, wiping key-derived working buffers on return.
pub fn digest(data: &[u8]) -> [u8; 20] {
    let mut state: Zeroizing<[u32; 5]> = Zeroizing::new([
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ]);

    let (blocks, rest) = data.as_chunks::<64>();
    for block in blocks {
        compress(block, &mut state);
    }

    let mut tail = Zeroizing::new([0u8; 64]);
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    if rest.len() + 1 > 56 {
        compress(&tail[..], &mut state);
        tail = Zeroizing::new([0u8; 64]);
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bits.to_be_bytes());
    compress(&tail[..], &mut state);

    let mut digest = Zeroizing::new([0u8; 20]);
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    *digest
}

fn compress(block: &[u8], state: &mut [u32; 5]) {
    let mut w = Zeroizing::new([0u32; 80]);
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);
    for (i, word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let t = a
            .rotate_left(5)
            .wrapping_add(e)
            .wrapping_add(*word)
            .wrapping_add(f)
            .wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_fips_vectors() {
        assert_eq!(
            hex(&digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        let long = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&digest(&long)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_ne!(digest(&[0u8; 55]), digest(&[0u8; 56]));
        assert_ne!(digest(&[0u8; 64]), digest(&[0u8; 55]));
    }
}
