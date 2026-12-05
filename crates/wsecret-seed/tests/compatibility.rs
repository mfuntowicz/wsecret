use std::convert::Infallible;

use base64ct::{Base64, Encoding};
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use wsecret_seed::{
    Algorithm, SeedError, Zeroizing, activate_into, private_openssh_into, public_blob_into,
    public_line_into,
};

#[derive(Deserialize)]
struct Fixtures {
    provenance: Provenance,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Provenance {
    archive_sha256: String,
    executable_sha256: String,
    upstream: String,
}
#[derive(Deserialize)]
struct Case {
    id: String,
    seed_hex: String,
    algorithm: Option<String>,
    names: Vec<String>,
    comment: String,
    public_sha256: String,
    private_masked_sha256: String,
    private_section_len: usize,
}

struct FixedRng(u64);
impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        Ok((self.0 >> 32) as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_be_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("hex"),
            };
            digit(pair[0]) << 4 | digit(pair[1])
        })
        .collect()
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, len: usize) -> &'a [u8] {
        let result = &self.bytes[self.offset..self.offset + len];
        self.offset += len;
        result
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    fn string(&mut self) -> &'a [u8] {
        let len = self.u32() as usize;
        self.take(len)
    }
}

fn check_private_padding(algorithm: Algorithm, section: &[u8], comment: &[u8]) {
    let mut reader = Reader::new(section);
    assert_eq!(reader.u32(), reader.u32());
    reader.offset = 8;
    match algorithm {
        Algorithm::Mldsa44Ed25519 | Algorithm::Mldsa87P384 => {
            reader.string();
            reader.string();
            reader.string();
        }
        Algorithm::P384 => {
            reader.string();
            reader.string();
            reader.string();
            reader.string();
        }
        Algorithm::Rsa4096 => {
            reader.string();
            for _ in 0..6 {
                reader.string();
            }
        }
    }
    assert_eq!(reader.string(), comment);
    let padding = (8 - reader.offset % 8) % 8;
    assert_eq!(section.len() - reader.offset, padding);
    for (index, &byte) in section[reader.offset..].iter().enumerate() {
        assert_eq!(byte as usize, index + 1);
    }
    assert_eq!(section.len() % 8, 0);
}

#[test]
fn upstream_v01_public_and_private_vectors() {
    let fixtures: Fixtures = serde_json::from_str(include_str!("fixtures/v01.json")).unwrap();
    assert_eq!(
        fixtures.provenance.archive_sha256,
        "fd849b67bb8b4d4474759d070736250881111f3640bf48520a02db29bb9c92b2"
    );
    assert_eq!(
        fixtures.provenance.executable_sha256,
        "dceea9cbdae3094da76b7558eaf3a0013d19d903cb735f1b3dfb296f1d3a142e"
    );
    assert!(
        fixtures
            .provenance
            .upstream
            .contains("a8f1c9d311d5d920a0f194358b8ff3b83183c11f0c8ce6ce39b858c6d859cf4a")
    );
    for case in fixtures.cases {
        let algorithm = case
            .algorithm
            .as_deref()
            .unwrap_or("mldsa44-ed25519")
            .parse()
            .unwrap();
        let seed: &[u8; 32] = &unhex(&case.seed_hex).try_into().unwrap();
        let owned_names: Vec<&[u8]> = case.names.iter().map(|name| name.as_bytes()).collect();
        let mut public = Vec::new();
        public_line_into(
            seed,
            algorithm,
            &owned_names,
            case.comment.as_bytes(),
            &mut public,
        )
        .unwrap();
        assert_eq!(
            hex(&Sha256::digest(&public)),
            case.public_sha256,
            "{} public",
            case.id
        );
        let public_text = std::str::from_utf8(&public).unwrap();
        let public_blob = Base64::decode_vec(
            public_text
                .split(' ')
                .nth(1)
                .unwrap()
                .trim_end_matches('\n'),
        )
        .unwrap();

        let mut private = Zeroizing::new(Vec::new());
        private_openssh_into(
            seed,
            algorithm,
            &owned_names,
            case.comment.as_bytes(),
            &mut FixedRng(0x11223344),
            &mut private,
        )
        .unwrap();
        assert!(
            private.starts_with(concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n").as_bytes()),
            "{} armor",
            case.id
        );
        assert!(
            private.ends_with(concat!("-----END OPENSSH ", "PRIVATE KEY-----\n").as_bytes()),
            "{} final LF",
            case.id
        );
        assert!(!private.contains(&b'\r'));
        let text = std::str::from_utf8(&private).unwrap();
        let lines: Vec<_> = text.split('\n').collect();
        let body = &lines[1..lines.len() - 2];
        for (index, line) in body.iter().enumerate() {
            assert!(!line.is_empty() && line.len() <= 70);
            if index + 1 != body.len() {
                assert_eq!(line.len(), 70);
            }
        }
        let mut raw = Base64::decode_vec(&body.concat()).unwrap();
        let mut reader = Reader::new(&raw);
        assert_eq!(reader.take(15), b"openssh-key-v1\0");
        assert_eq!(reader.string(), b"none");
        assert_eq!(reader.string(), b"none");
        assert_eq!(reader.string(), b"");
        assert_eq!(reader.u32(), 1);
        assert_eq!(reader.string(), public_blob);
        let private_len_offset = reader.offset;
        let private_len = reader.u32() as usize;
        let private_start = reader.offset;
        let section = reader.take(private_len).to_vec();
        assert_eq!(reader.offset, raw.len());
        assert_eq!(
            private_len, case.private_section_len,
            "{} private length",
            case.id
        );
        assert_eq!(&section[..4], &section[4..8], "{} checkints", case.id);
        check_private_padding(algorithm, &section, case.comment.as_bytes());
        raw[private_start..private_start + 8].fill(0);
        assert_eq!(
            hex(&Sha256::digest(&raw)),
            case.private_masked_sha256,
            "{} private",
            case.id
        );
        assert_eq!(
            u32::from_be_bytes(
                raw[private_len_offset..private_len_offset + 4]
                    .try_into()
                    .unwrap()
            ) as usize,
            private_len
        );
    }
}

#[test]
fn activation_has_documented_compact_components() {
    let seed = [0x42u8; 32];
    for algorithm in Algorithm::ALL {
        let mut components = Zeroizing::new(Vec::new());
        let activation =
            activate_into(&seed, algorithm, &[b"work", b"2026"], &mut components).unwrap();
        let expected_len = match algorithm {
            Algorithm::Mldsa44Ed25519 => 64,
            Algorithm::Mldsa87P384 => 80,
            Algorithm::P384 => 48,
            Algorithm::Rsa4096 => 512,
        };
        assert_eq!(components.len(), expected_len);
        let mut public = Vec::new();
        public_blob_into(&seed, algorithm, &[b"work", b"2026"], &mut public).unwrap();
        assert_eq!(activation.public_blob(), public);
        let mut line = Vec::new();
        activation.public_line_into(b"test", &mut line).unwrap();
        assert!(line.ends_with(b" test\n"));
    }
}

#[test]
fn capacity_and_comment_failures_do_not_truncate() {
    let seed = [3u8; 32];
    let mut public = Vec::new();
    assert_eq!(
        public_line_into(&seed, Algorithm::P384, &[], &vec![b'x'; 4200], &mut public),
        Err(SeedError::CapacityExceeded)
    );
    assert!(public.is_empty());
    let mut private = Zeroizing::new(vec![1, 2, 3]);
    assert_eq!(
        private_openssh_into(
            &seed,
            Algorithm::P384,
            &[],
            &vec![b'x'; 9000],
            &mut FixedRng(1),
            &mut private
        ),
        Err(SeedError::CapacityExceeded)
    );
    assert!(private.is_empty());
}

#[test]
fn algorithm_selectors_are_exact() {
    for algorithm in Algorithm::ALL {
        assert_eq!(
            algorithm.selector().parse::<Algorithm>().unwrap(),
            algorithm
        );
    }
    for invalid in ["", "P384", "mldsa44", "ssh-rsa", "rsa4096 "] {
        assert_eq!(
            invalid.parse::<Algorithm>(),
            Err(SeedError::UnknownAlgorithm)
        );
    }
}
