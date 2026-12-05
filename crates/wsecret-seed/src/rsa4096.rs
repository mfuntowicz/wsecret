use crypto_bigint::{
    Limb, NonZero, Odd, U2048, Uint,
    modular::{FixedMontyForm, MontyParams},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::{Zeroize, Zeroizing};

use crate::SeedError;

const E: u32 = 65_537;
const SMALL_LIMIT: usize = 1_619;
type Wide = Uint<65>;

#[derive(Clone, Zeroize)]
struct Generator {
    k: [u8; 32],
    v: [u8; 32],
}

impl Drop for Generator {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Generator {
    fn new(seed: &[u8]) -> Self {
        let mut generator = Self {
            k: [0; 32],
            v: [1; 32],
        };
        generator.update(0, Some(seed));
        generator.update(1, Some(seed));
        generator
    }

    fn update(&mut self, separator: u8, seed: Option<&[u8]>) {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k)
            .expect("HMAC accepts every key length");
        Mac::update(&mut mac, &self.v);
        Mac::update(&mut mac, &[separator]);
        if let Some(seed) = seed {
            Mac::update(&mut mac, seed);
            Mac::update(&mut mac, b"det RSA key gen\x10\x00");
        }
        self.k.copy_from_slice(&mac.finalize().into_bytes());
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k)
            .expect("HMAC accepts every key length");
        Mac::update(&mut mac, &self.v);
        self.v.copy_from_slice(&mac.finalize().into_bytes());
    }

    fn candidate(&mut self, out: &mut [u8; 256]) {
        for block in out.chunks_exact_mut(32) {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k)
                .expect("HMAC accepts every key length");
            Mac::update(&mut mac, &self.v);
            self.v.copy_from_slice(&mac.finalize().into_bytes());
            block.copy_from_slice(&self.v);
        }
        self.update(0, None);
        out[0] |= 0xc0;
        out[255] |= 7;
    }
}

#[derive(Zeroize)]
struct Hit {
    bytes: [u8; 256],
    after: Generator,
}
impl Drop for Hit {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Zeroize)]
pub(crate) struct RsaPrivateFields {
    pub d: [u8; 512],
    pub iqmp: [u8; 256],
}

#[derive(Zeroize)]
pub(crate) struct RsaKeyMaterial {
    pub n: [u8; 512],
    pub p: [u8; 256],
    pub q: [u8; 256],
    pub private: Option<RsaPrivateFields>,
}

fn primes() -> Vec<u32> {
    let mut composite = vec![false; 65_536];
    let mut result = Vec::new();
    for p in (3usize..65_536).step_by(2) {
        if composite[p] {
            continue;
        }
        result.push(p as u32);
        if p * p < composite.len() {
            for value in (p * p..composite.len()).step_by(p) {
                composite[value] = true;
            }
        }
    }
    result
}

fn small_products(primes: &[u32]) -> Vec<u32> {
    let mut result = Vec::new();
    let mut product = 1u32;
    for &prime in primes.iter().take_while(|&&p| p as usize <= SMALL_LIMIT) {
        if product > u32::MAX / prime {
            result.push(product);
            product = 1;
        }
        product *= prime;
    }
    result.push(product);
    result
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn passes_small_sieve(bytes: &[u8; 256], products: &[u32]) -> bool {
    for &product in products {
        let mut remainder = 0u64;
        for word in bytes.chunks_exact(4) {
            remainder = ((remainder << 32)
                | u32::from_be_bytes(word.try_into().expect("four bytes")) as u64)
                % product as u64;
        }
        if gcd_u32(product, remainder as u32) != 1 {
            return false;
        }
    }
    true
}

fn passes_trial_division(bytes: &[u8; 256], primes: &[u32]) -> bool {
    for &prime in primes {
        let mut remainder = 0u32;
        for word in bytes.chunks_exact(2) {
            remainder = ((remainder << 16)
                | u16::from_be_bytes(word.try_into().expect("two bytes")) as u32)
                % prime;
        }
        if remainder == 0 {
            return false;
        }
    }
    true
}

fn monty(n: &U2048) -> Result<MontyParams<U2048>, SeedError> {
    let odd = Odd::new(*n)
        .into_option()
        .ok_or(SeedError::DerivationFailed)?;
    Ok(MontyParams::new_vartime(odd))
}

fn passes_base_two(bytes: &[u8; 256]) -> Result<bool, SeedError> {
    let n = U2048::from_be_slice(bytes);
    let params = monty(&n)?;
    let exponent = n.shr(1);
    let two = FixedMontyForm::new(&U2048::from(2u64), &params);
    let x = two.pow(&exponent).retrieve();
    Ok(x == U2048::ONE || x == n.wrapping_sub(&U2048::ONE))
}

fn confirm(bytes: &[u8; 256], seed: &[u8]) -> Result<bool, SeedError> {
    let n = U2048::from_be_slice(bytes);
    let params = monty(&n)?;
    let exponent = n.shr(1);
    let minus_one = n.wrapping_sub(&U2048::ONE);
    let mut stream = Shake256::default();
    stream.update(b"ssh-rsa4096:miller-rabin");
    stream.update(seed);
    stream.update(bytes);
    let mut reader = stream.finalize_xof();
    let mut witness_bytes = Zeroizing::new([0u8; 256]);
    for _ in 0..8 {
        let witness = loop {
            reader.read(witness_bytes.as_mut_slice());
            let candidate = U2048::from_be_slice(witness_bytes.as_slice());
            if candidate < n
                && candidate != U2048::ZERO
                && candidate != U2048::ONE
                && candidate != minus_one
            {
                break candidate;
            }
        };
        let base = FixedMontyForm::new(&witness, &params);
        let x = base.pow(&exponent).retrieve();
        if x != U2048::ONE && x != minus_one {
            return Ok(false);
        }
    }
    Ok(true)
}

fn inverse_mod_e(value: u32) -> Option<u32> {
    // Fermat inversion is exact here because 65537 is prime. This is the same
    // k = (-lambda)^-1 mod e used by the tagged implementation.
    let mut base = value as u64;
    let mut exponent = E - 2;
    let mut result = 1u64;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = result * base % E as u64;
        }
        base = base * base % E as u64;
        exponent >>= 1;
    }
    (result != 0).then_some(result as u32)
}

/// `Ok(None)` discards this pair and resumes the stream; malformed distances
/// and private-exponent failures are fatal, matching v0.1.
fn finish(
    p: &[u8; 256],
    q: &[u8; 256],
    private: bool,
) -> Result<Option<RsaKeyMaterial>, SeedError> {
    let p_uint = U2048::from_be_slice(p);
    let q_uint = U2048::from_be_slice(q);
    let difference = if p_uint > q_uint {
        p_uint.wrapping_sub(&q_uint)
    } else {
        q_uint.wrapping_sub(&p_uint)
    };
    if difference <= (U2048::ONE << (2048 - 100)) {
        return Err(SeedError::DerivationFailed);
    }

    let product = p_uint.concatenating_mul(&q_uint);
    let mut n = [0u8; 512];
    n.copy_from_slice(&product.to_be_bytes());
    let p_minus_one = p_uint.wrapping_sub(&U2048::ONE);
    let q_minus_one = q_uint.wrapping_sub(&U2048::ONE);
    let gcd = p_minus_one.gcd_vartime(&q_minus_one);
    if gcd.bit_width() > 32 {
        return Ok(None);
    }
    let gcd_wide: Wide = gcd.resize();
    let gcd_wide = NonZero::new(gcd_wide)
        .into_option()
        .ok_or(SeedError::DerivationFailed)?;
    let lambda_product: Wide = p_minus_one.concatenating_mul(&q_minus_one).resize();
    let (lambda, remainder) = lambda_product.div_rem(&gcd_wide);
    if remainder != Wide::ZERO {
        return Err(SeedError::DerivationFailed);
    }
    let e_limb = NonZero::new(Limb(E as u64))
        .into_option()
        .ok_or(SeedError::DerivationFailed)?;
    let (_, remainder) = lambda.div_rem_limb(e_limb);
    let remainder = remainder.0 as u32;
    if remainder == 0 {
        return Ok(None);
    }

    let private_fields = if private {
        let k = inverse_mod_e(E - remainder).ok_or(SeedError::DerivationFailed)?;
        let numerator = lambda
            .checked_mul(&Wide::from(k))
            .into_option()
            .ok_or(SeedError::DerivationFailed)?;
        let (numerator, carry) = numerator.carrying_add(&Wide::ONE, Limb::ZERO);
        if carry != Limb::ZERO {
            return Err(SeedError::DerivationFailed);
        }
        let (d, remainder) = numerator.div_rem_limb(e_limb);
        if remainder != Limb::ZERO || d.bit_width() <= 2048 {
            return Err(SeedError::DerivationFailed);
        }
        let mut d_bytes = [0u8; 512];
        d_bytes.copy_from_slice(&d.resize::<64>().to_be_bytes());

        let params = monty(&p_uint)?;
        let q_mod_p = FixedMontyForm::new(&q_uint, &params);
        let iqmp = q_mod_p
            .pow(&p_uint.wrapping_sub(&U2048::from(2u64)))
            .retrieve();
        let mut iqmp_bytes = [0u8; 256];
        iqmp_bytes.copy_from_slice(&iqmp.to_be_bytes());
        Some(RsaPrivateFields {
            d: d_bytes,
            iqmp: iqmp_bytes,
        })
    } else {
        None
    };

    Ok(Some(RsaKeyMaterial {
        n,
        p: *p,
        q: *q,
        private: private_fields,
    }))
}

pub(crate) fn generate(seed: &[u8], private: bool) -> Result<Zeroizing<RsaKeyMaterial>, SeedError> {
    let primes = primes();
    let products = small_products(&primes);
    let trial = &primes[primes.partition_point(|&p| p as usize <= SMALL_LIMIT)..];
    let mut stream = Generator::new(seed);
    let mut first: Option<Zeroizing<[u8; 256]>> = None;
    loop {
        let needed = if first.is_some() { 1 } else { 2 };
        let mut hits = Vec::with_capacity(needed);
        while hits.len() < needed {
            let mut candidate = Zeroizing::new([0u8; 256]);
            loop {
                stream.candidate(&mut candidate);
                if passes_small_sieve(&candidate, &products) {
                    break;
                }
            }
            let after = stream.clone();
            if passes_trial_division(&candidate, trial) && passes_base_two(&candidate)? {
                hits.push(Hit {
                    bytes: *candidate,
                    after,
                });
            }
        }
        stream = hits.last().expect("one or two hits").after.clone();
        for hit in &hits {
            if !confirm(&hit.bytes, seed)? {
                continue;
            }
            if let Some(p) = first.take() {
                if let Some(material) = finish(&p, &hit.bytes, private)? {
                    return Ok(Zeroizing::new(material));
                }
                first = None;
            } else {
                first = Some(Zeroizing::new(hit.bytes));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn c2sp_rsa_4096_vector() {
        // C2SP det-keygen/rsa.json, bits=4096, at commit 0bce8aef2834abed02d15cd7ac967c1307b53c15.
        // The independent PKCS#8 vector has seed base64 iLDHfNBOfHQSkiIJidtDxA==.
        // Digest: fixed-width n || d || q^-1 mod p || p || q.
        let seed = [
            0x88, 0xb0, 0xc7, 0x7c, 0xd0, 0x4e, 0x7c, 0x74, 0x12, 0x92, 0x22, 0x09, 0x89, 0xdb,
            0x43, 0xc4,
        ];
        let material = generate(&seed, true).unwrap();
        let private = material.private.as_ref().unwrap();
        let mut hash = Sha256::new();
        for field in [
            &material.n[..],
            &private.d[..],
            &private.iqmp[..],
            &material.p[..],
            &material.q[..],
        ] {
            sha2::Digest::update(&mut hash, field);
        }
        assert_eq!(
            hex(&hash.finalize()),
            "c7f9fa6663d0cd9eba919bf39dacf3317eab66178a55bb804bb5cde9f0430284"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
