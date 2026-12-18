//! Cryptographic primitives for IKEv2 (RFC 7296), ESP (RFC 4303), and EAP-MSCHAPv2 (RFC 2759/3079).
//!
//! Uses `ring` for AEAD, ECDH, X25519, HMAC, and SHA digests, plus self-contained RFC-tested
//! helpers for PRF+, AES-CBC fallback, MODP-2048 (Group 14), MD4, DES-ECB, and MSCHAPv2 MSK.
use anyhow::{bail, Result};
use ring::{digest, hmac};

/// Negotiated IKEv2 Pseudo-Random Function (RFC 7296 §3.3.2 Transform Type 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrfAlg {
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl PrfAlg {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            2 => Some(Self::HmacSha1),
            5 => Some(Self::HmacSha256),
            6 => Some(Self::HmacSha384),
            7 => Some(Self::HmacSha512),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Self::HmacSha1 => 2,
            Self::HmacSha256 => 5,
            Self::HmacSha384 => 6,
            Self::HmacSha512 => 7,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    fn ring_alg(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

/// RFC 7296 PRF evaluation (`HMAC(key, data)`).
pub fn prf(alg: PrfAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(alg.ring_alg(), key);
    hmac::sign(&k, data).as_ref().to_vec()
}

/// RFC 7296 §2.13 PRF+: key expansion up to `need` bytes (`T1 = prf(K, S | 1)`, `Tn = prf(K, Tn-1 | S | n)`).
pub fn prf_plus(alg: PrfAlg, key: &[u8], seed: &[u8], need: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(need);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < need {
        let mut msg = Vec::with_capacity(prev.len() + seed.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(seed);
        msg.push(counter);
        prev = prf(alg, key, &msg);
        out.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    out.truncate(need);
    out
}

/// Negotiated IKEv2 / ESP Integrity Algorithm (Transform Type 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegAlg {
    HmacSha1_96,
    HmacSha256_128,
    HmacSha384_192,
    HmacSha512_256,
}

impl IntegAlg {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            2 => Some(Self::HmacSha1_96),
            12 => Some(Self::HmacSha256_128),
            13 => Some(Self::HmacSha384_192),
            14 => Some(Self::HmacSha512_256),
            _ => None,
        }
    }

    pub fn id(self) -> u16 {
        match self {
            Self::HmacSha1_96 => 2,
            Self::HmacSha256_128 => 12,
            Self::HmacSha384_192 => 13,
            Self::HmacSha512_256 => 14,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::HmacSha1_96 => 20,
            Self::HmacSha256_128 => 32,
            Self::HmacSha384_192 => 48,
            Self::HmacSha512_256 => 64,
        }
    }

    pub fn icv_len(self) -> usize {
        match self {
            Self::HmacSha1_96 => 12,
            Self::HmacSha256_128 => 16,
            Self::HmacSha384_192 => 24,
            Self::HmacSha512_256 => 32,
        }
    }

    pub fn sign(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::HmacSha1_96 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256_128 => hmac::HMAC_SHA256,
            Self::HmacSha384_192 => hmac::HMAC_SHA384,
            Self::HmacSha512_256 => hmac::HMAC_SHA512,
        };
        let tag = hmac::sign(&hmac::Key::new(alg, key), data);
        tag.as_ref()[..self.icv_len()].to_vec()
    }

    pub fn verify(self, key: &[u8], data: &[u8], icv: &[u8]) -> bool {
        let expected = self.sign(key, data);
        constant_time_eq(&expected, icv)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ------------------------------------------------------------ AES-CBC --

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    r
}

const fn build_sbox() -> ([u8; 256], [u8; 256]) {
    let mut fwd = [0u8; 256];
    let mut inv = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // Compute a^(254) in GF(2^8) with polynomial 0x11b
        let mut r = 1u8;
        let mut b = x as u8;
        let mut e = if x == 0 { 0u8 } else { 254u8 };
        if x == 0 {
            r = 0;
        }
        while e > 0 {
            if e & 1 != 0 {
                let mut p = 0u8;
                let (mut aa, mut bb, mut i) = (r, b, 0);
                while i < 8 {
                    if bb & 1 != 0 {
                        p ^= aa;
                    }
                    let hi = aa & 0x80 != 0;
                    aa <<= 1;
                    if hi {
                        aa ^= 0x1b;
                    }
                    bb >>= 1;
                    i += 1;
                }
                r = p;
            }
            let mut p = 0u8;
            let (mut aa, mut bb, mut i) = (b, b, 0);
            while i < 8 {
                if bb & 1 != 0 {
                    p ^= aa;
                }
                let hi = aa & 0x80 != 0;
                aa <<= 1;
                if hi {
                    aa ^= 0x1b;
                }
                bb >>= 1;
                i += 1;
            }
            b = p;
            e >>= 1;
        }
        let s =
            r ^ r.rotate_left(1) ^ r.rotate_left(2) ^ r.rotate_left(3) ^ r.rotate_left(4) ^ 0x63;
        fwd[x] = s;
        inv[s as usize] = x as u8;
        x += 1;
    }
    (fwd, inv)
}

const AES_SBOX: ([u8; 256], [u8; 256]) = build_sbox();

fn aes_key_expand(key: &[u8]) -> Result<Vec<[u8; 16]>> {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => bail!("invalid AES key length {}", key.len()),
    };
    let nr = nk + 6;
    let total_words = 4 * (nr + 1);
    let mut w = vec![[0u8; 4]; total_words];
    for i in 0..nk {
        w[i].copy_from_slice(&key[i * 4..(i + 1) * 4]);
    }
    let mut rcon = 1u8;
    for i in nk..total_words {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = [
                AES_SBOX.0[t[1] as usize] ^ rcon,
                AES_SBOX.0[t[2] as usize],
                AES_SBOX.0[t[3] as usize],
                AES_SBOX.0[t[0] as usize],
            ];
            rcon = gf_mul(rcon, 2);
        } else if nk > 6 && i % nk == 4 {
            t = [
                AES_SBOX.0[t[0] as usize],
                AES_SBOX.0[t[1] as usize],
                AES_SBOX.0[t[2] as usize],
                AES_SBOX.0[t[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - nk][j] ^ t[j];
        }
    }
    let mut rk = Vec::with_capacity(nr + 1);
    for r in 0..=nr {
        let mut block = [0u8; 16];
        for c in 0..4 {
            block[c * 4..(c + 1) * 4].copy_from_slice(&w[r * 4 + c]);
        }
        rk.push(block);
    }
    Ok(rk)
}

fn aes_encrypt_block(rk: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    let nr = rk.len() - 1;
    for (round, k) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = AES_SBOX.0[*b as usize];
        }
        // ShiftRows (column-major state)
        let t1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t1;
        s.swap(2, 10);
        s.swap(6, 14);
        let t3 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t3;
        if round < nr {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let x = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= x ^ gf_mul(a0 ^ a1, 2);
                s[i + 1] ^= x ^ gf_mul(a1 ^ a2, 2);
                s[i + 2] ^= x ^ gf_mul(a2 ^ a3, 2);
                s[i + 3] ^= x ^ gf_mul(a3 ^ a0, 2);
            }
        }
        for i in 0..16 {
            s[i] ^= k[i];
        }
    }
    s
}

fn aes_decrypt_block(rk: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let nr = rk.len() - 1;
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[nr][i];
    }
    for round in (0..nr).rev() {
        let t1 = s[13];
        s[13] = s[9];
        s[9] = s[5];
        s[5] = s[1];
        s[1] = t1;
        s.swap(2, 10);
        s.swap(6, 14);
        let t3 = s[3];
        s[3] = s[7];
        s[7] = s[11];
        s[11] = s[15];
        s[15] = t3;
        for b in &mut s {
            *b = AES_SBOX.1[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
        if round > 0 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
            }
        }
    }
    s
}

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    if !plain.len().is_multiple_of(16) {
        bail!("AES-CBC plaintext must be block-aligned");
    }
    let rk = aes_key_expand(key)?;
    let mut out = Vec::with_capacity(plain.len());
    let mut prev = *iv;
    for chunk in plain.as_chunks::<16>().0 {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let ct = aes_encrypt_block(&rk, &blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    Ok(out)
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Result<Vec<u8>> {
    if cipher.is_empty() || !cipher.len().is_multiple_of(16) {
        bail!("invalid AES-CBC ciphertext length");
    }
    let rk = aes_key_expand(key)?;
    let mut out = Vec::with_capacity(cipher.len());
    let mut prev = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);
        let dec = aes_decrypt_block(&rk, &ct);
        for i in 0..16 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = ct;
    }
    Ok(out)
}

// ------------------------------------------------ RFC 3526 MODP-2048 --

/// Little-endian u64 limbs of RFC 3526 Group 14 2048-bit prime (`2^2048 - 2^1984 - 1 + 2^64*(floor(2^1918*pi)+124476)`).
const MODP2048_LE: [u64; 32] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x1572_8E5A_8AAC_AA68,
    0x15D2_2618_98FA_0510,
    0x3995_497C_EA95_6AE5,
    0xDE2B_CBF6_9558_1718,
    0xB5C5_5DF0_6F4C_52C9,
    0x9B27_83A2_EC07_A28F,
    0xE39E_772C_180E_8603,
    0x3290_5E46_2E36_CE3B,
    0xF174_6C08_CA18_217C,
    0x670C_354E_4ABC_9804,
    0x9ED5_2907_7096_966D,
    0x1C62_F356_2085_52BB,
    0x8365_5D23_DCA3_AD96,
    0x6916_3FA8_FD24_CF5F,
    0x98DA_4836_1C55_D39A,
    0xC200_7CB8_A163_BF05,
    0x4928_6651_ECE4_5B3D,
    0xAE9F_2411_7C4B_1FE6,
    0xEE38_6BFB_5A89_9FA5,
    0x0BFF_5CB6_F406_B7ED,
    0xF44C_42E9_A637_ED6B,
    0xE485_B576_625E_7EC6,
    0x4FE1_356D_6D51_C245,
    0x302B_0A6D_F25F_1437,
    0xEF95_19B3_CD3A_431B,
    0x514A_0879_8E34_04DD,
    0x020B_BEA6_3B13_9B22,
    0x2902_4E08_8A67_CC74,
    0xC4C6_628B_80DC_1CD1,
    0xC90F_DAA2_2168_C234,
    0xFFFF_FFFF_FFFF_FFFF,
];

type Big2048 = [u64; 32];

fn be_to_big(bytes: &[u8]) -> Big2048 {
    let mut limbs = [0u64; 32];
    let n = bytes.len().min(256);
    let src = &bytes[bytes.len() - n..];
    for (idx, &b) in src.iter().rev().enumerate() {
        limbs[idx / 8] |= (b as u64) << ((idx % 8) * 8);
    }
    limbs
}

fn big_to_be(limbs: &Big2048) -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, &w) in limbs.iter().enumerate() {
        let b = w.to_be_bytes();
        let off = 256 - (i + 1) * 8;
        out[off..off + 8].copy_from_slice(&b);
    }
    out
}

fn big_ge(a: &[u64], b: &[u64]) -> bool {
    for i in (0..a.len().max(b.len())).rev() {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        if av != bv {
            return av > bv;
        }
    }
    true
}

fn big_sub_in_place(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u128;
    for (i, slot) in a.iter_mut().enumerate() {
        let av = *slot as u128;
        let bv = *b.get(i).unwrap_or(&0) as u128 + borrow;
        if av >= bv {
            *slot = (av - bv) as u64;
            borrow = 0;
        } else {
            *slot = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
}

fn modp_mul(a: &Big2048, b: &Big2048) -> Big2048 {
    // 2048x2048 schoolbook multiply into 4096-bit accumulator, then shift-subtract mod p.
    let mut prod = [0u64; 64];
    for i in 0..32 {
        let mut carry = 0u128;
        for j in 0..32 {
            let cur = prod[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 32] = prod[i + 32].wrapping_add(carry as u64);
    }
    // Bit-by-bit Barrett/shift reduction from bit 4095 down to 0 into 33-limb accumulator.
    let mut rem = [0u64; 33];
    for bit in (0..4096).rev() {
        let mut carry = (prod[bit / 64] >> (bit % 64)) & 1;
        for r in &mut rem {
            let next_carry = *r >> 63;
            *r = (*r << 1) | carry;
            carry = next_carry;
        }
        if big_ge(&rem, &MODP2048_LE) {
            big_sub_in_place(&mut rem, &MODP2048_LE);
        }
    }
    let mut res = [0u64; 32];
    res.copy_from_slice(&rem[..32]);
    res
}

/// Compute `base^exp mod p` for RFC 3526 Group 14 (256-byte big-endian output).
pub fn modp2048_exp(base_be: &[u8], exp_be: &[u8]) -> Result<[u8; 256]> {
    if exp_be.is_empty() || exp_be.iter().all(|&b| b == 0) {
        bail!("zero MODP-2048 exponent");
    }
    let mut base = be_to_big(base_be);
    if big_ge(&base, &MODP2048_LE) {
        let mut rem = [0u64; 33];
        rem[..32].copy_from_slice(&base);
        while big_ge(&rem, &MODP2048_LE) {
            big_sub_in_place(&mut rem, &MODP2048_LE);
        }
        base.copy_from_slice(&rem[..32]);
    }
    let mut res = [0u64; 32];
    res[0] = 1;
    let exp = be_to_big(exp_be);
    let mut started = false;
    for bit in (0..2048).rev() {
        if started {
            res = modp_mul(&res, &res);
        }
        if ((exp[bit / 64] >> (bit % 64)) & 1) == 1 {
            started = true;
            res = modp_mul(&res, &base);
        }
    }
    Ok(big_to_be(&res))
}

pub fn modp2048_pub(priv_be: &[u8]) -> Result<[u8; 256]> {
    modp2048_exp(&[2u8], priv_be)
}

// --------------------------------------------------- EAP-MSCHAPv2 ------

pub fn md4_digest(input: &[u8]) -> [u8; 16] {
    let mut data = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    for blk in data.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, ch) in blk.as_chunks::<4>().0.iter().enumerate() {
            x[i] = u32::from_le_bytes(*ch);
        }
        let [mut a, mut b, mut c, mut d] = st;
        let r1 = [3, 7, 11, 19];
        for i in 0..16 {
            let f = (b & c) | ((!b) & d);
            let s = a.wrapping_add(f).wrapping_add(x[i]).rotate_left(r1[i % 4]);
            a = d;
            d = c;
            c = b;
            b = s;
        }
        let r2 = [3, 5, 9, 13];
        for i in 0..16 {
            let idx = (i % 4) * 4 + (i / 4);
            let g = (b & c) | (b & d) | (c & d);
            let s = a
                .wrapping_add(g)
                .wrapping_add(x[idx])
                .wrapping_add(0x5a82_7999)
                .rotate_left(r2[i % 4]);
            a = d;
            d = c;
            c = b;
            b = s;
        }
        let order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        let r3 = [3, 9, 11, 15];
        for (i, &idx) in order3.iter().enumerate() {
            let h = b ^ c ^ d;
            let s = a
                .wrapping_add(h)
                .wrapping_add(x[idx])
                .wrapping_add(0x6ed9_eba1)
                .rotate_left(r3[i % 4]);
            a = d;
            d = c;
            c = b;
            b = s;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, w) in st.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn sha1(chunks: &[&[u8]]) -> [u8; 20] {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    for c in chunks {
        ctx.update(c);
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn expand_des_key(k7: &[u8]) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[0] = k7[0] >> 1;
    k[1] = ((k7[0] & 0x01) << 6) | (k7[1] >> 2);
    k[2] = ((k7[1] & 0x03) << 5) | (k7[2] >> 3);
    k[3] = ((k7[2] & 0x07) << 4) | (k7[3] >> 4);
    k[4] = ((k7[3] & 0x0f) << 3) | (k7[4] >> 5);
    k[5] = ((k7[4] & 0x1f) << 2) | (k7[5] >> 6);
    k[6] = ((k7[5] & 0x3f) << 1) | (k7[6] >> 7);
    k[7] = k7[6] & 0x7f;
    for b in &mut k {
        *b <<= 1;
    }
    k
}

fn des_permute(src: u64, table: &[u8]) -> u64 {
    let mut res = 0u64;
    for &pos in table {
        res = (res << 1) | ((src >> (64 - pos)) & 1);
    }
    res
}

fn des_permute_n(src: u64, width: u8, table: &[u8]) -> u64 {
    let mut res = 0u64;
    for &pos in table {
        res = (res << 1) | ((src >> (width - pos)) & 1);
    }
    res
}

/// FIPS 46-3 single-block DES encryption (only used inside legacy EAP-MSCHAPv2).
fn des_encrypt_block(key8: &[u8; 8], block: &[u8; 8]) -> [u8; 8] {
    const IP: [u8; 64] = [
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14,
        6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11,
        3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
    ];
    const FP: [u8; 64] = [
        40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62,
        30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19,
        59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
    ];
    const E: [u8; 48] = [
        32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17,
        18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
    ];
    const P: [u8; 32] = [
        16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9,
        19, 13, 30, 6, 22, 11, 4, 25,
    ];
    const PC1: [u8; 56] = [
        57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
        60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45,
        37, 29, 21, 13, 5, 28, 20, 12, 4,
    ];
    const PC2: [u8; 48] = [
        14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
        52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
    ];
    const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    // Packed 4x16 S-box nibbles as 4 hex-packed u64 rows per S-box.
    const S: [[u64; 4]; 8] = [
        [
            0xe4d1_2fb8_3a6c_5907,
            0x0f74_e2d1_a6cb_9538,
            0x41e8_d62b_fc97_3a50,
            0xfc82_4917_5b3e_a06d,
        ],
        [
            0xf18e_6b34_972d_c05a,
            0x3d47_f28e_c01a_69b5,
            0x0e7b_a4d1_58c6_932f,
            0xd8a1_3f42_b67c_05e9,
        ],
        [
            0xa09e_63f5_1dc7_b428,
            0xd709_346a_285e_cbf1,
            0xd649_8f30_b12c_5ae7,
            0x1ad0_6987_4fe3_b52c,
        ],
        [
            0x7de3_069a_1285_bc4f,
            0xd8b5_6f03_472c_1ae9,
            0xa690_cb7d_f13e_5284,
            0x3f06_a1d8_945b_c72e,
        ],
        [
            0x2c41_7ab6_853f_d0e9,
            0xeb2c_47d1_50fa_3986,
            0x421b_ad78_f9c5_630e,
            0xb8c7_1e2d_6f09_a453,
        ],
        [
            0xc1af_9268_0d34_e75b,
            0xaf42_7c95_61de_0b38,
            0x9ef5_28c3_704a_1db6,
            0x432c_95fa_be17_608d,
        ],
        [
            0x4b2e_f08d_3c97_5a61,
            0xd0b7_491a_e35c_2f86,
            0x14bd_c37e_af68_0592,
            0x6bd8_14a7_950f_e23c,
        ],
        [
            0xd284_6fb1_a93e_50c7,
            0x1fd8_a374_c56b_0e92,
            0x7b41_9ce2_06ad_f358,
            0x21e7_4a8d_fc90_356b,
        ],
    ];

    let mut subkeys = [0u64; 16];
    let k56 = des_permute(u64::from_be_bytes(*key8), &PC1);
    let mut c = (k56 >> 28) as u32 & 0x0fff_ffff;
    let mut d = k56 as u32 & 0x0fff_ffff;
    for (i, &sh) in SHIFTS.iter().enumerate() {
        c = ((c << sh) | (c >> (28 - sh))) & 0x0fff_ffff;
        d = ((d << sh) | (d >> (28 - sh))) & 0x0fff_ffff;
        subkeys[i] = des_permute_n(((c as u64) << 28) | (d as u64), 56, &PC2);
    }

    let ip = des_permute(u64::from_be_bytes(*block), &IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for &sk in &subkeys {
        let x = des_permute_n(r as u64, 32, &E) ^ sk;
        let mut s_out = 0u32;
        for (sbox, tbl) in S.iter().enumerate() {
            let bits = ((x >> (42 - sbox * 6)) & 0x3f) as usize;
            let row = ((bits & 0x20) >> 4) | (bits & 1);
            let col = (bits >> 1) & 0x0f;
            let nib = ((tbl[row] >> ((15 - col) * 4)) & 0x0f) as u32;
            s_out = (s_out << 4) | nib;
        }
        let f = des_permute_n(s_out as u64, 32, &P) as u32;
        let nr = l ^ f;
        l = r;
        r = nr;
    }
    let pre = ((r as u64) << 32) | (l as u64);
    des_permute(pre, &FP).to_be_bytes()
}

pub fn nt_password_hash(password: &str) -> [u8; 16] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for u in password.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    md4_digest(&utf16)
}

pub fn mschapv2_challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 8] {
    // Windscribe IKE usernames are simple identities without domain prefix, matching RFC 2759.
    let mut d = sha1(&[peer_challenge, auth_challenge, username.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    d.fill(0);
    out
}

pub fn mschapv2_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &str,
    password: &str,
) -> [u8; 24] {
    let chal = mschapv2_challenge_hash(peer_challenge, auth_challenge, username);
    let mut zp = [0u8; 21];
    zp[..16].copy_from_slice(&nt_password_hash(password));
    let mut out = [0u8; 24];
    for i in 0..3 {
        let k = expand_des_key(&zp[i * 7..(i + 1) * 7]);
        let enc = des_encrypt_block(&k, &chal);
        out[i * 8..(i + 1) * 8].copy_from_slice(&enc);
    }
    out
}

/// Expected RFC 2759 AuthenticatorResponse (`"S=<40 uppercase hex>"`) to authenticate the server.
pub fn mschapv2_authenticator_response(
    password: &str,
    nt_response: &[u8; 24],
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> String {
    const MAGIC1: &[u8] = b"Magic server to client signing constant";
    const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
    let pw_hash = nt_password_hash(password);
    let pw_hash_hash = md4_digest(&pw_hash);
    let d1 = sha1(&[&pw_hash_hash, nt_response, MAGIC1]);
    let chal = mschapv2_challenge_hash(peer_challenge, auth_challenge, username);
    let d2 = sha1(&[&d1, &chal, MAGIC2]);
    let mut s = String::with_capacity(42);
    s.push_str("S=");
    for b in d2 {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// RFC 3079 + strongSwan EAP-MSCHAPv2 64-byte MSK (`RecvKey || SendKey || 32 zero bytes`).
pub fn mschapv2_derive_msk(password: &str, nt_response: &[u8; 24]) -> [u8; 64] {
    const MASTER_MAGIC: &[u8] = b"This is the MPPE Master Key";
    const SEND_MAGIC: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const RECV_MAGIC: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";
    const PAD1: [u8; 40] = [0x00; 40];
    const PAD2: [u8; 40] = [0xf2; 40];

    let pw_hash = nt_password_hash(password);
    let pw_hash_hash = md4_digest(&pw_hash);
    let master = &sha1(&[&pw_hash_hash, nt_response, MASTER_MAGIC])[..16];
    let send_key = &sha1(&[master, &PAD1, SEND_MAGIC, &PAD2])[..16];
    let recv_key = &sha1(&[master, &PAD1, RECV_MAGIC, &PAD2])[..16];

    let mut msk = [0u8; 64];
    msk[..16].copy_from_slice(recv_key);
    msk[16..32].copy_from_slice(send_key);
    msk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md4_matches_rfc1320_vectors() {
        assert_eq!(hex(&md4_digest(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4_digest(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&md4_digest(b"abcdefghijklmnopqrstuvwxyz")),
            "d79e1c308aa5bbcdeea8ed63df412da9"
        );
    }

    #[test]
    fn aes_cbc_matches_nist_sp800_38a_aes256() {
        let key = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let ct = aes_cbc_encrypt(&key, &iv, &pt).unwrap();
        assert_eq!(hex(&ct), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let dec = aes_cbc_decrypt(&key, &iv, &ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn mschapv2_matches_rfc2759_test_vector() {
        // RFC 2759 Section 9.2 test case
        let auth_chal = [
            0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E, 0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26,
            0x26, 0x28,
        ];
        let peer_chal = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A, 0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33,
            0x7C, 0x7E,
        ];
        let nt = mschapv2_nt_response(&auth_chal, &peer_chal, "User", "clientPass");
        assert_eq!(hex(&nt), "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df");
        let auth_rsp =
            mschapv2_authenticator_response("clientPass", &nt, &peer_chal, &auth_chal, "User");
        assert_eq!(auth_rsp, "S=407A5589115FD0D6209F510FE9C04566932CDA56");
    }

    #[test]
    fn modp2048_commutes_key_agreement() {
        let priv_a = [0x12u8; 32];
        let priv_b = [0x34u8; 32];
        let pub_a = modp2048_pub(&priv_a).unwrap();
        let pub_b = modp2048_pub(&priv_b).unwrap();
        let s_ab = modp2048_exp(&pub_b, &priv_a).unwrap();
        let s_ba = modp2048_exp(&pub_a, &priv_b).unwrap();
        assert_eq!(s_ab, s_ba);
    }

    #[test]
    fn prf_plus_expands_arbitrarily() {
        let out = prf_plus(PrfAlg::HmacSha256, b"key", b"seed", 80);
        assert_eq!(out.len(), 80);
        assert_eq!(
            &out[..32],
            prf(PrfAlg::HmacSha256, b"key", b"seed\x01").as_slice()
        );
    }
}
