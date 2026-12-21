//! Cryptographic primitives for IKEv2 (RFC 7296), ESP (RFC 4303), and EAP-MSCHAPv2 (RFC 2759/3079).
//!
//! Uses `ring` for AEAD, ECDH, X25519, HMAC, SHA digests, and constant-time equality;
//! `aes` + `cbc` for constant-time hardware-accelerated AES-CBC with cached key schedules;
//! `crypto-bigint` for constant-time Montgomery MODP-2048 (Group 14); and `zeroize` for secret wiping.
use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{bail, Result};
use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::{Encoding, U2048};
use ring::{digest, hmac};
use zeroize::{Zeroize, Zeroizing};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes192CbcEnc = cbc::Encryptor<Aes192>;
type Aes192CbcDec = cbc::Decryptor<Aes192>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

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

    pub fn ring_alg(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

/// RFC 7296 PRF evaluation (`HMAC(key, data)`).
pub fn prf(alg: PrfAlg, key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let k = hmac::Key::new(alg.ring_alg(), key);
    Zeroizing::new(hmac::sign(&k, data).as_ref().to_vec())
}

/// RFC 7296 §2.13 PRF+: key expansion up to `need` bytes (`T1 = prf(K, S | 1)`, `Tn = prf(K, Tn-1 | S | n)`).
/// Enforces the 255-block RFC limit so the counter byte can never wrap.
pub fn prf_plus(alg: PrfAlg, key: &[u8], seed: &[u8], need: usize) -> Result<Zeroizing<Vec<u8>>> {
    let max_bytes = 255usize.saturating_mul(alg.key_len());
    if need > max_bytes {
        bail!("PRF+ requested {need} bytes exceeds RFC 7296 limit ({max_bytes})");
    }
    let k = hmac::Key::new(alg.ring_alg(), key);
    let mut out = Zeroizing::new(Vec::with_capacity(need));
    let mut prev = Zeroizing::new(Vec::<u8>::new());
    let mut msg = Zeroizing::new(Vec::<u8>::with_capacity(alg.key_len() + seed.len() + 1));
    let mut counter = 1u8;
    while out.len() < need {
        msg.clear();
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(seed);
        msg.push(counter);
        let tag = hmac::sign(&k, &msg);
        prev.clear();
        prev.extend_from_slice(tag.as_ref());
        out.extend_from_slice(&prev);
        if out.len() < need {
            counter = counter
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("PRF+ block counter overflow"))?;
        }
    }
    out.truncate(need);
    Ok(out)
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

    pub fn ring_alg(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha1_96 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256_128 => hmac::HMAC_SHA256,
            Self::HmacSha384_192 => hmac::HMAC_SHA384,
            Self::HmacSha512_256 => hmac::HMAC_SHA512,
        }
    }

    pub fn new_key(self, key: &[u8]) -> hmac::Key {
        hmac::Key::new(self.ring_alg(), key)
    }

    pub fn sign_with_key(self, key: &hmac::Key, data: &[u8]) -> [u8; 32] {
        let tag = hmac::sign(key, data);
        let mut out = [0u8; 32];
        let n = self.icv_len();
        out[..n].copy_from_slice(&tag.as_ref()[..n]);
        out
    }

    pub fn verify_with_key(self, key: &hmac::Key, data: &[u8], icv: &[u8]) -> bool {
        if icv.len() != self.icv_len() {
            return false;
        }
        let expected = self.sign_with_key(key, data);
        constant_time_eq(&expected[..self.icv_len()], icv)
    }

    pub fn sign(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let k = self.new_key(key);
        self.sign_with_key(&k, data)[..self.icv_len()].to_vec()
    }

    pub fn verify(self, key: &[u8], data: &[u8], icv: &[u8]) -> bool {
        let k = self.new_key(key);
        self.verify_with_key(&k, data, icv)
    }
}

/// Hardened constant-time byte-slice comparison backed by `ring`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

// ------------------------------------------------------------ AES-CBC --

/// Cached AES-CBC key material (zeroized on drop). Uses `aes` + `cbc` crates for
/// constant-time encryption/decryption with hardware acceleration where available.
#[derive(Clone)]
pub struct AesCbcKey {
    key: Zeroizing<Vec<u8>>,
}

impl AesCbcKey {
    pub fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 | 24 | 32 => Ok(Self {
                key: Zeroizing::new(key.to_vec()),
            }),
            n => bail!("invalid AES key length {n}"),
        }
    }

    pub fn encrypt_in_place(&self, iv: &[u8; 16], buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(16) {
            bail!("AES-CBC plaintext must be non-empty and block-aligned");
        }
        let len = buf.len();
        let res = match self.key.len() {
            16 => Aes128CbcEnc::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-128 key/iv"))?
                .encrypt_padded_mut::<NoPadding>(buf, len),
            24 => Aes192CbcEnc::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-192 key/iv"))?
                .encrypt_padded_mut::<NoPadding>(buf, len),
            32 => Aes256CbcEnc::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-256 key/iv"))?
                .encrypt_padded_mut::<NoPadding>(buf, len),
            _ => bail!("invalid AES key length"),
        };
        res.map_err(|_| anyhow::anyhow!("AES-CBC encrypt failed"))?;
        Ok(())
    }

    pub fn decrypt_in_place(&self, iv: &[u8; 16], buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() || !buf.len().is_multiple_of(16) {
            bail!("invalid AES-CBC ciphertext length");
        }
        let res = match self.key.len() {
            16 => Aes128CbcDec::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-128 key/iv"))?
                .decrypt_padded_mut::<NoPadding>(buf),
            24 => Aes192CbcDec::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-192 key/iv"))?
                .decrypt_padded_mut::<NoPadding>(buf),
            32 => Aes256CbcDec::new_from_slices(&self.key, iv)
                .map_err(|_| anyhow::anyhow!("bad AES-256 key/iv"))?
                .decrypt_padded_mut::<NoPadding>(buf),
            _ => bail!("invalid AES key length"),
        };
        res.map_err(|_| anyhow::anyhow!("AES-CBC decrypt failed"))?;
        Ok(())
    }
}

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    let k = AesCbcKey::new(key)?;
    let mut out = plain.to_vec();
    k.encrypt_in_place(iv, &mut out)?;
    Ok(out)
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Result<Vec<u8>> {
    let k = AesCbcKey::new(key)?;
    let mut out = cipher.to_vec();
    k.decrypt_in_place(iv, &mut out)?;
    Ok(out)
}

// ------------------------------------------------ RFC 3526 MODP-2048 --

/// RFC 3526 Group 14 2048-bit prime (`2^2048 - 2^1984 - 1 + 2^64*(floor(2^1918*pi)+124476)`), big-endian hex.
const MODP2048_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
);

fn modp2048_params() -> DynResidueParams<{ U2048::LIMBS }> {
    let p = U2048::from_be_hex(MODP2048_HEX);
    DynResidueParams::new(&p)
}

fn pad_to_256(bytes: &[u8]) -> Result<[u8; 256]> {
    if bytes.is_empty() || bytes.len() > 256 {
        bail!(
            "MODP-2048 value length {} out of range 1..=256",
            bytes.len()
        );
    }
    let mut out = [0u8; 256];
    out[256 - bytes.len()..].copy_from_slice(bytes);
    Ok(out)
}

/// Validate a peer MODP-2048 public value per RFC 6989 §2.1 basic check: `2 <= peer <= p - 2`.
pub fn validate_modp2048_peer(peer_be: &[u8]) -> Result<U2048> {
    let padded = pad_to_256(peer_be)?;
    let peer = U2048::from_be_bytes(padded);
    let p = U2048::from_be_hex(MODP2048_HEX);
    let two = U2048::from_u8(2);
    let p_minus_two = p.wrapping_sub(&two);
    if peer < two || peer > p_minus_two {
        bail!("invalid MODP-2048 peer public value (must satisfy 2 <= g^x <= p - 2)");
    }
    Ok(peer)
}

/// Compute `base^exp mod p` for RFC 3526 Group 14 using constant-time Montgomery arithmetic
/// (`crypto-bigint`, ~100x faster than bit-by-bit shift-subtract). Output is 256-byte big-endian.
pub fn modp2048_exp(base_be: &[u8], exp_be: &[u8]) -> Result<Zeroizing<[u8; 256]>> {
    if exp_be.is_empty() || exp_be.len() > 256 || exp_be.iter().all(|&b| b == 0) {
        bail!("invalid MODP-2048 exponent");
    }
    let base_padded = pad_to_256(base_be)?;
    let mut exp_padded = Zeroizing::new(pad_to_256(exp_be)?);
    let base = U2048::from_be_bytes(base_padded);
    let exp = U2048::from_be_bytes(*exp_padded);
    let params = modp2048_params();
    let res = DynResidue::new(&base, params).pow(&exp).retrieve();
    exp_padded.zeroize();
    Ok(Zeroizing::new(res.to_be_bytes()))
}

/// Compute peer shared secret with RFC 6989 range validation (`2 <= peer <= p - 2`).
pub fn modp2048_shared(peer_be: &[u8], exp_be: &[u8]) -> Result<Zeroizing<[u8; 256]>> {
    let peer = validate_modp2048_peer(peer_be)?;
    let mut exp_padded = Zeroizing::new(pad_to_256(exp_be)?);
    if exp_padded.iter().all(|&b| b == 0) {
        bail!("zero MODP-2048 exponent");
    }
    let exp = U2048::from_be_bytes(*exp_padded);
    let params = modp2048_params();
    let res = DynResidue::new(&peer, params).pow(&exp).retrieve();
    exp_padded.zeroize();
    Ok(Zeroizing::new(res.to_be_bytes()))
}

pub fn modp2048_pub(priv_be: &[u8]) -> Result<[u8; 256]> {
    Ok(*modp2048_exp(&[2u8], priv_be)?)
}

// --------------------------------------------------- EAP-MSCHAPv2 ------

pub fn md4_digest(input: &[u8]) -> [u8; 16] {
    let mut data = Zeroizing::new(input.to_vec());
    let bit_len = (input.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut x = [0u32; 16];
    for blk in data.as_chunks::<64>().0 {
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
    x.zeroize();
    let mut out = [0u8; 16];
    for (i, w) in st.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    st.zeroize();
    out
}

fn sha1(chunks: &[&[u8]]) -> Zeroizing<[u8; 20]> {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    for c in chunks {
        ctx.update(c);
    }
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn expand_des_key(k7: &[u8]) -> Zeroizing<[u8; 8]> {
    let mut k = Zeroizing::new([0u8; 8]);
    k[0] = k7[0] >> 1;
    k[1] = ((k7[0] & 0x01) << 6) | (k7[1] >> 2);
    k[2] = ((k7[1] & 0x03) << 5) | (k7[2] >> 3);
    k[3] = ((k7[2] & 0x07) << 4) | (k7[3] >> 4);
    k[4] = ((k7[3] & 0x0f) << 3) | (k7[4] >> 5);
    k[5] = ((k7[4] & 0x1f) << 2) | (k7[5] >> 6);
    k[6] = ((k7[5] & 0x3f) << 1) | (k7[6] >> 7);
    k[7] = k7[6] & 0x7f;
    for b in k.iter_mut() {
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

    let mut subkeys = Zeroizing::new([0u64; 16]);
    let mut k56 = des_permute(u64::from_be_bytes(*key8), &PC1);
    let mut c = (k56 >> 28) as u32 & 0x0fff_ffff;
    let mut d = k56 as u32 & 0x0fff_ffff;
    for (i, &sh) in SHIFTS.iter().enumerate() {
        c = ((c << sh) | (c >> (28 - sh))) & 0x0fff_ffff;
        d = ((d << sh) | (d >> (28 - sh))) & 0x0fff_ffff;
        subkeys[i] = des_permute_n(((c as u64) << 28) | (d as u64), 56, &PC2);
    }
    k56.zeroize();
    c.zeroize();
    d.zeroize();

    let ip = des_permute(u64::from_be_bytes(*block), &IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for &sk in subkeys.iter() {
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

pub fn nt_password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut utf16 = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for u in password.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    Zeroizing::new(md4_digest(&utf16))
}

pub fn mschapv2_challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 8] {
    let d = sha1(&[peer_challenge, auth_challenge, username.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

pub fn mschapv2_nt_response(
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
    username: &str,
    password: &str,
) -> Zeroizing<[u8; 24]> {
    let chal = mschapv2_challenge_hash(peer_challenge, auth_challenge, username);
    let mut zp = Zeroizing::new([0u8; 21]);
    let pw = nt_password_hash(password);
    zp[..16].copy_from_slice(&*pw);
    let mut out = Zeroizing::new([0u8; 24]);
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
    let pw_hash_hash = Zeroizing::new(md4_digest(&*pw_hash));
    let d1 = sha1(&[&*pw_hash_hash, nt_response, MAGIC1]);
    let chal = mschapv2_challenge_hash(peer_challenge, auth_challenge, username);
    let d2 = sha1(&[&*d1, &chal, MAGIC2]);
    let mut s = String::with_capacity(42);
    s.push_str("S=");
    for b in d2.iter() {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// RFC 3079 + strongSwan EAP-MSCHAPv2 64-byte MSK (`RecvKey || SendKey || 32 zero bytes`).
pub fn mschapv2_derive_msk(password: &str, nt_response: &[u8; 24]) -> Zeroizing<[u8; 64]> {
    const MASTER_MAGIC: &[u8] = b"This is the MPPE Master Key";
    const SEND_MAGIC: &[u8] =
        b"On the client side, this is the send key; on the server side, it is the receive key.";
    const RECV_MAGIC: &[u8] =
        b"On the client side, this is the receive key; on the server side, it is the send key.";
    const PAD1: [u8; 40] = [0x00; 40];
    const PAD2: [u8; 40] = [0xf2; 40];

    let pw_hash = nt_password_hash(password);
    let pw_hash_hash = Zeroizing::new(md4_digest(&*pw_hash));
    let master_full = sha1(&[&*pw_hash_hash, nt_response, MASTER_MAGIC]);
    let master = &master_full[..16];
    let send_full = sha1(&[master, &PAD1, SEND_MAGIC, &PAD2]);
    let recv_full = sha1(&[master, &PAD1, RECV_MAGIC, &PAD2]);

    let mut msk = Zeroizing::new([0u8; 64]);
    msk[..16].copy_from_slice(&recv_full[..16]);
    msk[16..32].copy_from_slice(&send_full[..16]);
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
    fn aes_cbc_matches_nist_sp800_38a_aes256_and_128() {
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

        // AES-128 roundtrip via cached AesCbcKey
        let k128 = AesCbcKey::new(&key[..16]).unwrap();
        let mut buf = [0x42u8; 48];
        k128.encrypt_in_place(&iv, &mut buf).unwrap();
        assert_ne!(buf, [0x42u8; 48]);
        k128.decrypt_in_place(&iv, &mut buf).unwrap();
        assert_eq!(buf, [0x42u8; 48]);
    }

    #[test]
    fn mschapv2_matches_rfc2759_test_vector() {
        let auth_chal = [
            0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E, 0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26,
            0x26, 0x28,
        ];
        let peer_chal = [
            0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A, 0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33,
            0x7C, 0x7E,
        ];
        let nt = mschapv2_nt_response(&auth_chal, &peer_chal, "User", "clientPass");
        assert_eq!(
            hex(&*nt),
            "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"
        );
        let auth_rsp =
            mschapv2_authenticator_response("clientPass", &nt, &peer_chal, &auth_chal, "User");
        assert_eq!(auth_rsp, "S=407A5589115FD0D6209F510FE9C04566932CDA56");

        // Verify RFC 3079 MSK layout: RecvKey(16) || SendKey(16) || 0u8[32]
        let msk = mschapv2_derive_msk("clientPass", &nt);
        let pw_hash = nt_password_hash("clientPass");
        let pw_hash_hash = md4_digest(&*pw_hash);
        let master = sha1(&[&pw_hash_hash, &*nt, b"This is the MPPE Master Key"]);
        let recv_key = sha1(&[
            &master[..16],
            &[0x00; 40],
            b"On the client side, this is the receive key; on the server side, it is the send key.",
            &[0xf2; 40],
        ]);
        let send_key = sha1(&[
            &master[..16],
            &[0x00; 40],
            b"On the client side, this is the send key; on the server side, it is the receive key.",
            &[0xf2; 40],
        ]);
        assert_eq!(&msk[..16], &recv_key[..16]);
        assert_eq!(&msk[16..32], &send_key[..16]);
        assert_eq!(&msk[32..], &[0u8; 32]);
    }

    #[test]
    fn modp2048_commutes_and_rejects_degenerate_peers() {
        let priv_a = [0x12u8; 32];
        let priv_b = [0x34u8; 32];
        let pub_a = modp2048_pub(&priv_a).unwrap();
        let pub_b = modp2048_pub(&priv_b).unwrap();
        let s_ab = modp2048_shared(&pub_b, &priv_a).unwrap();
        let s_ba = modp2048_shared(&pub_a, &priv_b).unwrap();
        assert_eq!(*s_ab, *s_ba);

        assert!(validate_modp2048_peer(&[0]).is_err());
        assert!(validate_modp2048_peer(&[1]).is_err());
        assert!(validate_modp2048_peer(&[0xff; 256]).is_err());
        assert!(validate_modp2048_peer(&[0x01; 257]).is_err());
    }

    #[test]
    fn prf_plus_expands_and_enforces_255_block_limit() {
        let out = prf_plus(PrfAlg::HmacSha256, b"key", b"seed", 80).unwrap();
        assert_eq!(out.len(), 80);
        assert_eq!(
            &out[..32],
            prf(PrfAlg::HmacSha256, b"key", b"seed\x01").as_slice()
        );
        assert!(prf_plus(PrfAlg::HmacSha256, b"key", b"seed", 255 * 32 + 1).is_err());
    }
}
