//! Pure-Rust userspace IKEv2 + ESP-in-UDP engine (RFC 7296 / RFC 3948 / RFC 7383).
//!
//! Drives the IKE_SA_INIT -> IKE_AUTH (EAP-MSCHAPv2 + X.509 server authentication)
//! handshake over UDP/500 with automatic NAT-T float or direct UDP/4500 Non-ESP
//! fallback, then hands the established Child SA + ESP-in-UDP data plane to
//! [`crate::netstack::TunnelUser`] so the `smoltcp` SOCKS5 stack carries TCP/UDP/DNS
//! identically to WireGuard userspace mode without root or Android kernel IPsec.

use anyhow::{anyhow, bail, Context, Result};
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::agreement::{
    agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256, ECDH_P384, X25519,
};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

use crate::ikecrypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, constant_time_eq, modp2048_exp, modp2048_pub,
    mschapv2_authenticator_response, mschapv2_derive_msk, mschapv2_nt_response, prf, prf_plus,
    IntegAlg, PrfAlg,
};
use crate::netstack::{TunnelDriver, TunnelStats, TunnelUser};
use crate::windscribe::IkeConfig;
use crate::{log, wgudp};

const TAG: &str = "ikestack";
const IKE_PORT: u16 = 500;
const NATT_PORT: u16 = 4500;
const UDP_SOCK_BUF: usize = 4 * 1024 * 1024;
const NAT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DPD_IDLE_INTERVAL: Duration = Duration::from_secs(45);
const DPD_DEAD_AFTER: Duration = Duration::from_secs(135);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

// IKEv2 Exchange Types (RFC 7296)
const EXCH_IKE_SA_INIT: u8 = 34;
const EXCH_IKE_AUTH: u8 = 35;
const EXCH_CREATE_CHILD_SA: u8 = 36;
const EXCH_INFORMATIONAL: u8 = 37;

// Header Flags
const FLAG_INITIATOR: u8 = 0x08;
const FLAG_RESPONSE: u8 = 0x20;

// Payload Types
const PL_NONE: u8 = 0;
const PL_SA: u8 = 33;
const PL_KE: u8 = 34;
const PL_IDI: u8 = 35;
const PL_IDR: u8 = 36;
const PL_CERT: u8 = 37;
const PL_AUTH: u8 = 39;
const PL_NONCE: u8 = 40;
const PL_NOTIFY: u8 = 41;
const PL_DELETE: u8 = 42;
const PL_TSI: u8 = 44;
const PL_TSR: u8 = 45;
const PL_SK: u8 = 46;
const PL_CP: u8 = 47;
const PL_EAP: u8 = 48;
const PL_SKF: u8 = 53;

// Notify Types
const NOTIFY_INVALID_KE_PAYLOAD: u16 = 17;
const NOTIFY_AUTHENTICATION_FAILED: u16 = 24;
const NOTIFY_SINGLE_PAIR_REQUIRED: u16 = 34;
const NOTIFY_FAILED_CP_REQUIRED: u16 = 37;
const NOTIFY_NO_PROPOSAL_CHOSEN: u16 = 14;
const NOTIFY_INITIAL_CONTACT: u16 = 16384;
const NOTIFY_NAT_DETECTION_SOURCE_IP: u16 = 16388;
const NOTIFY_NAT_DETECTION_DESTINATION_IP: u16 = 16389;
const NOTIFY_REDIRECT: u16 = 16406;
const NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED: u16 = 16430;
const NOTIFY_SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

// Transform Types
const TR_ENCR: u8 = 1;
const TR_PRF: u8 = 2;
const TR_INTEG: u8 = 3;
const TR_DH: u8 = 4;
const TR_ESN: u8 = 5;

// Cipher / Algorithm IDs
const ENCR_AES_CBC: u16 = 12;
const ENCR_AES_GCM_16: u16 = 20;
const ENCR_CHACHA20_POLY1305: u16 = 28;

const PRF_HMAC_SHA1: u16 = 2;
const PRF_HMAC_SHA2_256: u16 = 5;
const PRF_HMAC_SHA2_384: u16 = 6;
const PRF_HMAC_SHA2_512: u16 = 7;

const INTEG_HMAC_SHA1_96: u16 = 2;
const INTEG_HMAC_SHA2_256_128: u16 = 12;
const INTEG_HMAC_SHA2_384_192: u16 = 13;
const INTEG_HMAC_SHA2_512_256: u16 = 14;

// Auth Methods
const AUTH_RSA_PKCS1_SHA1: u8 = 1;
const AUTH_SHARED_KEY_MIC: u8 = 2;
const AUTH_ECDSA_SHA256_P256: u8 = 9;
const AUTH_ECDSA_SHA384_P384: u8 = 10;
const AUTH_DIGITAL_SIGNATURE: u8 = 14;

// Protocol IDs
const PROTO_IKE: u8 = 1;
const PROTO_ESP: u8 = 3;

// Configuration Payload
const CFG_REQUEST: u8 = 1;
const CFG_REPLY: u8 = 2;
const ATTR_INTERNAL_IP4_ADDRESS: u16 = 1;
const ATTR_INTERNAL_IP4_DNS: u16 = 3;

// EAP
const EAP_REQUEST: u8 = 1;
const EAP_RESPONSE: u8 = 2;
const EAP_SUCCESS: u8 = 3;
const EAP_FAILURE: u8 = 4;
const EAP_TYPE_IDENTITY: u8 = 1;
const EAP_TYPE_MSCHAPV2: u8 = 26;
const MSCHAPV2_CHALLENGE: u8 = 1;
const MSCHAPV2_RESPONSE: u8 = 2;
const MSCHAPV2_SUCCESS: u8 = 3;
const MSCHAPV2_FAILURE: u8 = 4;

// DH Groups
const DH_MODP_2048: u16 = 14;
const DH_ECP_256: u16 = 19;
const DH_ECP_384: u16 = 20;
const DH_CURVE25519: u16 = 31;

/// Running userspace IKEv2 engine backed by [`TunnelUser`].
pub struct IkeUser(TunnelUser);

impl IkeUser {
    /// Start an IKEv2 + ESP-in-UDP session, complete IKE_AUTH, and launch the SOCKS5 stack.
    pub async fn start(cfg: &IkeConfig, dns: Ipv4Addr, mtu: usize) -> Result<IkeUser> {
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        wgudp::tune_udp_socket(&udp, UDP_SOCK_BUF);
        let max_mtu = mtu.min(1380);
        let mut hs = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&udp, cfg, dns))
            .await
            .map_err(|_| {
                anyhow!(
                    "IKEv2 handshake timed out after {}s",
                    HANDSHAKE_TIMEOUT.as_secs()
                )
            })??;
        let peer_addr = SocketAddr::from((cfg.server, NATT_PORT));
        udp.connect(peer_addr).await?;
        hs.child_key_seed_zero();
        let tunnel_ip = hs.tunnel_ip;
        let eff_dns = hs.server_dns.unwrap_or(dns);
        let driver = IkeDriver {
            cfg_remote: peer_addr,
            ike_sa: hs.ike_sa,
            child_rx: hs.child_rx,
            child_tx: hs.child_tx,
            prev_child_rx: None,
            out_spi: hs.out_spi,
            in_spi: hs.in_spi,
            tx_seq: 1,
            rx_win: ReplayWindow::new(),
            prev_rx_win: ReplayWindow::new(),
            tx_msg_id: hs.next_msg_id,
            expected_rx_msg_id: hs.expected_rx_msg_id,
            last_keepalive: Instant::now(),
            last_rx_activity: Instant::now(),
            last_dpd_sent: None,
            dead: false,
            rng: SystemRandom::new(),
            frag_reass: FragReassembler::default(),
            dpd_ack_dirty: false,
        };
        let inner = TunnelUser::spawn(driver, udp, tunnel_ip, eff_dns, max_mtu).await?;
        log::info(
            TAG,
            &format!(
                "IKEv2 Child SA up ({}, IP {tunnel_ip}, UDP/{NATT_PORT}, MTU {max_mtu})",
                cfg.remote_id
            ),
        );
        Ok(IkeUser(inner))
    }

    /// Consume wrapper to store uniformly alongside WireGuard inside `WsLive`.
    pub fn into_inner(self) -> TunnelUser {
        self.0
    }
}

impl Deref for IkeUser {
    type Target = TunnelUser;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// --------------------------------------------------------------- Ciphers & Keys --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSpec {
    AesGcm128,
    AesGcm256,
    ChaCha20Poly1305,
    AesCbc128,
    AesCbc256,
}

impl CipherSpec {
    fn is_aead(self) -> bool {
        matches!(
            self,
            Self::AesGcm128 | Self::AesGcm256 | Self::ChaCha20Poly1305
        )
    }

    fn keymat_len(self) -> usize {
        match self {
            Self::AesGcm128 => 20,        // 16B key + 4B salt
            Self::AesGcm256 => 36,        // 32B key + 4B salt
            Self::ChaCha20Poly1305 => 36, // 32B key + 4B salt
            Self::AesCbc128 => 16,
            Self::AesCbc256 => 32,
        }
    }

    fn iv_len(self) -> usize {
        if self.is_aead() {
            8
        } else {
            16
        }
    }

    fn block_size(self) -> usize {
        if self.is_aead() {
            4
        } else {
            16
        }
    }

    fn icv_len(self, integ: Option<IntegAlg>) -> usize {
        if self.is_aead() {
            16
        } else {
            integ.map(|i| i.icv_len()).unwrap_or(0)
        }
    }
}

#[derive(Clone)]
struct DirCipher {
    spec: CipherSpec,
    integ: Option<IntegAlg>,
    enc_key: Vec<u8>,
    salt: [u8; 4],
    auth_key: Vec<u8>,
}

impl DirCipher {
    fn from_slices(
        spec: CipherSpec,
        integ: Option<IntegAlg>,
        enc_mat: &[u8],
        auth_mat: &[u8],
    ) -> Result<Self> {
        let mut salt = [0u8; 4];
        let enc_key = if spec.is_aead() {
            let klen = enc_mat.len().saturating_sub(4);
            if klen != 16 && klen != 32 {
                bail!("invalid AEAD key material len {}", enc_mat.len());
            }
            salt.copy_from_slice(&enc_mat[klen..]);
            enc_mat[..klen].to_vec()
        } else {
            enc_mat.to_vec()
        };
        Ok(Self {
            spec,
            integ,
            enc_key,
            salt,
            auth_key: auth_mat.to_vec(),
        })
    }

    fn aead_key(&self) -> Result<LessSafeKey> {
        let alg = match self.spec {
            CipherSpec::AesGcm128 => &AES_128_GCM,
            CipherSpec::AesGcm256 => &AES_256_GCM,
            CipherSpec::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            _ => bail!("non-AEAD cipher requested as AEAD"),
        };
        let uk = UnboundKey::new(alg, &self.enc_key).map_err(|_| anyhow!("bad AEAD key"))?;
        Ok(LessSafeKey::new(uk))
    }

    /// Seal `plaintext` (already padded or unpadded; for IKE/ESP we handle padding here).
    /// `aad` for IKE is `ike_hdr + sk_hdr` (with final total lengths pre-filled).
    fn seal_payload(
        &self,
        rng: &SystemRandom,
        aad: &[u8],
        inner: &[u8],
        trailer_byte: Option<u8>,
    ) -> Result<Vec<u8>> {
        let bs = self.spec.block_size();
        // IKEv2: inner || pad || pad_len (no trailer byte)
        // ESP (RFC 4303): inner || pad || pad_len || next_header
        let extra = if trailer_byte.is_some() { 2 } else { 1 };
        let rem = (inner.len() + extra) % bs;
        let pad_len = if rem == 0 { 0 } else { bs - rem };
        let mut pt = Vec::with_capacity(inner.len() + pad_len + extra);
        pt.extend_from_slice(inner);
        for i in 1..=pad_len {
            // ESP uses 1,2,3... padding; IKEv2 accepts zeros or sequential bytes.
            pt.push(if trailer_byte.is_some() { i as u8 } else { 0 });
        }
        pt.push(pad_len as u8);
        if let Some(nh) = trailer_byte {
            pt.push(nh);
        }

        let iv_len = self.spec.iv_len();
        let mut iv = vec![0u8; iv_len];
        rng.fill(&mut iv).map_err(|_| anyhow!("RNG failed"))?;

        if self.spec.is_aead() {
            let key = self.aead_key()?;
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.salt);
            n[4..].copy_from_slice(&iv);
            key.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut pt)
                .map_err(|_| anyhow!("AEAD seal failed"))?;
            let mut out = Vec::with_capacity(iv.len() + pt.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&pt);
            Ok(out)
        } else {
            let iv16: [u8; 16] = iv
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("CBC IV must be 16 bytes"))?;
            let ct = aes_cbc_encrypt(&self.enc_key, &iv16, &pt)?;
            let mut out = Vec::with_capacity(iv.len() + ct.len() + self.spec.icv_len(self.integ));
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            let integ = self.integ.context("missing INTEG for CBC")?;
            let mut mac_input = Vec::with_capacity(aad.len() + iv.len() + ct.len());
            mac_input.extend_from_slice(aad);
            mac_input.extend_from_slice(&iv);
            mac_input.extend_from_slice(&ct);
            let icv = integ.sign(&self.auth_key, &mac_input);
            out.extend_from_slice(&icv);
            Ok(out)
        }
    }

    fn open_payload(
        &self,
        aad: &[u8],
        wire_iv_ct_icv: &[u8],
        has_esp_trailer: bool,
    ) -> Result<(Vec<u8>, u8)> {
        let iv_len = self.spec.iv_len();
        let icv_len = self.spec.icv_len(self.integ);
        if wire_iv_ct_icv.len() < iv_len + icv_len + 1 {
            bail!("encrypted payload too short ({})", wire_iv_ct_icv.len());
        }
        let iv = &wire_iv_ct_icv[..iv_len];
        let body = &wire_iv_ct_icv[iv_len..];

        let plain = if self.spec.is_aead() {
            let key = self.aead_key()?;
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.salt);
            n[4..].copy_from_slice(iv);
            let mut buf = body.to_vec();
            let pt = key
                .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut buf)
                .map_err(|_| anyhow!("AEAD authentication failed"))?;
            pt.to_vec()
        } else {
            let integ = self.integ.context("missing INTEG for CBC")?;
            let iv16: [u8; 16] = iv
                .try_into()
                .map_err(|_| anyhow!("CBC IV must be 16 bytes"))?;
            let ct_end = body.len().checked_sub(icv_len).context("missing ICV")?;
            let ct = &body[..ct_end];
            let got_icv = &body[ct_end..];
            let mut mac_input = Vec::with_capacity(aad.len() + iv.len() + ct.len());
            mac_input.extend_from_slice(aad);
            mac_input.extend_from_slice(iv);
            mac_input.extend_from_slice(ct);
            let exp_icv = integ.sign(&self.auth_key, &mac_input);
            if !constant_time_eq(got_icv, &exp_icv) {
                bail!("CBC HMAC mismatch");
            }
            aes_cbc_decrypt(&self.enc_key, &iv16, ct)?
        };

        if has_esp_trailer {
            if plain.len() < 2 {
                bail!("ESP plaintext too short");
            }
            let next_hdr = plain[plain.len() - 1];
            let pad_len = plain[plain.len() - 2] as usize;
            if pad_len + 2 > plain.len() {
                bail!("invalid ESP pad length {pad_len}");
            }
            Ok((plain[..plain.len() - 2 - pad_len].to_vec(), next_hdr))
        } else {
            if plain.is_empty() {
                bail!("empty IKE SK plaintext");
            }
            let pad_len = plain[plain.len() - 1] as usize;
            if pad_len + 1 > plain.len() {
                bail!("invalid IKE pad length {pad_len}");
            }
            Ok((plain[..plain.len() - 1 - pad_len].to_vec(), 0))
        }
    }
}

struct IkeSaKeys {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    prf: PrfAlg,
    enc_spec: CipherSpec,
    integ: Option<IntegAlg>,
    sk_d: Vec<u8>,
    sk_pi: Vec<u8>,
    sk_pr: Vec<u8>,
    sk_ei: DirCipher,
    sk_er: DirCipher,
}

impl IkeSaKeys {
    fn derive(
        spi_i: [u8; 8],
        spi_r: [u8; 8],
        ni: &[u8],
        nr: &[u8],
        shared_secret: &[u8],
        prf_alg: PrfAlg,
        enc_spec: CipherSpec,
        integ: Option<IntegAlg>,
    ) -> Result<Self> {
        let mut ni_nr = Vec::with_capacity(ni.len() + nr.len());
        ni_nr.extend_from_slice(ni);
        ni_nr.extend_from_slice(nr);
        let skeyseed = prf(prf_alg, &ni_nr, shared_secret);

        let mut seed = Vec::with_capacity(ni_nr.len() + 16);
        seed.extend_from_slice(&ni_nr);
        seed.extend_from_slice(&spi_i);
        seed.extend_from_slice(&spi_r);

        let p_len = prf_alg.key_len();
        let a_len = if enc_spec.is_aead() {
            0
        } else {
            integ.context("CBC IKE SA needs INTEG")?.key_len()
        };
        let e_len = enc_spec.keymat_len();
        let total = p_len + 2 * a_len + 2 * e_len + 2 * p_len;
        let km = prf_plus(prf_alg, &skeyseed, &seed, total);

        let mut pos = 0;
        let take = |pos: &mut usize, n: usize| -> &[u8] {
            let s = &km[*pos..*pos + n];
            *pos += n;
            s
        };
        let sk_d = take(&mut pos, p_len).to_vec();
        let sk_ai = take(&mut pos, a_len);
        let sk_ar = take(&mut pos, a_len);
        let sk_ei_k = take(&mut pos, e_len);
        let sk_er_k = take(&mut pos, e_len);
        let sk_pi = take(&mut pos, p_len).to_vec();
        let sk_pr = take(&mut pos, p_len).to_vec();

        let sk_ei = DirCipher::from_slices(enc_spec, integ, sk_ei_k, sk_ai)?;
        let sk_er = DirCipher::from_slices(enc_spec, integ, sk_er_k, sk_ar)?;

        Ok(Self {
            spi_i,
            spi_r,
            prf: prf_alg,
            enc_spec,
            integ,
            sk_d,
            sk_pi,
            sk_pr,
            sk_ei,
            sk_er,
        })
    }

    fn encrypt_ike_message(
        &self,
        rng: &SystemRandom,
        exch: u8,
        flags: u8,
        msg_id: u32,
        first_inner: u8,
        inner_body: &[u8],
    ) -> Result<Vec<u8>> {
        let bs = self.enc_spec.block_size();
        let rem = (inner_body.len() + 1) % bs;
        let pad_len = if rem == 0 { 0 } else { bs - rem };
        let sk_overhead = 4
            + self.enc_spec.iv_len()
            + inner_body.len()
            + pad_len
            + 1
            + self.enc_spec.icv_len(self.integ);
        let total_len = 28 + sk_overhead;

        let mut hdr = Vec::with_capacity(32);
        hdr.extend_from_slice(&self.spi_i);
        hdr.extend_from_slice(&self.spi_r);
        hdr.push(PL_SK);
        hdr.push(0x20); // IKEv2 2.0
        hdr.push(exch);
        hdr.push(flags);
        hdr.extend_from_slice(&msg_id.to_be_bytes());
        hdr.extend_from_slice(&(total_len as u32).to_be_bytes());
        // SK payload header (part of AAD)
        hdr.push(first_inner);
        hdr.push(0x00);
        hdr.extend_from_slice(&(sk_overhead as u16).to_be_bytes());

        let wire = self.sk_ei.seal_payload(rng, &hdr, inner_body, None)?;
        if hdr.len() + wire.len() != total_len {
            bail!("IKE message length mismatch");
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&wire);
        Ok(out)
    }

    fn decrypt_ike_payload(
        &self,
        pkt: &[u8],
        payload_type: u8,
        sk_offset: usize,
        sk_len: usize,
    ) -> Result<(u8, Vec<u8>)> {
        if pkt.len() < sk_offset + sk_len {
            bail!("truncated IKE SK payload");
        }
        let (aad_end, body_start) = if payload_type == PL_SKF {
            if sk_len < 8 {
                bail!("truncated SKF payload");
            }
            (sk_offset + 8, sk_offset + 8)
        } else {
            if sk_len < 4 {
                bail!("truncated SK payload");
            }
            (sk_offset + 4, sk_offset + 4)
        };
        let aad = &pkt[..aad_end];
        let wire = &pkt[body_start..sk_offset + sk_len];
        let next_inner = pkt[sk_offset];
        let (pt, _) = self.sk_er.open_payload(aad, wire, false)?;
        Ok((next_inner, pt))
    }
}

fn derive_child_keys(
    ike: &IkeSaKeys,
    ni: &[u8],
    nr: &[u8],
    spec: CipherSpec,
    integ: Option<IntegAlg>,
) -> Result<(DirCipher, DirCipher)> {
    let mut seed = Vec::with_capacity(ni.len() + nr.len());
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);

    let e_len = spec.keymat_len();
    let a_len = if spec.is_aead() {
        0
    } else {
        integ.context("CBC Child SA needs INTEG")?.key_len()
    };
    let mut km = prf_plus(ike.prf, &ike.sk_d, &seed, 2 * (e_len + a_len));
    let tx = DirCipher::from_slices(spec, integ, &km[..e_len], &km[e_len..e_len + a_len])?;
    let rx_off = e_len + a_len;
    let rx = DirCipher::from_slices(
        spec,
        integ,
        &km[rx_off..rx_off + e_len],
        &km[rx_off + e_len..rx_off + e_len + a_len],
    )?;
    km.fill(0);
    Ok((tx, rx))
}

// --------------------------------------------------------------- Packet / Payload Codec --

#[derive(Debug, Clone)]
struct ParsedMessage {
    exch: u8,
    flags: u8,
    msg_id: u32,
    payloads: Vec<(u8, Vec<u8>)>,
}

#[allow(clippy::type_complexity)]
fn parse_ike_header(pkt: &[u8]) -> Result<([u8; 8], [u8; 8], u8, u8, u8, u32, usize)> {
    if pkt.len() < 28 {
        bail!("IKE packet too short ({})", pkt.len());
    }
    let spi_i: [u8; 8] = pkt[0..8].try_into().unwrap();
    let spi_r: [u8; 8] = pkt[8..16].try_into().unwrap();
    let first_pl = pkt[16];
    let exch = pkt[18];
    let flags = pkt[19];
    let msg_id = u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
    let total_len = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]) as usize;
    if total_len < 28 || total_len > pkt.len() {
        bail!("invalid IKE message length {total_len} vs {}", pkt.len());
    }
    Ok((spi_i, spi_r, first_pl, exch, flags, msg_id, total_len))
}

fn parse_payload_chain(mut first: u8, data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut off = 0;
    while first != PL_NONE {
        if off + 4 > data.len() {
            bail!("truncated IKE payload header");
        }
        let next = data[off];
        let plen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if plen < 4 || off + plen > data.len() {
            bail!("invalid IKE payload length {plen}");
        }
        out.push((first, data[off + 4..off + plen].to_vec()));
        off += plen;
        first = next;
    }
    Ok(out)
}

#[derive(Default)]
struct FragReassembler {
    msg_id: Option<u32>,
    total: u16,
    first_inner: u8,
    parts: BTreeMap<u16, Vec<u8>>,
}

impl FragReassembler {
    fn push(
        &mut self,
        msg_id: u32,
        num: u16,
        total: u16,
        first_inner: u8,
        plain: Vec<u8>,
    ) -> Option<(u8, Vec<u8>)> {
        if total == 0 || num == 0 || num > total {
            return None;
        }
        if self.msg_id != Some(msg_id) || self.total != total {
            self.msg_id = Some(msg_id);
            self.total = total;
            self.first_inner = 0;
            self.parts.clear();
        }
        if num == 1 {
            self.first_inner = first_inner;
        }
        self.parts.insert(num, plain);
        if self.parts.len() == total as usize && self.first_inner != 0 {
            let mut combined = Vec::new();
            for i in 1..=total {
                if let Some(p) = self.parts.remove(&i) {
                    combined.extend_from_slice(&p);
                }
            }
            let fi = self.first_inner;
            self.msg_id = None;
            self.total = 0;
            self.first_inner = 0;
            self.parts.clear();
            Some((fi, combined))
        } else {
            None
        }
    }
}

fn parse_encrypted_message(
    pkt: &[u8],
    ike: &IkeSaKeys,
    reass: &mut FragReassembler,
) -> Result<Option<ParsedMessage>> {
    let (_spi_i, _spi_r, first_pl, exch, flags, msg_id, total_len) = parse_ike_header(pkt)?;
    let pkt = &pkt[..total_len];
    if pkt[..8] != ike.spi_i || pkt[8..16] != ike.spi_r {
        bail!("unexpected IKE SPIs");
    }
    if first_pl == PL_NONE {
        return Ok(Some(ParsedMessage {
            exch,
            flags,
            msg_id,
            payloads: Vec::new(),
        }));
    }
    if first_pl != PL_SK && first_pl != PL_SKF {
        // Plaintext error notify during auth failure, etc.
        let payloads = parse_payload_chain(first_pl, &pkt[28..])?;
        return Ok(Some(ParsedMessage {
            exch,
            flags,
            msg_id,
            payloads,
        }));
    }
    let sk_len = u16::from_be_bytes([pkt[30], pkt[31]]) as usize;
    let (next_inner, plain) = ike.decrypt_ike_payload(pkt, first_pl, 28, sk_len)?;
    if first_pl == PL_SKF {
        if pkt.len() < 36 {
            bail!("short SKF header");
        }
        let frag_num = u16::from_be_bytes([pkt[32], pkt[33]]);
        let total_frags = u16::from_be_bytes([pkt[34], pkt[35]]);
        if let Some((fi, full)) = reass.push(msg_id, frag_num, total_frags, next_inner, plain) {
            let payloads = parse_payload_chain(fi, &full)?;
            Ok(Some(ParsedMessage {
                exch,
                flags,
                msg_id,
                payloads,
            }))
        } else {
            Ok(None) // still waiting for more SKF fragments
        }
    } else {
        let payloads = parse_payload_chain(next_inner, &plain)?;
        Ok(Some(ParsedMessage {
            exch,
            flags,
            msg_id,
            payloads,
        }))
    }
}

struct PayloadWriter {
    buf: Vec<u8>,
    prev_next_pos: Option<usize>,
}

impl PayloadWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            prev_next_pos: None,
        }
    }

    fn push(&mut self, ptype: u8, body: &[u8]) {
        if let Some(pos) = self.prev_next_pos {
            self.buf[pos] = ptype;
        }
        let start = self.buf.len();
        self.buf.push(PL_NONE);
        self.buf.push(0x00);
        self.buf
            .extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
        self.buf.extend_from_slice(body);
        self.prev_next_pos = Some(start);
    }

    fn finish(self, first: u8) -> (u8, Vec<u8>) {
        if self.prev_next_pos.is_none() {
            (PL_NONE, self.buf)
        } else {
            (first, self.buf)
        }
    }
}

fn push_transform(out: &mut Vec<u8>, last: bool, ttype: u8, tid: u16, key_bits: Option<u16>) {
    let attr_len = if key_bits.is_some() { 4 } else { 0 };
    let total = 8 + attr_len;
    out.push(if last { 0 } else { 3 });
    out.push(0);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.push(ttype);
    out.push(0);
    out.extend_from_slice(&tid.to_be_bytes());
    if let Some(bits) = key_bits {
        out.extend_from_slice(&[0x80, 0x0e]); // Key Length TV attribute
        out.extend_from_slice(&bits.to_be_bytes());
    }
}

fn wrap_proposal(last: bool, num: u8, proto: u8, spi: &[u8], transforms: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + spi.len() + transforms.len());
    p.push(if last { 0 } else { 2 });
    p.push(0);
    let total = 8 + spi.len() + transforms.len();
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.push(num);
    p.push(proto);
    p.push(spi.len() as u8);
    // Count transforms by walking sub-headers cleanly.
    let mut n = 0u8;
    let mut off = 0usize;
    while off + 4 <= transforms.len() {
        n += 1;
        let tlen = u16::from_be_bytes([transforms[off + 2], transforms[off + 3]]) as usize;
        if tlen < 8 || off + tlen > transforms.len() {
            break;
        }
        off += tlen;
    }
    p.push(n);
    p.extend_from_slice(spi);
    p.extend_from_slice(transforms);
    p
}

fn build_ike_sa_payload() -> Vec<u8> {
    let mut t1 = Vec::new();
    push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(256));
    push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(128));
    push_transform(&mut t1, false, TR_ENCR, ENCR_CHACHA20_POLY1305, None);
    push_transform(&mut t1, false, TR_PRF, PRF_HMAC_SHA2_256, None);
    push_transform(&mut t1, false, TR_PRF, PRF_HMAC_SHA2_384, None);
    push_transform(&mut t1, false, TR_PRF, PRF_HMAC_SHA2_512, None);
    push_transform(&mut t1, false, TR_DH, DH_ECP_256, None);
    push_transform(&mut t1, false, TR_DH, DH_ECP_384, None);
    push_transform(&mut t1, false, TR_DH, DH_CURVE25519, None);
    push_transform(&mut t1, true, TR_DH, DH_MODP_2048, None);

    let mut t2 = Vec::new();
    push_transform(&mut t2, false, TR_ENCR, ENCR_AES_CBC, Some(256));
    push_transform(&mut t2, false, TR_ENCR, ENCR_AES_CBC, Some(128));
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_256_128, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_384_192, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_512_256, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA1_96, None);
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA2_256, None);
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA2_512, None);
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA1, None);
    push_transform(&mut t2, false, TR_DH, DH_ECP_256, None);
    push_transform(&mut t2, false, TR_DH, DH_ECP_384, None);
    push_transform(&mut t2, false, TR_DH, DH_CURVE25519, None);
    push_transform(&mut t2, true, TR_DH, DH_MODP_2048, None);

    let mut sa = wrap_proposal(false, 1, PROTO_IKE, &[], &t1);
    sa.extend_from_slice(&wrap_proposal(true, 2, PROTO_IKE, &[], &t2));
    sa
}

fn build_child_sa_payload(spi: &[u8; 4], dh_group: Option<u16>) -> Vec<u8> {
    let mut t1 = Vec::new();
    push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(256));
    push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(128));
    push_transform(&mut t1, false, TR_ENCR, ENCR_CHACHA20_POLY1305, None);
    if let Some(g) = dh_group {
        push_transform(&mut t1, false, TR_DH, g, None);
    }
    push_transform(&mut t1, true, TR_ESN, 0, None);

    let mut t2 = Vec::new();
    push_transform(&mut t2, false, TR_ENCR, ENCR_AES_CBC, Some(256));
    push_transform(&mut t2, false, TR_ENCR, ENCR_AES_CBC, Some(128));
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_256_128, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_384_192, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA2_512_256, None);
    push_transform(&mut t2, false, TR_INTEG, INTEG_HMAC_SHA1_96, None);
    if let Some(g) = dh_group {
        push_transform(&mut t2, false, TR_DH, g, None);
    }
    push_transform(&mut t2, true, TR_ESN, 0, None);

    let mut sa = wrap_proposal(false, 1, PROTO_ESP, spi, &t1);
    sa.extend_from_slice(&wrap_proposal(true, 2, PROTO_ESP, spi, &t2));
    sa
}

#[derive(Debug, Clone)]
struct ChosenProposal {
    spi: Vec<u8>,
    enc: CipherSpec,
    prf: Option<PrfAlg>,
    integ: Option<IntegAlg>,
    dh: Option<u16>,
}

fn parse_chosen_proposal(sa: &[u8]) -> Result<ChosenProposal> {
    if sa.len() < 8 {
        bail!("short SA payload");
    }
    let plen = u16::from_be_bytes([sa[2], sa[3]]) as usize;
    if plen < 8 || plen > sa.len() {
        bail!("invalid proposal len");
    }
    let spi_len = sa[6] as usize;
    let n_trans = sa[7] as usize;
    if 8 + spi_len > plen {
        bail!("truncated SPI in proposal");
    }
    let spi = sa[8..8 + spi_len].to_vec();
    let mut off = 8 + spi_len;

    let mut enc_id: Option<(u16, Option<u16>)> = None;
    let mut prf_alg: Option<PrfAlg> = None;
    let mut integ_alg: Option<IntegAlg> = None;
    let mut dh_group: Option<u16> = None;

    for _ in 0..n_trans {
        if off + 8 > plen {
            bail!("truncated transform");
        }
        let tlen = u16::from_be_bytes([sa[off + 2], sa[off + 3]]) as usize;
        if tlen < 8 || off + tlen > plen {
            bail!("invalid transform length");
        }
        let ttype = sa[off + 4];
        let tid = u16::from_be_bytes([sa[off + 6], sa[off + 7]]);
        let mut key_bits = None;
        let mut aoff = off + 8;
        while aoff + 4 <= off + tlen {
            let af = u16::from_be_bytes([sa[aoff], sa[aoff + 1]]);
            if (af & 0x8000) != 0 {
                let atyp = af & 0x7fff;
                let aval = u16::from_be_bytes([sa[aoff + 2], sa[aoff + 3]]);
                if atyp == 14 {
                    key_bits = Some(aval);
                }
                aoff += 4;
            } else {
                let alen = u16::from_be_bytes([sa[aoff + 2], sa[aoff + 3]]) as usize;
                aoff += 4 + alen;
            }
        }
        match ttype {
            TR_ENCR => enc_id = Some((tid, key_bits)),
            TR_PRF => {
                prf_alg = Some(match tid {
                    PRF_HMAC_SHA1 => PrfAlg::HmacSha1,
                    PRF_HMAC_SHA2_256 => PrfAlg::HmacSha256,
                    PRF_HMAC_SHA2_384 => PrfAlg::HmacSha384,
                    PRF_HMAC_SHA2_512 => PrfAlg::HmacSha512,
                    _ => bail!("unsupported PRF {tid}"),
                });
            }
            TR_INTEG => {
                if tid != 0 {
                    integ_alg = Some(match tid {
                        INTEG_HMAC_SHA1_96 => IntegAlg::HmacSha1_96,
                        INTEG_HMAC_SHA2_256_128 => IntegAlg::HmacSha256_128,
                        INTEG_HMAC_SHA2_384_192 => IntegAlg::HmacSha384_192,
                        INTEG_HMAC_SHA2_512_256 => IntegAlg::HmacSha512_256,
                        _ => bail!("unsupported INTEG {tid}"),
                    });
                }
            }
            TR_DH => dh_group = Some(tid),
            TR_ESN if tid != 0 => bail!("responder unexpectedly chose ESN {tid}"),
            _ => {}
        }
        off += tlen;
    }

    let enc = match enc_id {
        Some((ENCR_AES_GCM_16, Some(128))) => CipherSpec::AesGcm128,
        Some((ENCR_AES_GCM_16, Some(256) | None)) => CipherSpec::AesGcm256,
        Some((ENCR_CHACHA20_POLY1305, _)) => CipherSpec::ChaCha20Poly1305,
        Some((ENCR_AES_CBC, Some(128))) => CipherSpec::AesCbc128,
        Some((ENCR_AES_CBC, Some(256) | None)) => CipherSpec::AesCbc256,
        other => bail!("unsupported chosen cipher {other:?}"),
    };
    Ok(ChosenProposal {
        spi,
        enc,
        prf: prf_alg,
        integ: integ_alg,
        dh: dh_group,
    })
}

fn build_notify(proto: u8, spi: &[u8], ntype: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + spi.len() + data.len());
    b.push(proto);
    b.push(spi.len() as u8);
    b.extend_from_slice(&ntype.to_be_bytes());
    b.extend_from_slice(spi);
    b.extend_from_slice(data);
    b
}

fn parse_notify(n: &[u8]) -> Result<(u8, &[u8], u16, &[u8])> {
    if n.len() < 4 {
        bail!("short notify");
    }
    let proto = n[0];
    let spi_len = n[1] as usize;
    let ntype = u16::from_be_bytes([n[2], n[3]]);
    if 4 + spi_len > n.len() {
        bail!("notify SPI overflows");
    }
    Ok((proto, &n[4..4 + spi_len], ntype, &n[4 + spi_len..]))
}

fn build_id_rfc822(s: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + s.len());
    b.push(3); // ID_RFC822_ADDR
    b.extend_from_slice(&[0u8; 3]);
    b.extend_from_slice(s.as_bytes());
    b
}

fn parse_id_string(body: &[u8]) -> Result<(u8, String)> {
    if body.len() < 4 {
        bail!("short ID payload");
    }
    let id_type = body[0];
    let raw = &body[4..];
    match id_type {
        2 | 3 | 11 => Ok((id_type, String::from_utf8_lossy(raw).into_owned())),
        1 if raw.len() == 4 => Ok((
            id_type,
            Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string(),
        )),
        _ => Ok((id_type, String::from_utf8_lossy(raw).into_owned())),
    }
}

fn build_ts_all_ipv4() -> Vec<u8> {
    // 1 TS_IPV4_ADDR_RANGE: 0.0.0.0 - 255.255.255.255, ports 0..65535
    vec![
        1, 0, 0, 0, // Num TS = 1
        7, 0, 0, 16, // TS_IPV4_ADDR_RANGE, proto 0 (ANY), len 16
        0, 0, 255, 255, // start port 0, end port 65535
        0, 0, 0, 0, // start addr
        255, 255, 255, 255, // end addr
    ]
}

fn build_cp_request() -> Vec<u8> {
    let mut b = Vec::with_capacity(12);
    b.extend_from_slice(&[CFG_REQUEST, 0, 0, 0]);
    b.extend_from_slice(&ATTR_INTERNAL_IP4_ADDRESS.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&ATTR_INTERNAL_IP4_DNS.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b
}

fn parse_cp_reply(cp: &[u8]) -> Result<(Option<Ipv4Addr>, Option<Ipv4Addr>)> {
    if cp.len() < 4 || cp[0] != CFG_REPLY {
        bail!("expected CFG_REPLY CP payload");
    }
    let mut ip4 = None;
    let mut dns4 = None;
    let mut off = 4;
    while off + 4 <= cp.len() {
        let atype = u16::from_be_bytes([cp[off], cp[off + 1]]) & 0x7fff;
        let alen = u16::from_be_bytes([cp[off + 2], cp[off + 3]]) as usize;
        if off + 4 + alen > cp.len() {
            break;
        }
        let val = &cp[off + 4..off + 4 + alen];
        if atype == ATTR_INTERNAL_IP4_ADDRESS && val.len() >= 4 && ip4.is_none() {
            ip4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
        } else if atype == ATTR_INTERNAL_IP4_DNS && val.len() >= 4 && dns4.is_none() {
            dns4 = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
        }
        off += 4 + alen;
    }
    Ok((ip4, dns4))
}

fn nat_d_digest(spi_i: &[u8; 8], spi_r: &[u8; 8], ip: Ipv4Addr, port: u16) -> [u8; 20] {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(spi_i);
    ctx.update(spi_r);
    ctx.update(&ip.octets());
    ctx.update(&port.to_be_bytes());
    let mut out = [0u8; 20];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

// --------------------------------------------------------------- Diffie-Hellman --

enum DhPrivate {
    Modp2048 {
        priv_be: Vec<u8>,
        pub_be: Vec<u8>,
    },
    Ecp256 {
        priv_k: EphemeralPrivateKey,
        pub_xy: Vec<u8>,
    },
    Ecp384 {
        priv_k: EphemeralPrivateKey,
        pub_xy: Vec<u8>,
    },
    X25519 {
        priv_k: EphemeralPrivateKey,
        pub_raw: Vec<u8>,
    },
}

impl DhPrivate {
    fn generate(rng: &SystemRandom, group: u16) -> Result<Self> {
        match group {
            DH_MODP_2048 => {
                let mut priv_be = vec![0u8; 64];
                rng.fill(&mut priv_be).map_err(|_| anyhow!("RNG failed"))?;
                priv_be[0] |= 0x40;
                let pub_be = modp2048_pub(&priv_be)?.to_vec();
                Ok(Self::Modp2048 { priv_be, pub_be })
            }
            DH_ECP_256 => {
                let priv_k = EphemeralPrivateKey::generate(&ECDH_P256, rng)
                    .map_err(|_| anyhow!("P-256 keygen failed"))?;
                let pk = priv_k
                    .compute_public_key()
                    .map_err(|_| anyhow!("P-256 pub failed"))?;
                let bytes = pk.as_ref();
                if bytes.len() != 65 || bytes[0] != 0x04 {
                    bail!("unexpected P-256 pubkey format");
                }
                Ok(Self::Ecp256 {
                    priv_k,
                    pub_xy: bytes[1..].to_vec(),
                })
            }
            DH_ECP_384 => {
                let priv_k = EphemeralPrivateKey::generate(&ECDH_P384, rng)
                    .map_err(|_| anyhow!("P-384 keygen failed"))?;
                let pk = priv_k
                    .compute_public_key()
                    .map_err(|_| anyhow!("P-384 pub failed"))?;
                let bytes = pk.as_ref();
                if bytes.len() != 97 || bytes[0] != 0x04 {
                    bail!("unexpected P-384 pubkey format");
                }
                Ok(Self::Ecp384 {
                    priv_k,
                    pub_xy: bytes[1..].to_vec(),
                })
            }
            DH_CURVE25519 => {
                let priv_k = EphemeralPrivateKey::generate(&X25519, rng)
                    .map_err(|_| anyhow!("X25519 keygen failed"))?;
                let pk = priv_k
                    .compute_public_key()
                    .map_err(|_| anyhow!("X25519 pub failed"))?;
                Ok(Self::X25519 {
                    priv_k,
                    pub_raw: pk.as_ref().to_vec(),
                })
            }
            _ => bail!("unsupported DH group {group}"),
        }
    }

    fn group_id(&self) -> u16 {
        match self {
            Self::Modp2048 { .. } => DH_MODP_2048,
            Self::Ecp256 { .. } => DH_ECP_256,
            Self::Ecp384 { .. } => DH_ECP_384,
            Self::X25519 { .. } => DH_CURVE25519,
        }
    }

    fn ke_payload(&self) -> Vec<u8> {
        let raw = match self {
            Self::Modp2048 { pub_be, .. } => pub_be,
            Self::Ecp256 { pub_xy, .. } => pub_xy,
            Self::Ecp384 { pub_xy, .. } => pub_xy,
            Self::X25519 { pub_raw, .. } => pub_raw,
        };
        let mut b = Vec::with_capacity(4 + raw.len());
        b.extend_from_slice(&self.group_id().to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(raw);
        b
    }

    fn compute_shared(self, peer_ke: &[u8]) -> Result<Vec<u8>> {
        if peer_ke.len() < 4 {
            bail!("short peer KE");
        }
        let grp = u16::from_be_bytes([peer_ke[0], peer_ke[1]]);
        if grp != self.group_id() {
            bail!("peer KE group {grp} != expected {}", self.group_id());
        }
        let peer_pub = &peer_ke[4..];
        match self {
            Self::Modp2048 { priv_be, .. } => {
                if peer_pub.len() != 256 {
                    bail!("unexpected MODP-2048 KE len {}", peer_pub.len());
                }
                Ok(modp2048_exp(peer_pub, &priv_be)?.to_vec())
            }
            Self::Ecp256 { priv_k, .. } => {
                if peer_pub.len() != 64 {
                    bail!("unexpected ECP-256 KE len {}", peer_pub.len());
                }
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04);
                sec1.extend_from_slice(peer_pub);
                let peer = UnparsedPublicKey::new(&ECDH_P256, &sec1);
                agree_ephemeral(priv_k, &peer, |s| s.to_vec())
                    .map_err(|_| anyhow!("ECP-256 key agreement failed"))
            }
            Self::Ecp384 { priv_k, .. } => {
                if peer_pub.len() != 96 {
                    bail!("unexpected ECP-384 KE len {}", peer_pub.len());
                }
                let mut sec1 = Vec::with_capacity(97);
                sec1.push(0x04);
                sec1.extend_from_slice(peer_pub);
                let peer = UnparsedPublicKey::new(&ECDH_P384, &sec1);
                agree_ephemeral(priv_k, &peer, |s| s.to_vec())
                    .map_err(|_| anyhow!("ECP-384 key agreement failed"))
            }
            Self::X25519 { priv_k, .. } => {
                if peer_pub.len() != 32 {
                    bail!("unexpected X25519 KE len {}", peer_pub.len());
                }
                let peer = UnparsedPublicKey::new(&X25519, peer_pub);
                agree_ephemeral(priv_k, &peer, |s| s.to_vec())
                    .map_err(|_| anyhow!("X25519 key agreement failed"))
            }
        }
    }
}

// --------------------------------------------------------------- X.509 & Signature Verification --

/// Verify responder `CERT` chain + `IDr` + `AUTH` signature (RFC 7296 / RFC 7427).
fn verify_server_cert_and_auth(
    remote_id: &str,
    idr_body: &[u8],
    certs: &[Vec<u8>],
    auth_body: &[u8],
    signed_octets: &[u8],
    roots: Option<&[rustls_pki_types::TrustAnchor<'_>]>,
) -> Result<()> {
    let (_, peer_id) = parse_id_string(idr_body)?;
    if !remote_id.is_empty() && peer_id != remote_id {
        bail!("IKE responder ID '{peer_id}' does not match '{remote_id}'");
    }
    if certs.is_empty() {
        bail!("responder sent no X.509 CERT payload");
    }
    if auth_body.len() < 4 {
        bail!("short responder AUTH payload");
    }
    let method = auth_body[0];
    let sig_blob = &auth_body[4..];

    // CERT payload body: [cert_encoding (1B), DER data...] (encoding 4 = X.509 Signature).
    let mut ders = Vec::with_capacity(certs.len());
    for c in certs {
        if c.len() < 2 || c[0] != 4 {
            bail!(
                "unsupported IKE CERT encoding {}",
                c.first().copied().unwrap_or(0)
            );
        }
        ders.push(CertificateDer::from(&c[1..]));
    }
    let ee = EndEntityCert::try_from(&ders[0])
        .map_err(|e| anyhow!("invalid responder leaf X.509 certificate: {e}"))?;
    let intermediates = &ders[1..];
    let trust_roots = roots.unwrap_or(webpki_roots::TLS_SERVER_ROOTS);
    let now = UnixTime::now();
    ee.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        trust_roots,
        intermediates,
        now,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| anyhow!("responder X.509 certificate trust verification failed: {e}"))?;

    if !remote_id.is_empty() {
        let sname = ServerName::try_from(remote_id)
            .map_err(|e| anyhow!("invalid remote_id '{remote_id}': {e}"))?;
        ee.verify_is_valid_for_subject_name(&sname)
            .map_err(|e| anyhow!("responder cert does not match '{remote_id}': {e}"))?;
    }

    verify_auth_signature(&ee, &ders[0], method, sig_blob, signed_octets)
}

fn verify_auth_signature(
    ee: &EndEntityCert<'_>,
    leaf_der: &[u8],
    method: u8,
    sig_blob: &[u8],
    signed_octets: &[u8],
) -> Result<()> {
    match method {
        AUTH_DIGITAL_SIGNATURE => {
            if sig_blob.is_empty() {
                bail!("empty RFC 7427 signature");
            }
            let alg_len = sig_blob[0] as usize;
            if 1 + alg_len > sig_blob.len() {
                bail!("truncated RFC 7427 AlgorithmIdentifier");
            }
            let alg_der = &sig_blob[1..1 + alg_len];
            let sig = &sig_blob[1 + alg_len..];
            let alg = map_rfc7427_alg(alg_der, sig.len())?;
            ee.verify_signature(alg, signed_octets, sig)
                .map_err(|e| anyhow!("RFC 7427 AUTH signature invalid: {e}"))
        }
        AUTH_ECDSA_SHA256_P256 => {
            // Raw R||S (64B) vs ASN.1 DER
            verify_ecdsa_raw_or_der(
                ee,
                webpki::ring::ECDSA_P256_SHA256,
                sig_blob,
                signed_octets,
                32,
            )
        }
        AUTH_ECDSA_SHA384_P384 => verify_ecdsa_raw_or_der(
            ee,
            webpki::ring::ECDSA_P384_SHA384,
            sig_blob,
            signed_octets,
            48,
        ),
        AUTH_RSA_PKCS1_SHA1 => {
            // Legacy RSA PKCS#1 v1.5: try SHA-256 first via webpki, else extract SPKI for SHA-1 legacy fallback?
            // Windscribe strongSwan servers advertise RFC 7427 or SHA-256; try SHA-256 or SHA-1 DigestInfo check via ring.
            if ee
                .verify_signature(
                    webpki::ring::RSA_PKCS1_2048_8192_SHA256,
                    sig_blob,
                    signed_octets,
                )
                .is_ok()
            {
                return Ok(());
            }
            verify_rsa_sha1_from_cert(leaf_der, sig_blob, signed_octets)
        }
        _ => bail!("unsupported responder AUTH method {method}"),
    }
}

fn verify_ecdsa_raw_or_der(
    ee: &EndEntityCert<'_>,
    alg: &'static dyn rustls_pki_types::SignatureVerificationAlgorithm,
    sig_blob: &[u8],
    msg: &[u8],
    coord_len: usize,
) -> Result<()> {
    if sig_blob.len() == coord_len * 2 {
        let der = encode_ecdsa_sig_der(&sig_blob[..coord_len], &sig_blob[coord_len..]);
        ee.verify_signature(alg, msg, &der)
            .map_err(|e| anyhow!("ECDSA AUTH signature invalid: {e}"))
    } else {
        ee.verify_signature(alg, msg, sig_blob)
            .map_err(|e| anyhow!("ECDSA AUTH signature invalid: {e}"))
    }
}

fn encode_ecdsa_sig_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn enc_int(x: &[u8]) -> Vec<u8> {
        let trimmed = x
            .iter()
            .position(|&b| b != 0)
            .map(|i| &x[i..])
            .unwrap_or(&[0]);
        let mut out = Vec::with_capacity(trimmed.len() + 3);
        out.push(0x02);
        let pad = (trimmed[0] & 0x80) != 0;
        out.push((trimmed.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    }
    let ri = enc_int(r);
    let si = enc_int(s);
    let mut seq = Vec::with_capacity(2 + ri.len() + si.len());
    seq.push(0x30);
    seq.push((ri.len() + si.len()) as u8);
    seq.extend_from_slice(&ri);
    seq.extend_from_slice(&si);
    seq
}

fn map_rfc7427_alg(
    alg_der: &[u8],
    sig_len: usize,
) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> {
    // Common OID bytes (without tag/len header) found inside RFC 7427 AlgorithmIdentifier SEQUENCE
    const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

    let contains = |needle: &[u8]| alg_der.windows(needle.len()).any(|w| w == needle);
    if contains(OID_ECDSA_SHA256) {
        return Ok(if sig_len > 80 {
            webpki::ring::ECDSA_P384_SHA256
        } else {
            webpki::ring::ECDSA_P256_SHA256
        });
    }
    if contains(OID_ECDSA_SHA384) {
        return Ok(if sig_len < 80 {
            webpki::ring::ECDSA_P256_SHA384
        } else {
            webpki::ring::ECDSA_P384_SHA384
        });
    }
    if contains(OID_RSA_PSS) {
        if contains(OID_HASH_SHA512) {
            return Ok(webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY);
        }
        if contains(OID_HASH_SHA384) {
            return Ok(webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY);
        }
        if contains(OID_HASH_SHA256) {
            return Ok(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY);
        }
        return Ok(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY);
    }
    if contains(OID_RSA_SHA256) {
        return Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA256);
    }
    if contains(OID_RSA_SHA384) {
        return Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA384);
    }
    if contains(OID_RSA_SHA512) {
        return Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA512);
    }
    bail!("unsupported RFC 7427 signature algorithm")
}

/// Fallback for legacy strongSwan responders using AUTH Method 1 (RSA-PKCS1-SHA1)
/// after `rustls-webpki` already validated the certificate chain and hostname.
fn verify_rsa_sha1_from_cert(leaf_der: &[u8], sig: &[u8], msg: &[u8]) -> Result<()> {
    // Parse ASN.1 DER Certificate -> TBSCertificate -> SubjectPublicKeyInfo (RSA BIT STRING)
    fn read_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8])> {
        if buf.len() < 2 {
            bail!("truncated DER");
        }
        let tag = buf[0];
        let (len, hdr) = if buf[1] & 0x80 == 0 {
            (buf[1] as usize, 2)
        } else {
            let n = (buf[1] & 0x7f) as usize;
            if n == 0 || n > 4 || 2 + n > buf.len() {
                bail!("bad DER length");
            }
            let mut l = 0usize;
            for &b in &buf[2..2 + n] {
                l = (l << 8) | b as usize;
            }
            (l, 2 + n)
        };
        if hdr + len > buf.len() {
            bail!("truncated DER body");
        }
        Ok((tag, &buf[hdr..hdr + len], &buf[hdr + len..]))
    }
    let (_, cert_body, _) = read_tlv(leaf_der)?;
    let (_, mut tbs, _) = read_tlv(cert_body)?;
    // Skip optional [0] version, serialNumber, signature, issuer, validity, subject
    if tbs.first() == Some(&0xa0) {
        (_, _, tbs) = read_tlv(tbs)?;
    }
    for _ in 0..5 {
        (_, _, tbs) = read_tlv(tbs)?;
    }
    let (_, spki, _) = read_tlv(tbs)?;
    let (_, _alg_id, rem) = read_tlv(spki)?;
    let (tag, bs, _) = read_tlv(rem)?;
    if tag != 0x03 || bs.is_empty() || bs[0] != 0 {
        bail!("expected RSA BIT STRING SPKI");
    }
    let pk = signature::UnparsedPublicKey::new(
        &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        &bs[1..],
    );
    pk.verify(msg, sig)
        .map_err(|_| anyhow!("legacy RSA-SHA1 AUTH signature invalid"))
}

// --------------------------------------------------------------- Handshake State Machine --

struct HandshakeDone {
    tunnel_ip: Ipv4Addr,
    server_dns: Option<Ipv4Addr>,
    ike_sa: IkeSaKeys,
    child_tx: DirCipher,
    child_rx: DirCipher,
    out_spi: [u8; 4],
    in_spi: [u8; 4],
    next_msg_id: u32,
    expected_rx_msg_id: u32,
    _key_cleanup: Vec<u8>,
}

impl HandshakeDone {
    fn child_key_seed_zero(&mut self) {
        self._key_cleanup.fill(0);
    }
}

fn build_ike_sa_init_pkt(
    spi_i: [u8; 8],
    dh: &DhPrivate,
    ni: &[u8],
    server_ip: Ipv4Addr,
    dst_port: u16,
    rng: &SystemRandom,
) -> Result<Vec<u8>> {
    let mut pw = PayloadWriter::new();
    pw.push(PL_SA, &build_ike_sa_payload());
    pw.push(PL_KE, &dh.ke_payload());
    pw.push(PL_NONCE, ni);

    // Randomize local NAT-D digest so responders ALWAYS engage RFC 3948 UDP/4500 NAT-T,
    // which unprivileged Android sockets require (raw IP protocol 50 ESP is root-only).
    let mut fake_src = [0u8; 20];
    rng.fill(&mut fake_src).map_err(|_| anyhow!("RNG failed"))?;
    pw.push(
        PL_NOTIFY,
        &build_notify(0, &[], NOTIFY_NAT_DETECTION_SOURCE_IP, &fake_src),
    );

    let dst_natd = nat_d_digest(&spi_i, &[0u8; 8], server_ip, dst_port);
    pw.push(
        PL_NOTIFY,
        &build_notify(0, &[], NOTIFY_NAT_DETECTION_DESTINATION_IP, &dst_natd),
    );
    pw.push(
        PL_NOTIFY,
        &build_notify(0, &[], NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED, &[]),
    );
    // RFC 7427 signature hash algorithms: SHA-256 (2), SHA-384 (3), SHA-512 (4)
    pw.push(
        PL_NOTIFY,
        &build_notify(
            0,
            &[],
            NOTIFY_SIGNATURE_HASH_ALGORITHMS,
            &[0, 2, 0, 3, 0, 4],
        ),
    );

    let (first, body) = pw.finish(PL_SA);
    let total = 28 + body.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&spi_i);
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.push(first);
    pkt.push(0x20);
    pkt.push(EXCH_IKE_SA_INIT);
    pkt.push(FLAG_INITIATOR);
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&(total as u32).to_be_bytes());
    pkt.extend_from_slice(&body);
    Ok(pkt)
}

fn wrap_non_esp(ike_pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ike_pkt.len());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(ike_pkt);
    out
}

fn strip_non_esp(udp_pkt: &[u8], expect_natt: bool) -> Result<&[u8]> {
    if expect_natt {
        if udp_pkt.len() < 4 || udp_pkt[..4] != [0, 0, 0, 0] {
            bail!("expected Non-ESP marker on UDP/{NATT_PORT}");
        }
        Ok(&udp_pkt[4..])
    } else {
        Ok(udp_pkt)
    }
}

async fn send_recv_udp(
    udp: &UdpSocket,
    to: SocketAddr,
    out: &[u8],
    step_wait: Duration,
    match_fn: impl Fn(&[u8], u16) -> bool,
) -> Result<Option<(Vec<u8>, SocketAddr)>> {
    udp.send_to(out, to).await?;
    let deadline = Instant::now() + step_wait;
    let mut buf = vec![0u8; 4096];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(None);
        }
        match tokio::time::timeout(rem, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if from.ip() == to.ip() && match_fn(&buf[..n], from.port()) {
                    return Ok(Some((buf[..n].to_vec(), from)));
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(None),
        }
    }
}

async fn handshake(udp: &UdpSocket, cfg: &IkeConfig, _dns: Ipv4Addr) -> Result<HandshakeDone> {
    handshake_with_roots(udp, cfg, IKE_PORT, NATT_PORT, None).await
}

async fn handshake_with_roots(
    udp: &UdpSocket,
    cfg: &IkeConfig,
    ike_port: u16,
    natt_port: u16,
    roots: Option<&[rustls_pki_types::TrustAnchor<'_>]>,
) -> Result<HandshakeDone> {
    let rng = SystemRandom::new();
    let mut spi_i = [0u8; 8];
    let mut ni = [0u8; 32];
    let mut in_spi = [0u8; 4];
    rng.fill(&mut spi_i).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut ni).map_err(|_| anyhow!("RNG failed"))?;
    rng.fill(&mut in_spi).map_err(|_| anyhow!("RNG failed"))?;
    if in_spi == [0u8; 4] {
        in_spi[0] = 1;
    }

    let mut dh_group = DH_ECP_256;
    let mut used_natt = false;
    let mut attempt_port = ike_port;

    let (init_req, init_resp_bytes, dh, _chosen_ike, spi_r, nr, ke_r) = 'init_loop: loop {
        let dh = DhPrivate::generate(&rng, dh_group)?;
        let pkt = build_ike_sa_init_pkt(spi_i, &dh, &ni, cfg.server, attempt_port, &rng)?;
        let wire_out = if used_natt {
            wrap_non_esp(&pkt)
        } else {
            pkt.clone()
        };

        let target = SocketAddr::from((cfg.server, attempt_port));
        let mut resp_opt = None;
        for wait in [Duration::from_millis(1200), Duration::from_millis(1800)] {
            resp_opt = send_recv_udp(udp, target, &wire_out, wait, |b, p| {
                let raw = if p == natt_port || (used_natt && p == attempt_port) {
                    if b.len() < 4 || b[..4] != [0, 0, 0, 0] {
                        return false;
                    }
                    &b[4..]
                } else {
                    b
                };
                raw.len() >= 28
                    && raw[..8] == spi_i
                    && raw[18] == EXCH_IKE_SA_INIT
                    && (raw[19] & FLAG_RESPONSE) != 0
            })
            .await?;
            if resp_opt.is_some() {
                break;
            }
        }

        let Some((raw_resp, from)) = resp_opt else {
            if !used_natt {
                used_natt = true;
                attempt_port = natt_port;
                log::info(
                    TAG,
                    &format!("UDP/{ike_port} unanswered, retrying directly on UDP/{natt_port}"),
                );
                continue 'init_loop;
            }
            bail!(
                "IKEv2 server {}:{} did not answer IKE_SA_INIT",
                cfg.server,
                attempt_port
            );
        };

        let ike_resp = strip_non_esp(&raw_resp, used_natt || from.port() == natt_port)?.to_vec();

        let (_si, sr, first_pl, exch, flags, msg_id, total_len) = parse_ike_header(&ike_resp)?;
        if exch != EXCH_IKE_SA_INIT || (flags & FLAG_RESPONSE) == 0 || msg_id != 0 {
            bail!("unexpected IKE_SA_INIT reply");
        }
        let ike_resp = ike_resp[..total_len].to_vec();
        let payloads = parse_payload_chain(first_pl, &ike_resp[28..])?;

        // Check Notify payloads first (INVALID_KE_PAYLOAD / NO_PROPOSAL_CHOSEN)
        for (pt, body) in payloads.iter().filter(|(t, _)| *t == PL_NOTIFY) {
            let _ = pt;
            let (_, _, ntype, ndata) = parse_notify(body)?;
            if ntype == NOTIFY_INVALID_KE_PAYLOAD && ndata.len() >= 2 {
                let want = u16::from_be_bytes([ndata[0], ndata[1]]);
                if want == dh_group {
                    bail!("server rejected our DH group {want} redundantly");
                }
                log::info(
                    TAG,
                    &format!("IKE_SA_INIT switched DH group {dh_group} -> {want}"),
                );
                dh_group = want;
                continue 'init_loop;
            }
            if ntype == NOTIFY_NO_PROPOSAL_CHOSEN {
                bail!("IKEv2 server rejected cryptographic proposals");
            }
        }

        let sa_r = payloads
            .iter()
            .find(|(t, _)| *t == PL_SA)
            .map(|(_, b)| b.as_slice())
            .context("IKE_SA_INIT response missing SA payload")?;
        let chosen = parse_chosen_proposal(sa_r)?;
        let ke_r = payloads
            .iter()
            .find(|(t, _)| *t == PL_KE)
            .map(|(_, b)| b.clone())
            .context("IKE_SA_INIT response missing KE payload")?;
        let nr = payloads
            .iter()
            .find(|(t, _)| *t == PL_NONCE)
            .map(|(_, b)| b.clone())
            .context("IKE_SA_INIT response missing Nonce payload")?;

        break (pkt, ike_resp, dh, chosen, sr, nr, ke_r);
    };

    let shared = dh.compute_shared(&ke_r)?;
    let prf_alg = _chosen_ike.prf.context("chosen IKE proposal missing PRF")?;
    let ike_sa = IkeSaKeys::derive(
        spi_i,
        spi_r,
        &ni,
        &nr,
        &shared,
        prf_alg,
        _chosen_ike.enc,
        _chosen_ike.integ,
    )?;

    // Helper for encrypted IKE_AUTH request/response exchange on UDP/4500 NAT-T
    let natt_addr = SocketAddr::from((cfg.server, natt_port));
    let mut reass = FragReassembler::default();
    let mut next_msg_id = 1u32;

    let send_auth_msg = |msg_id: u32, first_pl: u8, body: Vec<u8>| {
        let ike_pkt = ike_sa.encrypt_ike_message(
            &rng,
            EXCH_IKE_AUTH,
            FLAG_INITIATOR,
            msg_id,
            first_pl,
            &body,
        )?;
        let wire = wrap_non_esp(&ike_pkt);
        Ok::<Vec<u8>, anyhow::Error>(wire)
    };

    // Helper async recv that collects RFC 7383 SKF fragments cleanly
    async fn recv_auth_reply(
        udp: &UdpSocket,
        natt_addr: SocketAddr,
        wire_out: &[u8],
        ike_sa: &IkeSaKeys,
        reass: &mut FragReassembler,
        expect_id: u32,
    ) -> Result<ParsedMessage> {
        for attempt in 0..3 {
            udp.send_to(wire_out, natt_addr).await?;
            let wait = if attempt == 0 {
                Duration::from_millis(1800)
            } else {
                Duration::from_millis(2500)
            };
            let deadline = Instant::now() + wait;
            let mut buf = vec![0u8; 8192];
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(rem, udp.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) => {
                        if from != natt_addr {
                            continue;
                        }
                        let Ok(pkt) = strip_non_esp(&buf[..n], true) else {
                            continue;
                        };
                        match parse_encrypted_message(pkt, ike_sa, reass) {
                            Ok(Some(msg))
                                if msg.msg_id == expect_id && msg.exch == EXCH_IKE_AUTH =>
                            {
                                return Ok(msg);
                            }
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(_) => continue,
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break,
                }
            }
        }
        bail!("IKE_AUTH response msg_id {expect_id} timed out")
    }

    // ---- IKE_AUTH Msg 1: IDi + N(INITIAL_CONTACT) + SAi2 + TSi + TSr + CP(CFG_REQUEST)
    let idi_body = build_id_rfc822(&cfg.username);
    let mut pw1 = PayloadWriter::new();
    pw1.push(PL_IDI, &idi_body);
    pw1.push(
        PL_NOTIFY,
        &build_notify(0, &[], NOTIFY_INITIAL_CONTACT, &[]),
    );
    pw1.push(PL_SA, &build_child_sa_payload(&in_spi, None));
    pw1.push(PL_TSI, &build_ts_all_ipv4());
    pw1.push(PL_TSR, &build_ts_all_ipv4());
    pw1.push(PL_CP, &build_cp_request());
    let (fp1, b1) = pw1.finish(PL_IDI);
    let msg1_id = next_msg_id;
    next_msg_id += 1;
    let w1 = send_auth_msg(msg1_id, fp1, b1)?;
    let r1 = recv_auth_reply(udp, natt_addr, &w1, &ike_sa, &mut reass, msg1_id).await?;

    // Check immediate Notify errors (REDIRECT / AUTH_FAILED / etc.)
    check_auth_notifies(&r1.payloads)?;

    let idr_body = r1
        .payloads
        .iter()
        .find(|(t, _)| *t == PL_IDR)
        .map(|(_, b)| b.as_slice())
        .context("IKE_AUTH reply missing IDr")?;
    let certs: Vec<Vec<u8>> = r1
        .payloads
        .iter()
        .filter(|(t, _)| *t == PL_CERT)
        .map(|(_, b)| b.clone())
        .collect();
    let srv_auth = r1
        .payloads
        .iter()
        .find(|(t, _)| *t == PL_AUTH)
        .map(|(_, b)| b.as_slice())
        .context("IKE_AUTH reply missing server AUTH")?;

    // RFC 7296 §2.15: ResponderSignedOctets = RealMessage2 | NonceI | MACedIDForR
    let mut resp_signed_octets =
        Vec::with_capacity(init_resp_bytes.len() + ni.len() + prf_alg.key_len());
    resp_signed_octets.extend_from_slice(&init_resp_bytes);
    resp_signed_octets.extend_from_slice(&ni);
    resp_signed_octets.extend_from_slice(&prf(prf_alg, &ike_sa.sk_pr, idr_body));

    verify_server_cert_and_auth(
        &cfg.remote_id,
        idr_body,
        &certs,
        srv_auth,
        &resp_signed_octets,
        roots,
    )?;

    // EAP exchange loop inside IKE_AUTH
    let mut cur_payloads = r1.payloads;
    let mut msk: Option<[u8; 64]> = None;
    let mut expected_server_auth: Option<String> = None;

    let final_payloads = loop {
        let eap = cur_payloads
            .iter()
            .find(|(t, _)| *t == PL_EAP)
            .map(|(_, b)| b.as_slice());

        let Some(eap_pkt) = eap else {
            // Check if server already returned final AUTH + SA + CP cleanly!
            if cur_payloads.iter().any(|(t, _)| *t == PL_SA) {
                break cur_payloads;
            }
            bail!("IKE_AUTH reply missing both EAP and SA payloads");
        };

        let eap_resp =
            match parse_eap_step(eap_pkt, cfg, &rng, &mut msk, &mut expected_server_auth)? {
                EapAction::Reply(pkt) => pkt,
                EapAction::Succeeded => {
                    // Send final IKE_AUTH request containing our AUTH = prf(prf(MSK, "Key Pad for IKEv2"), InitiatorSignedOctets)
                    let msk_bytes = msk.context("EAP succeeded without MSCHAPv2 MSK")?;
                    let auth_key = prf(prf_alg, &msk_bytes, b"Key Pad for IKEv2");
                    let mut init_signed =
                        Vec::with_capacity(init_req.len() + nr.len() + prf_alg.key_len());
                    init_signed.extend_from_slice(&init_req);
                    init_signed.extend_from_slice(&nr);
                    init_signed.extend_from_slice(&prf(prf_alg, &ike_sa.sk_pi, &idi_body));
                    let my_auth_mac = prf(prf_alg, &auth_key, &init_signed);

                    let mut auth_body = Vec::with_capacity(4 + my_auth_mac.len());
                    auth_body.extend_from_slice(&[AUTH_SHARED_KEY_MIC, 0, 0, 0]);
                    auth_body.extend_from_slice(&my_auth_mac);

                    let mut pwf = PayloadWriter::new();
                    pwf.push(PL_AUTH, &auth_body);
                    let (fpf, bf) = pwf.finish(PL_AUTH);
                    let mid = next_msg_id;
                    next_msg_id += 1;
                    let wf = send_auth_msg(mid, fpf, bf)?;
                    let rf = recv_auth_reply(udp, natt_addr, &wf, &ike_sa, &mut reass, mid).await?;
                    check_auth_notifies(&rf.payloads)?;

                    // Verify server's final MSK-derived AUTH payload!
                    let srv_msk_auth = rf
                        .payloads
                        .iter()
                        .find(|(t, _)| *t == PL_AUTH)
                        .map(|(_, b)| b.as_slice())
                        .context("final IKE_AUTH reply missing server MSK AUTH")?;
                    if srv_msk_auth.len() < 4 || srv_msk_auth[0] != AUTH_SHARED_KEY_MIC {
                        bail!("expected Shared-Key MIC in final server AUTH");
                    }
                    let expected_srv_mac = prf(prf_alg, &auth_key, &resp_signed_octets);
                    if !constant_time_eq(&srv_msk_auth[4..], &expected_srv_mac) {
                        bail!("server final MSK AUTH verification failed");
                    }
                    break rf.payloads;
                }
            };

        let mut pw = PayloadWriter::new();
        pw.push(PL_EAP, &eap_resp);
        let (fp, b) = pw.finish(PL_EAP);
        let mid = next_msg_id;
        next_msg_id += 1;
        let w = send_auth_msg(mid, fp, b)?;
        let reply = recv_auth_reply(udp, natt_addr, &w, &ike_sa, &mut reass, mid).await?;
        check_auth_notifies(&reply.payloads)?;
        cur_payloads = reply.payloads;
    };

    // Extract Child SA + CP(CFG_REPLY)
    let child_sa = final_payloads
        .iter()
        .find(|(t, _)| *t == PL_SA)
        .map(|(_, b)| b.as_slice())
        .context("final IKE_AUTH missing Child SA payload")?;
    let chosen_child = parse_chosen_proposal(child_sa)?;
    if chosen_child.spi.len() != 4 {
        bail!("invalid Child SA SPI length {}", chosen_child.spi.len());
    }
    let out_spi: [u8; 4] = chosen_child.spi.try_into().unwrap();
    let cp = final_payloads
        .iter()
        .find(|(t, _)| *t == PL_CP)
        .map(|(_, b)| b.as_slice())
        .context("final IKE_AUTH missing CP configuration payload")?;
    let (ip4, server_dns) = parse_cp_reply(cp)?;
    let tunnel_ip = ip4.context("server did not assign INTERNAL_IP4_ADDRESS")?;

    let (child_tx, child_rx) =
        derive_child_keys(&ike_sa, &ni, &nr, chosen_child.enc, chosen_child.integ)?;

    Ok(HandshakeDone {
        tunnel_ip,
        server_dns,
        ike_sa,
        child_tx,
        child_rx,
        out_spi,
        in_spi,
        next_msg_id,
        expected_rx_msg_id: 0,
        _key_cleanup: msk.map(|m| m.to_vec()).unwrap_or_default(),
    })
}

fn check_auth_notifies(payloads: &[(u8, Vec<u8>)]) -> Result<()> {
    for (_, b) in payloads.iter().filter(|(t, _)| *t == PL_NOTIFY) {
        let (_, _, ntype, _) = parse_notify(b)?;
        match ntype {
            NOTIFY_AUTHENTICATION_FAILED => {
                bail!("IKEv2 authentication failed (check Windscribe IKEv2 credentials)")
            }
            NOTIFY_FAILED_CP_REQUIRED => bail!("IKEv2 server refused internal IP configuration"),
            NOTIFY_NO_PROPOSAL_CHOSEN => bail!("IKEv2 Child SA proposal rejected"),
            NOTIFY_SINGLE_PAIR_REQUIRED => bail!("IKEv2 traffic selector rejected"),
            NOTIFY_REDIRECT => {
                bail!("IKEv2 server requested REDIRECT (reconnect to pick another node)")
            }
            _ => {}
        }
    }
    Ok(())
}

enum EapAction {
    Reply(Vec<u8>),
    Succeeded,
}

fn parse_eap_step(
    pkt: &[u8],
    cfg: &IkeConfig,
    rng: &SystemRandom,
    msk: &mut Option<[u8; 64]>,
    expected_server_auth: &mut Option<String>,
) -> Result<EapAction> {
    if pkt.len() < 4 {
        bail!("short EAP packet");
    }
    let code = pkt[0];
    let id = pkt[1];
    let elen = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if elen < 4 || elen > pkt.len() {
        bail!("invalid EAP length {elen}");
    }
    if code == EAP_SUCCESS {
        return Ok(EapAction::Succeeded);
    }
    if code == EAP_FAILURE {
        bail!("EAP-MSCHAPv2 authentication rejected by server");
    }
    if code != EAP_REQUEST || elen < 5 {
        bail!("unexpected EAP code {code}");
    }
    let etype = pkt[4];
    match etype {
        EAP_TYPE_IDENTITY => {
            let uname = cfg.username.as_bytes();
            let mut out = Vec::with_capacity(5 + uname.len());
            out.push(EAP_RESPONSE);
            out.push(id);
            out.extend_from_slice(&((5 + uname.len()) as u16).to_be_bytes());
            out.push(EAP_TYPE_IDENTITY);
            out.extend_from_slice(uname);
            Ok(EapAction::Reply(out))
        }
        EAP_TYPE_MSCHAPV2 => parse_mschapv2(pkt, id, elen, cfg, rng, msk, expected_server_auth),
        other => bail!("unsupported EAP type {other}"),
    }
}

fn parse_mschapv2(
    pkt: &[u8],
    eap_id: u8,
    elen: usize,
    cfg: &IkeConfig,
    rng: &SystemRandom,
    msk: &mut Option<[u8; 64]>,
    expected_server_auth: &mut Option<String>,
) -> Result<EapAction> {
    if elen < 9 {
        bail!("short EAP-MSCHAPv2 packet");
    }
    let op = pkt[5];
    let ms_id = pkt[6];
    let ms_len = u16::from_be_bytes([pkt[7], pkt[8]]) as usize;
    if 5 + ms_len > elen {
        bail!("EAP-MSCHAPv2 length overflows EAP length");
    }
    match op {
        MSCHAPV2_CHALLENGE => {
            if 5 + 5 + 16 > elen {
                bail!("truncated MSCHAPv2 Challenge");
            }
            let val_size = pkt[9] as usize;
            if val_size != 16 || 10 + 16 > elen {
                bail!("unexpected MSCHAPv2 challenge size {val_size}");
            }
            let auth_chal: [u8; 16] = pkt[10..26].try_into().unwrap();
            let mut peer_chal = [0u8; 16];
            rng.fill(&mut peer_chal)
                .map_err(|_| anyhow!("RNG failed"))?;
            let nt_resp =
                mschapv2_nt_response(&auth_chal, &peer_chal, &cfg.username, &cfg.password);
            let exp_srv = mschapv2_authenticator_response(
                &cfg.password,
                &nt_resp,
                &peer_chal,
                &auth_chal,
                &cfg.username,
            );
            *expected_server_auth = Some(exp_srv);
            *msk = Some(mschapv2_derive_msk(&cfg.password, &nt_resp));

            // MSCHAPv2 Value: Peer-Challenge(16) + Reserved(8) + NT-Response(24) + Flags(1) = 49 bytes
            let uname = cfg.username.as_bytes();
            let ms_total = 5 + 49 + uname.len();
            let total = 5 + ms_total;
            let mut out = Vec::with_capacity(total);
            out.push(EAP_RESPONSE);
            out.push(eap_id);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.push(EAP_TYPE_MSCHAPV2);
            out.push(MSCHAPV2_RESPONSE);
            out.push(ms_id);
            out.extend_from_slice(&(ms_total as u16).to_be_bytes());
            out.push(49);
            out.extend_from_slice(&peer_chal);
            out.extend_from_slice(&[0u8; 8]);
            out.extend_from_slice(&nt_resp);
            out.push(0); // Flags
            out.extend_from_slice(uname);
            Ok(EapAction::Reply(out))
        }
        MSCHAPV2_SUCCESS => {
            let msg = std::str::from_utf8(&pkt[9..5 + ms_len]).unwrap_or("");
            let expected = expected_server_auth
                .as_deref()
                .context("MSCHAPv2 Success before Challenge")?;
            // Server message format: "S=<40 hex> M=..." (space-separated or standalone)
            let got_s = msg
                .split_whitespace()
                .find(|tok| tok.starts_with("S="))
                .unwrap_or("")
                .to_ascii_uppercase();
            if !constant_time_eq(got_s.as_bytes(), expected.as_bytes()) {
                bail!("MSCHAPv2 server AuthenticatorResponse mismatch");
            }
            // Acknowledge with OpCode=3 (Success), zero payload body after EAP Type + OpCode
            let out = vec![
                EAP_RESPONSE,
                eap_id,
                0,
                6,
                EAP_TYPE_MSCHAPV2,
                MSCHAPV2_SUCCESS,
            ];
            Ok(EapAction::Reply(out))
        }
        MSCHAPV2_FAILURE => {
            let msg = String::from_utf8_lossy(&pkt[9..5 + ms_len]);
            bail!("EAP-MSCHAPv2 rejected: {msg}");
        }
        other => bail!("unexpected MSCHAPv2 OpCode {other}"),
    }
}

// --------------------------------------------------------------- ESP + IKE Post-Handshake Driver --

struct ReplayWindow {
    top: u32,
    bitmap: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self { top: 0, bitmap: 0 }
    }

    fn accept(&mut self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.top {
            let diff = seq - self.top;
            if diff < 64 {
                self.bitmap = (self.bitmap << diff) | 1;
            } else {
                self.bitmap = 1;
            }
            self.top = seq;
            true
        } else {
            let diff = self.top - seq;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

struct IkeDriver {
    cfg_remote: SocketAddr,
    ike_sa: IkeSaKeys,
    child_tx: DirCipher,
    child_rx: DirCipher,
    prev_child_rx: Option<(DirCipher, [u8; 4])>,
    out_spi: [u8; 4],
    in_spi: [u8; 4],
    tx_seq: u32,
    rx_win: ReplayWindow,
    prev_rx_win: ReplayWindow,
    tx_msg_id: u32,
    expected_rx_msg_id: u32,
    last_keepalive: Instant,
    last_rx_activity: Instant,
    last_dpd_sent: Option<Instant>,
    dead: bool,
    rng: SystemRandom,
    frag_reass: FragReassembler,
    dpd_ack_dirty: bool,
}

impl IkeDriver {
    fn handle_esp(&mut self, pkt: &[u8], on_ip_rx: &mut dyn FnMut(&[u8])) {
        if pkt.len() < 12 {
            return;
        }
        let spi: [u8; 4] = pkt[0..4].try_into().unwrap();
        let seq = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if spi == self.in_spi {
            if !self.rx_win.accept(seq) {
                return;
            }
            if let Ok((inner, next_hdr)) = self.child_rx.open_payload(&pkt[..8], &pkt[8..], true) {
                self.last_rx_activity = Instant::now();
                self.last_dpd_sent = None;
                self.dpd_ack_dirty = true;
                if next_hdr == 4 && !inner.is_empty() {
                    on_ip_rx(&inner);
                }
            }
        } else if let Some((ref prev_rx, prev_spi)) = self.prev_child_rx {
            if spi == prev_spi && self.prev_rx_win.accept(seq) {
                if let Ok((inner, next_hdr)) = prev_rx.open_payload(&pkt[..8], &pkt[8..], true) {
                    self.last_rx_activity = Instant::now();
                    self.last_dpd_sent = None;
                    self.dpd_ack_dirty = true;
                    if next_hdr == 4 && !inner.is_empty() {
                        on_ip_rx(&inner);
                    }
                }
            }
        }
    }

    fn handle_ike_control(&mut self, pkt: &[u8], net_out: &mut Vec<Vec<u8>>) {
        let Ok(Some(msg)) = parse_encrypted_message(pkt, &self.ike_sa, &mut self.frag_reass) else {
            return;
        };
        let is_resp = (msg.flags & FLAG_RESPONSE) != 0;
        self.last_rx_activity = Instant::now();
        self.last_dpd_sent = None;
        self.dpd_ack_dirty = true;

        if is_resp {
            return;
        }

        // Responder-initiated Informational / Delete / Child Rekey
        match msg.exch {
            EXCH_INFORMATIONAL => {
                // Check for DELETE payload first
                for (_, body) in msg.payloads.iter().filter(|(t, _)| *t == PL_DELETE) {
                    if body.first().copied() == Some(PROTO_IKE)
                        || body.get(4..8) == Some(self.in_spi.as_slice())
                    {
                        self.dead = true;
                    }
                }
                if msg.msg_id >= self.expected_rx_msg_id {
                    self.expected_rx_msg_id = msg.msg_id + 1;
                }
                // Reply with empty INFORMATIONAL ACK (Response + Initiator flags per RFC 7296 §2.2)
                if let Ok(ack) = self.ike_sa.encrypt_ike_message(
                    &self.rng,
                    EXCH_INFORMATIONAL,
                    FLAG_INITIATOR | FLAG_RESPONSE,
                    msg.msg_id,
                    PL_NONE,
                    &[],
                ) {
                    net_out.push(wrap_non_esp(&ack));
                }
            }
            EXCH_CREATE_CHILD_SA => {
                // Support seamless responder-initiated Child SA rekey without dropping the tunnel
                if msg.msg_id != self.expected_rx_msg_id {
                    return;
                }
                self.expected_rx_msg_id += 1;
                let _ = &self.cfg_remote;
                self.handle_child_rekey(&msg, net_out);
            }
            _ => {}
        }
    }

    fn handle_child_rekey(&mut self, msg: &ParsedMessage, net_out: &mut Vec<Vec<u8>>) {
        let Some(sa_r) = msg
            .payloads
            .iter()
            .find(|(t, _)| *t == PL_SA)
            .map(|(_, b)| b.as_slice())
        else {
            return;
        };
        let Ok(chosen) = parse_chosen_proposal(sa_r) else {
            return;
        };
        if chosen.spi.len() != 4 {
            return;
        }
        let Some(ni_peer) = msg
            .payloads
            .iter()
            .find(|(t, _)| *t == PL_NONCE)
            .map(|(_, b)| b.as_slice())
        else {
            return;
        };
        let mut nr = [0u8; 32];
        let mut new_in_spi = [0u8; 4];
        if self.rng.fill(&mut nr).is_err() || self.rng.fill(&mut new_in_spi).is_err() {
            return;
        }
        if new_in_spi == [0u8; 4] {
            new_in_spi[0] = 2;
        }
        // Check if peer included a KE payload (optional PFS on Child SA rekey)
        let mut ke_reply: Option<Vec<u8>> = None;
        let mut shared_opt: Option<Vec<u8>> = None;
        if let Some((_, ke_peer)) = msg.payloads.iter().find(|(t, _)| *t == PL_KE) {
            if ke_peer.len() >= 4 {
                let grp = u16::from_be_bytes([ke_peer[0], ke_peer[1]]);
                if let Ok(dh) = DhPrivate::generate(&self.rng, grp) {
                    ke_reply = Some(dh.ke_payload());
                    if let Ok(s) = dh.compute_shared(ke_peer) {
                        shared_opt = Some(s);
                    }
                }
            }
        }
        // Build response first; responder uses Ni=peer_nonce, Nr=our_nonce (or vice versa):
        // RFC 7296 §2.17: KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr) where Ni is initiator of CREATE_CHILD_SA
        let mut seed = Vec::with_capacity(64 + shared_opt.as_ref().map(|s| s.len()).unwrap_or(0));
        if let Some(ref s) = shared_opt {
            seed.extend_from_slice(s);
        }
        seed.extend_from_slice(ni_peer);
        seed.extend_from_slice(&nr);
        let e_len = chosen.enc.keymat_len();
        let a_len = if chosen.enc.is_aead() {
            0
        } else {
            let Some(i) = chosen.integ else { return };
            i.key_len()
        };
        let mut km = prf_plus(
            self.ike_sa.prf,
            &self.ike_sa.sk_d,
            &seed,
            2 * (e_len + a_len),
        );
        // Responder (peer initiated CREATE_CHILD_SA) is key 1, Initiator of this exchange -> us is RX, us -> peer is TX!
        // RFC 7296 §2.17: Initiator-to-Responder = first half (so peer->us = first half = RX!), Responder-to-Initiator = second half (us->peer = TX!)
        let Ok(new_rx) = DirCipher::from_slices(
            chosen.enc,
            chosen.integ,
            &km[..e_len],
            &km[e_len..e_len + a_len],
        ) else {
            return;
        };
        let off2 = e_len + a_len;
        let Ok(new_tx) = DirCipher::from_slices(
            chosen.enc,
            chosen.integ,
            &km[off2..off2 + e_len],
            &km[off2 + e_len..off2 + e_len + a_len],
        ) else {
            return;
        };
        km.fill(0);

        let mut pw = PayloadWriter::new();
        pw.push(PL_SA, &build_child_sa_payload(&new_in_spi, chosen.dh));
        pw.push(PL_NONCE, &nr);
        if let Some(ke) = ke_reply {
            pw.push(PL_KE, &ke);
        }
        pw.push(PL_TSI, &build_ts_all_ipv4());
        pw.push(PL_TSR, &build_ts_all_ipv4());
        let (fp, b) = pw.finish(PL_SA);
        if let Ok(resp) = self.ike_sa.encrypt_ike_message(
            &self.rng,
            EXCH_CREATE_CHILD_SA,
            FLAG_INITIATOR | FLAG_RESPONSE,
            msg.msg_id,
            fp,
            &b,
        ) {
            net_out.push(wrap_non_esp(&resp));
            let old_rx = std::mem::replace(&mut self.child_rx, new_rx);
            let old_spi = std::mem::replace(&mut self.in_spi, new_in_spi);
            self.prev_child_rx = Some((old_rx, old_spi));
            self.prev_rx_win = std::mem::replace(&mut self.rx_win, ReplayWindow::new());
            self.child_tx = new_tx;
            self.out_spi = chosen.spi.try_into().unwrap();
            self.tx_seq = 1;
        }
    }
}

impl TunnelDriver for IkeDriver {
    fn on_network(
        &mut self,
        pkt: &[u8],
        on_ip_rx: &mut dyn FnMut(&[u8]),
        net_out: &mut Vec<Vec<u8>>,
    ) {
        if pkt == [0xff] {
            // NAT-T keepalive response
            return;
        }
        if pkt.len() >= 4 && pkt[..4] == [0, 0, 0, 0] {
            self.handle_ike_control(&pkt[4..], net_out);
        } else {
            self.handle_esp(pkt, on_ip_rx);
        }
    }

    fn encapsulate(&mut self, ip_pkt: &[u8], net_out: &mut Vec<Vec<u8>>) {
        if self.dead || ip_pkt.is_empty() {
            return;
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1).max(1);
        let mut aad = [0u8; 8];
        aad[..4].copy_from_slice(&self.out_spi);
        aad[4..].copy_from_slice(&seq.to_be_bytes());
        if let Ok(wire) = self.child_tx.seal_payload(&self.rng, &aad, ip_pkt, Some(4)) {
            let mut out = Vec::with_capacity(8 + wire.len());
            out.extend_from_slice(&aad);
            out.extend_from_slice(&wire);
            net_out.push(out);
            self.last_keepalive = Instant::now();
        }
    }

    fn on_tick(&mut self, net_out: &mut Vec<Vec<u8>>) {
        if self.dead {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last_keepalive) >= NAT_KEEPALIVE_INTERVAL {
            net_out.push(vec![0xff]);
            self.last_keepalive = now;
        }
        let idle = now.duration_since(self.last_rx_activity);
        if idle >= DPD_DEAD_AFTER && self.last_dpd_sent.is_some() {
            self.dead = true;
            return;
        }
        if idle >= DPD_IDLE_INTERVAL
            && self
                .last_dpd_sent
                .map(|t| now.duration_since(t) >= Duration::from_secs(15))
                .unwrap_or(true)
        {
            let mid = self.tx_msg_id;
            self.tx_msg_id = self.tx_msg_id.wrapping_add(1);
            if let Ok(dpd) = self.ike_sa.encrypt_ike_message(
                &self.rng,
                EXCH_INFORMATIONAL,
                FLAG_INITIATOR,
                mid,
                PL_NONE,
                &[],
            ) {
                net_out.push(wrap_non_esp(&dpd));
                self.last_dpd_sent = Some(now);
            }
        }
    }

    fn sync_stats(&mut self, stats: &TunnelStats, hs_notify: &Notify) -> bool {
        if self.dead {
            return false;
        }
        let age_ms = self.last_rx_activity.elapsed().as_millis() as u64;
        stats
            .handshake_age_ms
            .store(age_ms, std::sync::atomic::Ordering::Relaxed);
        if self.dpd_ack_dirty {
            self.dpd_ack_dirty = false;
            hs_notify.notify_waiters();
        }
        true
    }

    fn shutdown(&mut self, net_out: &mut Vec<Vec<u8>>) {
        if self.dead {
            return;
        }
        // Best-effort RFC 7296 DELETE for the IKE SA so Windscribe frees the session slot cleanly.
        let mut pw = PayloadWriter::new();
        pw.push(PL_DELETE, &[PROTO_IKE, 0, 0, 0]);
        let (fp, b) = pw.finish(PL_DELETE);
        let mid = self.tx_msg_id;
        self.tx_msg_id = self.tx_msg_id.wrapping_add(1);
        if let Ok(del) = self.ike_sa.encrypt_ike_message(
            &self.rng,
            EXCH_INFORMATIONAL,
            FLAG_INITIATOR,
            mid,
            fp,
            &b,
        ) {
            net_out.push(wrap_non_esp(&del));
        }
        self.dead = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn replay_window_tracks_out_of_order_and_duplicates() {
        let mut w = ReplayWindow::new();
        assert!(!w.accept(0));
        assert!(w.accept(1));
        assert!(!w.accept(1));
        assert!(w.accept(10));
        assert!(w.accept(5));
        assert!(!w.accept(5));
        assert!(w.accept(100));
        assert!(!w.accept(10), "outside 64-packet window");
    }

    #[test]
    fn skf_reassembler_decrypts_and_combines_fragments() {
        let ike_i = IkeSaKeys::derive(
            [1u8; 8],
            [2u8; 8],
            b"nonce-i",
            b"nonce-r",
            b"secret",
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm128,
            None,
        )
        .unwrap();
        let mut ike_r = IkeSaKeys::derive(
            [1u8; 8],
            [2u8; 8],
            b"nonce-i",
            b"nonce-r",
            b"secret",
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm128,
            None,
        )
        .unwrap();
        // Server seals with sk_er -> flip sk_ei/sk_er on server side
        std::mem::swap(&mut ike_r.sk_ei, &mut ike_r.sk_er);

        let rng = SystemRandom::new();
        let mut pw = PayloadWriter::new();
        pw.push(PL_NOTIFY, &[0, 0, 0, 1, 0xaa, 0xbb]);
        let (first_inner, body) = pw.finish(PL_NOTIFY);
        let split = body.len() / 2;
        let frags = [&body[..split], &body[split..]];

        let mut reass = FragReassembler::default();
        let mut result = None;
        for (idx, chunk) in frags.iter().enumerate() {
            let num = (idx + 1) as u16;
            let total = frags.len() as u16;
            let rem = (chunk.len() + 1) % 4;
            let pad = if rem == 0 { 0 } else { 4 - rem };
            let skf_len = 8 + 8 + chunk.len() + pad + 1 + 16;
            let tot_len = 28 + skf_len;
            let mut hdr = Vec::new();
            hdr.extend_from_slice(&[1u8; 8]);
            hdr.extend_from_slice(&[2u8; 8]);
            hdr.extend_from_slice(&[PL_SKF, 0x20, EXCH_IKE_AUTH, FLAG_RESPONSE]);
            hdr.extend_from_slice(&1u32.to_be_bytes());
            hdr.extend_from_slice(&(tot_len as u32).to_be_bytes());
            hdr.push(if num == 1 { first_inner } else { PL_NONE });
            hdr.push(0);
            hdr.extend_from_slice(&(skf_len as u16).to_be_bytes());
            hdr.extend_from_slice(&num.to_be_bytes());
            hdr.extend_from_slice(&total.to_be_bytes());
            let wire = ike_r.sk_ei.seal_payload(&rng, &hdr, chunk, None).unwrap();
            let mut pkt = hdr;
            pkt.extend_from_slice(&wire);
            result = parse_encrypted_message(&pkt, &ike_i, &mut reass).unwrap();
        }
        let parsed = result.expect("reassembled after 2 fragments");
        assert_eq!(parsed.payloads.len(), 1);
        assert_eq!(
            parsed.payloads[0],
            (PL_NOTIFY, vec![0, 0, 0, 1, 0xaa, 0xbb])
        );
    }

    #[test]
    fn aes_cbc_and_chacha_esp_roundtrip() {
        let rng = SystemRandom::new();
        for (spec, integ) in [
            (CipherSpec::AesGcm256, None),
            (CipherSpec::ChaCha20Poly1305, None),
            (CipherSpec::AesCbc256, Some(IntegAlg::HmacSha256_128)),
        ] {
            let ike = IkeSaKeys::derive(
                [9u8; 8],
                [8u8; 8],
                b"ni",
                b"nr",
                b"dh",
                PrfAlg::HmacSha256,
                spec,
                integ,
            )
            .unwrap();
            let (tx, rx) = derive_child_keys(&ike, b"ni", b"nr", spec, integ).unwrap();
            let aad = [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1];
            let wire = tx.seal_payload(&rng, &aad, b"hello-esp", Some(4)).unwrap();
            assert!(
                rx.open_payload(&aad, &wire, true).is_err(),
                "tx/rx keys must be distinct"
            );
            let (plain, nh) = tx.open_payload(&aad, &wire, true).unwrap();
            assert_eq!(nh, 4);
            assert_eq!(plain, b"hello-esp");
            let wire_r = rx.seal_payload(&rng, &aad, b"reply-esp", Some(4)).unwrap();
            let (plain_r, nh_r) = rx.open_payload(&aad, &wire_r, true).unwrap();
            assert_eq!(nh_r, 4);
            assert_eq!(plain_r, b"reply-esp");
        }
    }

    #[tokio::test]
    async fn full_ikev2_e2e_handshake_and_socks5_echo_via_natt_loopback() {
        // Test full handshake (port 500 blocked -> UDP/4500 Non-ESP fallback,
        // DH Group 19, SKF fragment reassembly, EAP-MSCHAPv2, and ESP-in-UDP TCP SOCKS5).
        let (server_cert_der, server_kp_der, root_ta) = gen_test_cert();
        let (echo_addr, echo_task) = spawn_echo_server().await;

        let natt_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_ike = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let natt_port = natt_srv.local_addr().unwrap().port();
        let dead_port = dead_ike.local_addr().unwrap().port();

        let srv_task = tokio::spawn(run_mock_ike_responder(
            natt_srv,
            server_cert_der,
            server_kp_der,
            "user1",
            "pass123",
            "vpn.test.local",
            Ipv4Addr::new(100, 64, 9, 2),
            echo_addr.port(),
        ));

        let client_udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let cfg = IkeConfig {
            server: Ipv4Addr::LOCALHOST,
            remote_id: "vpn.test.local".into(),
            username: "user1".into(),
            password: "pass123".into(),
            dns: "10.255.255.1".into(),
        };
        let hs = handshake_with_roots(
            &client_udp,
            &cfg,
            dead_port,
            natt_port,
            Some(std::slice::from_ref(&root_ta)),
        )
        .await
        .expect("handshake succeeds over UDP/4500 fallback with SKF");
        assert_eq!(hs.tunnel_ip, Ipv4Addr::new(100, 64, 9, 2));

        client_udp
            .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, natt_port)))
            .await
            .unwrap();
        let driver = IkeDriver {
            cfg_remote: SocketAddr::from((Ipv4Addr::LOCALHOST, natt_port)),
            ike_sa: hs.ike_sa,
            child_tx: hs.child_tx,
            child_rx: hs.child_rx,
            prev_child_rx: None,
            out_spi: hs.out_spi,
            in_spi: hs.in_spi,
            tx_seq: 1,
            rx_win: ReplayWindow::new(),
            prev_rx_win: ReplayWindow::new(),
            tx_msg_id: hs.next_msg_id,
            expected_rx_msg_id: hs.expected_rx_msg_id,
            last_keepalive: Instant::now(),
            last_rx_activity: Instant::now(),
            last_dpd_sent: None,
            dead: false,
            rng: SystemRandom::new(),
            frag_reass: FragReassembler::default(),
            dpd_ack_dirty: false,
        };
        let user = TunnelUser::spawn(
            driver,
            client_udp,
            hs.tunnel_ip,
            Ipv4Addr::new(10, 255, 255, 1),
            1380,
        )
        .await
        .unwrap();
        let ike_user = IkeUser(user);

        // SOCKS5 CONNECT through smoltcp -> IkeDriver ESP -> mock responder -> TCP echo!
        let mut s = TcpStream::connect(ike_user.socks).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 0]);
        let mut req = vec![5, 1, 0, 1, 1, 2, 3, 4];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        s.write_all(b"ping-ikev2").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-ikev2");
        assert!(ike_user.stats.tx.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(ike_user.stats.rx.load(std::sync::atomic::Ordering::Relaxed) > 0);

        drop(s);
        ike_user.stop();
        srv_task.abort();
        echo_task.abort();
        drop(dead_ike);
    }

    async fn spawn_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let t = tokio::spawn(async move {
            loop {
                if let Ok((mut c, _)) = ln.accept().await {
                    tokio::spawn(async move {
                        let mut b = [0u8; 1024];
                        while let Ok(n) = c.read(&mut b).await {
                            if n == 0 || c.write_all(&b[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });
        (addr, t)
    }

    fn gen_test_cert() -> (Vec<u8>, Vec<u8>, rustls_pki_types::TrustAnchor<'static>) {
        // Two-tier P-256 test PKI (Root CA -> End-Entity SAN=vpn.test.local) for rustls-webpki.
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = SystemRandom::new();

        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut o = vec![tag];
            if body.len() < 128 {
                o.push(body.len() as u8);
            } else {
                let mut lb = Vec::new();
                let mut n = body.len();
                while n > 0 {
                    lb.push((n & 0xff) as u8);
                    n >>= 8;
                }
                lb.reverse();
                o.push(0x80 | lb.len() as u8);
                o.extend_from_slice(&lb);
            }
            o.extend_from_slice(body);
            o
        }
        fn name_cn(cn_str: &[u8]) -> Vec<u8> {
            der_tlv(
                0x30,
                &[&der_tlv(
                    0x31,
                    &der_tlv(
                        0x30,
                        &[
                            &[0x06, 0x03, 0x55, 0x04, 0x03][..],
                            &der_tlv(0x0c, cn_str)[..],
                        ]
                        .concat(),
                    ),
                )[..]]
                .concat(),
            )
        }
        fn make_spki(pub_bytes: &[u8]) -> Vec<u8> {
            let spki_alg = der_tlv(
                0x30,
                &[
                    &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
                    &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
                ]
                .concat(),
            );
            let mut bs = vec![0x00];
            bs.extend_from_slice(pub_bytes);
            der_tlv(0x30, &[spki_alg, der_tlv(0x03, &bs)].concat())
        }

        let oid_sha256_ecdsa = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let alg_id = der_tlv(0x30, &oid_sha256_ecdsa);
        let validity = der_tlv(
            0x30,
            &[
                &der_tlv(0x17, b"250101000000Z")[..],
                &der_tlv(0x17, b"350101000000Z")[..],
            ]
            .concat(),
        );

        // 1) Self-signed Root CA
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ca_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();
        let ca_name = name_cn(b"Sepehr Test Root CA");
        let ca_bc = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x13][..],
                &[0x01, 0x01, 0xff][..],
                &der_tlv(0x04, &der_tlv(0x30, &[0x01, 0x01, 0xff]))[..],
            ]
            .concat(),
        );
        let ca_ku = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x0f][..],
                &[0x01, 0x01, 0xff][..],
                &der_tlv(0x04, &[0x03, 0x02, 0x01, 0x06])[..], // keyCertSign
            ]
            .concat(),
        );
        let ca_tbs = der_tlv(
            0x30,
            &[
                &der_tlv(0xa0, &[0x02, 0x01, 0x02])[..],
                &[0x02, 0x01, 0x01][..],
                &alg_id[..],
                &ca_name[..],
                &validity[..],
                &ca_name[..],
                &make_spki(ca_kp.public_key().as_ref())[..],
                &der_tlv(0xa3, &der_tlv(0x30, &[ca_bc, ca_ku].concat()))[..],
            ]
            .concat(),
        );
        let ca_sig = ca_kp.sign(&rng, &ca_tbs).unwrap();
        let mut ca_sig_bs = vec![0x00];
        ca_sig_bs.extend_from_slice(ca_sig.as_ref());
        let ca_der = der_tlv(
            0x30,
            &[ca_tbs, alg_id.clone(), der_tlv(0x03, &ca_sig_bs)].concat(),
        );
        let leaked: &'static [u8] = Box::leak(ca_der.into_boxed_slice());
        let ta = webpki::anchor_from_trusted_cert(&CertificateDer::from(leaked))
            .unwrap()
            .to_owned();

        // 2) Leaf End-Entity cert signed by Root CA (CA:false)
        let ee_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ee_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ee_pkcs8.as_ref(), &rng)
                .unwrap();
        let ee_name = name_cn(b"vpn.test.local");
        let san_ext = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x11][..],
                &der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x82, b"vpn.test.local")))[..],
            ]
            .concat(),
        );
        let ee_bc = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x13][..],
                &[0x01, 0x01, 0xff][..],
                &der_tlv(0x04, &der_tlv(0x30, &[]))[..], // CA:false
            ]
            .concat(),
        );
        let ee_ku = der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x1d, 0x0f][..],
                &[0x01, 0x01, 0xff][..],
                &der_tlv(0x04, &[0x03, 0x02, 0x07, 0x80])[..], // digitalSignature
            ]
            .concat(),
        );
        let ee_tbs = der_tlv(
            0x30,
            &[
                &der_tlv(0xa0, &[0x02, 0x01, 0x02])[..],
                &[0x02, 0x01, 0x02][..],
                &alg_id[..],
                &ca_name[..],
                &validity[..],
                &ee_name[..],
                &make_spki(ee_kp.public_key().as_ref())[..],
                &der_tlv(0xa3, &der_tlv(0x30, &[san_ext, ee_bc, ee_ku].concat()))[..],
            ]
            .concat(),
        );
        let ee_sig = ca_kp.sign(&rng, &ee_tbs).unwrap();
        let mut ee_sig_bs = vec![0x00];
        ee_sig_bs.extend_from_slice(ee_sig.as_ref());
        let ee_der = der_tlv(0x30, &[ee_tbs, alg_id, der_tlv(0x03, &ee_sig_bs)].concat());

        (ee_der, ee_pkcs8.as_ref().to_vec(), ta)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_mock_ike_responder(
        sock: UdpSocket,
        cert_der: Vec<u8>,
        pkcs8: Vec<u8>,
        expect_user: &str,
        expect_pass: &str,
        remote_id: &str,
        assign_ip: Ipv4Addr,
        echo_port: u16,
    ) {
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng).unwrap();
        let mut buf = vec![0u8; 4096];

        // 1) IKE_SA_INIT on NAT-T UDP/4500
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let req1 = &buf[4..n];
        let (spi_i, _, fp, _, _, _, _) = parse_ike_header(req1).unwrap();
        let p1 = parse_payload_chain(fp, &req1[28..]).unwrap();
        let ke_i = p1
            .iter()
            .find(|(t, _)| *t == PL_KE)
            .map(|(_, b)| b.as_slice())
            .unwrap();
        let ni = p1
            .iter()
            .find(|(t, _)| *t == PL_NONCE)
            .map(|(_, b)| b.clone())
            .unwrap();

        let spi_r = [0xa1u8; 8];
        let mut nr = [0u8; 32];
        rng.fill(&mut nr).unwrap();
        let dh_r = DhPrivate::generate(&rng, DH_ECP_256).unwrap();
        let ke_r_bytes = dh_r.ke_payload();
        let shared = dh_r.compute_shared(ke_i).unwrap();

        let mut t1 = Vec::new();
        push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(256));
        push_transform(&mut t1, false, TR_PRF, PRF_HMAC_SHA2_256, None);
        push_transform(&mut t1, true, TR_DH, DH_ECP_256, None);
        let sa_choice = wrap_proposal(true, 1, PROTO_IKE, &[], &t1);

        let mut pwr = PayloadWriter::new();
        pwr.push(PL_SA, &sa_choice);
        pwr.push(PL_KE, &ke_r_bytes);
        pwr.push(PL_NONCE, &nr);
        let (rfp, rbody) = pwr.finish(PL_SA);
        let mut resp1 = Vec::new();
        resp1.extend_from_slice(&spi_i);
        resp1.extend_from_slice(&spi_r);
        resp1.extend_from_slice(&[rfp, 0x20, EXCH_IKE_SA_INIT, FLAG_RESPONSE]);
        resp1.extend_from_slice(&0u32.to_be_bytes());
        resp1.extend_from_slice(&((28 + rbody.len()) as u32).to_be_bytes());
        resp1.extend_from_slice(&rbody);
        sock.send_to(&wrap_non_esp(&resp1), peer).await.unwrap();

        let mut ike_srv = IkeSaKeys::derive(
            spi_i,
            spi_r,
            &ni,
            &nr,
            &shared,
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm256,
            None,
        )
        .unwrap();
        std::mem::swap(&mut ike_srv.sk_ei, &mut ike_srv.sk_er);
        std::mem::swap(&mut ike_srv.sk_pi, &mut ike_srv.sk_pr);

        async fn recv_msg(
            sock: &UdpSocket,
            ike_srv: &IkeSaKeys,
        ) -> (u32, Vec<(u8, Vec<u8>)>, SocketAddr) {
            let mut b = vec![0u8; 4096];
            let (n, p) = sock.recv_from(&mut b).await.unwrap();
            let pkt = &b[4..n];
            let (_, _, _first_pl, _, _, mid, _tlen) = parse_ike_header(pkt).unwrap();
            let sk_len = u16::from_be_bytes([pkt[30], pkt[31]]) as usize;
            let aad = &pkt[..32];
            let next_inner = pkt[28];
            let (pt, _) = ike_srv
                .sk_er
                .open_payload(aad, &pkt[32..28 + sk_len], false)
                .unwrap();
            (mid, parse_payload_chain(next_inner, &pt).unwrap(), p)
        }

        #[allow(clippy::too_many_arguments)]
        async fn send_skf_resp(
            sock: &UdpSocket,
            ike_srv: &IkeSaKeys,
            spi_i: [u8; 8],
            spi_r: [u8; 8],
            mid: u32,
            first_inner: u8,
            body: Vec<u8>,
            peer: SocketAddr,
        ) {
            let rng = SystemRandom::new();
            let split = body.len() / 2;
            let chunks = [&body[..split], &body[split..]];
            for (i, c) in chunks.iter().enumerate() {
                let num = (i + 1) as u16;
                let total = chunks.len() as u16;
                let rem = (c.len() + 1) % 4;
                let pad = if rem == 0 { 0 } else { 4 - rem };
                let skf_len = 8 + 8 + c.len() + pad + 1 + 16;
                let tot = 28 + skf_len;
                let mut h = Vec::new();
                h.extend_from_slice(&spi_i);
                h.extend_from_slice(&spi_r);
                h.extend_from_slice(&[PL_SKF, 0x20, EXCH_IKE_AUTH, FLAG_RESPONSE]);
                h.extend_from_slice(&mid.to_be_bytes());
                h.extend_from_slice(&(tot as u32).to_be_bytes());
                h.push(if num == 1 { first_inner } else { PL_NONE });
                h.push(0);
                h.extend_from_slice(&(skf_len as u16).to_be_bytes());
                h.extend_from_slice(&num.to_be_bytes());
                h.extend_from_slice(&total.to_be_bytes());
                let wire = ike_srv.sk_ei.seal_payload(&rng, &h, c, None).unwrap();
                let mut pkt = h;
                pkt.extend_from_slice(&wire);
                sock.send_to(&wrap_non_esp(&pkt), peer).await.unwrap();
            }
        }

        // 2) Receive IKE_AUTH 1 -> send IDr + CERT + AUTH + EAP(MSCHAPv2 Challenge) via 2 SKF fragments!
        let (mid1, req_p1, peer) = recv_msg(&sock, &ike_srv).await;
        let idi = req_p1.iter().find(|(t, _)| *t == PL_IDI).unwrap().1.clone();
        let sa_req = req_p1.iter().find(|(t, _)| *t == PL_SA).unwrap().1.clone();
        let in_spi_client: [u8; 4] = sa_req[8..12].try_into().unwrap();

        let idr = {
            let mut b = vec![2, 0, 0, 0];
            b.extend_from_slice(remote_id.as_bytes());
            b
        };
        let mut signed_oct = Vec::new();
        signed_oct.extend_from_slice(&resp1);
        signed_oct.extend_from_slice(&ni);
        signed_oct.extend_from_slice(&prf(PrfAlg::HmacSha256, &ike_srv.sk_pi, &idr));
        let sig = kp.sign(&rng, &signed_oct).unwrap();
        let alg_id_asn = [
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];
        let mut auth_b = vec![AUTH_DIGITAL_SIGNATURE, 0, 0, 0, alg_id_asn.len() as u8];
        auth_b.extend_from_slice(&alg_id_asn);
        auth_b.extend_from_slice(sig.as_ref());
        let mut cert_b = vec![4u8];
        cert_b.extend_from_slice(&cert_der);

        let auth_chal = [0x5au8; 16];
        let mut eap_chal = vec![
            EAP_REQUEST,
            1,
            0,
            26,
            EAP_TYPE_MSCHAPV2,
            MSCHAPV2_CHALLENGE,
            1,
            0,
            21,
            16,
        ];
        eap_chal.extend_from_slice(&auth_chal);

        let mut pwa = PayloadWriter::new();
        pwa.push(PL_IDR, &idr);
        pwa.push(PL_CERT, &cert_b);
        pwa.push(PL_AUTH, &auth_b);
        pwa.push(PL_EAP, &eap_chal);
        let (fa, ba) = pwa.finish(PL_IDR);
        send_skf_resp(&sock, &ike_srv, spi_i, spi_r, mid1, fa, ba, peer).await;

        // 3) Receive MSCHAPv2 Response -> verify NT-Resp -> send MSCHAPv2 Success
        let (mid2, req_p2, peer) = recv_msg(&sock, &ike_srv).await;
        let eap_r = &req_p2.iter().find(|(t, _)| *t == PL_EAP).unwrap().1;
        let peer_chal: [u8; 16] = eap_r[10..26].try_into().unwrap();
        let got_nt: [u8; 24] = eap_r[34..58].try_into().unwrap();
        let exp_nt = mschapv2_nt_response(&auth_chal, &peer_chal, expect_user, expect_pass);
        assert_eq!(got_nt, exp_nt);
        let msk = mschapv2_derive_msk(expect_pass, &got_nt);
        let s_str = mschapv2_authenticator_response(
            expect_pass,
            &got_nt,
            &peer_chal,
            &auth_chal,
            expect_user,
        );
        let mut eap_succ_ms = vec![EAP_REQUEST, 2];
        eap_succ_ms.extend_from_slice(&((9 + s_str.len()) as u16).to_be_bytes());
        eap_succ_ms.extend_from_slice(&[EAP_TYPE_MSCHAPV2, MSCHAPV2_SUCCESS, 1]);
        eap_succ_ms.extend_from_slice(&((4 + s_str.len()) as u16).to_be_bytes());
        eap_succ_ms.extend_from_slice(s_str.as_bytes());
        let mut pwb = PayloadWriter::new();
        pwb.push(PL_EAP, &eap_succ_ms);
        let (fb, bb) = pwb.finish(PL_EAP);
        let mut r2 = ike_srv
            .encrypt_ike_message(&rng, EXCH_IKE_AUTH, FLAG_RESPONSE, mid2, fb, &bb)
            .unwrap();
        sock.send_to(&wrap_non_esp(&r2), peer).await.unwrap();
        let _ = &mut r2;

        // 4) Receive MSCHAPv2 Success Ack -> send EAP Success
        let (mid3, _, peer) = recv_msg(&sock, &ike_srv).await;
        let mut pwc = PayloadWriter::new();
        pwc.push(PL_EAP, &[EAP_SUCCESS, 3, 0, 4]);
        let (fc, bc) = pwc.finish(PL_EAP);
        let r3 = ike_srv
            .encrypt_ike_message(&rng, EXCH_IKE_AUTH, FLAG_RESPONSE, mid3, fc, &bc)
            .unwrap();
        sock.send_to(&wrap_non_esp(&r3), peer).await.unwrap();

        // 5) Receive client MSK AUTH -> verify + send final AUTH + Child SA + TSi/TSr + CP(ip4)
        let (mid4, req_p4, peer) = recv_msg(&sock, &ike_srv).await;
        let _ = (idi, req_p4);
        let auth_key = prf(PrfAlg::HmacSha256, &msk, b"Key Pad for IKEv2");
        let srv_final_mac = prf(PrfAlg::HmacSha256, &auth_key, &signed_oct);
        let mut f_auth = vec![AUTH_SHARED_KEY_MIC, 0, 0, 0];
        f_auth.extend_from_slice(&srv_final_mac);
        let mut tc = Vec::new();
        push_transform(&mut tc, false, TR_ENCR, ENCR_AES_GCM_16, Some(256));
        push_transform(&mut tc, true, TR_ESN, 0, None);
        let srv_child_spi = [0xc1, 0xc2, 0xc3, 0xc4];
        let child_sa_resp = wrap_proposal(true, 1, PROTO_ESP, &srv_child_spi, &tc);
        let mut cp_rep = vec![CFG_REPLY, 0, 0, 0, 0, ATTR_INTERNAL_IP4_ADDRESS as u8, 0, 4];
        cp_rep.extend_from_slice(&assign_ip.octets());

        let mut pwd = PayloadWriter::new();
        pwd.push(PL_AUTH, &f_auth);
        pwd.push(PL_SA, &child_sa_resp);
        pwd.push(PL_TSI, &build_ts_all_ipv4());
        pwd.push(PL_TSR, &build_ts_all_ipv4());
        pwd.push(PL_CP, &cp_rep);
        let (fd, bd) = pwd.finish(PL_AUTH);
        let r4 = ike_srv
            .encrypt_ike_message(&rng, EXCH_IKE_AUTH, FLAG_RESPONSE, mid4, fd, &bd)
            .unwrap();
        sock.send_to(&wrap_non_esp(&r4), peer).await.unwrap();

        // Derive server Child SA keys (Notice: client TX = server RX!)
        let (srv_rx, srv_tx) =
            derive_child_keys(&ike_srv, &ni, &nr, CipherSpec::AesGcm256, None).unwrap();

        // 6) Relay ESP TCP-over-IPv4 packets between client and localhost echo_port!
        let mut tcp: Option<TcpStream> = None;
        let mut tx_seq = 1u32;
        let mut local_seq = 9000u32;
        let mut peer_seq = 0u32;
        let mut ip_id = 1u16;
        loop {
            let (n, p) = sock.recv_from(&mut buf).await.unwrap();
            let raw = &buf[..n];
            if raw == [0xff] || (raw.len() >= 4 && raw[..4] == [0, 0, 0, 0]) {
                continue;
            }
            if raw.len() < 12 || raw[..4] != srv_child_spi {
                continue;
            }
            let Ok((ip, nh)) = srv_rx.open_payload(&raw[..8], &raw[8..], true) else {
                continue;
            };
            if nh != 4 || ip.len() < 40 || ip[9] != 6 {
                continue;
            }
            let ihl = ((ip[0] & 0x0f) * 4) as usize;
            let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            let seg = &ip[ihl..];
            let src_port = u16::from_be_bytes([seg[0], seg[1]]);
            let dst_port = u16::from_be_bytes([seg[2], seg[3]]);
            let thl = ((seg[12] >> 4) * 4) as usize;
            let tcp_flags = seg[13];
            let pseq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
            let payload = &seg[thl..];

            let mut send_esp_tcp = |srv_tx: &DirCipher,
                                    tx_seq: &mut u32,
                                    flags: u8,
                                    seq: u32,
                                    ack: u32,
                                    data: &[u8]| {
                let mut pkt = vec![0u8; 40 + data.len()];
                pkt[0] = 0x45;
                let tlen = (40 + data.len()) as u16;
                pkt[2..4].copy_from_slice(&tlen.to_be_bytes());
                pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
                ip_id = ip_id.wrapping_add(1);
                pkt[8] = 64;
                pkt[9] = 6;
                pkt[12..16].copy_from_slice(&dst_ip.octets());
                pkt[16..20].copy_from_slice(&src_ip.octets());
                let cks = ipv4_cksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&cks.to_be_bytes());
                pkt[20..22].copy_from_slice(&dst_port.to_be_bytes());
                pkt[22..24].copy_from_slice(&src_port.to_be_bytes());
                pkt[24..28].copy_from_slice(&seq.to_be_bytes());
                pkt[28..32].copy_from_slice(&ack.to_be_bytes());
                pkt[32] = 0x50;
                pkt[33] = flags;
                pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
                pkt[40..].copy_from_slice(data);
                let tcks = tcp_cksum(&dst_ip.octets(), &src_ip.octets(), &pkt[20..]);
                pkt[36..38].copy_from_slice(&tcks.to_be_bytes());
                let s = *tx_seq;
                *tx_seq += 1;
                let mut aad = [0u8; 8];
                aad[..4].copy_from_slice(&in_spi_client);
                aad[4..].copy_from_slice(&s.to_be_bytes());
                let wire = srv_tx.seal_payload(&rng, &aad, &pkt, Some(4)).unwrap();
                let mut esp = Vec::with_capacity(8 + wire.len());
                esp.extend_from_slice(&aad);
                esp.extend_from_slice(&wire);
                esp
            };

            if (tcp_flags & 0x02) != 0 {
                tcp = Some(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, echo_port))
                        .await
                        .unwrap(),
                );
                peer_seq = pseq.wrapping_add(1);
                let esp = send_esp_tcp(&srv_tx, &mut tx_seq, 0x12, local_seq, peer_seq, &[]);
                local_seq = local_seq.wrapping_add(1);
                sock.send_to(&esp, p).await.unwrap();
            } else if !payload.is_empty() {
                if let Some(ref mut c) = tcp {
                    c.write_all(payload).await.unwrap();
                    let mut r = vec![0u8; payload.len()];
                    c.read_exact(&mut r).await.unwrap();
                    peer_seq = peer_seq.wrapping_add(payload.len() as u32);
                    let esp = send_esp_tcp(&srv_tx, &mut tx_seq, 0x18, local_seq, peer_seq, &r);
                    local_seq = local_seq.wrapping_add(r.len() as u32);
                    sock.send_to(&esp, p).await.unwrap();
                }
            }
        }
    }

    fn ipv4_cksum(hdr: &[u8]) -> u16 {
        let mut s = 0u32;
        for ch in hdr.as_chunks::<2>().0 {
            s += u16::from_be_bytes(*ch) as u32;
        }
        while (s >> 16) != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    fn tcp_cksum(src: &[u8; 4], dst: &[u8; 4], seg: &[u8]) -> u16 {
        let mut s = 0u32;
        for ch in src
            .as_chunks::<2>()
            .0
            .iter()
            .chain(dst.as_chunks::<2>().0.iter())
        {
            s += u16::from_be_bytes(*ch) as u32;
        }
        s += 6u32 + seg.len() as u32;
        let mut i = 0;
        while i + 1 < seg.len() {
            s += u16::from_be_bytes([seg[i], seg[i + 1]]) as u32;
            i += 2;
        }
        if i < seg.len() {
            s += (seg[i] as u32) << 8;
        }
        while (s >> 16) != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
}
