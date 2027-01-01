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
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};
use zeroize::{Zeroize, Zeroizing};

use crate::ikecrypto::{
    constant_time_eq, modp2048_pub, modp2048_shared, mschapv2_authenticator_response,
    mschapv2_derive_msk, mschapv2_nt_response, prf, prf_plus, AesCbcKey, IntegAlg, PrfAlg,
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
const DPD_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const DPD_DEAD_AFTER: Duration = Duration::from_secs(135);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ESP_SEQ: u32 = u32::MAX - 1_000_000;
const MAX_IKE_MSG_ID: u32 = u32::MAX - 16;
const MAX_FRAG_COUNT: u16 = 64;
const MAX_FRAG_BYTES: usize = 64 * 1024;
const MAX_EAP_STEPS: usize = 8;
const MAX_INIT_RETRIES: usize = 3;
const REPLAY_WORDS: usize = 16; // 1024-bit sliding bitmap (RFC 6479 style)
const REPLAY_BITS: u32 = (REPLAY_WORDS * 64) as u32;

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
const NOTIFY_COOKIE: u16 = 16390;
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
        Self::start_with_dns_override(cfg, dns, mtu, false).await
    }

    /// Start an IKEv2 + ESP-in-UDP session; when `prefer_user_dns` is `true`, `dns` overrides
    /// any `INTERNAL_IP4_DNS` returned by the server.
    pub async fn start_with_dns_override(
        cfg: &IkeConfig,
        dns: Ipv4Addr,
        mtu: usize,
        prefer_user_dns: bool,
    ) -> Result<IkeUser> {
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        wgudp::tune_udp_socket(&udp, UDP_SOCK_BUF);
        #[cfg(windows)]
        crate::winnet::bind_udp_to_physical(&udp, cfg.server);
        // Clamp effective tunnel MTU <= 1320 so ESP+UDP outer datagrams avoid mobile/PPPoE fragmentation.
        let max_mtu = mtu.min(1320);
        let hs = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&udp, cfg, dns))
            .await
            .map_err(|_| {
                anyhow!(
                    "IKEv2 handshake timed out after {}s",
                    HANDSHAKE_TIMEOUT.as_secs()
                )
            })??;
        let peer_addr = SocketAddr::from((cfg.server, NATT_PORT));
        udp.connect(peer_addr).await?;
        let tunnel_ip = hs.tunnel_ip;
        let eff_dns = if prefer_user_dns {
            dns
        } else {
            hs.server_dns.unwrap_or(dns)
        };
        let driver = IkeDriver {
            ike_sa: hs.ike_sa,
            child_rx: hs.child_rx,
            child_tx: hs.child_tx,
            prev_child_rx: None,
            out_spi: hs.out_spi,
            in_spi: hs.in_spi,
            prev_out_spi: None,
            tx_seq: 1,
            rx_win: ReplayWindow::new(),
            prev_rx_win: ReplayWindow::new(),
            tx_msg_id: hs.next_msg_id,
            expected_rx_msg_id: hs.expected_rx_msg_id,
            last_rx_reply: None,
            pending_dpd: None,
            last_keepalive: Instant::now(),
            last_rx_activity: Instant::now(),
            last_dpd_sent: None,
            dead: false,
            rng: SystemRandom::new(),
            frag_reass: FragReassembler::default(),
            hs_notified: false,
            last_decrypt_err_log: None,
        };
        let inner = TunnelUser::spawn(driver, udp, tunnel_ip, eff_dns, max_mtu).await?;
        log::info(
            TAG,
            &format!(
                "IKEv2 Child SA up ({}, IP {tunnel_ip}, UDP/{NATT_PORT}, DNS {eff_dns}, MTU {max_mtu})",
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

struct DirCipher {
    spec: CipherSpec,
    integ: Option<IntegAlg>,
    aead_key: Option<LessSafeKey>,
    cbc_key: Option<AesCbcKey>,
    hmac_key: Option<ring::hmac::Key>,
    salt: [u8; 4],
}

impl Drop for DirCipher {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

impl DirCipher {
    fn from_slices(
        spec: CipherSpec,
        integ: Option<IntegAlg>,
        enc_mat: &[u8],
        auth_mat: &[u8],
    ) -> Result<Self> {
        let mut salt = [0u8; 4];
        let (aead_key, cbc_key, hmac_key) = if spec.is_aead() {
            let klen = enc_mat.len().saturating_sub(4);
            if klen != 16 && klen != 32 {
                bail!("invalid AEAD key material len {}", enc_mat.len());
            }
            salt.copy_from_slice(&enc_mat[klen..]);
            let alg = match spec {
                CipherSpec::AesGcm128 => &AES_128_GCM,
                CipherSpec::AesGcm256 => &AES_256_GCM,
                CipherSpec::ChaCha20Poly1305 => &CHACHA20_POLY1305,
                _ => unreachable!(),
            };
            let uk = UnboundKey::new(alg, &enc_mat[..klen]).map_err(|_| anyhow!("bad AEAD key"))?;
            (Some(LessSafeKey::new(uk)), None, None)
        } else {
            let i = integ.context("missing INTEG for CBC")?;
            let ck = AesCbcKey::new(enc_mat)?;
            let hk = i.new_key(auth_mat);
            (None, Some(ck), Some(hk))
        };
        Ok(Self {
            spec,
            integ,
            aead_key,
            cbc_key,
            hmac_key,
            salt,
        })
    }

    /// Seal `inner` (handling IKE/ESP padding here).
    /// When `aead_counter` is `Some(seq)` and the cipher is AEAD, uses a deterministic 64-bit
    /// explicit IV instead of `getrandom` per packet (RFC 4106/7634 safe, eliminates birthday bound).
    fn seal_payload(
        &self,
        rng: &SystemRandom,
        aad: &[u8],
        inner: &[u8],
        trailer_byte: Option<u8>,
        aead_counter: Option<u64>,
    ) -> Result<Vec<u8>> {
        let bs = self.spec.block_size();
        let extra = if trailer_byte.is_some() { 2 } else { 1 };
        let rem = (inner.len() + extra) % bs;
        let pad_len = if rem == 0 { 0 } else { bs - rem };
        let pt_len = inner.len() + pad_len + extra;
        let iv_len = self.spec.iv_len();
        let icv_len = self.spec.icv_len(self.integ);

        let mut iv_buf = [0u8; 16];
        let iv = &mut iv_buf[..iv_len];
        if self.spec.is_aead() {
            if let Some(ctr) = aead_counter {
                iv.copy_from_slice(&ctr.to_be_bytes());
            } else {
                rng.fill(iv).map_err(|_| anyhow!("RNG failed"))?;
            }
        } else {
            rng.fill(iv).map_err(|_| anyhow!("RNG failed"))?;
        }

        let mut out = Vec::with_capacity(iv_len + pt_len + icv_len);
        out.extend_from_slice(iv);
        out.extend_from_slice(inner);
        for i in 1..=pad_len {
            out.push(if trailer_byte.is_some() { i as u8 } else { 0 });
        }
        out.push(pad_len as u8);
        if let Some(nh) = trailer_byte {
            out.push(nh);
        }

        if let Some(key) = &self.aead_key {
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.salt);
            n[4..].copy_from_slice(&iv_buf[..8]);
            // Seal the plaintext slice in place (after IV) and append tag.
            let mut tail = out.split_off(iv_len);
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(n),
                Aad::from(aad),
                &mut tail,
            )
            .map_err(|_| anyhow!("AEAD seal failed"))?;
            out.extend_from_slice(&tail);
            Ok(out)
        } else {
            let ck = self.cbc_key.as_ref().context("missing CBC key")?;
            let hk = self.hmac_key.as_ref().context("missing HMAC key")?;
            let integ = self.integ.context("missing INTEG for CBC")?;
            let iv16: [u8; 16] = iv_buf;
            ck.encrypt_in_place(&iv16, &mut out[iv_len..])?;
            let mut mac_input = Vec::with_capacity(aad.len() + out.len());
            mac_input.extend_from_slice(aad);
            mac_input.extend_from_slice(&out);
            let icv = integ.sign_with_key(hk, &mac_input);
            out.extend_from_slice(&icv[..icv_len]);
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

        let mut buf = if let Some(key) = &self.aead_key {
            let mut n = [0u8; 12];
            n[..4].copy_from_slice(&self.salt);
            n[4..].copy_from_slice(iv);
            let mut ct = body.to_vec();
            let pt_len = key
                .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut ct)
                .map_err(|_| anyhow!("AEAD authentication failed"))?
                .len();
            ct.truncate(pt_len);
            ct
        } else {
            let ck = self.cbc_key.as_ref().context("missing CBC key")?;
            let hk = self.hmac_key.as_ref().context("missing HMAC key")?;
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
            if !integ.verify_with_key(hk, &mac_input, got_icv) {
                bail!("CBC HMAC mismatch");
            }
            let mut pt = ct.to_vec();
            ck.decrypt_in_place(&iv16, &mut pt)?;
            pt
        };

        if has_esp_trailer {
            if buf.len() < 2 {
                bail!("ESP plaintext too short");
            }
            let next_hdr = buf[buf.len() - 1];
            let pad_len = buf[buf.len() - 2] as usize;
            if pad_len + 2 > buf.len() {
                bail!("invalid ESP pad length {pad_len}");
            }
            buf.truncate(buf.len() - 2 - pad_len);
            Ok((buf, next_hdr))
        } else {
            if buf.is_empty() {
                bail!("empty IKE SK plaintext");
            }
            let pad_len = buf[buf.len() - 1] as usize;
            if pad_len + 1 > buf.len() {
                bail!("invalid IKE pad length {pad_len}");
            }
            buf.truncate(buf.len() - 1 - pad_len);
            Ok((buf, 0))
        }
    }
}

struct IkeSaKeys {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    prf: PrfAlg,
    enc_spec: CipherSpec,
    integ: Option<IntegAlg>,
    sk_d: Zeroizing<Vec<u8>>,
    sk_pi: Zeroizing<Vec<u8>>,
    sk_pr: Zeroizing<Vec<u8>>,
    sk_ei: DirCipher,
    sk_er: DirCipher,
    tx_iv_ctr: AtomicU64,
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
        let km = prf_plus(prf_alg, &skeyseed, &seed, total)?;

        let mut pos = 0;
        let take = |pos: &mut usize, n: usize| -> &[u8] {
            let s = &km[*pos..*pos + n];
            *pos += n;
            s
        };
        let sk_d = Zeroizing::new(take(&mut pos, p_len).to_vec());
        let sk_ai = take(&mut pos, a_len);
        let sk_ar = take(&mut pos, a_len);
        let sk_ei_k = take(&mut pos, e_len);
        let sk_er_k = take(&mut pos, e_len);
        let sk_pi = Zeroizing::new(take(&mut pos, p_len).to_vec());
        let sk_pr = Zeroizing::new(take(&mut pos, p_len).to_vec());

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
            tx_iv_ctr: AtomicU64::new(1),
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
        if sk_overhead > u16::MAX as usize {
            bail!("IKE SK payload exceeds u16 length ({sk_overhead})");
        }
        let total_len = 28 + sk_overhead;
        if total_len > u32::MAX as usize {
            bail!("IKE message exceeds u32 length");
        }

        let mut hdr = Vec::with_capacity(32);
        hdr.extend_from_slice(&self.spi_i);
        hdr.extend_from_slice(&self.spi_r);
        hdr.push(PL_SK);
        hdr.push(0x20); // IKEv2 2.0
        hdr.push(exch);
        hdr.push(flags);
        hdr.extend_from_slice(&msg_id.to_be_bytes());
        hdr.extend_from_slice(&(total_len as u32).to_be_bytes());
        hdr.push(first_inner);
        hdr.push(0x00);
        hdr.extend_from_slice(&(sk_overhead as u16).to_be_bytes());

        let ctr = self.tx_iv_ctr.fetch_add(1, Ordering::Relaxed);
        let wire = self
            .sk_ei
            .seal_payload(rng, &hdr, inner_body, None, Some(ctr))?;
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
    let mut seed = Zeroizing::new(Vec::with_capacity(ni.len() + nr.len()));
    seed.extend_from_slice(ni);
    seed.extend_from_slice(nr);

    let e_len = spec.keymat_len();
    let a_len = if spec.is_aead() {
        0
    } else {
        integ.context("CBC Child SA needs INTEG")?.key_len()
    };
    let km = prf_plus(ike.prf, &ike.sk_d, &seed, 2 * (e_len + a_len))?;
    let tx = DirCipher::from_slices(spec, integ, &km[..e_len], &km[e_len..e_len + a_len])?;
    let rx_off = e_len + a_len;
    let rx = DirCipher::from_slices(
        spec,
        integ,
        &km[rx_off..rx_off + e_len],
        &km[rx_off + e_len..off_end(rx_off, e_len, a_len)],
    )?;
    Ok((tx, rx))
}

fn off_end(off: usize, e_len: usize, a_len: usize) -> usize {
    off + e_len + a_len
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
        let critical = (data[off + 1] & 0x80) != 0;
        let plen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if plen < 4 || off + plen > data.len() {
            bail!("invalid IKE payload length {plen}");
        }
        let known = matches!(
            first,
            PL_SA
                | PL_KE
                | PL_IDI
                | PL_IDR
                | PL_CERT
                | PL_AUTH
                | PL_NONCE
                | PL_NOTIFY
                | PL_DELETE
                | PL_TSI
                | PL_TSR
                | PL_SK
                | PL_CP
                | PL_EAP
                | PL_SKF
        );
        if critical && !known {
            bail!("unsupported critical IKE payload type {first}");
        }
        out.push((first, data[off + 4..off + plen].to_vec()));
        off += plen;
        first = next;
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FragKey {
    msg_id: u32,
    exch: u8,
    is_resp: bool,
}

struct FragSlot {
    total: u16,
    first_inner: u8,
    bytes: usize,
    parts: BTreeMap<u16, Vec<u8>>,
    started: Instant,
}

#[derive(Default)]
struct FragReassembler {
    slots: BTreeMap<FragKey, FragSlot>,
}

impl FragReassembler {
    fn push(
        &mut self,
        msg_id: u32,
        exch: u8,
        is_resp: bool,
        num: u16,
        total: u16,
        first_inner: u8,
        plain: Vec<u8>,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        if total == 0 || total > MAX_FRAG_COUNT || num == 0 || num > total {
            bail!("invalid SKF fragment numbers {num}/{total}");
        }
        if num == 1 && first_inner == PL_NONE {
            bail!("SKF fragment 1 has PL_NONE inner payload type");
        }
        // Expire stale partial assemblies.
        let now = Instant::now();
        self.slots
            .retain(|_, s| now.duration_since(s.started) < Duration::from_secs(15));

        let key = FragKey {
            msg_id,
            exch,
            is_resp,
        };
        if !self.slots.contains_key(&key) && self.slots.len() >= 2 {
            // Evict oldest slot (bounded to 2 concurrent reassemblies).
            if let Some(oldest) = self
                .slots
                .iter()
                .min_by_key(|(_, s)| s.started)
                .map(|(k, _)| *k)
            {
                self.slots.remove(&oldest);
            }
        }
        let slot = self.slots.entry(key).or_insert_with(|| FragSlot {
            total,
            first_inner: 0,
            bytes: 0,
            parts: BTreeMap::new(),
            started: now,
        });
        if slot.total != total {
            *slot = FragSlot {
                total,
                first_inner: 0,
                bytes: 0,
                parts: BTreeMap::new(),
                started: now,
            };
        }
        if slot.parts.contains_key(&num) {
            return Ok(None); // ignore duplicate fragment
        }
        let new_bytes = slot.bytes.saturating_add(plain.len());
        if new_bytes > MAX_FRAG_BYTES {
            self.slots.remove(&key);
            bail!("SKF reassembly exceeded {MAX_FRAG_BYTES} bytes");
        }
        if num == 1 {
            slot.first_inner = first_inner;
        }
        slot.bytes = new_bytes;
        slot.parts.insert(num, plain);
        if slot.parts.len() == total as usize && slot.first_inner != PL_NONE {
            let mut slot = self.slots.remove(&key).unwrap();
            let mut combined = Vec::with_capacity(slot.bytes);
            for i in 1..=total {
                if let Some(p) = slot.parts.remove(&i) {
                    combined.extend_from_slice(&p);
                } else {
                    bail!("SKF missing fragment {i}/{total}");
                }
            }
            Ok(Some((slot.first_inner, combined)))
        } else {
            Ok(None)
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
    if pkt[17] != 0x20 {
        bail!("unexpected IKE version 0x{:02x}", pkt[17]);
    }
    if pkt[..8] != ike.spi_i || pkt[8..16] != ike.spi_r {
        bail!("unexpected IKE SPIs");
    }
    // RFC 7296 §2.2/§3.14: after IKE_SA_INIT, reject all unencrypted messages unconditionally.
    if first_pl != PL_SK && first_pl != PL_SKF {
        bail!("rejected unauthenticated plaintext IKE payload type {first_pl}");
    }
    let min_hdr = if first_pl == PL_SKF { 36 } else { 32 };
    if pkt.len() < min_hdr {
        bail!("truncated SK/SKF header ({} < {min_hdr})", pkt.len());
    }
    let sk_len = u16::from_be_bytes([pkt[30], pkt[31]]) as usize;
    if 28 + sk_len != total_len {
        bail!("SK payload length {sk_len} does not match IKE total_len {total_len}");
    }
    let (next_inner, plain) = ike.decrypt_ike_payload(pkt, first_pl, 28, sk_len)?;
    if first_pl == PL_SKF {
        let frag_num = u16::from_be_bytes([pkt[32], pkt[33]]);
        let total_frags = u16::from_be_bytes([pkt[34], pkt[35]]);
        let is_resp = (flags & FLAG_RESPONSE) != 0;
        if let Some((fi, full)) = reass.push(
            msg_id,
            exch,
            is_resp,
            frag_num,
            total_frags,
            next_inner,
            plain,
        )? {
            let payloads = parse_payload_chain(fi, &full)?;
            Ok(Some(ParsedMessage {
                exch,
                flags,
                msg_id,
                payloads,
            }))
        } else {
            Ok(None)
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
        let plen = 4usize.saturating_add(body.len());
        debug_assert!(plen <= u16::MAX as usize);
        let start = self.buf.len();
        self.buf.push(PL_NONE);
        self.buf.push(0x00);
        self.buf
            .extend_from_slice(&(plen.min(u16::MAX as usize) as u16).to_be_bytes());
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
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA2_256, None);
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA2_384, None);
    push_transform(&mut t2, false, TR_PRF, PRF_HMAC_SHA2_512, None);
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
    if let Some(g) = dh_group {
        push_transform(&mut t2, false, TR_DH, g, None);
    }
    push_transform(&mut t2, true, TR_ESN, 0, None);

    let mut sa = wrap_proposal(false, 1, PROTO_ESP, spi, &t1);
    sa.extend_from_slice(&wrap_proposal(true, 2, PROTO_ESP, spi, &t2));
    sa
}

/// Build an RFC 7296 §3.3 single-proposal Child SA response (exact `proposal_num`, one transform per type).
fn build_single_child_sa_payload(
    proposal_num: u8,
    spi: &[u8; 4],
    enc: CipherSpec,
    integ: Option<IntegAlg>,
    dh_group: Option<u16>,
) -> Vec<u8> {
    let mut t = Vec::new();
    match enc {
        CipherSpec::AesGcm256 => push_transform(&mut t, false, TR_ENCR, ENCR_AES_GCM_16, Some(256)),
        CipherSpec::AesGcm128 => push_transform(&mut t, false, TR_ENCR, ENCR_AES_GCM_16, Some(128)),
        CipherSpec::ChaCha20Poly1305 => {
            push_transform(&mut t, false, TR_ENCR, ENCR_CHACHA20_POLY1305, None)
        }
        CipherSpec::AesCbc256 => push_transform(&mut t, false, TR_ENCR, ENCR_AES_CBC, Some(256)),
        CipherSpec::AesCbc128 => push_transform(&mut t, false, TR_ENCR, ENCR_AES_CBC, Some(128)),
    }
    if let Some(i) = integ {
        push_transform(&mut t, false, TR_INTEG, i.id(), None);
    }
    if let Some(g) = dh_group {
        push_transform(&mut t, false, TR_DH, g, None);
    }
    push_transform(&mut t, true, TR_ESN, 0, None);
    wrap_proposal(true, proposal_num, PROTO_ESP, spi, &t)
}

#[derive(Debug, Clone)]
struct ChosenProposal {
    proposal_num: u8,
    spi: Vec<u8>,
    enc: CipherSpec,
    prf: Option<PrfAlg>,
    integ: Option<IntegAlg>,
    dh: Option<u16>,
}

fn parse_chosen_proposal(sa: &[u8], expected_proto: u8) -> Result<ChosenProposal> {
    if sa.len() < 8 {
        bail!("short SA payload");
    }
    if sa[0] != 0 {
        bail!("expected single chosen proposal in SA response");
    }
    let plen = u16::from_be_bytes([sa[2], sa[3]]) as usize;
    if plen < 8 || plen != sa.len() {
        bail!("invalid proposal len {plen} vs {}", sa.len());
    }
    let proposal_num = sa[4];
    let proto = sa[5];
    if proto != expected_proto {
        bail!("unexpected proposal protocol {proto} (expected {expected_proto})");
    }
    let spi_len = sa[6] as usize;
    let expected_spi = if expected_proto == PROTO_IKE { 0 } else { 4 };
    if spi_len != expected_spi {
        bail!("unexpected SPI length {spi_len} for protocol {expected_proto}");
    }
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
    let mut seen_esn = false;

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
                aoff = aoff.saturating_add(4 + alen);
            }
        }
        match ttype {
            TR_ENCR => {
                if enc_id.is_some() {
                    bail!("duplicate ENCR transform");
                }
                enc_id = Some((tid, key_bits));
            }
            TR_PRF => {
                if prf_alg.is_some() {
                    bail!("duplicate PRF transform");
                }
                prf_alg = Some(match tid {
                    PRF_HMAC_SHA2_256 => PrfAlg::HmacSha256,
                    PRF_HMAC_SHA2_384 => PrfAlg::HmacSha384,
                    PRF_HMAC_SHA2_512 => PrfAlg::HmacSha512,
                    PRF_HMAC_SHA1 => PrfAlg::HmacSha1,
                    _ => bail!("unsupported PRF {tid}"),
                });
            }
            TR_INTEG => {
                if integ_alg.is_some() {
                    bail!("duplicate INTEG transform");
                }
                if tid != 0 {
                    integ_alg = Some(match tid {
                        INTEG_HMAC_SHA2_256_128 => IntegAlg::HmacSha256_128,
                        INTEG_HMAC_SHA2_384_192 => IntegAlg::HmacSha384_192,
                        INTEG_HMAC_SHA2_512_256 => IntegAlg::HmacSha512_256,
                        INTEG_HMAC_SHA1_96 => IntegAlg::HmacSha1_96,
                        _ => bail!("unsupported INTEG {tid}"),
                    });
                }
            }
            TR_DH => {
                if dh_group.is_some() {
                    bail!("duplicate DH transform");
                }
                dh_group = Some(tid);
            }
            TR_ESN => {
                if seen_esn {
                    bail!("duplicate ESN transform");
                }
                seen_esn = true;
                if tid != 0 {
                    bail!("responder unexpectedly chose ESN {tid}");
                }
            }
            _ => {}
        }
        off += tlen;
    }

    let enc = match enc_id {
        Some((ENCR_AES_GCM_16, Some(128))) => CipherSpec::AesGcm128,
        Some((ENCR_AES_GCM_16, Some(256))) => CipherSpec::AesGcm256,
        Some((ENCR_CHACHA20_POLY1305, None | Some(256))) => CipherSpec::ChaCha20Poly1305,
        Some((ENCR_AES_CBC, Some(128))) => CipherSpec::AesCbc128,
        Some((ENCR_AES_CBC, Some(256))) => CipherSpec::AesCbc256,
        other => bail!("unsupported or incomplete chosen cipher {other:?}"),
    };
    if enc.is_aead() && integ_alg.is_some() {
        bail!("AEAD cipher must not include an INTEG transform");
    }
    if !enc.is_aead() && integ_alg.is_none() {
        bail!("non-AEAD cipher requires an INTEG transform");
    }
    Ok(ChosenProposal {
        proposal_num,
        spi,
        enc,
        prf: prf_alg,
        integ: integ_alg,
        dh: dh_group,
    })
}

/// Negotiate one acceptable ESP Child SA proposal from a multi-proposal/multi-transform
/// responder-initiated `CREATE_CHILD_SA` request.
fn negotiate_child_proposal(sa: &[u8], required_dh: Option<u16>) -> Result<ChosenProposal> {
    let mut off = 0usize;
    while off + 8 <= sa.len() {
        let more = sa[off];
        let plen = u16::from_be_bytes([sa[off + 2], sa[off + 3]]) as usize;
        if plen < 8 || off + plen > sa.len() {
            bail!("invalid proposal length in CREATE_CHILD_SA");
        }
        let prop = &sa[off..off + plen];
        let pnum = prop[4];
        let proto = prop[5];
        let spi_len = prop[6] as usize;
        let n_trans = prop[7] as usize;
        if proto == PROTO_ESP && spi_len == 4 && 8 + spi_len <= plen {
            let spi = prop[8..12].to_vec();
            let mut toff = 12;
            let mut encs: Vec<CipherSpec> = Vec::new();
            let mut integs: Vec<IntegAlg> = Vec::new();
            let mut dhs: Vec<u16> = Vec::new();
            let mut esn0 = false;
            let mut saw_esn = false;
            let mut ok = true;
            for _ in 0..n_trans {
                if toff + 8 > plen {
                    ok = false;
                    break;
                }
                let tlen = u16::from_be_bytes([prop[toff + 2], prop[toff + 3]]) as usize;
                if tlen < 8 || toff + tlen > plen {
                    ok = false;
                    break;
                }
                let ttype = prop[toff + 4];
                let tid = u16::from_be_bytes([prop[toff + 6], prop[toff + 7]]);
                let mut key_bits = None;
                let mut aoff = toff + 8;
                while aoff + 4 <= toff + tlen {
                    let af = u16::from_be_bytes([prop[aoff], prop[aoff + 1]]);
                    if (af & 0x8000) != 0 {
                        if (af & 0x7fff) == 14 {
                            key_bits = Some(u16::from_be_bytes([prop[aoff + 2], prop[aoff + 3]]));
                        }
                        aoff += 4;
                    } else {
                        let alen = u16::from_be_bytes([prop[aoff + 2], prop[aoff + 3]]) as usize;
                        aoff = aoff.saturating_add(4 + alen);
                    }
                }
                match ttype {
                    TR_ENCR => match (tid, key_bits) {
                        (ENCR_AES_GCM_16, Some(256)) => encs.push(CipherSpec::AesGcm256),
                        (ENCR_AES_GCM_16, Some(128)) => encs.push(CipherSpec::AesGcm128),
                        (ENCR_CHACHA20_POLY1305, None | Some(256)) => {
                            encs.push(CipherSpec::ChaCha20Poly1305)
                        }
                        (ENCR_AES_CBC, Some(256)) => encs.push(CipherSpec::AesCbc256),
                        (ENCR_AES_CBC, Some(128)) => encs.push(CipherSpec::AesCbc128),
                        _ => {}
                    },
                    TR_INTEG => {
                        if let Some(ia) = IntegAlg::from_id(tid) {
                            if ia != IntegAlg::HmacSha1_96 {
                                integs.push(ia);
                            }
                        }
                    }
                    TR_DH => {
                        if matches!(tid, DH_ECP_256 | DH_ECP_384 | DH_CURVE25519 | DH_MODP_2048) {
                            dhs.push(tid);
                        }
                    }
                    TR_ESN => {
                        saw_esn = true;
                        if tid == 0 {
                            esn0 = true;
                        }
                    }
                    _ => {}
                }
                toff += tlen;
            }
            if ok && (!saw_esn || esn0) {
                let dh_ok = match required_dh {
                    Some(g) => {
                        if dhs.contains(&g) {
                            Some(Some(g))
                        } else {
                            None
                        }
                    }
                    None => Some(None),
                };
                if let Some(chosen_dh) = dh_ok {
                    // Prefer AEAD first.
                    if let Some(&enc) = encs.iter().find(|e| e.is_aead()) {
                        return Ok(ChosenProposal {
                            proposal_num: pnum,
                            spi,
                            enc,
                            prf: None,
                            integ: None,
                            dh: chosen_dh,
                        });
                    }
                    if let (Some(&enc), Some(&integ)) =
                        (encs.iter().find(|e| !e.is_aead()), integs.first())
                    {
                        return Ok(ChosenProposal {
                            proposal_num: pnum,
                            spi,
                            enc,
                            prf: None,
                            integ: Some(integ),
                            dh: chosen_dh,
                        });
                    }
                }
            }
        }
        off += plen;
        if more == 0 {
            break;
        }
    }
    bail!("no acceptable ESP proposal in CREATE_CHILD_SA")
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

/// Encode an IKEv2 ID payload body matching strongSwan's `identification_create_from_string()`:
/// `ID_IPV4_ADDR (1)` for IPv4 literals, `ID_RFC822_ADDR (3)` when `@` is present, and
/// `ID_FQDN (2)` otherwise (e.g. plain Windscribe usernames and server hostnames).
fn build_id_for_peer(s: &str) -> Vec<u8> {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        let mut b = Vec::with_capacity(8);
        b.push(1); // ID_IPV4_ADDR
        b.extend_from_slice(&[0u8; 3]);
        b.extend_from_slice(&ip.octets());
        return b;
    }
    let id_type = if s.contains('@') { 3 } else { 2 }; // ID_RFC822_ADDR / ID_FQDN
    let mut b = Vec::with_capacity(4 + s.len());
    b.push(id_type);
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
        2 | 3 | 11 => {
            let s = std::str::from_utf8(raw)
                .map_err(|_| anyhow!("ID payload contains invalid UTF-8"))?;
            Ok((id_type, s.to_string()))
        }
        1 if raw.len() == 4 => Ok((
            id_type,
            Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string(),
        )),
        _ => bail!("unsupported ID type {id_type}"),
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
        if atype == ATTR_INTERNAL_IP4_ADDRESS && ip4.is_none() {
            if val.len() != 4 {
                bail!("invalid INTERNAL_IP4_ADDRESS length {}", val.len());
            }
            let addr = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
            if addr.is_unspecified()
                || addr.is_multicast()
                || addr.is_broadcast()
                || addr.is_loopback()
            {
                bail!("server assigned invalid INTERNAL_IP4_ADDRESS {addr}");
            }
            ip4 = Some(addr);
        } else if atype == ATTR_INTERNAL_IP4_DNS && val.len() == 4 && dns4.is_none() {
            let addr = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
            if !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast() {
                dns4 = Some(addr);
            }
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
        priv_be: Zeroizing<Vec<u8>>,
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
    async fn generate_async(rng: &SystemRandom, group: u16) -> Result<Self> {
        if group == DH_MODP_2048 {
            // RFC 3526 §8: 256-bit random exponent suffices for MODP-2048; offload off Tokio worker.
            let mut priv_be = Zeroizing::new(vec![0u8; 32]);
            rng.fill(&mut priv_be).map_err(|_| anyhow!("RNG failed"))?;
            priv_be[0] |= 0x40;
            let priv_clone = priv_be.clone();
            let pub_be = tokio::task::spawn_blocking(move || modp2048_pub(&priv_clone))
                .await
                .map_err(|e| anyhow!("MODP-2048 task failed: {e}"))??
                .to_vec();
            return Ok(Self::Modp2048 { priv_be, pub_be });
        }
        Self::generate(rng, group)
    }

    fn generate(rng: &SystemRandom, group: u16) -> Result<Self> {
        match group {
            DH_MODP_2048 => {
                let mut priv_be = Zeroizing::new(vec![0u8; 32]);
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

    async fn compute_shared_async(self, peer_ke: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if let Self::Modp2048 { priv_be, .. } = self {
            if peer_ke.len() < 4 {
                bail!("short peer KE");
            }
            let grp = u16::from_be_bytes([peer_ke[0], peer_ke[1]]);
            if grp != DH_MODP_2048 {
                bail!("peer KE group {grp} != expected {DH_MODP_2048}");
            }
            let peer_pub = peer_ke[4..].to_vec();
            let res = tokio::task::spawn_blocking(move || modp2048_shared(&peer_pub, &priv_be))
                .await
                .map_err(|e| anyhow!("MODP-2048 shared task failed: {e}"))??;
            return Ok(Zeroizing::new(res.to_vec()));
        }
        self.compute_shared(peer_ke)
    }

    fn compute_shared(self, peer_ke: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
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
                Ok(Zeroizing::new(
                    modp2048_shared(peer_pub, &priv_be)?.to_vec(),
                ))
            }
            Self::Ecp256 { priv_k, .. } => {
                if peer_pub.len() != 64 {
                    bail!("unexpected ECP-256 KE len {}", peer_pub.len());
                }
                let mut sec1 = Vec::with_capacity(65);
                sec1.push(0x04);
                sec1.extend_from_slice(peer_pub);
                let peer = UnparsedPublicKey::new(&ECDH_P256, &sec1);
                agree_ephemeral(priv_k, &peer, |s| Zeroizing::new(s.to_vec()))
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
                agree_ephemeral(priv_k, &peer, |s| Zeroizing::new(s.to_vec()))
                    .map_err(|_| anyhow!("ECP-384 key agreement failed"))
            }
            Self::X25519 { priv_k, .. } => {
                if peer_pub.len() != 32 {
                    bail!("unexpected X25519 KE len {}", peer_pub.len());
                }
                let peer = UnparsedPublicKey::new(&X25519, peer_pub);
                agree_ephemeral(priv_k, &peer, |s| Zeroizing::new(s.to_vec()))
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
    if remote_id.trim().is_empty() {
        bail!("IKE remote_id must not be empty");
    }
    let (id_type, peer_id) = parse_id_string(idr_body)?;
    if matches!(id_type, 2 | 3) && !peer_id.eq_ignore_ascii_case(remote_id) {
        bail!("IKE responder ID '{peer_id}' does not match '{remote_id}'");
    }
    if id_type != 2 && id_type != 3 && peer_id != remote_id {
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

    // Keep only encoding 4 (X.509 Certificate - Signature); ignore CRL/Hash-and-URL payloads.
    let ders: Vec<CertificateDer<'_>> = certs
        .iter()
        .filter(|c| c.len() >= 2 && c[0] == 4)
        .map(|c| CertificateDer::from(&c[1..]))
        .collect();
    if ders.is_empty() {
        bail!("responder sent no X.509 encoding-4 CERT payload");
    }

    let trust_roots = roots.unwrap_or(webpki_roots::TLS_SERVER_ROOTS);
    let now = UnixTime::now();
    let sname = ServerName::try_from(remote_id)
        .map_err(|e| anyhow!("invalid remote_id '{remote_id}': {e}"))?;

    // Locate the leaf certificate regardless of whether the responder sent [leaf, inter] or [inter, leaf].
    let mut last_err = anyhow!("no valid leaf X.509 certificate found");
    for idx in 0..ders.len() {
        let ee = match EndEntityCert::try_from(&ders[idx]) {
            Ok(c) => c,
            Err(e) => {
                last_err = anyhow!("invalid X.509 cert[{idx}]: {e}");
                continue;
            }
        };
        let intermediates: Vec<CertificateDer<'_>> = ders
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != idx)
            .map(|(_, c)| c.clone())
            .collect();
        if let Err(e) = ee.verify_for_usage(
            ALL_VERIFICATION_ALGS,
            trust_roots,
            &intermediates,
            now,
            KeyUsage::server_auth(),
            None,
            None,
        ) {
            last_err = anyhow!("X.509 trust verification failed: {e}");
            continue;
        }
        if let Err(e) = ee.verify_is_valid_for_subject_name(&sname) {
            last_err = anyhow!("responder cert does not match '{remote_id}': {e}");
            continue;
        }
        return verify_auth_signature(&ee, ders[idx].as_ref(), method, sig_blob, signed_octets);
    }
    Err(last_err)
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
            let alg = map_rfc7427_alg(alg_der, leaf_der)?;
            ee.verify_signature(alg, signed_octets, sig)
                .map_err(|e| anyhow!("RFC 7427 AUTH signature invalid: {e}"))
        }
        AUTH_ECDSA_SHA256_P256 => verify_ecdsa_raw_or_der(
            ee,
            webpki::ring::ECDSA_P256_SHA256,
            sig_blob,
            signed_octets,
            32,
        ),
        AUTH_ECDSA_SHA384_P384 => verify_ecdsa_raw_or_der(
            ee,
            webpki::ring::ECDSA_P384_SHA384,
            sig_blob,
            signed_octets,
            48,
        ),
        AUTH_RSA_PKCS1_SHA1 => {
            // Never allow SHA-1 downgrade since we do not advertise SHA-1 in RFC 7427 notifies.
            bail!("rejected legacy AUTH method 1 (RSA-SHA1 downgrade not permitted)")
        }
        _ => bail!("unsupported responder AUTH method {method}"),
    }
}

fn verify_ecdsa_raw_or_der(
    ee: &EndEntityCert<'_>,
    alg: &'static dyn rustls_pki_types::SignatureVerificationAlgorithm,
    sig_blob: &[u8],
    signed_octets: &[u8],
    coord_len: usize,
) -> Result<()> {
    if sig_blob.len() == coord_len * 2 {
        let r = der_positive_int(&sig_blob[..coord_len]);
        let s = der_positive_int(&sig_blob[coord_len..]);
        let body_len = r.len() + s.len();
        let mut der = Vec::with_capacity(4 + body_len);
        der.push(0x30);
        if body_len < 128 {
            der.push(body_len as u8);
        } else {
            der.push(0x81);
            der.push(body_len as u8);
        }
        der.extend_from_slice(&r);
        der.extend_from_slice(&s);
        ee.verify_signature(alg, signed_octets, &der)
            .map_err(|e| anyhow!("ECDSA AUTH signature invalid: {e}"))
    } else {
        ee.verify_signature(alg, signed_octets, sig_blob)
            .map_err(|e| anyhow!("ECDSA DER AUTH signature invalid: {e}"))
    }
}

fn der_positive_int(be: &[u8]) -> Vec<u8> {
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let trimmed = &be[first_nz..];
    let need_zero = (trimmed[0] & 0x80) != 0;
    let mut out = Vec::with_capacity(2 + trimmed.len() + usize::from(need_zero));
    out.push(0x02);
    out.push((trimmed.len() + usize::from(need_zero)) as u8);
    if need_zero {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn read_der_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8])> {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum EcCurve {
    P256,
    P384,
    Other,
}

fn leaf_ec_curve(leaf_der: &[u8]) -> EcCurve {
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    let Ok((0x30, cert_body, _)) = read_der_tlv(leaf_der) else {
        return EcCurve::Other;
    };
    let Ok((0x30, mut tbs, _)) = read_der_tlv(cert_body) else {
        return EcCurve::Other;
    };
    if tbs.first() == Some(&0xa0) {
        let Ok((_, _, rest)) = read_der_tlv(tbs) else {
            return EcCurve::Other;
        };
        tbs = rest;
    }
    for _ in 0..5 {
        let Ok((_, _, rest)) = read_der_tlv(tbs) else {
            return EcCurve::Other;
        };
        tbs = rest;
    }
    let Ok((0x30, spki, _)) = read_der_tlv(tbs) else {
        return EcCurve::Other;
    };
    let Ok((0x30, alg_id, _)) = read_der_tlv(spki) else {
        return EcCurve::Other;
    };
    let Ok((0x06, _ec_oid, params)) = read_der_tlv(alg_id) else {
        return EcCurve::Other;
    };
    let Ok((0x06, curve_oid, _)) = read_der_tlv(params) else {
        return EcCurve::Other;
    };
    if curve_oid == OID_P256 {
        EcCurve::P256
    } else if curve_oid == OID_P384 {
        EcCurve::P384
    } else {
        EcCurve::Other
    }
}

fn map_rfc7427_alg(
    alg_der: &[u8],
    leaf_der: &[u8],
) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm> {
    const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

    let (tag, seq_body, trailing) = read_der_tlv(alg_der)?;
    if tag != 0x30 || !trailing.is_empty() {
        bail!("invalid RFC 7427 AlgorithmIdentifier DER");
    }
    let (oid_tag, oid, params) = read_der_tlv(seq_body)?;
    if oid_tag != 0x06 {
        bail!("expected OID in RFC 7427 AlgorithmIdentifier");
    }
    match oid {
        OID_ECDSA_SHA256 => match leaf_ec_curve(leaf_der) {
            EcCurve::P384 => Ok(webpki::ring::ECDSA_P384_SHA256),
            _ => Ok(webpki::ring::ECDSA_P256_SHA256),
        },
        OID_ECDSA_SHA384 => match leaf_ec_curve(leaf_der) {
            EcCurve::P256 => Ok(webpki::ring::ECDSA_P256_SHA384),
            _ => Ok(webpki::ring::ECDSA_P384_SHA384),
        },
        OID_RSA_PSS => {
            // Parse RSASSA-PSS-params SEQUENCE and strictly read [0] hashAlgorithm OID.
            let (ptag, pbody, _) = read_der_tlv(params)?;
            if ptag != 0x30 {
                bail!("expected RSASSA-PSS-params SEQUENCE");
            }
            let (htag, hval, _) = read_der_tlv(pbody)?;
            if htag != 0xa0 {
                bail!("RSASSA-PSS-params missing [0] hashAlgorithm (default SHA-1 rejected)");
            }
            let (alg_tag, halg_body, _) = read_der_tlv(hval)?;
            if alg_tag != 0x30 {
                bail!("invalid RSASSA-PSS hashAlgorithm");
            }
            let (hoid_tag, hoid, _) = read_der_tlv(halg_body)?;
            if hoid_tag != 0x06 {
                bail!("invalid RSASSA-PSS hash OID");
            }
            match hoid {
                OID_HASH_SHA256 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
                OID_HASH_SHA384 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
                OID_HASH_SHA512 => Ok(webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
                _ => bail!("unsupported RSASSA-PSS hashAlgorithm"),
            }
        }
        OID_RSA_SHA256 => Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA256),
        OID_RSA_SHA384 => Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA384),
        OID_RSA_SHA512 => Ok(webpki::ring::RSA_PKCS1_2048_8192_SHA512),
        _ => bail!("unsupported RFC 7427 signature algorithm OID"),
    }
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
}

fn build_ike_sa_init_pkt(
    spi_i: [u8; 8],
    dh: &DhPrivate,
    ni: &[u8],
    server_ip: Ipv4Addr,
    dst_port: u16,
    rng: &SystemRandom,
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut pw = PayloadWriter::new();
    let first_pl = if let Some(c) = cookie {
        // RFC 7296 §2.6: COOKIE Notify MUST be the first payload in retried IKE_SA_INIT.
        pw.push(PL_NOTIFY, &build_notify(0, &[], NOTIFY_COOKIE, c));
        PL_NOTIFY
    } else {
        PL_SA
    };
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

    let (first, body) = pw.finish(first_pl);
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
                if from == to && match_fn(&buf[..n], from.port()) {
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
    let mut tried_groups = vec![dh_group];
    let mut cookie: Option<Vec<u8>> = None;
    let mut init_retries = 0usize;
    let mut used_natt = false;
    let mut attempt_port = ike_port;

    let (init_req, init_resp_bytes, dh, _chosen_ike, spi_r, nr, ke_r) = 'init_loop: loop {
        let dh = DhPrivate::generate_async(&rng, dh_group).await?;
        let pkt = build_ike_sa_init_pkt(
            spi_i,
            &dh,
            &ni,
            cfg.server,
            attempt_port,
            &rng,
            cookie.as_deref(),
        )?;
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
                    && raw[17] == 0x20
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
        if ike_resp[17] != 0x20
            || exch != EXCH_IKE_SA_INIT
            || (flags & FLAG_RESPONSE) == 0
            || msg_id != 0
        {
            bail!("unexpected IKE_SA_INIT reply");
        }
        let ike_resp = ike_resp[..total_len].to_vec();
        let payloads = parse_payload_chain(first_pl, &ike_resp[28..])?;

        // Check Notify payloads first (COOKIE / INVALID_KE_PAYLOAD / NO_PROPOSAL_CHOSEN / NAT-D)
        let mut has_natd_src = false;
        let mut has_natd_dst = false;
        for (_, body) in payloads.iter().filter(|(t, _)| *t == PL_NOTIFY) {
            let (_, _, ntype, ndata) = parse_notify(body)?;
            match ntype {
                NOTIFY_COOKIE => {
                    if !ndata.is_empty() && ndata.len() <= 256 && init_retries < MAX_INIT_RETRIES {
                        cookie = Some(ndata.to_vec());
                        init_retries += 1;
                        log::info(TAG, "IKE_SA_INIT answered with COOKIE; retrying");
                        continue 'init_loop;
                    }
                    bail!("IKEv2 server COOKIE retry limit exceeded or invalid cookie");
                }
                NOTIFY_INVALID_KE_PAYLOAD if ndata.len() >= 2 => {
                    let want = u16::from_be_bytes([ndata[0], ndata[1]]);
                    if want == dh_group
                        || tried_groups.contains(&want)
                        || init_retries >= MAX_INIT_RETRIES
                    {
                        bail!("server rejected DH group {want} after retries");
                    }
                    if !matches!(want, DH_MODP_2048 | DH_ECP_256 | DH_ECP_384 | DH_CURVE25519) {
                        bail!("server requested unsupported DH group {want}");
                    }
                    log::info(
                        TAG,
                        &format!("IKE_SA_INIT switched DH group {dh_group} -> {want}"),
                    );
                    tried_groups.push(want);
                    init_retries += 1;
                    dh_group = want;
                    continue 'init_loop;
                }
                NOTIFY_NO_PROPOSAL_CHOSEN => {
                    bail!("IKEv2 server rejected cryptographic proposals");
                }
                NOTIFY_NAT_DETECTION_SOURCE_IP => has_natd_src = true,
                NOTIFY_NAT_DETECTION_DESTINATION_IP => has_natd_dst = true,
                _ => {}
            }
        }
        if !used_natt && from.port() == ike_port && !(has_natd_src && has_natd_dst) {
            bail!("IKEv2 server did not negotiate NAT-T on UDP/{ike_port} (missing NAT-D)");
        }

        let sa_r = payloads
            .iter()
            .find(|(t, _)| *t == PL_SA)
            .map(|(_, b)| b.as_slice())
            .context("IKE_SA_INIT response missing SA payload")?;
        let chosen = parse_chosen_proposal(sa_r, PROTO_IKE)?;
        if chosen.dh != Some(dh_group) {
            bail!(
                "IKE_SA_INIT responder chose DH {:?}, expected {dh_group}",
                chosen.dh
            );
        }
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

        log::info(
            TAG,
            &format!(
                "IKE_SA_INIT ok (enc={:?}, prf={:?}, dh={dh_group}, port={}, nat_t={}, cookie={})",
                chosen.enc,
                chosen.prf,
                from.port(),
                used_natt || from.port() == natt_port,
                cookie.is_some()
            ),
        );
        break (pkt, ike_resp, dh, chosen, sr, nr, ke_r);
    };

    let shared = dh.compute_shared_async(&ke_r).await?;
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
        let mut last_err_log: Option<Instant> = None;
        for attempt in 0..3 {
            udp.send_to(wire_out, natt_addr).await?;
            let wait = if attempt == 0 {
                Duration::from_millis(1800)
            } else {
                Duration::from_millis(2500)
            };
            let deadline = Instant::now() + wait;
            let mut buf = vec![0u8; 65536]; // an unfragmented certificate chain is large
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
                                if msg.msg_id == expect_id
                                    && msg.exch == EXCH_IKE_AUTH
                                    && (msg.flags & FLAG_RESPONSE) != 0 =>
                            {
                                return Ok(msg);
                            }
                            Ok(Some(_)) | Ok(None) => continue,
                            Err(e) => {
                                let should_log = last_err_log
                                    .map(|t| t.elapsed() >= Duration::from_secs(5))
                                    .unwrap_or(true);
                                if should_log {
                                    last_err_log = Some(Instant::now());
                                    log::warn(
                                        TAG,
                                        &format!("dropping invalid IKE_AUTH packet: {e}"),
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break,
                }
            }
        }
        bail!("IKE_AUTH response msg_id {expect_id} timed out")
    }

    // ---- IKE_AUTH Msg 1: IDi + [IDr] + N(INITIAL_CONTACT) + SAi2 + TSi + TSr + CP(CFG_REQUEST)
    // Match strongSwan (RFC 7296 §1.2): IDi uses ID_FQDN for plain usernames without '@' and
    // IDr carries the target server hostname so responders select the right peer config / cert.
    let idi_body = build_id_for_peer(&cfg.username);
    let mut pw1 = PayloadWriter::new();
    pw1.push(PL_IDI, &idi_body);
    let idr_req_type = if !cfg.remote_id.trim().is_empty() {
        let idr_req = build_id_for_peer(cfg.remote_id.trim());
        let t = idr_req[0];
        pw1.push(PL_IDR, &idr_req);
        Some(t)
    } else {
        None
    };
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
    log::info(
        TAG,
        &format!(
            "IKE_AUTH msg1 sent (idi_type={}, idr_type={}, remote_id={}, port={natt_port})",
            idi_body[0],
            idr_req_type
                .map(|t| t.to_string())
                .unwrap_or_else(|| "none".into()),
            cfg.remote_id.trim()
        ),
    );
    let w1 = send_auth_msg(msg1_id, fp1, b1)?;
    let r1 = recv_auth_reply(udp, natt_addr, &w1, &ike_sa, &mut reass, msg1_id).await?;
    log::info(
        TAG,
        &format!("IKE_AUTH msg1 <- {}", describe_payloads(&r1.payloads)),
    );

    // Check immediate Notify errors (REDIRECT / AUTH_FAILED / etc.)
    check_auth_notifies_at("IKE_AUTH msg1", &r1.payloads)?;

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
    log::info(
        TAG,
        &format!(
            "IKE_AUTH server verified (idr_type={}, certs={}, auth_method={})",
            idr_body.first().copied().unwrap_or(0),
            certs.len(),
            srv_auth.first().copied().unwrap_or(0)
        ),
    );

    // EAP exchange loop inside IKE_AUTH with explicit step-transition enforcement.
    let mut cur_payloads = r1.payloads;
    let mut pending_msk: Option<Zeroizing<[u8; 64]>> = None;
    let mut msk: Option<Zeroizing<[u8; 64]>> = None;
    let mut expected_server_auth: Option<String> = None;
    let mut eap_state = EapState::WaitIdentity;
    let mut eap_steps = 0usize;

    let final_payloads = loop {
        let eap = cur_payloads
            .iter()
            .find(|(t, _)| *t == PL_EAP)
            .map(|(_, b)| b.as_slice());

        let Some(eap_pkt) = eap else {
            // Only accept Child SA after EAP-MSCHAPv2 mutual auth has actually succeeded.
            if eap_state == EapState::Succeeded && cur_payloads.iter().any(|(t, _)| *t == PL_SA) {
                break cur_payloads;
            }
            bail!("IKE_AUTH reply missing EAP payload before authentication completed");
        };
        if eap_steps >= MAX_EAP_STEPS {
            bail!("EAP-MSCHAPv2 exceeded maximum step count ({MAX_EAP_STEPS})");
        }
        eap_steps += 1;

        let eap_resp = match parse_eap_step(
            eap_pkt,
            cfg,
            &rng,
            &mut eap_state,
            &mut pending_msk,
            &mut msk,
            &mut expected_server_auth,
        )? {
            EapAction::Reply(pkt) => pkt,
            EapAction::Succeeded => {
                // Send final IKE_AUTH request containing our AUTH = prf(prf(MSK, "Key Pad for IKEv2"), InitiatorSignedOctets)
                let msk_bytes = msk
                    .as_ref()
                    .context("EAP succeeded without verified MSCHAPv2 MSK")?;
                let auth_key =
                    Zeroizing::new(prf(prf_alg, msk_bytes.as_ref(), b"Key Pad for IKEv2"));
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
                log::info(TAG, &format!("IKE_AUTH msg{mid} sent (final MSK AUTH)"));
                let wf = send_auth_msg(mid, fpf, bf)?;
                let rf = recv_auth_reply(udp, natt_addr, &wf, &ike_sa, &mut reass, mid).await?;
                log::info(
                    TAG,
                    &format!(
                        "IKE_AUTH msg{mid} (final MSK AUTH) <- {}",
                        describe_payloads(&rf.payloads)
                    ),
                );
                check_auth_notifies_at("final MSK AUTH", &rf.payloads)?;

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

        let stage_label = eap_reply_stage(&eap_resp);
        let mut pw = PayloadWriter::new();
        pw.push(PL_EAP, &eap_resp);
        let (fp, b) = pw.finish(PL_EAP);
        let mid = next_msg_id;
        next_msg_id += 1;
        log::info(TAG, &format!("IKE_AUTH msg{mid} sent ({stage_label})"));
        let w = send_auth_msg(mid, fp, b)?;
        let reply = recv_auth_reply(udp, natt_addr, &w, &ike_sa, &mut reass, mid).await?;
        let reply_stage = format!("after {stage_label}");
        log::info(
            TAG,
            &format!(
                "IKE_AUTH msg{mid} ({reply_stage}) <- {}",
                describe_payloads(&reply.payloads)
            ),
        );
        check_auth_notifies_at(&reply_stage, &reply.payloads)?;
        cur_payloads = reply.payloads;
    };

    // Extract Child SA + CP(CFG_REPLY)
    let child_sa = final_payloads
        .iter()
        .find(|(t, _)| *t == PL_SA)
        .map(|(_, b)| b.as_slice())
        .context("final IKE_AUTH missing Child SA payload")?;
    let chosen_child = parse_chosen_proposal(child_sa, PROTO_ESP)?;
    if chosen_child.dh.is_some() {
        bail!("unexpected DH transform inside IKE_AUTH Child SA");
    }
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
    })
}

fn sanitize_diag(raw: &[u8]) -> String {
    let mut out = String::new();
    for &b in raw.iter().take(120) {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else if b == b'\t' || b == b'\n' {
            out.push(' ');
        }
    }
    out.trim().to_string()
}

fn eap_reply_stage(eap_pkt: &[u8]) -> &'static str {
    match (eap_pkt.get(4).copied(), eap_pkt.get(5).copied()) {
        (Some(EAP_TYPE_IDENTITY), _) => "EAP-Identity",
        (Some(EAP_TYPE_MSCHAPV2), Some(MSCHAPV2_RESPONSE)) => "EAP-MSCHAPv2 Response",
        (Some(EAP_TYPE_MSCHAPV2), Some(MSCHAPV2_SUCCESS)) => "EAP-MSCHAPv2 Success Ack",
        _ => "EAP response",
    }
}

/// Format structural IKE payload metadata for diagnostics without ever logging secrets or usernames.
fn describe_payloads(payloads: &[(u8, Vec<u8>)]) -> String {
    let mut parts = Vec::with_capacity(payloads.len());
    for (pt, b) in payloads {
        let s = match *pt {
            PL_SA => "SA".to_string(),
            PL_KE => "KE".to_string(),
            PL_IDI => format!("IDi(t={})", b.first().copied().unwrap_or(0)),
            PL_IDR => format!("IDr(t={})", b.first().copied().unwrap_or(0)),
            PL_CERT => format!("CERT(enc={})", b.first().copied().unwrap_or(0)),
            PL_AUTH => format!("AUTH(m={})", b.first().copied().unwrap_or(0)),
            PL_NONCE => "NONCE".to_string(),
            PL_NOTIFY => {
                if let Ok((_, _, ntype, _)) = parse_notify(b) {
                    format!("NOTIFY({ntype})")
                } else {
                    "NOTIFY(?)".to_string()
                }
            }
            PL_DELETE => "DELETE".to_string(),
            PL_TSI => "TSi".to_string(),
            PL_TSR => "TSr".to_string(),
            PL_CP => format!("CP(t={})", b.first().copied().unwrap_or(0)),
            PL_EAP => {
                let code = b.first().copied().unwrap_or(0);
                let id = b.get(1).copied().unwrap_or(0);
                match (b.get(4).copied(), b.get(5).copied()) {
                    (Some(et), Some(op)) if et == EAP_TYPE_MSCHAPV2 => {
                        format!("EAP(c={code},id={id},t={et},op={op})")
                    }
                    (Some(et), _) => format!("EAP(c={code},id={id},t={et})"),
                    _ => format!("EAP(c={code},id={id})"),
                }
            }
            other => format!("P({other})"),
        };
        parts.push(s);
    }
    if parts.is_empty() {
        "empty".to_string()
    } else {
        parts.join(", ")
    }
}

fn eap_failure_detail(payloads: &[(u8, Vec<u8>)]) -> Option<String> {
    let eap = payloads.iter().find(|(t, _)| *t == PL_EAP)?.1.as_slice();
    if eap.len() < 4 {
        return None;
    }
    let code = eap[0];
    let elen = u16::from_be_bytes([eap[2], eap[3]]) as usize;
    if elen > eap.len() {
        return None;
    }
    if code == EAP_FAILURE {
        return Some("EAP-Failure".to_string());
    }
    if code == EAP_REQUEST && elen >= 9 && eap[4] == EAP_TYPE_MSCHAPV2 && eap[5] == MSCHAPV2_FAILURE
    {
        let ms_len = u16::from_be_bytes([eap[7], eap[8]]) as usize;
        if ms_len >= 4 && 5 + ms_len <= elen {
            let msg = sanitize_diag(&eap[9..5 + ms_len]);
            return Some(if msg.is_empty() {
                "EAP-MSCHAPv2 Failure".to_string()
            } else {
                format!("EAP-MSCHAPv2 Failure: {msg}")
            });
        }
    }
    None
}

fn check_auth_notifies_at(stage: &str, payloads: &[(u8, Vec<u8>)]) -> Result<()> {
    for (_, b) in payloads.iter().filter(|(t, _)| *t == PL_NOTIFY) {
        let (_, _, ntype, ndata) = parse_notify(b)?;
        match ntype {
            NOTIFY_AUTHENTICATION_FAILED => {
                if let Some(eap_err) = eap_failure_detail(payloads) {
                    bail!(
                        "IKEv2 authentication failed at {stage} ({eap_err}; check Windscribe IKEv2 credentials)"
                    );
                }
                bail!(
                    "IKEv2 authentication failed at {stage} (check Windscribe IKEv2 credentials; payloads={})",
                    describe_payloads(payloads)
                )
            }
            NOTIFY_FAILED_CP_REQUIRED => {
                bail!("IKEv2 server refused internal IP configuration at {stage}")
            }
            NOTIFY_NO_PROPOSAL_CHOSEN => bail!("IKEv2 Child SA proposal rejected at {stage}"),
            NOTIFY_SINGLE_PAIR_REQUIRED => bail!("IKEv2 traffic selector rejected at {stage}"),
            NOTIFY_REDIRECT => {
                let target = if ndata.len() >= 2 {
                    let gtype = ndata[0];
                    let glen = ndata[1] as usize;
                    if 2 + glen <= ndata.len() {
                        match gtype {
                            1 if glen == 4 => {
                                Ipv4Addr::new(ndata[2], ndata[3], ndata[4], ndata[5]).to_string()
                            }
                            3 => sanitize_diag(&ndata[2..2 + glen]),
                            _ => String::new(),
                        }
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                if target.is_empty() {
                    bail!(
                        "IKEv2 server requested REDIRECT at {stage} (reconnect to pick another node)"
                    );
                }
                bail!(
                    "IKEv2 server requested REDIRECT to {target} at {stage} (reconnect to pick another node)"
                );
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EapState {
    WaitIdentity,
    WaitChallenge,
    WaitMsSuccess,
    WaitEapSuccess,
    Succeeded,
}

enum EapAction {
    Reply(Vec<u8>),
    Succeeded,
}

fn parse_eap_step(
    pkt: &[u8],
    cfg: &IkeConfig,
    rng: &SystemRandom,
    state: &mut EapState,
    pending_msk: &mut Option<Zeroizing<[u8; 64]>>,
    msk: &mut Option<Zeroizing<[u8; 64]>>,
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
        if *state != EapState::WaitEapSuccess {
            bail!("unexpected EAP Success before MSCHAPv2 mutual verification");
        }
        *state = EapState::Succeeded;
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
            if *state != EapState::WaitIdentity {
                bail!("unexpected duplicate EAP Identity request");
            }
            let uname = cfg.username.as_bytes();
            let total = 5usize
                .checked_add(uname.len())
                .context("username too long")?;
            if total > u16::MAX as usize {
                bail!("EAP Identity username exceeds u16 length");
            }
            let mut out = Vec::with_capacity(total);
            out.push(EAP_RESPONSE);
            out.push(id);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.push(EAP_TYPE_IDENTITY);
            out.extend_from_slice(uname);
            *state = EapState::WaitChallenge;
            Ok(EapAction::Reply(out))
        }
        EAP_TYPE_MSCHAPV2 => parse_mschapv2(
            pkt,
            id,
            elen,
            cfg,
            rng,
            state,
            pending_msk,
            msk,
            expected_server_auth,
        ),
        other => bail!("unsupported EAP type {other}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_mschapv2(
    pkt: &[u8],
    eap_id: u8,
    elen: usize,
    cfg: &IkeConfig,
    rng: &SystemRandom,
    state: &mut EapState,
    pending_msk: &mut Option<Zeroizing<[u8; 64]>>,
    msk: &mut Option<Zeroizing<[u8; 64]>>,
    expected_server_auth: &mut Option<String>,
) -> Result<EapAction> {
    if elen < 9 {
        bail!("short EAP-MSCHAPv2 packet");
    }
    let op = pkt[5];
    let ms_id = pkt[6];
    let ms_len = u16::from_be_bytes([pkt[7], pkt[8]]) as usize;
    if ms_len < 4 || 5 + ms_len > elen {
        bail!("EAP-MSCHAPv2 length {ms_len} invalid for EAP length {elen}");
    }
    match op {
        MSCHAPV2_CHALLENGE => {
            if !matches!(*state, EapState::WaitIdentity | EapState::WaitChallenge) {
                bail!("unexpected MSCHAPv2 Challenge in current EAP state");
            }
            if ms_len < 21 {
                bail!("truncated MSCHAPv2 Challenge (ms_len={ms_len})");
            }
            let val_size = pkt[9] as usize;
            if val_size != 16 || 10 + 16 > 5 + ms_len {
                bail!("unexpected MSCHAPv2 challenge size {val_size}");
            }
            let auth_chal: [u8; 16] = pkt[10..26].try_into().unwrap();
            let mut peer_chal = [0u8; 16];
            rng.fill(&mut peer_chal)
                .map_err(|_| anyhow!("RNG failed"))?;
            let nt_resp = Zeroizing::new(mschapv2_nt_response(
                &auth_chal,
                &peer_chal,
                &cfg.username,
                &cfg.password,
            ));
            let exp_srv = mschapv2_authenticator_response(
                &cfg.password,
                &nt_resp,
                &peer_chal,
                &auth_chal,
                &cfg.username,
            );
            *expected_server_auth = Some(exp_srv);
            *pending_msk = Some(mschapv2_derive_msk(&cfg.password, &nt_resp));
            *msk = None;
            *state = EapState::WaitMsSuccess;

            // MSCHAPv2 Value: Peer-Challenge(16) + Reserved(8) + NT-Response(24) + Flags(1) = 49 bytes
            let uname = cfg.username.as_bytes();
            let ms_total = 5usize
                .checked_add(49)
                .and_then(|v| v.checked_add(uname.len()))
                .context("MSCHAPv2 response overflow")?;
            let total = 5usize
                .checked_add(ms_total)
                .context("EAP length overflow")?;
            if total > u16::MAX as usize {
                bail!("EAP-MSCHAPv2 response exceeds u16 length");
            }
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
            out.extend_from_slice(nt_resp.as_ref());
            out.push(0); // Flags
            out.extend_from_slice(uname);
            Ok(EapAction::Reply(out))
        }
        MSCHAPV2_SUCCESS => {
            if *state != EapState::WaitMsSuccess {
                bail!("MSCHAPv2 Success received out of order");
            }
            let raw_msg = &pkt[9..5 + ms_len];
            let trimmed = raw_msg.split(|&b| b == 0).next().unwrap_or(raw_msg);
            let msg = std::str::from_utf8(trimmed).unwrap_or("");
            let expected = expected_server_auth
                .as_deref()
                .context("MSCHAPv2 Success before Challenge")?;
            // Server message format: "S=<40 hex> M=..." (space-separated or standalone)
            let got_s = msg
                .split_whitespace()
                .find(|tok| tok.starts_with("S="))
                .unwrap_or("")
                .to_ascii_uppercase();
            if got_s.len() != 42 || !constant_time_eq(got_s.as_bytes(), expected.as_bytes()) {
                bail!("MSCHAPv2 server AuthenticatorResponse mismatch");
            }
            // Promote pending_msk only after server AuthenticatorResponse matches!
            *msk = pending_msk.take();
            *state = EapState::WaitEapSuccess;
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
            let msg = sanitize_diag(&pkt[9..5 + ms_len]);
            bail!("EAP-MSCHAPv2 rejected: {msg}");
        }
        other => bail!("unexpected MSCHAPv2 OpCode {other}"),
    }
}

// --------------------------------------------------------------- ESP + IKE Post-Handshake Driver --

struct ReplayWindow {
    top: u32,
    words: [u64; REPLAY_WORDS],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            top: 0,
            words: [0u64; REPLAY_WORDS],
        }
    }

    fn check(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.top {
            return true;
        }
        let diff = self.top - seq;
        if diff >= REPLAY_BITS {
            return false;
        }
        let w = (diff / 64) as usize;
        let b = diff % 64;
        (self.words[w] & (1u64 << b)) == 0
    }

    fn record(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if seq > self.top {
            let diff = seq - self.top;
            if diff >= REPLAY_BITS {
                self.words = [0u64; REPLAY_WORDS];
            } else {
                let wshift = (diff / 64) as usize;
                let bshift = diff % 64;
                let mut next = [0u64; REPLAY_WORDS];
                for i in wshift..REPLAY_WORDS {
                    let lo = self.words[i - wshift] << bshift;
                    let carry = if bshift > 0 && i > wshift {
                        self.words[i - wshift - 1] >> (64 - bshift)
                    } else {
                        0
                    };
                    next[i] = lo | carry;
                }
                self.words = next;
            }
            self.words[0] |= 1;
            self.top = seq;
        } else {
            let diff = self.top - seq;
            if diff < REPLAY_BITS {
                let w = (diff / 64) as usize;
                let b = diff % 64;
                self.words[w] |= 1u64 << b;
            }
        }
    }
}

struct IkeDriver {
    ike_sa: IkeSaKeys,
    child_tx: DirCipher,
    child_rx: DirCipher,
    prev_child_rx: Option<(DirCipher, [u8; 4])>,
    out_spi: [u8; 4],
    in_spi: [u8; 4],
    prev_out_spi: Option<[u8; 4]>,
    tx_seq: u32,
    rx_win: ReplayWindow,
    prev_rx_win: ReplayWindow,
    tx_msg_id: u32,
    expected_rx_msg_id: u32,
    last_rx_reply: Option<(u32, Vec<u8>)>,
    pending_dpd: Option<(u32, Vec<u8>, Instant)>,
    last_keepalive: Instant,
    last_rx_activity: Instant,
    last_dpd_sent: Option<Instant>,
    dead: bool,
    rng: SystemRandom,
    frag_reass: FragReassembler,
    hs_notified: bool,
    last_decrypt_err_log: Option<Instant>,
}

impl IkeDriver {
    fn log_decrypt_err(&mut self, kind: &str, msg: &str) {
        let should_log = self
            .last_decrypt_err_log
            .map(|t| t.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if should_log {
            self.last_decrypt_err_log = Some(Instant::now());
            log::warn(TAG, &format!("dropping invalid {kind} packet: {msg}"));
        }
    }

    fn handle_esp(&mut self, pkt: &[u8], on_ip_rx: &mut dyn FnMut(&[u8])) {
        if pkt.len() < 12 {
            return;
        }
        let spi: [u8; 4] = pkt[0..4].try_into().unwrap();
        let seq = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        if spi == self.in_spi {
            if !self.rx_win.check(seq) {
                return;
            }
            match self.child_rx.open_payload(&pkt[..8], &pkt[8..], true) {
                Ok((inner, next_hdr)) => {
                    // Advance anti-replay window ONLY after authentication succeeds (RFC 4303 §3.4.3).
                    self.rx_win.record(seq);
                    self.last_rx_activity = Instant::now();
                    self.last_dpd_sent = None;
                    self.pending_dpd = None;
                    if next_hdr == 4 && !inner.is_empty() {
                        on_ip_rx(&inner);
                    }
                }
                Err(e) => self.log_decrypt_err("ESP", &e.to_string()),
            }
        } else if let Some((ref prev_rx, prev_spi)) = self.prev_child_rx {
            if spi == prev_spi && self.prev_rx_win.check(seq) {
                match prev_rx.open_payload(&pkt[..8], &pkt[8..], true) {
                    Ok((inner, next_hdr)) => {
                        self.prev_rx_win.record(seq);
                        self.last_rx_activity = Instant::now();
                        self.last_dpd_sent = None;
                        self.pending_dpd = None;
                        if next_hdr == 4 && !inner.is_empty() {
                            on_ip_rx(&inner);
                        }
                    }
                    Err(e) => self.log_decrypt_err("ESP(prev)", &e.to_string()),
                }
            }
        }
    }

    fn send_informational_reply(
        &mut self,
        msg_id: u32,
        first_pl: u8,
        body: &[u8],
        net_out: &mut Vec<Vec<u8>>,
    ) {
        if let Ok(ack) = self.ike_sa.encrypt_ike_message(
            &self.rng,
            EXCH_INFORMATIONAL,
            FLAG_INITIATOR | FLAG_RESPONSE,
            msg_id,
            first_pl,
            body,
        ) {
            let wrapped = wrap_non_esp(&ack);
            self.last_rx_reply = Some((msg_id, wrapped.clone()));
            net_out.push(wrapped);
        }
    }

    fn send_create_child_notify(
        &mut self,
        msg_id: u32,
        ntype: u16,
        data: &[u8],
        net_out: &mut Vec<Vec<u8>>,
    ) {
        let mut pw = PayloadWriter::new();
        pw.push(PL_NOTIFY, &build_notify(0, &[], ntype, data));
        let (fp, b) = pw.finish(PL_NOTIFY);
        if let Ok(resp) = self.ike_sa.encrypt_ike_message(
            &self.rng,
            EXCH_CREATE_CHILD_SA,
            FLAG_INITIATOR | FLAG_RESPONSE,
            msg_id,
            fp,
            &b,
        ) {
            let wrapped = wrap_non_esp(&resp);
            self.last_rx_reply = Some((msg_id, wrapped.clone()));
            net_out.push(wrapped);
        }
    }

    fn handle_ike_control(&mut self, pkt: &[u8], net_out: &mut Vec<Vec<u8>>) {
        let msg = match parse_encrypted_message(pkt, &self.ike_sa, &mut self.frag_reass) {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(e) => {
                self.log_decrypt_err("IKE", &e.to_string());
                return;
            }
        };
        let is_resp = (msg.flags & FLAG_RESPONSE) != 0;
        self.last_rx_activity = Instant::now();

        if is_resp {
            if let Some((dpd_id, _, _)) = &self.pending_dpd {
                if msg.msg_id == *dpd_id {
                    self.pending_dpd = None;
                    self.last_dpd_sent = None;
                }
            }
            return;
        }

        // RFC 7296 §2.1 window-size-1 replay cache for responder-initiated requests.
        if msg.msg_id < self.expected_rx_msg_id {
            if let Some((cached_id, ref wire)) = self.last_rx_reply {
                if cached_id == msg.msg_id {
                    net_out.push(wire.clone());
                }
            }
            return;
        }
        if msg.msg_id != self.expected_rx_msg_id {
            return;
        }
        if self.expected_rx_msg_id >= MAX_IKE_MSG_ID {
            self.dead = true;
            return;
        }
        self.expected_rx_msg_id += 1;

        match msg.exch {
            EXCH_INFORMATIONAL => {
                let mut delete_active_esp = false;
                let mut delete_ike = false;
                for (_, body) in msg.payloads.iter().filter(|(t, _)| *t == PL_DELETE) {
                    if body.len() < 4 {
                        continue;
                    }
                    let proto = body[0];
                    let spi_size = body[1] as usize;
                    let num_spis = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if proto == PROTO_IKE {
                        delete_ike = true;
                    } else if proto == PROTO_ESP
                        && spi_size == 4
                        && num_spis.checked_mul(4).and_then(|n| n.checked_add(4))
                            == Some(body.len())
                    {
                        for chunk in body[4..].as_chunks::<4>().0 {
                            let spi: [u8; 4] = *chunk;
                            if spi == self.out_spi {
                                delete_active_esp = true;
                            } else if self.prev_out_spi == Some(spi) {
                                self.prev_out_spi = None;
                                self.prev_child_rx = None;
                            }
                        }
                    }
                }
                if delete_active_esp && !delete_ike {
                    // RFC 7296 §1.4.1: acknowledge deleted Child SA with our reciprocal inbound SPI.
                    let mut del = vec![PROTO_ESP, 4, 0, 1];
                    del.extend_from_slice(&self.in_spi);
                    let mut pw = PayloadWriter::new();
                    pw.push(PL_DELETE, &del);
                    let (fp, b) = pw.finish(PL_DELETE);
                    self.send_informational_reply(msg.msg_id, fp, &b, net_out);
                    self.dead = true;
                } else {
                    self.send_informational_reply(msg.msg_id, PL_NONE, &[], net_out);
                    if delete_ike {
                        self.dead = true;
                    }
                }
            }
            EXCH_CREATE_CHILD_SA => {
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
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            return;
        };
        // Detect peer-initiated IKE SA rekey (8-byte SPI / PROTO_IKE / missing TSi):
        // reject gracefully and mark session dead so outer loop reconnects with fresh SA.
        let tsi_peer = msg
            .payloads
            .iter()
            .find(|(t, _)| *t == PL_TSI)
            .map(|(_, b)| b.as_slice());
        let tsr_peer = msg
            .payloads
            .iter()
            .find(|(t, _)| *t == PL_TSR)
            .map(|(_, b)| b.as_slice());
        let is_ike_rekey = sa_r.len() >= 8 && sa_r[5] == PROTO_IKE;
        if is_ike_rekey || tsi_peer.is_none() || tsr_peer.is_none() {
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            if is_ike_rekey {
                self.dead = true;
            }
            return;
        }
        let tsi_peer = tsi_peer.unwrap();
        let tsr_peer = tsr_peer.unwrap();

        let Some(ni_peer) = msg
            .payloads
            .iter()
            .find(|(t, _)| *t == PL_NONCE)
            .map(|(_, b)| b.as_slice())
        else {
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            return;
        };

        // If peer supplied KE, require PFS with that exact DH group (never silently drop PFS).
        let mut required_dh: Option<u16> = None;
        let mut ke_reply: Option<Vec<u8>> = None;
        let mut shared_opt: Option<Zeroizing<Vec<u8>>> = None;
        if let Some((_, ke_peer)) = msg.payloads.iter().find(|(t, _)| *t == PL_KE) {
            if ke_peer.len() < 4 {
                self.send_create_child_notify(
                    msg.msg_id,
                    NOTIFY_INVALID_KE_PAYLOAD,
                    &DH_ECP_256.to_be_bytes(),
                    net_out,
                );
                return;
            }
            let grp = u16::from_be_bytes([ke_peer[0], ke_peer[1]]);
            if !matches!(grp, DH_MODP_2048 | DH_ECP_256 | DH_ECP_384 | DH_CURVE25519) {
                self.send_create_child_notify(
                    msg.msg_id,
                    NOTIFY_INVALID_KE_PAYLOAD,
                    &DH_ECP_256.to_be_bytes(),
                    net_out,
                );
                return;
            }
            required_dh = Some(grp);
            let Ok(dh) = DhPrivate::generate(&self.rng, grp) else {
                self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
                return;
            };
            let reply = dh.ke_payload();
            let Ok(s) = dh.compute_shared(ke_peer) else {
                self.send_create_child_notify(
                    msg.msg_id,
                    NOTIFY_INVALID_KE_PAYLOAD,
                    &DH_ECP_256.to_be_bytes(),
                    net_out,
                );
                return;
            };
            ke_reply = Some(reply);
            shared_opt = Some(s);
        }

        let Ok(chosen) = negotiate_child_proposal(sa_r, required_dh) else {
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            return;
        };
        if chosen.spi.len() != 4 {
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            return;
        }
        let mut nr = [0u8; 32];
        let mut new_in_spi = [0u8; 4];
        if self.rng.fill(&mut nr).is_err() || self.rng.fill(&mut new_in_spi).is_err() {
            return;
        }
        if new_in_spi == [0u8; 4] {
            new_in_spi[0] = 2;
        }

        // RFC 7296 §2.17: KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr) where Ni is initiator (peer)
        let mut seed = Zeroizing::new(Vec::with_capacity(ni_peer.len() + nr.len() + 256));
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
        let Ok(km) = prf_plus(
            self.ike_sa.prf,
            &self.ike_sa.sk_d,
            &seed,
            2 * (e_len + a_len),
        ) else {
            self.send_create_child_notify(msg.msg_id, NOTIFY_NO_PROPOSAL_CHOSEN, &[], net_out);
            return;
        };
        // First half = peer->us (RX), second half = us->peer (TX).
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

        let mut pw = PayloadWriter::new();
        pw.push(
            PL_SA,
            &build_single_child_sa_payload(
                chosen.proposal_num,
                &new_in_spi,
                chosen.enc,
                chosen.integ,
                chosen.dh,
            ),
        );
        pw.push(PL_NONCE, &nr);
        if let Some(ke) = ke_reply {
            pw.push(PL_KE, &ke);
        }
        pw.push(PL_TSI, tsi_peer);
        pw.push(PL_TSR, tsr_peer);
        let (fp, b) = pw.finish(PL_SA);
        if let Ok(resp) = self.ike_sa.encrypt_ike_message(
            &self.rng,
            EXCH_CREATE_CHILD_SA,
            FLAG_INITIATOR | FLAG_RESPONSE,
            msg.msg_id,
            fp,
            &b,
        ) {
            let wrapped = wrap_non_esp(&resp);
            self.last_rx_reply = Some((msg.msg_id, wrapped.clone()));
            net_out.push(wrapped);
            let old_rx = std::mem::replace(&mut self.child_rx, new_rx);
            let old_in_spi = std::mem::replace(&mut self.in_spi, new_in_spi);
            self.prev_child_rx = Some((old_rx, old_in_spi));
            self.prev_rx_win = std::mem::replace(&mut self.rx_win, ReplayWindow::new());
            self.child_tx = new_tx;
            let new_out_spi: [u8; 4] = chosen.spi.try_into().unwrap();
            self.prev_out_spi = Some(std::mem::replace(&mut self.out_spi, new_out_spi));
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
        if self.tx_seq >= MAX_ESP_SEQ {
            log::warn(
                TAG,
                "ESP sequence number nearing wrap; tearing down SA for rekey",
            );
            self.dead = true;
            return;
        }
        let seq = self.tx_seq;
        self.tx_seq += 1;
        let mut aad = [0u8; 8];
        aad[..4].copy_from_slice(&self.out_spi);
        aad[4..].copy_from_slice(&seq.to_be_bytes());
        if let Ok(wire) =
            self.child_tx
                .seal_payload(&self.rng, &aad, ip_pkt, Some(4), Some(seq as u64))
        {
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
        if let Some((_, ref wire, _first_sent)) = self.pending_dpd {
            if idle >= DPD_DEAD_AFTER {
                self.dead = true;
                return;
            }
            if self
                .last_dpd_sent
                .map(|t| now.duration_since(t) >= DPD_RETRY_INTERVAL)
                .unwrap_or(true)
            {
                // RFC 7296 §2.1: retransmit exact same DPD message and msg_id.
                net_out.push(wire.clone());
                self.last_dpd_sent = Some(now);
            }
            return;
        }
        if idle >= DPD_IDLE_INTERVAL {
            if self.tx_msg_id >= MAX_IKE_MSG_ID {
                self.dead = true;
                return;
            }
            let mid = self.tx_msg_id;
            self.tx_msg_id += 1;
            if let Ok(dpd) = self.ike_sa.encrypt_ike_message(
                &self.rng,
                EXCH_INFORMATIONAL,
                FLAG_INITIATOR,
                mid,
                PL_NONE,
                &[],
            ) {
                let wrapped = wrap_non_esp(&dpd);
                self.pending_dpd = Some((mid, wrapped.clone(), now));
                self.last_dpd_sent = Some(now);
                net_out.push(wrapped);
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
        if !self.hs_notified {
            self.hs_notified = true;
            hs_notify.notify_waiters();
        }
        true
    }

    fn shutdown(&mut self, net_out: &mut Vec<Vec<u8>>) {
        if self.dead {
            return;
        }
        if self.tx_msg_id < MAX_IKE_MSG_ID {
            // Best-effort RFC 7296 DELETE for the IKE SA so Windscribe frees the session slot cleanly.
            let mut pw = PayloadWriter::new();
            pw.push(PL_DELETE, &[PROTO_IKE, 0, 0, 0]);
            let (fp, b) = pw.finish(PL_DELETE);
            let mid = self.tx_msg_id;
            self.tx_msg_id += 1;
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
    fn build_id_for_peer_matches_strongswan_types() {
        let fqdn = build_id_for_peer("ws-user-123");
        assert_eq!(fqdn[0], 2); // ID_FQDN
        assert_eq!(&fqdn[4..], b"ws-user-123");

        let mail = build_id_for_peer("user@example.com");
        assert_eq!(mail[0], 3); // ID_RFC822_ADDR
        assert_eq!(&mail[4..], b"user@example.com");

        let ip = build_id_for_peer("185.1.2.3");
        assert_eq!(ip, vec![1, 0, 0, 0, 185, 1, 2, 3]); // ID_IPV4_ADDR
    }

    #[test]
    fn check_auth_notifies_reports_stage_and_eap_failure_detail() {
        let payloads = vec![
            (
                PL_NOTIFY,
                build_notify(0, &[], NOTIFY_AUTHENTICATION_FAILED, &[]),
            ),
            (
                PL_EAP,
                vec![
                    EAP_REQUEST,
                    2,
                    0,
                    19,
                    EAP_TYPE_MSCHAPV2,
                    MSCHAPV2_FAILURE,
                    1,
                    0,
                    14,
                    b'E',
                    b'=',
                    b'6',
                    b'9',
                    b'1',
                    b' ',
                    b'R',
                    b'=',
                    b'0',
                    b' ',
                ],
            ),
        ];
        let err = check_auth_notifies_at("after EAP-MSCHAPv2 Response", &payloads)
            .unwrap_err()
            .to_string();
        assert!(err.contains("after EAP-MSCHAPv2 Response"), "{err}");
        assert!(err.contains("E=691 R=0"), "{err}");

        let bare = vec![(
            PL_NOTIFY,
            build_notify(0, &[], NOTIFY_AUTHENTICATION_FAILED, &[]),
        )];
        let err2 = check_auth_notifies_at("IKE_AUTH msg1", &bare)
            .unwrap_err()
            .to_string();
        assert!(err2.contains("IKE_AUTH msg1"), "{err2}");
        assert!(err2.contains("NOTIFY(24)"), "{err2}");
    }

    #[test]
    fn replay_window_tracks_out_of_order_and_duplicates() {
        let mut w = ReplayWindow::new();
        assert!(!w.check(0));
        assert!(w.check(1));
        w.record(1);
        assert!(!w.check(1));
        assert!(w.check(10));
        w.record(10);
        assert!(w.check(5));
        w.record(5);
        assert!(!w.check(5));
        assert!(w.check(100));
        w.record(100);
        // Inside 1024-bit window: seq 10 was already recorded, seq 9 is still unused.
        assert!(!w.check(10));
        assert!(w.check(9));
        // Jump > 1024 ahead: old seq falls outside window.
        w.record(1200);
        assert!(!w.check(100), "outside 1024-packet window");
        assert!(w.check(1100));
        // Failed decrypt simulation: check(seq) without record(seq) must NOT burn seq!
        assert!(w.check(1205));
        assert!(w.check(1205));
    }

    #[test]
    fn plaintext_post_init_and_bad_sk_len_rejected() {
        let ike = IkeSaKeys::derive(
            [1u8; 8],
            [2u8; 8],
            b"ni",
            b"nr",
            b"sec",
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm128,
            None,
        )
        .unwrap();
        let mut reass = FragReassembler::default();
        // Plaintext INFORMATIONAL with PL_DELETE (unencrypted) must be rejected.
        let mut pkt = vec![0u8; 36];
        pkt[..8].copy_from_slice(&[1u8; 8]);
        pkt[8..16].copy_from_slice(&[2u8; 8]);
        pkt[16] = PL_DELETE;
        pkt[17] = 0x20;
        pkt[18] = EXCH_INFORMATIONAL;
        pkt[19] = FLAG_INITIATOR;
        pkt[24..28].copy_from_slice(&36u32.to_be_bytes());
        assert!(parse_encrypted_message(&pkt, &ike, &mut reass).is_err());
        // Mismatched SK length must be rejected.
        pkt[16] = PL_SK;
        pkt[30..32].copy_from_slice(&4u16.to_be_bytes());
        assert!(parse_encrypted_message(&pkt, &ike, &mut reass).is_err());
    }

    #[test]
    fn mschapv2_short_ms_len_rejected() {
        let rng = SystemRandom::new();
        let cfg = IkeConfig {
            server: Ipv4Addr::LOCALHOST,
            remote_id: "vpn.test.local".into(),
            username: "u".into(),
            password: "p".into(),
            dns: "1.1.1.1".into(),
        };
        let mut st = EapState::WaitChallenge;
        let mut pmsk = None;
        let mut msk = None;
        let mut exp = None;
        // ms_len = 2 (< 4) must bail cleanly without underflow.
        let bad = [
            EAP_REQUEST,
            1,
            0,
            9,
            EAP_TYPE_MSCHAPV2,
            MSCHAPV2_CHALLENGE,
            1,
            0,
            2,
        ];
        assert!(
            parse_mschapv2(&bad, 1, 9, &cfg, &rng, &mut st, &mut pmsk, &mut msk, &mut exp).is_err()
        );
        // ms_len = 10 (< 21) for Challenge must bail cleanly.
        let bad2 = [
            EAP_REQUEST,
            1,
            0,
            15,
            EAP_TYPE_MSCHAPV2,
            MSCHAPV2_CHALLENGE,
            1,
            0,
            10,
            16,
            0,
            0,
            0,
            0,
            0,
        ];
        assert!(
            parse_mschapv2(&bad2, 1, 15, &cfg, &rng, &mut st, &mut pmsk, &mut msk, &mut exp)
                .is_err()
        );
    }

    #[test]
    fn delete_payload_checks_out_spi_and_prev_out_spi() {
        let rng = SystemRandom::new();
        let ike = IkeSaKeys::derive(
            [1u8; 8],
            [2u8; 8],
            b"ni",
            b"nr",
            b"sec",
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm256,
            None,
        )
        .unwrap();
        let (tx, rx) = derive_child_keys(&ike, b"ni", b"nr", CipherSpec::AesGcm256, None).unwrap();
        let (tx2, rx2) =
            derive_child_keys(&ike, b"n2", b"n3", CipherSpec::AesGcm256, None).unwrap();
        let mut drv = IkeDriver {
            ike_sa: ike,
            child_tx: tx,
            child_rx: rx,
            prev_child_rx: Some((rx2, [0xaa, 0xbb, 0xcc, 0xdd])),
            out_spi: [1, 2, 3, 4],
            in_spi: [5, 6, 7, 8],
            prev_out_spi: Some([9, 9, 9, 9]),
            tx_seq: 1,
            rx_win: ReplayWindow::new(),
            prev_rx_win: ReplayWindow::new(),
            tx_msg_id: 1,
            expected_rx_msg_id: 0,
            last_rx_reply: None,
            pending_dpd: None,
            last_keepalive: Instant::now(),
            last_rx_activity: Instant::now(),
            last_dpd_sent: None,
            dead: false,
            rng,
            frag_reass: FragReassembler::default(),
            hs_notified: false,
            last_decrypt_err_log: None,
        };
        let _ = tx2;
        // Peer-side keys mirror sk_ei/sk_er.
        let mut peer_ike = IkeSaKeys::derive(
            [1u8; 8],
            [2u8; 8],
            b"ni",
            b"nr",
            b"sec",
            PrfAlg::HmacSha256,
            CipherSpec::AesGcm256,
            None,
        )
        .unwrap();
        std::mem::swap(&mut peer_ike.sk_ei, &mut peer_ike.sk_er);
        // Deleting prev_out_spi must NOT kill the active tunnel.
        let mut pw = PayloadWriter::new();
        pw.push(PL_DELETE, &[PROTO_ESP, 4, 0, 1, 9, 9, 9, 9]);
        let (fp, b) = pw.finish(PL_DELETE);
        let mut msg0_req = peer_ike
            .encrypt_ike_message(&drv.rng, EXCH_INFORMATIONAL, 0, 0, fp, &b)
            .unwrap();
        let mut out = Vec::new();
        drv.handle_ike_control(&msg0_req, &mut out);
        assert!(!drv.dead);
        assert!(drv.prev_out_spi.is_none());
        assert_eq!(out.len(), 1);
        // Deleting active out_spi MUST kill tunnel and emit reciprocal DELETE.
        let mut pw2 = PayloadWriter::new();
        pw2.push(PL_DELETE, &[PROTO_ESP, 4, 0, 1, 1, 2, 3, 4]);
        let (fp2, b2) = pw2.finish(PL_DELETE);
        msg0_req = peer_ike
            .encrypt_ike_message(&drv.rng, EXCH_INFORMATIONAL, 0, 1, fp2, &b2)
            .unwrap();
        out.clear();
        drv.handle_ike_control(&msg0_req, &mut out);
        assert!(drv.dead);
        assert_eq!(out.len(), 1);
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
            let wire = ike_r
                .sk_ei
                .seal_payload(&rng, &hdr, chunk, None, Some(num as u64))
                .unwrap();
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
            let wire = tx
                .seal_payload(&rng, &aad, b"hello-esp", Some(4), Some(1))
                .unwrap();
            assert!(
                rx.open_payload(&aad, &wire, true).is_err(),
                "tx/rx keys must be distinct"
            );
            let (plain, nh) = tx.open_payload(&aad, &wire, true).unwrap();
            assert_eq!(nh, 4);
            assert_eq!(plain, b"hello-esp");
            let wire_r = rx
                .seal_payload(&rng, &aad, b"reply-esp", Some(4), Some(1))
                .unwrap();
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
            ike_sa: hs.ike_sa,
            child_tx: hs.child_tx,
            child_rx: hs.child_rx,
            prev_child_rx: None,
            out_spi: hs.out_spi,
            in_spi: hs.in_spi,
            prev_out_spi: None,
            tx_seq: 1,
            rx_win: ReplayWindow::new(),
            prev_rx_win: ReplayWindow::new(),
            tx_msg_id: hs.next_msg_id,
            expected_rx_msg_id: hs.expected_rx_msg_id,
            last_rx_reply: None,
            pending_dpd: None,
            last_keepalive: Instant::now(),
            last_rx_activity: Instant::now(),
            last_dpd_sent: None,
            dead: false,
            rng: SystemRandom::new(),
            frag_reass: FragReassembler::default(),
            hs_notified: false,
            last_decrypt_err_log: None,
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

        // 1a) First IKE_SA_INIT on NAT-T UDP/4500 -> reply INVALID_KE_PAYLOAD(31) like Windscribe!
        let (n0, peer0) = sock.recv_from(&mut buf).await.unwrap();
        let req0 = &buf[4..n0];
        let (spi_i0, _, _, _, _, _, _) = parse_ike_header(req0).unwrap();
        let mut pwk = PayloadWriter::new();
        pwk.push(
            PL_NOTIFY,
            &build_notify(
                0,
                &[],
                NOTIFY_INVALID_KE_PAYLOAD,
                &DH_CURVE25519.to_be_bytes(),
            ),
        );
        let (kfp, kbody) = pwk.finish(PL_NOTIFY);
        let mut ke_rej = Vec::new();
        ke_rej.extend_from_slice(&spi_i0);
        ke_rej.extend_from_slice(&[0u8; 8]);
        ke_rej.extend_from_slice(&[kfp, 0x20, EXCH_IKE_SA_INIT, FLAG_RESPONSE]);
        ke_rej.extend_from_slice(&0u32.to_be_bytes());
        ke_rej.extend_from_slice(&((28 + kbody.len()) as u32).to_be_bytes());
        ke_rej.extend_from_slice(&kbody);
        sock.send_to(&wrap_non_esp(&ke_rej), peer0).await.unwrap();

        // 1b) Retried IKE_SA_INIT with DH group 31 (X25519)
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let req1 = buf[4..n].to_vec();
        let (spi_i, _, fp, _, _, _, _) = parse_ike_header(&req1).unwrap();
        let p1 = parse_payload_chain(fp, &req1[28..]).unwrap();
        let ke_i = p1
            .iter()
            .find(|(t, _)| *t == PL_KE)
            .map(|(_, b)| b.as_slice())
            .unwrap();
        assert_eq!(
            u16::from_be_bytes([ke_i[0], ke_i[1]]),
            DH_CURVE25519,
            "client must retry with requested DH 31"
        );
        let ni = p1
            .iter()
            .find(|(t, _)| *t == PL_NONCE)
            .map(|(_, b)| b.clone())
            .unwrap();

        let spi_r = [0xa1u8; 8];
        let mut nr = [0u8; 32];
        rng.fill(&mut nr).unwrap();
        let dh_r = DhPrivate::generate(&rng, DH_CURVE25519).unwrap();
        let ke_r_bytes = dh_r.ke_payload();
        let shared = dh_r.compute_shared(ke_i).unwrap();

        let mut t1 = Vec::new();
        push_transform(&mut t1, false, TR_ENCR, ENCR_AES_GCM_16, Some(256));
        push_transform(&mut t1, false, TR_PRF, PRF_HMAC_SHA2_256, None);
        push_transform(&mut t1, true, TR_DH, DH_CURVE25519, None);
        let sa_choice = wrap_proposal(true, 1, PROTO_IKE, &[], &t1);

        let mut pwr = PayloadWriter::new();
        pwr.push(PL_SA, &sa_choice);
        pwr.push(PL_KE, &ke_r_bytes);
        pwr.push(PL_NONCE, &nr);
        pwr.push(
            PL_NOTIFY,
            &build_notify(0, &[], NOTIFY_NAT_DETECTION_SOURCE_IP, &[0x11; 20]),
        );
        pwr.push(
            PL_NOTIFY,
            &build_notify(0, &[], NOTIFY_NAT_DETECTION_DESTINATION_IP, &[0x22; 20]),
        );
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
                let wire = ike_srv
                    .sk_ei
                    .seal_payload(&rng, &h, c, None, Some(num as u64))
                    .unwrap();
                let mut pkt = h;
                pkt.extend_from_slice(&wire);
                sock.send_to(&wrap_non_esp(&pkt), peer).await.unwrap();
            }
        }

        // 2) Receive IKE_AUTH 1 -> send IDr + CERT + AUTH + EAP(MSCHAPv2 Challenge) via 2 SKF fragments!
        let (mid1, req_p1, peer) = recv_msg(&sock, &ike_srv).await;
        let idi = req_p1.iter().find(|(t, _)| *t == PL_IDI).unwrap().1.clone();
        assert_eq!(idi[0], 2, "plain username must use ID_FQDN like strongSwan");
        assert_eq!(&idi[4..], expect_user.as_bytes());
        let idr_req = req_p1
            .iter()
            .find(|(t, _)| *t == PL_IDR)
            .expect("IKE_AUTH msg1 must include IDr for strongSwan peer-config selection")
            .1
            .clone();
        assert_eq!(idr_req[0], 2);
        assert_eq!(&idr_req[4..], remote_id.as_bytes());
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
        assert_eq!(got_nt, *exp_nt);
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
        let auth_key = prf(PrfAlg::HmacSha256, msk.as_ref(), b"Key Pad for IKEv2");
        let client_auth = req_p4
            .iter()
            .find(|(t, _)| *t == PL_AUTH)
            .unwrap()
            .1
            .as_slice();
        assert_eq!(client_auth[0], AUTH_SHARED_KEY_MIC);
        let mut init_signed = Vec::new();
        init_signed.extend_from_slice(&req1);
        init_signed.extend_from_slice(&nr);
        init_signed.extend_from_slice(&prf(PrfAlg::HmacSha256, &ike_srv.sk_pr, &idi));
        let exp_client_mac = prf(PrfAlg::HmacSha256, &auth_key, &init_signed);
        assert_eq!(
            &client_auth[4..],
            exp_client_mac.as_slice(),
            "client MSK AUTH must match InitiatorSignedOctets over retried DH-31 IKE_SA_INIT"
        );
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
                let wire = srv_tx
                    .seal_payload(&rng, &aad, &pkt, Some(4), Some(s as u64))
                    .unwrap();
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
