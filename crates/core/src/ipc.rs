//! Protocol and client for `sepehr-helper`, the small privileged daemon.
//!
//! The GUI/CLI never run as root. All they do is send one JSON line per
//! request over a Unix socket. The connection itself is a **lease**: when it
//! closes (clean exit *or* crash) the helper tears the TUN, routes, DNS and
//! firewall rules down again.
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub const HELPER_SOCKET: &str = "/run/sepehr/helper.sock";
pub const HELPER_BIN: &str = "sepehr-helper";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpParams {
    /// SOCKS5 endpoint the TUN relay talks to (the shim in chain mode, Aether otherwise).
    pub relay_socks: String,
    pub mark: u32,
    pub mtu: u32,
    pub tun_name: String,
    pub dns_virtual: String,
    /// Chain mode: reject IPv6 and UDP/443 (QUIC) inside the TUN.
    pub chain: bool,
    pub kill_switch: bool,
    /// Destinations that skip the tunnel (Iran CIDRs, LAN, user split rules).
    pub bypass_cidrs: Vec<String>,
    /// Users whose traffic skips the tunnel (split tunnelling).
    pub bypass_uids: Vec<u32>,
    pub hev_bin: Option<String>,
    /// IPs of the physical carrier that must never be routed into the TUN (optional).
    pub keep_direct: Vec<String>,
    /// Windscribe direct mode: bring up a Kernel WireGuard interface instead of
    /// hev-socks5-tunnel (no proxy, no local bridge on the data path).
    #[serde(default)]
    pub wg: Option<WgParams>,
    /// Windscribe IKEv2 (strongSwan + an XFRM interface) instead of WireGuard / hev (v0.5.0).
    #[serde(default)]
    pub ike: Option<IkeParams>,
    /// v0.5.7: loopback port of the session's DNS-only resolver ([`crate::localdns`]). Kernel
    /// tunnels only: the helper points the system at the virtual resolver `198.18.0.2` and
    /// `redirect`s its port 53 to this port, so DNS names can be filtered and direct names can
    /// feed `@dyn_bypass4` while the data path stays in the kernel.
    #[serde(default)]
    pub dns_local: Option<u16>,
}

/// IKEv2 (EAP-MSCHAPv2) parameters for `sepehrike0`. The password travels over the local
/// root-only Unix socket once and is never printed (`Debug` redacts it).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IkeParams {
    /// IPv4 address of the Windscribe node.
    pub server: String,
    /// The node's host name: the IKE identity the server certificate must carry.
    pub remote_id: String,
    pub username: String,
    pub password: String,
    /// Resolver inside the tunnel.
    pub dns: String,
}

impl std::fmt::Debug for IkeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeParams")
            .field("server", &self.server)
            .field("remote_id", &self.remote_id)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("dns", &self.dns)
            .finish()
    }
}

/// Kernel WireGuard peer for `sepehrwg0`. The private key travels over the
/// local root-only Unix socket once and is never printed (`Debug` redacts it).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgParams {
    pub private_key: String,
    pub preshared_key: String,
    pub peer_public_key: String,
    /// `ip:port` of the Windscribe node (or the local UDP relay in front of Aether).
    pub endpoint: String,
    /// Client address, `a.b.c.d/32`.
    pub address: String,
    /// Resolver inside the tunnel (Windscribe's `10.255.255.1` or the user's choice).
    pub dns: String,
    pub keepalive: u16,
}

impl std::fmt::Debug for WgParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgParams")
            .field("private_key", &"<redacted>")
            .field("preshared_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("address", &self.address)
            .field("dns", &self.dns)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Up(UpParams),
    Down,
    Status,
    BlockUdp {
        uid: u32,
    },
    UnblockUdp,
    /// `setcap cap_net_admin+ep` on a user-owned copy of the Aether binary (for `--mark`).
    GrantMarkCap {
        path: String,
    },
    /// DNS-aware bypass: addresses of Iranian domains that must go out directly.
    BypassAdd {
        ips: Vec<String>,
    },
    /// Hot-switch between Aether-only (`chain: false`) and Aether + Psiphon
    /// (`chain: true`) while the TUN stays up: only the QUIC rule changes.
    SetChain {
        chain: bool,
    },
    /// Kernel WireGuard only: point the peer at another `ip:port` (alternative
    /// Windscribe ports) without touching the interface, routes or kill switch.
    WgEndpoint {
        endpoint: String,
    },
    /// v0.5.6: install an official Sepehr `.deb`/`.rpm` that the client downloaded, without a
    /// password prompt. The helper re-validates everything itself (path, name, version) and
    /// compares the SHA-256 of its own root-owned copy with the `SHA256SUMS.txt` it fetches from
    /// the official release - nothing the client says about the hash is trusted.
    InstallUpdate {
        /// Absolute path of the downloaded package (a regular file owned by the caller).
        path: String,
        /// Official file name, e.g. `sepehr_0.5.6_amd64.deb`.
        name: String,
        /// Release tag, e.g. `v0.5.6`.
        tag: String,
        /// Local bridge (`127.0.0.1:port`) to fetch `SHA256SUMS.txt` through when connected.
        #[serde(default)]
        proxy: Option<String>,
    },
    /// v0.5.6: install the strongSwan packages IKEv2 needs with the distribution's package
    /// manager (apt / dnf / pacman, detected by the helper) and restart strongSwan. Takes no
    /// parameters on purpose: the package list is fixed inside the helper.
    InstallIke,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub data: Option<serde_json::Value>,
}

impl Response {
    pub fn ok() -> Self {
        Self {
            ok: true,
            ..Default::default()
        }
    }
    pub fn data(v: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            data: Some(v),
        }
    }
    pub fn err(e: impl ToString) -> Self {
        Self {
            ok: false,
            error: Some(e.to_string()),
            data: None,
        }
    }
}

pub struct Client {
    r: BufReader<tokio::net::unix::OwnedReadHalf>,
    w: tokio::net::unix::OwnedWriteHalf,
}

impl Client {
    pub async fn connect_to(path: &Path) -> Result<Client> {
        let s = UnixStream::connect(path).await?;
        let (r, w) = s.into_split();
        Ok(Client {
            r: BufReader::new(r),
            w,
        })
    }

    /// Connect to a running helper (systemd socket activation or an earlier
    /// pkexec launch); otherwise ask Polkit to start one for this user.
    pub async fn connect_or_launch() -> Result<Client> {
        let sock = Path::new(HELPER_SOCKET);
        if let Ok(c) = Self::connect_to(sock).await {
            return Ok(c);
        }
        // Polkit only authorises the installed, root-owned path - never a copy inside an AppImage
        let system = [
            "/usr/libexec/sepehr",
            "/usr/lib/sepehr",
            "/usr/local/libexec/sepehr",
            "/opt/sepehr",
        ]
        .iter()
        .map(|d| Path::new(d).join(HELPER_BIN))
        .find(|p| p.is_file());
        let bin = system.or_else(|| crate::paths::find_binary(HELPER_BIN)).ok_or_else(|| {
            anyhow!("sepehr-helper is not installed (run install.sh or install the .deb/.rpm; TUN mode needs it)")
        })?;
        let bin = std::fs::canonicalize(&bin).unwrap_or(bin);
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        crate::log::info("helper", "starting sepehr-helper through pkexec");
        let mut cmd = tokio::process::Command::new("pkexec");
        cmd.arg(&bin)
            .arg("serve")
            .arg("--once")
            .arg("--allow-uid")
            .arg(uid.to_string());
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("pkexec is not available: {e}"))?;
        for _ in 0..240 {
            if let Ok(c) = Self::connect_to(sock).await {
                return Ok(c);
            }
            if let Ok(Some(st)) = child.try_wait() {
                if !st.success() {
                    return Err(anyhow!(
                        "authorization was refused or the helper failed ({st})"
                    ));
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        Err(anyhow!("timed out waiting for sepehr-helper"))
    }

    pub async fn request(&mut self, req: &Request) -> Result<Response> {
        self.request_timeout(req, std::time::Duration::from_secs(60))
            .await
    }

    /// Like [`Client::request`] with a custom wait (package installs take minutes).
    pub async fn request_timeout(
        &mut self,
        req: &Request,
        wait: std::time::Duration,
    ) -> Result<Response> {
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        self.w.write_all(&line).await?;
        let mut resp = String::new();
        let n = tokio::time::timeout(wait, self.r.read_line(&mut resp))
            .await
            .map_err(|_| anyhow!("helper did not answer"))??;
        if n == 0 {
            return Err(anyhow!("helper closed the connection"));
        }
        Ok(serde_json::from_str(&resp)?)
    }

    pub async fn call(&mut self, req: &Request) -> Result<Option<serde_json::Value>> {
        let r = self.request(req).await?;
        if r.ok {
            Ok(r.data)
        } else {
            Err(anyhow!(r.error.unwrap_or_else(|| "helper error".into())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_use_snake_case_tags() {
        let j = serde_json::to_string(&Request::BlockUdp { uid: 1000 }).unwrap();
        assert_eq!(j, r#"{"cmd":"block_udp","uid":1000}"#);
        let j = serde_json::to_string(&Request::WgEndpoint {
            endpoint: "1.2.3.4:80".into(),
        })
        .unwrap();
        assert_eq!(j, r#"{"cmd":"wg_endpoint","endpoint":"1.2.3.4:80"}"#);
        let back: Request = serde_json::from_str(r#"{"cmd":"down"}"#).unwrap();
        assert_eq!(back, Request::Down);
        let j = serde_json::to_string(&Request::BypassAdd {
            ips: vec!["1.2.3.4".into()],
        })
        .unwrap();
        assert_eq!(j, r#"{"cmd":"bypass_add","ips":["1.2.3.4"]}"#);
        assert_eq!(
            serde_json::to_string(&Request::InstallIke).unwrap(),
            r#"{"cmd":"install_ike"}"#
        );
        let u: Request = serde_json::from_str(
            r#"{"cmd":"install_update","path":"/x/a.deb","name":"a.deb","tag":"v1.0.0"}"#,
        )
        .unwrap();
        assert!(matches!(u, Request::InstallUpdate { proxy: None, .. }));
    }

    #[tokio::test]
    async fn client_talks_json_lines() {
        let dir = std::env::temp_dir().join(format!("sepehr-ipc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("h.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            let req: Request = serde_json::from_str(&line).unwrap();
            assert_eq!(req, Request::Ping);
            w.write_all(b"{\"ok\":true,\"data\":{\"pong\":1}}\n")
                .await
                .unwrap();
        });
        let mut c = Client::connect_to(&sock).await.unwrap();
        let d = c.call(&Request::Ping).await.unwrap().unwrap();
        assert_eq!(d["pong"], 1);
        std::fs::remove_dir_all(dir).ok();
    }
}
