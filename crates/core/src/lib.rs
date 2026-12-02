//! Sepehr core — everything that is not a window or a CLI parser.
//!
//! Data path (see ARCHITECTURE.md):
//!
//! ```text
//!   apps ──► bridge (HTTP+SOCKS5, smart routes, uplink) ──► stage 2 (Psiphon)? ──► stage 1 (Aether) ──► Internet
//!   TUN  ──► hev-socks5-tunnel ──► tunshim (DNS-over-TCP, no AAAA, QUIC reject) ──► same egress
//! ```
//!
//! Linux only: there is deliberately no Windows or macOS code in here.
#![allow(clippy::too_many_arguments)]

pub mod bridge;
pub mod config;
pub mod control;
pub mod diagnose;
pub mod dns;
pub mod engine;
pub mod ipc;
pub mod log;
pub mod memory;
pub mod netwatch;
pub mod paths;
pub mod plan;
pub mod procguard;
pub mod psiphon;
pub mod regions;
pub mod routes;
pub mod session;
pub mod signals;
pub mod socks;
pub mod sysproxy;
pub mod tunshim;
pub mod uplink;

/// Product version, shared by every binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Firewall mark carried by every socket the engines open while TUN mode is on.
pub const FWMARK: u32 = 0xff;
/// Default Aether (stage 1) SOCKS5 port. Psiphon's `UpstreamProxyUrl` points here.
pub const STAGE1_PORT: u16 = 1819;
/// Default local bridge port (HTTP + SOCKS5 on one socket).
pub const BRIDGE_PORT: u16 = 18180;
/// Local SOCKS5 endpoint hev-socks5-tunnel talks to in TUN mode.
pub const SHIM_PORT: u16 = 18181;
/// Name of the TUN interface.
pub const TUN_NAME: &str = "sepehr0";
/// MTU of the TUN interface.
pub const TUN_MTU: u32 = 1280;
