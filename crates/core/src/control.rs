//! Per-user control channel: lets `sepehr status|disconnect|logs` talk to the
//! process that owns the session (CLI foreground/detached run or the GUI).
//! * Linux: Unix domain socket (`ctl.sock`, mode `0600`).
//! * Windows: loopback TCP (`127.0.0.1:<ephemeral>`) authenticated by a random
//!   per-session token stored in `%LOCALAPPDATA%\sepehr\run\ctl.json`.
use crate::config::Mode;
use crate::session::{Command, Status};
use crate::{log, paths};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

/// Removes the socket / endpoint file when dropped.
pub struct Guard(tokio::task::JoinHandle<()>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.abort();
        #[cfg(unix)]
        let _ = std::fs::remove_file(paths::control_socket());
        #[cfg(windows)]
        let _ = std::fs::remove_file(ctl_endpoint_file());
    }
}

#[cfg(windows)]
fn ctl_endpoint_file() -> std::path::PathBuf {
    paths::runtime_dir().join("ctl.json")
}

#[cfg(windows)]
fn gen_token() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    let _ = SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(windows)]
fn read_endpoint() -> Option<(u16, String)> {
    let text = std::fs::read_to_string(ctl_endpoint_file()).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let port = v.get("port")?.as_u64()? as u16;
    let token = v.get("token")?.as_str()?.to_string();
    (port > 0 && !token.is_empty()).then_some((port, token))
}

async fn handle_cmd(
    v: Value,
    status: &watch::Receiver<Status>,
    cancel: &Arc<watch::Sender<bool>>,
    cmds: &tokio::sync::mpsc::UnboundedSender<Command>,
) -> Value {
    match v.get("cmd").and_then(|c| c.as_str()) {
        Some("status") => json!({"ok": true, "status": &*status.borrow()}),
        Some("disconnect") => {
            let _ = cancel.send(true);
            json!({"ok": true})
        }
        Some("mode") => match v.get("mode").and_then(|m| m.as_str()).and_then(Mode::parse) {
            Some(m) => {
                let _ = cmds.send(Command::SetMode(m));
                json!({"ok": true})
            }
            None => {
                json!({"ok": false, "error": "mode must be aether, chain, windscribe or aether_windscribe"})
            }
        },
        Some("rotate") => {
            let _ = cmds.send(Command::Rotate);
            json!({"ok": true})
        }
        Some("logs") => {
            let n = v.get("n").and_then(|n| n.as_u64()).unwrap_or(100) as usize;
            json!({"ok": true, "logs": log::tail(n.min(1000))})
        }
        _ => json!({"ok": false, "error": "unknown command"}),
    }
}

#[cfg(unix)]
pub async fn serve(
    status: watch::Receiver<Status>,
    cancel: Arc<watch::Sender<bool>>,
    cmds: tokio::sync::mpsc::UnboundedSender<Command>,
) -> Result<Guard> {
    let path = paths::control_socket();
    if let Some(d) = path.parent() {
        paths::ensure_dir(d)?;
    }
    if path.exists() {
        if UnixStream::connect(&path).await.is_ok() {
            return Err(anyhow!(
                "another sepehr session is already running (see `sepehr status`)"
            ));
        }
        let _ = std::fs::remove_file(&path);
    }
    let l = UnixListener::bind(&path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    let h = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            let status = status.clone();
            let cancel = cancel.clone();
            let cmds = cmds.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                // bounded lines: a local client cannot grow our memory without end
                let mut r = BufReader::new(r);
                let mut raw = Vec::new();
                while let Some(line) = crate::next_lossy_line(&mut r, &mut raw).await {
                    let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    let out = handle_cmd(v, &status, &cancel, &cmds).await;
                    let mut b = out.to_string().into_bytes();
                    b.push(b'\n');
                    if w.write_all(&b).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(Guard(h))
}

#[cfg(windows)]
pub async fn serve(
    status: watch::Receiver<Status>,
    cancel: Arc<watch::Sender<bool>>,
    cmds: tokio::sync::mpsc::UnboundedSender<Command>,
) -> Result<Guard> {
    if is_running().await {
        return Err(anyhow!(
            "another sepehr session is already running (see `sepehr status`)"
        ));
    }
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = l.local_addr()?.port();
    let token = gen_token();
    let meta = json!({"port": port, "token": token});
    paths::write_private(&ctl_endpoint_file(), &serde_json::to_vec(&meta)?)?;
    let h = tokio::spawn(async move {
        loop {
            let Ok((s, peer)) = l.accept().await else {
                continue;
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let status = status.clone();
            let cancel = cancel.clone();
            let cmds = cmds.clone();
            let token = token.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                // bounded lines: a local client cannot grow our memory without end
                let mut r = BufReader::new(r);
                let mut raw = Vec::new();
                while let Some(line) = crate::next_lossy_line(&mut r, &mut raw).await {
                    let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    let got = v.get("token").and_then(|t| t.as_str()).unwrap_or("");
                    let out = if got != token {
                        json!({"ok": false, "error": "unauthorized"})
                    } else {
                        handle_cmd(v, &status, &cancel, &cmds).await
                    };
                    let mut b = out.to_string().into_bytes();
                    b.push(b'\n');
                    if w.write_all(&b).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(Guard(h))
}

/// Send one command to the running session.
#[cfg(unix)]
pub async fn request(cmd: Value) -> Result<Value> {
    let s = UnixStream::connect(paths::control_socket())
        .await
        .map_err(|_| anyhow!("no sepehr session is running"))?;
    let (r, mut w) = s.into_split();
    let mut b = cmd.to_string().into_bytes();
    b.push(b'\n');
    let mut line = String::new();
    // a suspended or wedged owner must not hang the caller (the GUI) for ever
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        w.write_all(&b).await?;
        BufReader::new(r).read_line(&mut line).await
    })
    .await
    .map_err(|_| anyhow!("the running session did not answer"))??;
    Ok(serde_json::from_str(&line)?)
}

#[cfg(windows)]
pub async fn request(mut cmd: Value) -> Result<Value> {
    let (port, token) = read_endpoint().ok_or_else(|| anyhow!("no sepehr session is running"))?;
    if let Some(obj) = cmd.as_object_mut() {
        obj.insert("token".into(), Value::String(token));
    }
    let s = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| anyhow!("no sepehr session is running"))?
    .map_err(|_| anyhow!("no sepehr session is running"))?;
    let (r, mut w) = s.into_split();
    let mut b = cmd.to_string().into_bytes();
    b.push(b'\n');
    w.write_all(&b).await?;
    let mut line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        BufReader::new(r).read_line(&mut line),
    )
    .await??;
    Ok(serde_json::from_str(&line)?)
}

/// Status of the session owned by another process (CLI), for the GUI to show
/// and control. `None` when nobody is running or the answer is unusable.
pub async fn attached_status() -> Option<Status> {
    let r = request(json!({"cmd": "status"})).await.ok()?;
    let mut st: Status = serde_json::from_value(r.get("status")?.clone()).ok()?;
    st.attached = true;
    Some(st)
}

/// Blocking variant for code that runs before/after the async runtime
/// (GUI start-up and shutdown): is *any* session (GUI or CLI) alive?
pub fn is_running_blocking() -> bool {
    #[cfg(unix)]
    {
        std::os::unix::net::UnixStream::connect(paths::control_socket()).is_ok()
    }
    #[cfg(windows)]
    {
        let Some((port, _)) = read_endpoint() else {
            return false;
        };
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok()
    }
}

pub async fn is_running() -> bool {
    #[cfg(unix)]
    {
        UnixStream::connect(paths::control_socket()).await.is_ok()
    }
    #[cfg(windows)]
    {
        let Some((port, _)) = read_endpoint() else {
            return false;
        };
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .is_ok_and(|r| r.is_ok())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_and_disconnect_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sepehr-ctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("XDG_RUNTIME_DIR", &dir);
        let (_tx, rx) = watch::channel(Status {
            message: "hello".into(),
            ..Default::default()
        });
        let (ctx, mut crx) = watch::channel(false);
        let (ctl_tx, mut ctl_rx) = tokio::sync::mpsc::unbounded_channel();
        let g = serve(rx, Arc::new(ctx), ctl_tx).await.unwrap();
        assert!(is_running_blocking());
        assert!(is_running().await);
        let a = attached_status().await.unwrap();
        assert!(a.attached && a.message == "hello");
        let r = request(json!({"cmd": "status"})).await.unwrap();
        assert_eq!(r["status"]["message"], "hello");
        let r = request(json!({"cmd": "mode", "mode": "chain"}))
            .await
            .unwrap();
        assert_eq!(r["ok"], true);
        assert_eq!(ctl_rx.recv().await, Some(Command::SetMode(Mode::Chain)));
        let r = request(json!({"cmd": "mode", "mode": "aether"}))
            .await
            .unwrap();
        assert_eq!(r["ok"], true);
        assert_eq!(ctl_rx.recv().await, Some(Command::SetMode(Mode::Aether)));
        assert_eq!(
            request(json!({"cmd": "mode", "mode": "x"})).await.unwrap()["ok"],
            false
        );
        request(json!({"cmd": "rotate"})).await.unwrap();
        assert_eq!(ctl_rx.recv().await, Some(Command::Rotate));
        let r = request(json!({"cmd": "disconnect"})).await.unwrap();
        assert_eq!(r["ok"], true);
        crx.changed().await.unwrap();
        assert!(*crx.borrow());
        drop(g);
        assert!(!is_running().await);
        assert!(!is_running_blocking());
        std::fs::remove_dir_all(dir).ok();
    }
}
