//! Per-user control socket: lets `sepehr status|disconnect|logs` talk to the
//! process that owns the session (CLI foreground/detached run or the GUI).
use crate::session::Status;
use crate::{log, paths};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

/// Removes the socket file when dropped.
pub struct Guard(tokio::task::JoinHandle<()>);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.abort();
        let _ = std::fs::remove_file(paths::control_socket());
    }
}

pub async fn serve(
    status: watch::Receiver<Status>,
    cancel: Arc<watch::Sender<bool>>,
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
                continue;
            };
            let status = status.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                    let out = match v.get("cmd").and_then(|c| c.as_str()) {
                        Some("status") => json!({"ok": true, "status": &*status.borrow()}),
                        Some("disconnect") => {
                            let _ = cancel.send(true);
                            json!({"ok": true})
                        }
                        Some("logs") => {
                            let n = v.get("n").and_then(|n| n.as_u64()).unwrap_or(100) as usize;
                            json!({"ok": true, "logs": log::tail(n.min(1000))})
                        }
                        _ => json!({"ok": false, "error": "unknown command"}),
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
pub async fn request(cmd: Value) -> Result<Value> {
    let s = UnixStream::connect(paths::control_socket())
        .await
        .map_err(|_| anyhow!("no sepehr session is running"))?;
    let (r, mut w) = s.into_split();
    let mut b = cmd.to_string().into_bytes();
    b.push(b'\n');
    w.write_all(&b).await?;
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await?;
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

pub async fn is_running() -> bool {
    UnixStream::connect(paths::control_socket()).await.is_ok()
}

#[cfg(test)]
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
        let g = serve(rx, Arc::new(ctx)).await.unwrap();
        assert!(is_running().await);
        let a = attached_status().await.unwrap();
        assert!(a.attached && a.message == "hello");
        let r = request(json!({"cmd": "status"})).await.unwrap();
        assert_eq!(r["status"]["message"], "hello");
        let r = request(json!({"cmd": "disconnect"})).await.unwrap();
        assert_eq!(r["ok"], true);
        crx.changed().await.unwrap();
        assert!(*crx.borrow());
        drop(g);
        assert!(!is_running().await);
        std::fs::remove_dir_all(dir).ok();
    }
}
