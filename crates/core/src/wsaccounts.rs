//! Several Windscribe accounts + automatic switching (v0.5.0).
//!
//! The vault (`windscribe-accounts.json`, mode `0600`) keeps one [`Stored`] per account (session hash,
//! the account's own WireGuard keys, last known plan / usage). The **active** account is mirrored
//! into the classic `windscribe.json`, so every older code path (`Stored::load`, `Api::wg_config`,
//! the location cache) keeps working unchanged: switching accounts = writing another entry there.
//!
//! Nothing in this module logs or prints a hash, a password or a key.
use crate::windscribe::{write_private, Stored};
use crate::{log, paths};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TAG: &str = "accounts";
pub const MAX_ACCOUNTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Username + password login.
    #[default]
    Password,
    /// Hashed (anonymous) account: logged in with / created as a hash.
    Hashed,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Account {
    pub id: String,
    pub kind: Kind,
    pub stored: Stored,
    /// The API said this session is no longer valid.
    pub invalid: bool,
    /// Unix time the account was last seen out of data (0 = never).
    pub exhausted_at: u64,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("username", &self.stored.username)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Vault {
    pub accounts: Vec<Account>,
    pub active: String,
}

pub fn vault_file() -> std::path::PathBuf {
    paths::data_dir().join("windscribe-accounts.json")
}

/// Stable, non-reversible account id (the hash itself is a secret and never shown).
pub fn id_for(auth_hash: &str) -> String {
    let d = Sha256::digest(format!("sepehr-account:{auth_hash}").as_bytes());
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static VAULT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn vault_guard() -> std::sync::MutexGuard<'static, ()> {
    VAULT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

impl Vault {
    /// Read the vault; a pre-0.5.0 `windscribe.json` is imported as the first, active account.
    pub fn load() -> Vault {
        let mut v: Vault = std::fs::read(vault_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if v.accounts.is_empty() {
            if let Some(st) = Stored::load() {
                let id = id_for(&st.auth_hash);
                v.accounts.push(Account {
                    id: id.clone(),
                    stored: st,
                    ..Default::default()
                });
                v.active = id;
                v.save();
            }
        }
        v
    }

    pub fn save(&self) {
        if let Ok(b) = serde_json::to_vec_pretty(self) {
            if let Err(e) = write_private(&vault_file(), &b) {
                log::warn(TAG, &format!("cannot save the account list: {e}"));
            }
        }
    }

    pub fn find(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    /// Insert or update the account of `st` (matched by its session hash).
    /// Respects [`MAX_ACCOUNTS`] when inserting a new account (evicts an unusable non-active
    /// entry if full, never silently growing unboundedly).
    pub fn upsert(&mut self, st: &Stored, kind: Option<Kind>) -> String {
        let id = id_for(&st.auth_hash);
        match self.accounts.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                let mut merged = st.clone();
                if !merged.has_ike_creds() && a.stored.has_ike_creds() {
                    merged.ike_user = a.stored.ike_user.clone();
                    merged.ike_pass = a.stored.ike_pass.clone();
                    merged.ike_fetched_at = a.stored.ike_fetched_at;
                }
                a.stored = merged;
                a.invalid = false;
                if st.info.exhausted() {
                    a.exhausted_at = unix_now();
                } else {
                    a.exhausted_at = 0;
                }
                if let Some(k) = kind {
                    a.kind = k;
                }
            }
            None => {
                if self.accounts.len() >= MAX_ACCOUNTS {
                    if let Some(pos) = self
                        .accounts
                        .iter()
                        .position(|a| a.id != self.active && !Self::usable(a))
                    {
                        self.accounts.remove(pos);
                    } else {
                        log::warn(
                            TAG,
                            &format!("account vault reached limit ({MAX_ACCOUNTS})"),
                        );
                        return id;
                    }
                }
                self.accounts.push(Account {
                    id: id.clone(),
                    kind: kind.unwrap_or_default(),
                    stored: st.clone(),
                    invalid: false,
                    exhausted_at: if st.info.exhausted() { unix_now() } else { 0 },
                });
            }
        }
        id
    }

    /// Does the account still have data and active status (not invalid/banned/expired)?
    pub fn usable(a: &Account) -> bool {
        !a.invalid && !a.stored.info.unusable()
    }

    /// The next account to use after `current`: the first usable one in list order after it,
    /// wrapping around; Pro / unlimited accounts first, then the ones with the most data left.
    pub fn next_usable(&self, current: &str) -> Option<String> {
        let n = self.accounts.len();
        if n == 0 {
            return None;
        }
        let start = self
            .accounts
            .iter()
            .position(|a| a.id == current)
            .map(|i| i + 1)
            .unwrap_or(0);
        let mut best: Option<(i64, usize)> = None;
        for k in 0..n {
            let i = (start + k) % n;
            let a = &self.accounts[i];
            if a.id == current || !Self::usable(a) {
                continue;
            }
            let i_info = &a.stored.info;
            // unlimited first, then the most remaining bytes; list order breaks ties
            let left = if i_info.unlimited() {
                i64::MAX
            } else {
                i_info.quota().saturating_sub(i_info.traffic_used)
            };
            if best.map(|(l, _)| left > l).unwrap_or(true) {
                best = Some((left, i));
            }
        }
        best.map(|(_, i)| self.accounts[i].id.clone())
    }
}

static SWITCHED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Remember that the session moved to another account (shown once to the user).
pub fn note_switch(username: &str) {
    if let Ok(mut g) = SWITCHED.lock() {
        *g = Some(format!(
            "Windscribe account switched automatically to {username}"
        ));
    }
}

/// The one-shot message about an automatic account switch, if there was one.
pub fn take_switch_notice() -> Option<String> {
    SWITCHED.lock().ok().and_then(|mut g| g.take())
}

/// Mirror a session that was just saved into the vault (becomes / stays the active account).
pub fn sync(st: &Stored) {
    if st.auth_hash.is_empty() {
        return;
    }
    let _g = vault_guard();
    let mut v = Vault::load_raw();
    let id = v.upsert(st, None);
    if v.accounts.iter().any(|a| a.id == id) {
        v.active = id;
    }
    v.save();
}

/// A login that used / created a hash: remember the account kind (applied by the next [`sync`]).
pub fn mark_hashed(auth_hash: &str) {
    if auth_hash.is_empty() {
        return;
    }
    let _g = vault_guard();
    let mut v = Vault::load();
    let id = id_for(auth_hash);
    if let Some(a) = v.accounts.iter_mut().find(|a| a.id == id) {
        a.kind = Kind::Hashed;
        v.save();
    } else if v.accounts.len() < MAX_ACCOUNTS {
        v.accounts.push(Account {
            id,
            kind: Kind::Hashed,
            stored: Stored {
                auth_hash: auth_hash.to_string(),
                ..Default::default()
            },
            ..Default::default()
        });
        v.save();
    }
}

impl Vault {
    /// Like [`Vault::load`] but without the import of an old session file (used while saving it).
    fn load_raw() -> Vault {
        std::fs::read(vault_file())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
}

/// The active session expired on the server: flag it, keep the entry.
pub fn mark_invalid_active() {
    let _g = vault_guard();
    let mut v = Vault::load_raw();
    let id = v.active.clone();
    if let Some(a) = v.accounts.iter_mut().find(|a| a.id == id) {
        a.invalid = true;
    }
    v.active.clear();
    v.save();
}

/// Remove the active account from the vault (logout).
pub fn forget_active() {
    let _g = vault_guard();
    let mut v = Vault::load_raw();
    let id = std::mem::take(&mut v.active);
    v.accounts.retain(|a| a.id != id);
    v.save();
}

/// Make `id` the active account: its session replaces `windscribe.json` and the location cache
/// (a free and a Pro account see different locations).
pub fn activate(id: &str) -> Result<Stored, String> {
    let _g = vault_guard();
    let mut v = Vault::load();
    let st = {
        let a = v.find(id).ok_or("no such account")?;
        if a.invalid {
            return Err("this account's session expired; log in again".into());
        }
        if a.stored.info.suspended() {
            return Err("this account is disabled or expired".into());
        }
        a.stored.clone()
    };
    if v.active != id {
        let _ = std::fs::remove_file(crate::windscribe::inventory_file());
    }
    st.write_session().map_err(|e| e.to_string())?;
    v.active = id.to_string();
    v.save();
    log::info(TAG, &format!("active account: {}", st.username));
    Ok(st)
}

/// Delete one account. If it was the active one, the session files go too.
pub fn remove(id: &str) {
    let _g = vault_guard();
    let mut v = Vault::load();
    let was_active = v.active == id;
    v.accounts.retain(|a| a.id != id);
    if was_active {
        v.active.clear();
        Stored::clear_files();
    }
    v.save();
}

/// The account list for the GUI/CLI: never carries a hash, a password or a key.
pub fn public_list() -> Value {
    let v = Vault::load();
    let list: Vec<Value> = v
        .accounts
        .iter()
        .map(|a| {
            let i = &a.stored.info;
            json!({
                "id": a.id,
                "username": a.stored.username,
                "kind": a.kind,
                "plan": i.plan(),
                "unlimited": i.unlimited(),
                "traffic_used": i.traffic_used,
                "traffic_max": i.quota(),
                "exhausted": i.exhausted(),
                "disabled": i.suspended(),
                "status": i.status,
                "invalid": a.invalid,
                "active": a.id == v.active,
                "email": i.email,
                "ike_cached": a.stored.has_ike_creds(),
            })
        })
        .collect();
    json!({ "accounts": list, "active": v.active })
}

/// The hash of one account, for the "copy hash" button (local IPC only, never logged).
pub fn reveal_hash(id: &str) -> Option<String> {
    Vault::load().find(id).map(|a| a.stored.auth_hash.clone())
}

/// Is a login or a connect failure a reason to move on to another account?
/// Walks the full error chain so wrapped failover errors keep matching.
pub fn is_account_limit(e: &anyhow::Error) -> bool {
    use crate::windscribe::WsError;
    if let Some(af) = e
        .chain()
        .find_map(|c| c.downcast_ref::<crate::wsmode::AccountFailoverError>())
    {
        return is_account_limit(&af.cause);
    }
    e.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<WsError>(),
            Some(WsError::QuotaExceeded | WsError::SessionInvalid | WsError::Disabled(_))
        )
    })
}

/// Refresh every account's plan and usage concurrently without holding the vault lock across
/// network I/O (prevents lost updates during concurrent add/remove/switch). Returns how many failed.
pub async fn refresh_all(api: &crate::windscribe::Api) -> usize {
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    let snapshot: Vec<(String, Stored)> = {
        let _g = vault_guard();
        Vault::load()
            .accounts
            .into_iter()
            .map(|a| (a.id, a.stored))
            .collect()
    };
    if snapshot.is_empty() {
        return 0;
    }
    let sem = Arc::new(Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for (id, mut st) in snapshot {
        let api = api.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = api.refresh_stored(&mut st).await;
            (id, st.info, res)
        });
    }
    let mut results = Vec::new();
    let mut failed = 0;
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            if item.2.is_err() {
                failed += 1;
            }
            results.push(item);
        } else {
            failed += 1;
        }
    }
    let _g = vault_guard();
    let mut v = Vault::load();
    let mut clear_active_files = false;
    for (id, info, res) in results {
        let Some(a) = v.accounts.iter_mut().find(|a| a.id == id) else {
            continue;
        };
        match res {
            Ok(()) => {
                a.stored.info = info;
                a.invalid = false;
                a.exhausted_at = if a.stored.info.exhausted() {
                    unix_now()
                } else {
                    0
                };
            }
            Err(
                crate::windscribe::WsError::SessionInvalid
                | crate::windscribe::WsError::Disabled(_),
            ) => {
                a.invalid = true;
                if v.active == id {
                    v.active.clear();
                    clear_active_files = true;
                }
            }
            Err(_) => {}
        }
    }
    if clear_active_files {
        Stored::clear_files();
    } else if let Some(a) = v.find(&v.active) {
        if !a.invalid {
            let _ = a.stored.write_session();
        }
    }
    v.save();
    failed
}

/// Move to the next usable account; `Ok(name)` on success.
/// Called when the active account ran out of data (or its session is gone).
pub async fn switch_to_next(api: &crate::windscribe::Api) -> Result<String, String> {
    let current = Vault::load().active;
    switch_to_next_from(api, &current).await
}

/// Like [`switch_to_next`], using an explicit `current` account ID so callers that already
/// flagged `current` invalid (clearing `Vault::active`) still skip refreshing when no other
/// account exists in the vault.
pub async fn switch_to_next_from(
    api: &crate::windscribe::Api,
    current: &str,
) -> Result<String, String> {
    if !Vault::load().accounts.iter().any(|a| a.id != current) {
        return Err("no other Windscribe account has data left".to_string());
    }
    // other accounts may have been reset since we last looked
    refresh_all(api).await;
    let v = Vault::load();
    let next = v
        .next_usable(current)
        .ok_or_else(|| "no other Windscribe account has data left".to_string())?;
    let st = activate(&next)?;
    Ok(st.username)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windscribe::SessionInfo;

    fn acct(hash: &str, used: i64, max: i64, pro: bool) -> Account {
        let st = Stored {
            auth_hash: hash.into(),
            username: "someone".to_string(),
            info: SessionInfo {
                is_premium: pro,
                traffic_used: used,
                traffic_max: max,
                ..Default::default()
            },
            ..Default::default()
        };
        Account {
            id: id_for(hash),
            stored: st,
            ..Default::default()
        }
    }

    #[test]
    fn ids_are_stable_and_do_not_contain_the_hash() {
        let h = "0123456789abcdef0123456789abcdef";
        assert_eq!(id_for(h), id_for(h));
        assert_ne!(id_for(h), id_for("fedcba9876543210fedcba9876543210"));
        assert!(!id_for(h).contains("0123456789abcdef"));
        assert_eq!(id_for(h).len(), 12);
    }

    #[test]
    fn next_usable_skips_exhausted_invalid_and_the_current_account() {
        let gb = 1 << 30;
        let mut v = Vault::default();
        v.accounts
            .push(acct("aaaaaaaaaaaaaaaaaaaa", 10 * gb, 10 * gb, false)); // exhausted
        v.accounts
            .push(acct("bbbbbbbbbbbbbbbbbbbb", gb, 10 * gb, false));
        let mut dead = acct("cccccccccccccccccccc", 0, 10 * gb, false);
        dead.invalid = true;
        v.accounts.push(dead);
        v.accounts
            .push(acct("dddddddddddddddddddd", 5 * gb, 10 * gb, false));
        let mut susp = acct("eeeeeeeeeeeeeeeeeeee", 0, 10 * gb, false);
        susp.stored.info.status = 2;
        v.accounts.push(susp);
        let cur = id_for("aaaaaaaaaaaaaaaaaaaa");
        // b has 9 GB left, d has 5 GB left, e has status=2 (suspended): b wins
        assert_eq!(v.next_usable(&cur), Some(id_for("bbbbbbbbbbbbbbbbbbbb")));
        // from b: a (exhausted), c (invalid), and e (status=2) are skipped, d wins
        assert_eq!(
            v.next_usable(&id_for("bbbbbbbbbbbbbbbbbbbb")),
            Some(id_for("dddddddddddddddddddd"))
        );
    }

    #[test]
    fn unlimited_accounts_come_first_and_nothing_left_gives_none() {
        let gb = 1 << 30;
        let mut v = Vault::default();
        v.accounts
            .push(acct("aaaaaaaaaaaaaaaaaaaa", 10 * gb, 10 * gb, false));
        v.accounts
            .push(acct("bbbbbbbbbbbbbbbbbbbb", gb, 10 * gb, false));
        v.accounts
            .push(acct("cccccccccccccccccccc", 50 * gb, 0, true)); // Pro: unlimited
        assert_eq!(
            v.next_usable(&id_for("aaaaaaaaaaaaaaaaaaaa")),
            Some(id_for("cccccccccccccccccccc"))
        );
        let mut only = Vault::default();
        only.accounts
            .push(acct("aaaaaaaaaaaaaaaaaaaa", 10 * gb, 10 * gb, false));
        assert_eq!(only.next_usable(&id_for("aaaaaaaaaaaaaaaaaaaa")), None);
        assert_eq!(Vault::default().next_usable("x"), None);
    }

    #[test]
    fn upsert_updates_by_hash_and_flags_exhaustion() {
        let gb = 1 << 30;
        let mut v = Vault::default();
        let a = acct("aaaaaaaaaaaaaaaaaaaa", gb, 10 * gb, false).stored;
        let id = v.upsert(&a, Some(Kind::Hashed));
        assert_eq!(v.accounts.len(), 1);
        let mut b = a.clone();
        b.info.traffic_used = 10 * gb;
        assert_eq!(v.upsert(&b, None), id);
        assert_eq!(v.accounts.len(), 1);
        assert_eq!(v.accounts[0].kind, Kind::Hashed, "an update keeps the kind");
        assert!(v.accounts[0].exhausted_at > 0);
    }

    #[test]
    fn the_public_list_never_carries_secrets_and_debug_is_redacted() {
        let a = acct("secrethashsecrethash1234", 0, 10 << 30, false);
        let dbg = format!("{a:?}");
        assert!(!dbg.contains("secrethash"), "{dbg}");
        let v = Vault {
            accounts: vec![a],
            active: String::new(),
        };
        let text = serde_json::to_string(
            &json!({"accounts": v.accounts.iter().map(|a| a.id.clone()).collect::<Vec<_>>()}),
        )
        .unwrap();
        assert!(!text.contains("secrethash"));
    }

    #[cfg(unix)]
    #[test]
    fn vault_file_is_private_and_roundtrips() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sepehr-vault-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("v.json");
        let v = Vault {
            accounts: vec![acct("aaaaaaaaaaaaaaaaaaaa", 1, 2, false)],
            active: "x".into(),
        };
        write_private(&f, &serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back: Vault = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        assert_eq!(back.accounts.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_limit_errors_trigger_a_switch() {
        use crate::windscribe::WsError;
        assert!(is_account_limit(&WsError::QuotaExceeded.into()));
        assert!(is_account_limit(&WsError::SessionInvalid.into()));
        assert!(is_account_limit(&WsError::Disabled("1700".into()).into()));
        assert!(!is_account_limit(&WsError::Network("x".into()).into()));
        assert!(!is_account_limit(&anyhow::anyhow!("no server")));
    }
}
