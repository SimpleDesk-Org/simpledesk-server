//! SimpleDesk: asks the OIDC provider (Eider) once a minute whether the logins behind client
//! tokens and panel sessions still hold.
//!
//! SimpleDesk gives a client a token for TOKEN_DAYS and the panel a session for
//! PANEL_SESSION_HOURS and does not ask the provider again on its own. Eider names a
//! `check_endpoint` in its discovery document and puts `sid` into its ID tokens. For a login it
//! answers `active: false` when SimpleDesk is switched off or in maintenance at Eider, or when
//! the login is over there (account blocked or gone, "Überall abmelden", new password, Lizenz
//! gone and the like). Then SimpleDesk ends the client tokens and panel sessions of that login,
//! and every device with a connection opened with one of those tokens is told in the answer to
//! its heartbeat to end it (`disconnect`, see api.rs); that ends direct and relayed connections
//! alike. hbbs refuses new connections; while SimpleDesk is off or in maintenance at Eider it
//! says so instead of asking to sign in.
//!
//! When the provider cannot answer (not reachable, restarting, 5xx, wrong secret) nothing ends;
//! the problem is logged. Without OIDC_ISSUER or without `check_endpoint` nothing of this
//! happens. Tokens and sessions from before the provider sent `sid` end once, in the first round
//! with a check endpoint: their users sign in again.

use crate::oidc::{CheckError, Oidc, Reason, Verdict};
use crate::panel::Panel;
use crate::peer::PeerMap;
use hbb_common::{
    log,
    tokio::{self, sync::Mutex},
};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

/// How often the provider is asked.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// How long a device is asked to end a connection. It reports its connections every 3 seconds.
const DISCONNECT_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_REVOKED: usize = 100_000;

/// What the client shows when SimpleDesk is switched off at the provider.
pub(crate) const OFF_MESSAGE: &str = "SimpleDesk ist gerade abgeschaltet.";
/// What the client shows during maintenance when the provider gives no notice.
pub(crate) const MAINTENANCE_MESSAGE: &str =
    "SimpleDesk wird gerade gewartet. Bitte versuche es später noch einmal.";

/// A client token the provider ended because SimpleDesk is off or in maintenance there.
struct Revoked {
    sub: String,
    sid: String,
    reason: Reason,
    at: Instant,
}

/// What the check remembers between rounds, shared by hbbs and the panel through the PeerMap.
#[derive(Default)]
pub(crate) struct State {
    /// By token hash. The login is asked about again every round, so the message follows the
    /// provider; once SimpleDesk is on again there, the entry goes and the client is asked to
    /// sign in.
    revoked: Mutex<HashMap<String, Revoked>>,
    /// Connections devices should end: by device guid, the connection numbers and since when.
    disconnects: Mutex<HashMap<Vec<u8>, HashMap<i64, Instant>>>,
}

/// How a round went.
#[derive(Debug, PartialEq)]
pub(crate) enum Round {
    /// The provider names no check endpoint.
    NoEndpoint,
    /// The provider could not answer; nothing more ended this round.
    Failed,
    Done,
}

/// Asks the provider every minute, as long as hbbs runs. Without a provider it returns at once.
pub(crate) async fn run(panel: Arc<Panel>) {
    let Some(oidc) = panel.oidc.as_ref() else {
        return;
    };
    let mut timer = tokio::time::interval(CHECK_EVERY);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last = None;
    loop {
        timer.tick().await;
        let round = check_once(oidc, &panel.pm).await;
        if last.as_ref() != Some(&round) {
            match round {
                Round::NoEndpoint => log::info!(
                    "SimpleDesk login check: {} names no check_endpoint, logins hold until TOKEN_DAYS or PANEL_SESSION_HOURS end them",
                    oidc.config.name
                ),
                Round::Done => log::info!(
                    "SimpleDesk login check: asking {} every minute whether logins still hold",
                    oidc.config.name
                ),
                Round::Failed => {}
            }
        }
        last = Some(round);
    }
}

/// One round: asks the provider about every login once and ends what it ended.
pub(crate) async fn check_once(oidc: &Oidc, pm: &PeerMap) -> Round {
    let name = &oidc.config.name;
    let endpoint = match oidc.check_endpoint().await {
        Ok(Some(endpoint)) => endpoint,
        Ok(None) => return Round::NoEndpoint,
        Err(err) => {
            log::warn!("SimpleDesk login check: {} is not reachable, nobody is signed out: {}", name, err);
            return Round::Failed;
        }
    };
    let db = &pm.db;
    let accounts = &pm.accounts;
    let mut logins: BTreeSet<(String, String)> =
        match db.provider_logins(accounts.token_days, accounts.session_hours).await {
            Ok(logins) => logins.into_iter().collect(),
            Err(err) => {
                log::error!("SimpleDesk login check: reading the logins failed: {}", err);
                return Round::Failed;
            }
        };
    {
        let days = u64::try_from(accounts.token_days).unwrap_or(1).max(1);
        let max_age = Duration::from_secs(days.saturating_mul(24 * 3600));
        let mut revoked = pm.login_check.revoked.lock().await;
        revoked.retain(|_, r| r.at.elapsed() < max_age);
        logins.extend(revoked.values().map(|r| (r.sub.clone(), r.sid.clone())));
    }
    for (sub, sid) in &logins {
        match oidc.check(&endpoint, sub, sid).await {
            Ok(Verdict::Active) => forget(pm, sub, sid).await,
            Ok(Verdict::Ended(reason)) => end(oidc, pm, sub, sid, reason).await,
            Ok(Verdict::Unclear(answer)) => log::warn!(
                "SimpleDesk login check: {} did not understand the question about {}: {}",
                name,
                sub,
                answer
            ),
            Err(CheckError::WrongSecret) => {
                log::error!(
                    "SimpleDesk login check: {} refuses OIDC_CLIENT_SECRET (401 invalid_client). Nobody is signed out until it matches the secret of SimpleDesk at {}.",
                    name,
                    name
                );
                return Round::Failed;
            }
            Err(CheckError::Unavailable(err)) => {
                log::warn!(
                    "SimpleDesk login check: {} could not answer, nobody is signed out this round: {}",
                    name,
                    err
                );
                return Round::Failed;
            }
        }
    }
    // The provider answers, so it sends sid now: tokens and sessions from before end once.
    match db.delete_logins_without_sid().await {
        Ok(0) => {}
        Ok(ended) => log::info!(
            "SimpleDesk login check: ended {} logins from before {} sent sid, their users sign in again",
            ended,
            name
        ),
        Err(err) => log::error!("SimpleDesk login check: ending logins without sid failed: {}", err),
    }
    Round::Done
}

/// The login holds (again): no reason to tell any more.
async fn forget(pm: &PeerMap, sub: &str, sid: &str) {
    let mut revoked = pm.login_check.revoked.lock().await;
    revoked.retain(|_, r| !(r.sub == sub && r.sid == sid));
}

/// The provider ended the login `sub`/`sid`: its tokens and sessions go, its connections end.
async fn end(oidc: &Oidc, pm: &PeerMap, sub: &str, sid: &str, reason: Reason) {
    let ended = match pm.db.delete_provider_logins(sub, sid).await {
        Ok(ended) => ended,
        Err(err) => {
            log::error!("SimpleDesk login check: ending the logins of {} failed: {}", sub, err);
            return;
        }
    };
    let since = crate::api::unix_now().saturating_sub(crate::audit::CONN_MAX_SECS);
    let mut conns = 0;
    for hash in &ended.tokens {
        match pm.db.open_conns_of_token(hash, since).await {
            Ok(open) => {
                for (guid, conn_id) in open {
                    disconnect(pm, guid, conn_id).await;
                    conns += 1;
                }
            }
            Err(err) => log::error!("SimpleDesk login check: reading the connections of {} failed: {}", sub, err),
        }
    }
    {
        let mut revoked = pm.login_check.revoked.lock().await;
        if reason == Reason::SignedOut {
            revoked.retain(|_, r| !(r.sub == sub && r.sid == sid));
        } else {
            for r in revoked.values_mut() {
                if r.sub == sub && r.sid == sid {
                    r.reason = reason.clone();
                }
            }
            for hash in &ended.tokens {
                if revoked.len() >= MAX_REVOKED {
                    break;
                }
                let entry = Revoked {
                    sub: sub.to_owned(),
                    sid: sid.to_owned(),
                    reason: reason.clone(),
                    at: Instant::now(),
                };
                revoked.insert(hash.clone(), entry);
            }
        }
    }
    if !ended.tokens.is_empty() || ended.sessions > 0 {
        let why = match &reason {
            Reason::Off => "SimpleDesk is off",
            Reason::Maintenance(_) => "maintenance",
            Reason::SignedOut => "signed out",
        };
        log::info!(
            "SimpleDesk login check: {} ended the login of {} ({}): {} client logins and {} panel sessions ended, {} connections are being closed",
            oidc.config.name,
            ended.users.join(", "),
            why,
            ended.tokens.len(),
            ended.sessions,
            conns
        );
    }
}

/// Asks the device with this guid to end connection `conn_id`.
async fn disconnect(pm: &PeerMap, guid: Vec<u8>, conn_id: i64) {
    let mut all = pm.login_check.disconnects.lock().await;
    all.retain(|_, conns| {
        conns.retain(|_, at| at.elapsed() < DISCONNECT_TTL);
        !conns.is_empty()
    });
    all.entry(guid).or_default().insert(conn_id, Instant::now());
}

/// The connections the device with this ID and uuid should end: those of ended logins that it
/// still reports in its heartbeat (`conns`). One it no longer reports has ended and is
/// forgotten.
pub(crate) async fn disconnects(pm: &PeerMap, id: &str, uuid: &[u8], conns: &[i64]) -> Vec<i64> {
    if pm.login_check.disconnects.lock().await.is_empty() {
        return Vec::new();
    }
    let Some(guid) = crate::audit::registered_guid(pm, id, uuid).await else {
        return Vec::new();
    };
    let mut all = pm.login_check.disconnects.lock().await;
    let Some(pending) = all.get_mut(&guid) else {
        return Vec::new();
    };
    pending.retain(|conn_id, at| conns.contains(conn_id) && at.elapsed() < DISCONNECT_TTL);
    let mut ids: Vec<i64> = pending.keys().copied().collect();
    if ids.is_empty() {
        all.remove(&guid);
    }
    ids.sort_unstable();
    ids
}

/// Why hbbs refuses a connection with this token, which is not valid (any more): the state of
/// SimpleDesk at the provider, if the provider ended the login because SimpleDesk is off or in
/// maintenance there. None for the usual request to sign in.
pub(crate) async fn refusal_message(pm: &PeerMap, token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let revoked = pm.login_check.revoked.lock().await;
    match &revoked.get(&crate::api::token_hash(token))?.reason {
        Reason::Off => Some(OFF_MESSAGE.to_owned()),
        Reason::Maintenance(notice) if !notice.is_empty() => Some(notice.clone()),
        Reason::Maintenance(_) => Some(MAINTENANCE_MESSAGE.to_owned()),
        Reason::SignedOut => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::test_provider::{self, SECRET};
    use axum::{body::Body, http::Request};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    async fn panel_with(dir: &tempfile::TempDir, issuer: &str, secret: &str) -> Arc<Panel> {
        let pm = crate::peer::test_peer_map(dir).await;
        let panel = Panel::new(pm, Default::default()).await.unwrap();
        Arc::new(panel.with_oidc(test_provider::oidc(issuer, secret)))
    }

    async fn round(panel: &Arc<Panel>) -> Round {
        check_once(panel.oidc.as_ref().unwrap(), &panel.pm).await
    }

    async fn post(panel: &Arc<Panel>, path: &str, body: Value) -> Value {
        let req = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let res = crate::panel::router(panel.clone()).oneshot(req).await.unwrap();
        let bytes = hyper::body::to_bytes(res.into_body()).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    /// A client token of `user` from a login at the provider; '' as sid for one from before.
    async fn token(panel: &Arc<Panel>, user: &str, sid: &str) -> String {
        let db = &panel.pm.db;
        db.ensure_external_user(user).await.unwrap();
        let token = format!("token-of-{user}");
        let sub = if sid.is_empty() { String::new() } else { format!("sub-{user}") };
        db.insert_api_token(&crate::api::token_hash(&token), user, "", &sub, sid).await.unwrap();
        token
    }

    /// `token` opens connection `conn_id` to Rathaus-PC through hbbs.
    async fn connect(panel: &Arc<Panel>, token: &str, conn_id: i64) {
        let reference = crate::audit::new_conn_ref(&panel.pm, token, "203.0.113.9:4000".parse().unwrap()).await;
        let record = json!({
            "id": "Rathaus-PC", "uuid": base64::encode(b"uuid-rathaus"), "conn_id": conn_id,
            "action": "new", "ip": "10.0.0.5", "conn_audit_ref": reference,
            "nonce": format!("nonce-{token}-{conn_id}"),
        });
        assert_eq!(post(panel, "/api/audit/conn", record).await, Value::Null);
    }

    /// What the answer to Rathaus-PC's heartbeat says to end, with `conns` running there.
    async fn heartbeat(panel: &Arc<Panel>, conns: &[i64]) -> Value {
        let body = json!({"id": "Rathaus-PC", "uuid": base64::encode(b"uuid-rathaus"), "conns": conns});
        post(panel, "/api/heartbeat", body).await["disconnect"].clone()
    }

    async fn answer(provider: &test_provider::Provider, user: &str, answer: Value) {
        let login = (format!("sub-{user}"), format!("sid-{user}"));
        provider.answers.lock().await.insert(login, answer);
    }

    async fn signed_in(panel: &Arc<Panel>, token: &str) -> bool {
        crate::api::token_user(&panel.pm, token).await.is_some()
    }

    #[hbb_common::tokio::test]
    async fn ended_logins_lose_tokens_sessions_and_connections() {
        let provider = test_provider::start().await;
        let dir = tempfile::tempdir().unwrap();
        let panel = panel_with(&dir, &provider.issuer, SECRET).await;
        let db = &panel.pm.db;
        db.insert_peer("Rathaus-PC", b"uuid-rathaus", b"pk", "").await.unwrap();
        let anna = token(&panel, "anna", "sid-anna").await;
        let session = panel.start_session("anna", "sub-anna", "sid-anna").await.unwrap();
        let ben = token(&panel, "ben", "sid-ben").await;
        let carl = token(&panel, "carl", "").await;
        connect(&panel, &anna, 7).await;
        connect(&panel, &ben, 8).await;

        // SimpleDesk is switched off at the provider: Eider ends anna's login.
        answer(&provider, "anna", json!({"active": false, "reason": "off"})).await;
        assert_eq!(round(&panel).await, Round::Done);
        // Each login once, though anna has a token and a session.
        let asked = provider.asked.lock().await.clone();
        let pair = |user: &str| (format!("sub-{user}"), format!("sid-{user}"));
        assert_eq!(asked, vec![pair("anna"), pair("ben")]);
        assert!(!signed_in(&panel, &anna).await);
        let hours = panel.pm.accounts.session_hours;
        let session_hash = crate::api::token_hash(&session);
        assert_eq!(db.get_panel_session_user(&session_hash, hours).await.unwrap(), None);
        assert!(signed_in(&panel, &ben).await);
        // A token from before the provider sent sid ends once.
        assert!(!signed_in(&panel, &carl).await);
        assert_eq!(refusal_message(&panel.pm, &anna).await.as_deref(), Some(OFF_MESSAGE));
        assert_eq!(refusal_message(&panel.pm, &ben).await, None);
        assert_eq!(refusal_message(&panel.pm, &carl).await, None);

        // Rathaus-PC ends anna's connection, not ben's, as long as it reports it.
        assert_eq!(heartbeat(&panel, &[7, 8]).await, json!([7]));
        assert_eq!(heartbeat(&panel, &[7, 8]).await, json!([7]));
        assert_eq!(heartbeat(&panel, &[8]).await, Value::Null);
        assert_eq!(heartbeat(&panel, &[7, 8]).await, Value::Null);

        // Maintenance: the notice of the provider, or a text of its own.
        answer(&provider, "anna", json!({"active": false, "reason": "maintenance", "notice": "Update bis 14 Uhr."})).await;
        assert_eq!(round(&panel).await, Round::Done);
        assert_eq!(refusal_message(&panel.pm, &anna).await.as_deref(), Some("Update bis 14 Uhr."));
        answer(&provider, "anna", json!({"active": false, "reason": "maintenance", "notice": ""})).await;
        assert_eq!(round(&panel).await, Round::Done);
        assert_eq!(refusal_message(&panel.pm, &anna).await.as_deref(), Some(MAINTENANCE_MESSAGE));

        // SimpleDesk is on again: anna has to sign in, as everybody else without a token.
        provider.answers.lock().await.clear();
        assert_eq!(round(&panel).await, Round::Done);
        assert_eq!(refusal_message(&panel.pm, &anna).await, None);

        // Ben signs out everywhere at Eider: no reason to tell, and his connection ends.
        answer(&provider, "ben", json!({"active": false, "reason": "signed_out"})).await;
        assert_eq!(round(&panel).await, Round::Done);
        assert!(!signed_in(&panel, &ben).await);
        assert_eq!(refusal_message(&panel.pm, &ben).await, None);
        assert_eq!(heartbeat(&panel, &[8]).await, json!([8]));
        // Nobody left to ask about.
        provider.asked.lock().await.clear();
        assert_eq!(round(&panel).await, Round::Done);
        assert!(provider.asked.lock().await.is_empty());
    }

    #[hbb_common::tokio::test]
    async fn nothing_ends_when_the_provider_cannot_answer() {
        let provider = test_provider::start().await;
        let dir = tempfile::tempdir().unwrap();
        let panel = panel_with(&dir, &provider.issuer, SECRET).await;
        let dora = token(&panel, "dora", "sid-dora").await;
        let old = token(&panel, "emil", "").await;
        answer(&provider, "dora", json!({"active": false, "reason": "signed_out"})).await;

        // An Eider without the check endpoint: nothing new happens, not even to old tokens.
        provider.with_check.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(round(&panel).await, Round::NoEndpoint);
        assert!(signed_in(&panel, &dora).await && signed_in(&panel, &old).await);

        // Eider restarts (5xx) or the secret is wrong (401): nothing ends.
        provider.with_check.store(true, std::sync::atomic::Ordering::SeqCst);
        *provider.check_status.lock().await = Some(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(round(&panel).await, Round::Failed);
        assert!(signed_in(&panel, &dora).await && signed_in(&panel, &old).await);
        *provider.check_status.lock().await = None;
        let wrong = panel_with(&dir, &provider.issuer, "wrong-secret").await;
        assert_eq!(round(&wrong).await, Round::Failed);
        assert!(signed_in(&panel, &dora).await && signed_in(&panel, &old).await);

        // Eider is not reachable at all.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let unreachable = panel_with(&dir, &format!("http://{gone}"), SECRET).await;
        assert_eq!(round(&unreachable).await, Round::Failed);
        assert!(signed_in(&panel, &dora).await && signed_in(&panel, &old).await);

        // Eider answers again (the endpoint showed up without a restart).
        assert_eq!(round(&panel).await, Round::Done);
        assert!(!signed_in(&panel, &dora).await);
        assert!(!signed_in(&panel, &old).await);
    }
}
