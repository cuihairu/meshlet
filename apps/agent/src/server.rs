//! Server interaction (agent API, Bearer credential; §16.4 issues no commands).
//!
//! Three endpoints, each reading/writing only **typed objects**:
//! - `GET /api/v1/agent/device/desired` -> [`DevicePlan`] (tunnel/routing/NAT +
//!   the publish section [`meshlet_publish::PublishPlan`] + `desired_config_hash`;
//!   `private_key` is always `null`);
//! - `POST /api/v1/agent/heartbeat` -> reports local time + an optional handshake time + dataplane
//!   measured evidence (kernel readings + large-packet probe, §7.5/§12.4);
//! - `POST /api/v1/agent/publish-health` -> batch-reports probe results
//!   ([`meshlet_publish::ProbeReport`], persisted server-side into `publish_probe_reports`).
//!
//! Authentication boundary (§13.5): the agent API uses Bearer credentials, entirely separate from the
//! management API's Cookie + CSRF; a missing/invalid credential always yields 401 and **must not**
//! fall back to any other authentication scheme. When the server dataplane is not enabled it returns
//! 503 (`dataplane_not_configured`) - the agent treats that as "plan temporarily unavailable" and
//! retries, never treating an empty plan as "applied".

use meshlet_domain::{DataplaneEvidence, HostInfo, PeerEndpoints, PeerVersion};
use meshlet_network::DevicePlan;
use std::sync::OnceLock;
use std::time::Duration;

/// Shared control-plane HTTP client.
///
/// The global `ureq::get` / `ureq::post` helpers create a fresh agent per call
/// with a 30s default timeout, and may inherit proxy settings from the
/// environment. Every control-plane request here (plan / heartbeat / tasks /
/// publish health) talks to the same hub, so route them through one explicitly
/// configured agent:
/// - `try_proxy_from_env(false)`: never let a stray HTTP(S)_PROXY in a service
///   environment silently reroute agent → hub traffic (defensive: a proxy stall
///   would surface as the same connect-timeout symptom as `os error 10060`);
/// - bounded connect / total timeouts: a dead endpoint fails in seconds and
///   the caller's retry/backoff actually gets a chance, instead of hanging.
pub(crate) fn http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
    })
}

/// Fetch this device's desired dataplane plan.
pub fn fetch_plan(server_url: &str, token: &str) -> Result<DevicePlan, String> {
    fetch_plan_classified(server_url, token).map_err(|e| e.message())
}

/// NET-STAB-03: the plan fetch with its failure classified at the HTTP
/// boundary — the status code survives only here, and the tick maps
/// `Status`/`Transport` onto the domain local-trust decision (explicit
/// denial vs no-verdict), which a flattened `String` cannot express.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanFetchError {
    /// The server answered with a non-2xx status (body fragment bounded as before).
    Status(u16, String),
    /// No usable server verdict: DNS/connect/TLS/timeout — and contract parse
    /// failures (a body we cannot trust is no verdict either).
    Transport(String),
}

impl PlanFetchError {
    /// The verbatim §12.2 error text (unchanged strings, so log expectations stay stable).
    pub fn message(&self) -> String {
        match self {
            Self::Status(code, detail) => format!("server returned {code}: {detail}"),
            Self::Transport(t) => format!("transport failure: {t}"),
        }
    }
}

impl std::fmt::Display for PlanFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

pub fn fetch_plan_classified(server_url: &str, token: &str) -> Result<DevicePlan, PlanFetchError> {
    let url = format!(
        "{}/api/v1/agent/device/desired",
        server_url.trim_end_matches('/')
    );
    let req = http_agent()
        .get(&url)
        .set("authorization", &format!("Bearer {token}"));
    let body = read_classified(req.call())?;
    // The server contract is a structured configuration object. A parse failure must be reported
    // explicitly - never swallowed, and never substituted with an "empty plan" (an empty plan would wipe the existing tunnel configuration).
    serde_json::from_str(&body)
        .map_err(|e| PlanFetchError::Transport(format!("parse the desired plan: {e}")))
}

/// Fetch this device's directly-connectable peer candidate endpoints (§12 P2P).
///
/// The server has already aggregated from this device's perspective (excluding itself / non-Active /
/// unreported / out-of-routing-scope peers) and sorted deterministically. Failures (server unreachable /
/// 401 / pending approval 404) are reported as `Err` and left to the caller - direct connect is a
/// bonus, and a failure must not interrupt the hub relay path.
pub fn fetch_peer_endpoints(server_url: &str, token: &str) -> Result<Vec<PeerEndpoints>, String> {
    let url = format!(
        "{}/api/v1/agent/device/peers/endpoints",
        server_url.trim_end_matches('/')
    );
    let req = http_agent()
        .get(&url)
        .set("authorization", &format!("Bearer {token}"));
    let body = read(req.call())?;
    serde_json::from_str(&body).map_err(|e| format!("parse the peer endpoints: {e}"))
}

/// This lookup is deliberately not cached: an IP can be reassigned between
/// heartbeats. Only an authenticated, current success authorizes a new stream.
pub(crate) fn service_peer(
    server_url: &str,
    token: &str,
    ip: std::net::Ipv4Addr,
) -> Option<meshlet_domain::ServicePeer> {
    let url = format!(
        "{}/api/v1/agent/device/service-peers/{ip}",
        server_url.trim_end_matches('/')
    );
    // A redirect cannot vouch for a peer, and must never receive a device token.
    static LOOKUP: OnceLock<ureq::Agent> = OnceLock::new();
    let client = LOOKUP.get_or_init(|| {
        ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .timeout_connect(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
    });
    let response = client
        .get(&url)
        .set("authorization", &format!("Bearer {token}"))
        .call()
        .ok()?;
    if response.status() != 200 {
        return None;
    }
    serde_json::from_reader(std::io::Read::take(response.into_reader(), 8192)).ok()
}

/// Public control-plane response reader for endpoints that deliberately have
/// no device bearer credential (for example the release update manifest).
pub(crate) fn read_public(response: Result<ureq::Response, ureq::Error>) -> Result<String, String> {
    read_response(response)
}

/// Response reader (non-2xx -> categorized error): shared by the agent-side HTTP endpoints,
/// including the task channel (`crate::tasks`).
pub(crate) fn read_response(
    response: Result<ureq::Response, ureq::Error>,
) -> Result<String, String> {
    read(response)
}

/// Bootstrap registration response (`POST /api/v1/device-registrations`).
#[derive(Debug, serde::Deserialize)]
pub struct RegisterDeviceResponse {
    pub device_id: String,
    pub network_id: String,
    /// A pending request or an active device on retry after approval.
    pub status: String,
    /// The same bearer credential is returned on exact retries.
    pub agent_token: String,
    pub requested_at: String,
}

/// Bootstrap registration: report this machine's public key with a bootstrap token, filing a Pending request to await control-center approval.
///
/// 401 (bootstrap token invalid/revoked/exhausted), 409 (device-name conflict), and the like are all
/// reported as the server's own categorized error verbatim - this is information operators can read directly, so no local rewording is done.
pub fn register_device(
    server_url: &str,
    bootstrap_token: &str,
    device_name: &str,
    public_key: &str,
    platform: &str,
    machine_fingerprint: &str,
    registration_secret: &str,
) -> Result<RegisterDeviceResponse, String> {
    let url = format!(
        "{}/api/v1/device-registrations",
        server_url.trim_end_matches('/')
    );
    let mut payload = serde_json::json!({
        "machine_fingerprint": machine_fingerprint,
        "registration_secret": registration_secret,
        "device_name": device_name,
        "public_key": public_key,
        "platform": platform,
    });
    if !bootstrap_token.is_empty() {
        payload["bootstrap_token"] = bootstrap_token.into();
    }
    let payload = payload.to_string();
    let req = http_agent()
        .post(&url)
        .set("content-type", "application/json")
        .send(payload.as_bytes());
    let body = read(req)?;
    serde_json::from_str(&body).map_err(|e| format!("parse the registration response: {e}"))
}

/// Acknowledge only the exact plan successfully read back from the kernel.
pub fn report_apply(
    server_url: &str,
    token: &str,
    plan: &DevicePlan,
    error: Option<&str>,
) -> Result<(), String> {
    let payload = serde_json::json!({"desired_revision": plan.desired_revision, "plan_hash": plan.desired_config_hash, "error": error}).to_string();
    read(
        http_agent()
            .post(&format!(
                "{}/api/v1/agent/device/applied",
                server_url.trim_end_matches('/')
            ))
            .set("authorization", &format!("Bearer {token}"))
            .set("content-type", "application/json")
            .send(payload.as_bytes()),
    )
    .map(|_| ())
}

/// What the hub hands back with the heartbeat receipt: its own build version
/// and the build version of every other node on this device's network.
///
/// Every field defaults, so a receipt from a hub that predates these fields
/// (or carries nothing but the presence verdict) still parses - the tray then
/// shows the version as unknown instead of inventing one.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct HeartbeatReceipt {
    #[serde(default)]
    pub server_version: String,
    #[serde(default)]
    pub peers: Vec<PeerVersion>,
    /// Absent on an older hub: no trusted membership proof for local proxies.
    #[serde(default)]
    pub service_directory: Option<meshlet_domain::ServiceDirectory>,
    #[serde(default)]
    pub netcheck_ack: Option<Vec<String>>,
}

/// Remembers whether the hub accepted the heartbeat's newer fields.
///
/// The hub rejects an unknown heartbeat field (its request type is strict), so
/// an agent upgraded before its hub would otherwise go dark: every heartbeat
/// would fail with a 4xx. The first such rejection is retried once without the
/// version field, and the hub is remembered as "older than this agent" for the
/// rest of the process so later heartbeats go straight to the accepted shape.
/// A hub that rejects `netcheck_reports` can advertise support in a later
/// receipt, allowing queued diagnostics to resume after an in-place upgrade.
#[derive(Debug, Default)]
pub struct HubCompat {
    hub_lacks_versions: std::sync::atomic::AtomicBool,
    hub_lacks_netcheck_reports: std::sync::atomic::AtomicBool,
}

impl HubCompat {
    fn version_fields_accepted(&self) -> bool {
        !self
            .hub_lacks_versions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn netcheck_reports_accepted(&self) -> bool {
        !self
            .hub_lacks_netcheck_reports
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Whether an error is a hub rejecting a specific heartbeat field (a strict
/// request type meeting a field it does not know), as opposed to transport,
/// authentication or availability failures - or a 4xx about some other field -
/// that must keep their own meaning.
fn is_field_rejected(error: &str, field: &str) -> bool {
    error.contains("server returned 4") && error.contains(&format!("unknown field `{field}`"))
}

/// Whether an error is a hub rejecting the `agent_version` field itself.
fn is_body_rejected(error: &str) -> bool {
    is_field_rejected(error, "agent_version")
}

/// Heartbeat report: returns the hub's receipt (its build version + the other
/// nodes' build versions) alongside the online verdict.
///
/// Failures are always reported as `Err` (including categories such as 401/503), and the caller decides whether to retry.
#[allow(clippy::too_many_arguments)] // the heartbeat has many fields, matching the direct.rs/peers_endpoints.rs convention
pub fn heartbeat(
    server_url: &str,
    token: &str,
    last_handshake_at: Option<String>,
    dataplane: Option<DataplaneEvidence>,
    direct: Option<meshlet_domain::DirectEndpointReport>,
    direct_links: Vec<meshlet_domain::DirectLinkStatus>,
    diagnostics: Option<meshlet_network::NetworkDiagnostics>,
    hostname: Option<String>,
    host_info: Option<HostInfo>,
    netcheck_reports: Option<&[meshlet_network::NetCheckReport]>,
    compat: &HubCompat,
) -> Result<HeartbeatReceipt, String> {
    let send = |agent_version: Option<&str>,
                reports: Option<&[meshlet_network::NetCheckReport]>| {
        let url = format!(
            "{}/api/v1/agent/heartbeat",
            server_url.trim_end_matches('/')
        );
        let mut payload = serde_json::json!({
            "last_handshake_at": last_handshake_at,
            "dataplane": dataplane,
            "direct": direct,
            "direct_links": direct_links,
            "diagnostics": diagnostics,
            "hostname": hostname,
            "agent_version": agent_version,
            "host_info": host_info,
        });
        if let Some(reports) = reports {
            payload["netcheck_reports"] = serde_json::to_value(reports)
                .map_err(|e| format!("encode netcheck reports: {e}"))?;
        }
        let req = http_agent()
            .post(&url)
            .set("authorization", &format!("Bearer {token}"))
            .set("content-type", "application/json")
            .send(payload.to_string().as_bytes());
        read(req)
    };
    send_heartbeat(compat, netcheck_reports, send)
}

fn send_heartbeat(
    compat: &HubCompat,
    netcheck_reports: Option<&[meshlet_network::NetCheckReport]>,
    mut send: impl FnMut(
        Option<&str>,
        Option<&[meshlet_network::NetCheckReport]>,
    ) -> Result<String, String>,
) -> Result<HeartbeatReceipt, String> {
    let mut agent_version = compat
        .version_fields_accepted()
        .then(meshlet_domain::build_version);
    let mut reports = netcheck_reports.filter(|_| compat.netcheck_reports_accepted());
    let body = loop {
        match send(agent_version, reports) {
            Err(error) if reports.is_some() && is_field_rejected(&error, "netcheck_reports") => {
                compat
                    .hub_lacks_netcheck_reports
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                reports = None;
            }
            Err(error) if agent_version.is_some() && is_body_rejected(&error) => {
                compat
                    .hub_lacks_versions
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                agent_version = None;
            }
            result => break result?,
        }
    };
    // A receipt without the version fields is still a valid receipt: default-filling keeps a
    // heartbeat to an older hub successful rather than turning it into an error.
    let receipt = serde_json::from_str(&body).unwrap_or_else(|error| {
        tracing::debug!(%error, "heartbeat receipt carries no version information");
        HeartbeatReceipt::default()
    });
    if receipt.netcheck_ack.is_some() {
        compat
            .hub_lacks_netcheck_reports
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
    if reports.is_none() {
        // An empty acknowledgement can advertise support. Only a request that
        // carried reports can confirm their delivery.
        return Ok(HeartbeatReceipt {
            netcheck_ack: None,
            ..receipt
        });
    }
    Ok(receipt)
}

/// Batch reporting of probe results (R-06): `{"reports": [...]}`, with the server guarding the insert on (probe_id,
/// device_id). Failures are reported as `Err`, and the caller retains the undelivered reports for a retry next round.
pub fn report_publish_health(
    server_url: &str,
    token: &str,
    reports: &[meshlet_publish::ProbeReport],
) -> Result<(), String> {
    let url = format!(
        "{}/api/v1/agent/publish-health",
        server_url.trim_end_matches('/')
    );
    let payload = serde_json::json!({ "reports": reports }).to_string();
    read(
        http_agent()
            .post(&url)
            .set("authorization", &format!("Bearer {token}"))
            .set("content-type", "application/json")
            .send(payload.as_bytes()),
    )
    .map(|_| ())
}

/// Read the response body (non-2xx -> categorized error).
fn read(res: Result<ureq::Response, ureq::Error>) -> Result<String, String> {
    read_classified(res).map_err(|e| e.message())
}

/// Error categorization: non-2xx HTTP always reports with the status code and a body fragment (§12.2 failure visibility -
/// the agent-side log shows at a glance whether it is a 401 credential problem or a 503 server dataplane not enabled).
fn read_classified(res: Result<ureq::Response, ureq::Error>) -> Result<String, PlanFetchError> {
    let resp = res.map_err(|e| match e {
        ureq::Error::Status(code, resp) => {
            let detail = resp.into_string().unwrap_or_default();
            PlanFetchError::Status(code, truncate(&detail, 200))
        }
        ureq::Error::Transport(t) => PlanFetchError::Transport(t.to_string()),
    })?;
    resp.into_string()
        .map_err(|e| PlanFetchError::Transport(format!("read response body: {e}")))
}

#[cfg(test)]
fn status_error(code: u16, body: &str) -> ureq::Error {
    ureq::Error::Status(
        code,
        ureq::Response::new(code, "error", body).expect("static response"),
    )
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_plan_rejects_malformed_json() {
        // A contract parse failure must stay visible: an empty plan must never be returned disguised as "applied".
        let body = "{\"tunnel\": {}}";
        assert!(serde_json::from_str::<DevicePlan>(body).is_err());
    }

    #[test]
    fn fetch_plan_requires_private_key_to_be_absent() {
        // The server must deliver private_key as null (ADR-010); an accidental value would mean the
        // contract was broken, which the agent should notice (this unit test pins the boundary "null parses, a value also parses
        // but is never entered into the ledger", and the netns integration test ultimately asserts the executor writes no private key to disk).
        let plan: DevicePlan = serde_json::from_str(
            r#"{"tunnel":{"name":"wg0","address":"10.240.0.7","address_prefix":16,
            "listen_port":null,"peers":[],"mtu":null,"private_key":null},
            "routes":[],"nat_rules":[],"desired_config_hash":"abc"}"#,
        )
        .expect("plan parses");
        assert_eq!(plan.tunnel.private_key, None);
        assert_eq!(plan.tunnel.address.to_string(), "10.240.0.7");
        assert_eq!(plan.desired_config_hash, "abc");
    }

    #[test]
    fn truncate_keeps_short_bodies_intact() {
        assert_eq!(truncate("short", 10), "short");
        let long = "x".repeat(30);
        assert_eq!(truncate(&long, 10).chars().count(), 11); // 10 + ellipsis
    }

    #[test]
    fn http_agent_is_a_single_reused_instance() {
        let a = http_agent();
        let b = http_agent();
        assert!(
            std::ptr::eq(a, b),
            "all control-plane requests must share one configured agent"
        );
    }

    #[test]
    fn only_a_rejection_of_the_version_field_marks_the_hub_as_older() {
        // A strict hub meeting the new field: the one case the fallback exists for.
        assert!(is_body_rejected(
            "server returned 422: unknown field `agent_version`, expected one of `hostname`"
        ));
        // Any other 4xx keeps its own meaning and must not trigger a retry.
        assert!(!is_body_rejected("server returned 400: bad timestamp"));
        assert!(!is_body_rejected("server returned 401: unauthorized"));
        assert!(!is_body_rejected(
            "server returned 503: dataplane not enabled"
        ));
        assert!(!is_body_rejected("transport failure: connection refused"));
    }

    /// NET-DIAG-4: the backlog upload rides the same compat machinery — only a
    /// 4xx that names the field itself disables it, everything else keeps its
    /// own meaning.
    #[test]
    fn only_a_rejection_of_the_backlog_field_disables_the_backlog() {
        assert!(is_field_rejected(
            "server returned 422: unknown field `netcheck_reports`, expected one of `hostname`",
            "netcheck_reports"
        ));
        assert!(!is_field_rejected(
            "server returned 400: bad timestamp",
            "netcheck_reports"
        ));
        assert!(!is_field_rejected(
            "server returned 401: unauthorized",
            "netcheck_reports"
        ));
        assert!(!is_field_rejected(
            "transport failure: connection refused",
            "netcheck_reports"
        ));
    }

    #[test]
    fn old_hub_omits_ack_and_an_upgrade_resumes_reports() {
        let compat = HubCompat::default();
        let reports = [meshlet_network::NetCheckReport {
            id: "journal:1".into(),
            verdict: serde_json::from_str(
                r#"{"collected_at":null,"overall":"unknown","score":0,"findings":[]}"#,
            )
            .unwrap(),
        }];
        let mut attempts = Vec::new();
        let receipt = send_heartbeat(&compat, Some(&reports), |_, batch| {
            attempts.push(batch.is_some());
            if batch.is_some() {
                Err("server returned 422: unknown field `netcheck_reports`".into())
            } else {
                Ok(r#"{"online_state":"online"}"#.into())
            }
        })
        .unwrap();
        assert_eq!(attempts, [true, false]);
        assert_eq!(receipt.netcheck_ack, None);

        send_heartbeat(&compat, Some(&reports), |_, batch| {
            assert!(batch.is_none());
            Ok(r#"{"netcheck_ack":[]}"#.into())
        })
        .unwrap();
        let receipt = send_heartbeat(&compat, Some(&reports), |_, batch| {
            assert_eq!(batch.unwrap()[0].id, "journal:1");
            Ok(r#"{"netcheck_ack":["journal:1"]}"#.into())
        })
        .unwrap();
        assert_eq!(receipt.netcheck_ack.unwrap(), ["journal:1"]);
    }

    #[test]
    fn a_receipt_from_an_older_hub_defaults_instead_of_failing() {
        let receipt: HeartbeatReceipt =
            serde_json::from_str(r#"{"online_state":"online","presence_source":"agent_report"}"#)
                .unwrap();
        assert_eq!(receipt, HeartbeatReceipt::default());
    }

    #[test]
    fn a_receipt_carries_the_hub_and_node_versions() {
        let receipt: HeartbeatReceipt = serde_json::from_str(
            r#"{"online_state":"online","server_version":"0.1.0+2222222.20261204",
                "peers":[{"device_id":"dev-1","name":"edge","agent_version":"0.1.0+1111111.20261203"},
                         {"device_id":"dev-2","name":"old"}]}"#,
        )
        .unwrap();
        assert_eq!(receipt.server_version, "0.1.0+2222222.20261204");
        assert_eq!(receipt.peers.len(), 2);
        assert_eq!(
            receipt.peers[0].agent_version.as_deref(),
            Some("0.1.0+1111111.20261203")
        );
        assert_eq!(receipt.peers[1].agent_version, None);
    }

    #[test]
    fn a_hub_that_rejected_the_version_field_is_remembered() {
        let compat = HubCompat::default();
        assert!(compat.version_fields_accepted());
        compat
            .hub_lacks_versions
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // Later heartbeats go straight to the shape the hub accepts.
        assert!(!compat.version_fields_accepted());
    }

    #[test]
    fn non_2xx_responses_keep_status_and_a_bounded_body() {
        let body = "x".repeat(500);
        let error = read_classified(Err(status_error(401, &body)))
            .expect_err("classified")
            .message();
        assert!(error.starts_with("server returned 401: "));
        assert!(error.ends_with('…'));
        assert_eq!(
            error.chars().count(),
            "server returned 401: ".chars().count() + 201
        );

        let error = read_classified(Err(ureq::Error::Status(
            503,
            ureq::Response::new(503, "error", "unavailable").expect("static response"),
        )))
        .expect_err("classified")
        .message();
        assert_eq!(error, "server returned 503: unavailable");
    }

    /// NET-STAB-03: the classification itself — a status answer keeps its code
    /// (the tick maps 401/403/410 onto the explicit-denial branch), and the
    /// transport rendering stays the §12.2 text.
    #[test]
    fn plan_fetch_failures_classify_into_status_and_transport() {
        let e = read_classified(Err(status_error(403, "denied"))).expect_err("classified");
        assert_eq!(e, PlanFetchError::Status(403, "denied".to_string()));
        assert_eq!(
            PlanFetchError::Transport("dns lookup failed".to_string()).message(),
            "transport failure: dns lookup failed"
        );
    }
}
