//! Built-in host doctor: observation → classification → bounded self-repair.
//!
//! The 2026-12-25 incident (WireGuardNT SDK 1.1 ABI mismatch, adapter alias
//! drift, 1168 on peer stats reads, `tunnel: down`) showed that the agent had
//! plenty of raw observations but no single place that turned them into an
//! actionable verdict the user could see. This module is that place.
//!
//! Design rules:
//! - **Data plane and statistics handle are separate checks.** A broken
//!   `Adapter::open` (1168 / access denied) must not be reported as a down
//!   tunnel when the managed interface is up with an overlay address.
//! - **Failures are fused.** Repeated identical apply failures open a
//!   circuit breaker with bounded exponential backoff instead of replaying
//!   `wireguard.exe tunnel service install` every tick and flooding the log.
//! - **Repairs are idempotent and rate-limited.** A repair request only wakes
//!   the agent's existing reconcile loop (which already creates a missing nt
//!   adapter idempotently); the circuit breaker refuses repairs while open.
//! - **In-memory authoritative.** The latest report lives in
//!   [`DoctorRuntime`]; no `doctor.json` snapshot is written to disk.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Consecutive identical apply failures that open the breaker.
pub const FAILURE_THRESHOLD: u32 = 3;
/// Initial backoff window after a trip (seconds).
pub const BACKOFF_BASE_SECS: u64 = 30;
/// Maximum backoff window (seconds).
pub const BACKOFF_MAX_SECS: u64 = 300;

pub const CODE_WG_ADAPTER_MISSING: &str = "WG_ADAPTER_MISSING";
pub const CODE_DATA_PLANE_DOWN: &str = "DATA_PLANE_DOWN";
pub const CODE_DATA_PLANE_REACHABLE: &str = "DATA_PLANE_REACHABLE";
pub const CODE_WG_INSTALL_LOOP: &str = "WG_INSTALL_LOOP";
pub const CODE_STATS_HANDLE_UNAVAILABLE: &str = "STATS_HANDLE_UNAVAILABLE";
pub const CODE_STATS_HANDLE_OK: &str = "STATS_HANDLE_OK";
pub const CODE_LOCAL_IPC_MISSING: &str = "LOCAL_IPC_MISSING";
pub const CODE_CONTROL_PLANE_DEGRADED: &str = "CONTROL_PLANE_DEGRADED";
pub const CODE_UI_ASSET_OR_PROTOCOL_MISMATCH: &str = "UI_ASSET_OR_PROTOCOL_MISMATCH";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairKind {
    /// Wake the existing idempotent reconcile loop (creates a missing adapter).
    ReconcileTunnel,
    /// Do not retry; wait out the circuit-breaker backoff window.
    BackoffAndWait,
    /// No repair action available from the agent.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairHint {
    pub kind: RepairKind,
    pub auto_repairable: bool,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub title: String,
    /// Bounded key/value facts — evidence, never endpoints as metric labels.
    #[serde(default)]
    pub evidence: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<RepairHint>,
}

impl Diagnostic {
    fn new(code: &str, severity: Severity, title: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            severity,
            title: title.into(),
            evidence: BTreeMap::new(),
            repair: None,
        }
    }

    fn evidence(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.evidence.insert(key.into(), value.into());
        self
    }

    fn repair(
        mut self,
        kind: RepairKind,
        auto_repairable: bool,
        description: impl Into<String>,
    ) -> Self {
        self.repair = Some(RepairHint {
            kind,
            auto_repairable,
            description: description.into(),
        });
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCounters {
    pub checks_total: u64,
    pub repairs_attempted: u64,
    pub repairs_succeeded: u64,
    pub circuit_breaker_trips: u64,
    pub consecutive_apply_failures: u32,
    pub last_apply_failure_ms: Option<u64>,
}

/// Bounded doctor summary carried by the SLO snapshot (and Hub heartbeat).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub healthy: bool,
    pub data_plane_reachable: bool,
    pub stats_handle_available: bool,
    /// Active diagnostic codes (bounded by the fixed check list).
    pub active_codes: Vec<String>,
    pub counters: DoctorCounters,
}

impl From<&DoctorReport> for DoctorSummary {
    fn from(report: &DoctorReport) -> Self {
        Self {
            healthy: report.healthy,
            data_plane_reachable: report.data_plane_reachable,
            stats_handle_available: report.stats_handle_available,
            active_codes: report.diagnostics.iter().map(|d| d.code.clone()).collect(),
            counters: report.counters.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub generated_at_ms: u64,
    /// No `Critical` diagnostics.
    pub healthy: bool,
    /// True when the managed interface is up with an overlay address.
    pub data_plane_reachable: bool,
    /// True when the agent can read WireGuard peer stats / handshake ages.
    pub stats_handle_available: bool,
    pub diagnostics: Vec<Diagnostic>,
    pub counters: DoctorCounters,
}

/// Fuse for repeated identical failures: N consecutive failures open a
/// bounded exponential backoff window; any success clears the streak.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CircuitState {
    pub consecutive_failures: u32,
    pub open_until_ms: Option<u64>,
    pub trips: u64,
}

impl CircuitState {
    /// Returns `true` when this failure just opened (or extended) the breaker.
    pub fn record_failure(&mut self, now_ms: u64) -> bool {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures < FAILURE_THRESHOLD {
            return false;
        }
        let already_open = self.is_open(now_ms);
        // Exponential backoff from the trip count, capped at BACKOFF_MAX_SECS.
        let shift = self.trips.min(5);
        let secs = BACKOFF_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(BACKOFF_MAX_SECS);
        self.open_until_ms = Some(now_ms.saturating_add(secs.saturating_mul(1000)));
        self.trips = self.trips.saturating_add(1);
        !already_open
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.open_until_ms = None;
    }

    pub fn is_open(&self, now_ms: u64) -> bool {
        self.open_until_ms.is_some_and(|until| now_ms < until)
    }

    pub fn retry_after_secs(&self, now_ms: u64) -> u64 {
        self.open_until_ms
            .map(|until| until.saturating_sub(now_ms).div_ceil(1000))
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceObservation {
    pub name: String,
    /// Windows `IfOperStatusUp` is reported as `connected` by the inventory.
    pub oper_state: String,
    pub ipv4: Option<String>,
}

impl InterfaceObservation {
    pub fn is_up(&self) -> bool {
        self.oper_state.eq_ignore_ascii_case("up")
            || self.oper_state.eq_ignore_ascii_case("connected")
    }
}

/// All inputs are caller-supplied observations — no kernel reads or network
/// calls inside [`evaluate`], so every verdict is unit-testable.
#[derive(Debug, Clone)]
pub struct DoctorInput {
    pub now_ms: u64,
    /// Configured managed interface (`dataplane.interface`).
    pub interface: String,
    pub interfaces: Vec<InterfaceObservation>,
    /// This round's kernel apply outcome (`None` = no apply attempted).
    pub apply_failure: Option<String>,
    /// Peer statistics / handshake-age read error, if any (1168 etc.).
    pub stats_handle_error: Option<String>,
    pub socket_present: bool,
    /// Consecutive control-plane pull failures for the offline ledger.
    pub control_plane_failures: u32,
    /// Extra diagnostics reported by the tray UI (asset/protocol self-check).
    pub ui_diagnostics: Vec<Diagnostic>,
}

/// Is `name` a managed meshlet tunnel interface?
///
/// The configured `dataplane.interface` (e.g. `wg-meshlet` on Linux / legacy
/// Windows) is not necessarily the OS alias of the WireGuardNT adapter: SDK
/// 1.1's `WireGuardCreateAdapter(Name, ...)` creates `wg-mlt-<handle>` with
/// `InterfaceDescription = "WireGuard Tunnel"`. Recognise both generations so
/// a healthy data plane is never reported as a missing adapter.
fn is_managed_interface(input: &DoctorInput, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    name.eq_ignore_ascii_case(&input.interface)
        || lower.starts_with("wg-mlt-")
        || lower.contains("meshlet")
}

/// Locate the managed interface: prefer one that is up with an overlay
/// address, then fall back to the configured name, then any managed candidate
/// (so a down adapter is reported as `DATA_PLANE_DOWN`, not `WG_ADAPTER_MISSING`).
fn find_managed_interface(input: &DoctorInput) -> Option<&InterfaceObservation> {
    input
        .interfaces
        .iter()
        .filter(|i| is_managed_interface(input, &i.name))
        .find(|i| i.is_up() && i.ipv4.as_deref().is_some_and(|s| !s.is_empty()))
        .or_else(|| {
            input
                .interfaces
                .iter()
                .find(|i| i.name.eq_ignore_ascii_case(&input.interface))
        })
        .or_else(|| {
            input
                .interfaces
                .iter()
                .find(|i| is_managed_interface(input, &i.name))
        })
}

/// Pure classification: observations + circuit state → structured report.
pub fn evaluate(
    input: &DoctorInput,
    circuit: &CircuitState,
    counters: &DoctorCounters,
) -> DoctorReport {
    let mut diagnostics = Vec::new();

    // 1. Data-plane reachability (independent of the stats handle).
    let managed = find_managed_interface(input);
    let mut data_plane_reachable = false;
    match managed {
        None => {
            diagnostics.push(
                Diagnostic::new(
                    CODE_WG_ADAPTER_MISSING,
                    Severity::Critical,
                    "托管隧道适配器不存在",
                )
                .evidence("expected_interface", &input.interface)
                .evidence("observed", "missing from interface inventory")
                .repair(
                    RepairKind::ReconcileTunnel,
                    true,
                    "触发一次幂等内核重建（创建缺失的 WireGuardNT 适配器并应用期望计划）",
                ),
            );
        }
        Some(iface) => {
            data_plane_reachable =
                iface.is_up() && iface.ipv4.as_deref().is_some_and(|s| !s.is_empty());
            if !data_plane_reachable {
                diagnostics.push(
                    Diagnostic::new(CODE_DATA_PLANE_DOWN, Severity::Critical, "托管隧道未就绪")
                        .evidence("interface", &iface.name)
                        .evidence("expected_interface", &input.interface)
                        .evidence("oper_state", &iface.oper_state)
                        .evidence("ipv4", iface.ipv4.as_deref().unwrap_or("none"))
                        .repair(
                            RepairKind::ReconcileTunnel,
                            true,
                            "触发一次幂等内核重建以恢复隧道地址与路由",
                        ),
                );
            }
        }
    }

    // 2. Install/apply loop circuit breaker.
    if circuit.is_open(input.now_ms) {
        diagnostics.push(
            Diagnostic::new(
                CODE_WG_INSTALL_LOOP,
                Severity::Critical,
                "重复安装/应用失败已熔断",
            )
            .evidence(
                "consecutive_failures",
                circuit.consecutive_failures.to_string(),
            )
            .evidence("trips", circuit.trips.to_string())
            .evidence(
                "retry_after_secs",
                circuit.retry_after_secs(input.now_ms).to_string(),
            )
            .evidence(
                "last_error",
                input
                    .apply_failure
                    .as_deref()
                    .unwrap_or("repeated apply failure"),
            )
            .repair(
                RepairKind::BackoffAndWait,
                false,
                "已暂停重试，等待退避窗口结束后自动恢复；请勿重复触发安装",
            ),
        );
    }

    // 3. Statistics handle (decoupled from data plane).
    let stats_handle_available = input.stats_handle_error.is_none();
    match &input.stats_handle_error {
        None => {
            diagnostics.push(Diagnostic::new(
                CODE_STATS_HANDLE_OK,
                Severity::Ok,
                "WireGuard 统计句柄可读",
            ));
        }
        Some(error) => {
            diagnostics.push(
                Diagnostic::new(
                    CODE_STATS_HANDLE_UNAVAILABLE,
                    Severity::Warning,
                    "WireGuard 统计句柄读取失败",
                )
                .evidence("error", error)
                .evidence(
                    "data_plane_impact",
                    if data_plane_reachable {
                        "none (overlay interface is up)"
                    } else {
                        "unknown (data plane also down)"
                    },
                )
                .repair(
                    RepairKind::None,
                    false,
                    "仅影响握手 age / 收发统计 / 直连判定，不影响已建立的数据面；若持续出现需核对 wireguard.dll 与适配器 ABI",
                ),
            );
        }
    }

    // 4. Local IPC socket.
    if !input.socket_present {
        diagnostics.push(
            Diagnostic::new(
                CODE_LOCAL_IPC_MISSING,
                Severity::Critical,
                "本地 IPC socket 缺失",
            )
            .evidence("surface", "local-agent.sock")
            .repair(
                RepairKind::None,
                false,
                "重启 MeshletAgent 服务以重建本地 socket",
            ),
        );
    }

    // 5. Control plane degradation (advisory — offline autonomy keeps the tunnel).
    if input.control_plane_failures >= 3 {
        diagnostics.push(
            Diagnostic::new(
                CODE_CONTROL_PLANE_DEGRADED,
                Severity::Warning,
                "控制通道暂时不可达",
            )
            .evidence(
                "consecutive_failures",
                input.control_plane_failures.to_string(),
            )
            .evidence(
                "data_plane_impact",
                "none (replaying persisted last-good plan)",
            ),
        );
    }

    // 6. Positive reachability verdict when everything on the data plane is good.
    if data_plane_reachable && !circuit.is_open(input.now_ms) {
        diagnostics.push(
            Diagnostic::new(
                CODE_DATA_PLANE_REACHABLE,
                Severity::Ok,
                "托管隧道数据面可达",
            )
            .evidence(
                "interface",
                managed.map(|i| i.name.as_str()).unwrap_or(&input.interface),
            )
            .evidence("expected_interface", &input.interface)
            .evidence(
                "ipv4",
                managed.and_then(|i| i.ipv4.as_deref()).unwrap_or(""),
            ),
        );
    }

    diagnostics.extend(input.ui_diagnostics.iter().cloned());

    let healthy = !diagnostics.iter().any(|d| d.severity == Severity::Critical);
    DoctorReport {
        generated_at_ms: input.now_ms,
        healthy,
        data_plane_reachable,
        stats_handle_available,
        diagnostics,
        counters: counters.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairOutcome {
    pub accepted: bool,
    pub code: String,
    pub reason: String,
    pub retry_after_secs: u64,
}

/// Shared, in-memory doctor runtime. `Clone` shares one `Arc<Mutex<...>>`, so
/// the agent loop and the local IPC handler always see the same state.
#[derive(Clone, Default)]
pub struct DoctorRuntime {
    inner: Arc<Mutex<DoctorState>>,
    repair_requested: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Default)]
struct DoctorState {
    circuit: CircuitState,
    counters: DoctorCounters,
    last_report: Option<DoctorReport>,
}

impl DoctorRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the pending idempotent-repair request (consumed by the agent loop).
    pub fn take_repair_request(&self) -> bool {
        self.repair_requested
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Latest in-memory report; `None` before the first observation.
    pub fn report(&self) -> Option<DoctorReport> {
        self.inner.lock().ok().and_then(|s| s.last_report.clone())
    }

    pub fn counters(&self) -> DoctorCounters {
        self.inner
            .lock()
            .ok()
            .map(|s| s.counters.clone())
            .unwrap_or_default()
    }

    /// Record this round's outcome and refresh the in-memory report.
    pub fn observe(&self, input: DoctorInput) -> DoctorReport {
        let Ok(mut state) = self.inner.lock() else {
            return evaluate(&input, &CircuitState::default(), &DoctorCounters::default());
        };
        if let Some(error) = &input.apply_failure {
            if state.circuit.record_failure(input.now_ms) {
                state.counters.circuit_breaker_trips = state.circuit.trips;
                tracing::warn!(
                    error = %error,
                    trips = state.circuit.trips,
                    retry_after_secs = state.circuit.retry_after_secs(input.now_ms),
                    "doctor: apply/install failure circuit breaker opened"
                );
            }
            state.counters.last_apply_failure_ms = Some(input.now_ms);
        } else {
            state.circuit.record_success();
        }
        state.counters.consecutive_apply_failures = state.circuit.consecutive_failures;
        state.counters.checks_total = state.counters.checks_total.saturating_add(1);
        let report = evaluate(&input, &state.circuit, &state.counters);
        state.last_report = Some(report.clone());
        report
    }

    /// Bounded repair entry point: refuses while the circuit breaker is open.
    pub fn request_repair(&self, code: &str) -> Result<RepairOutcome, String> {
        let mut state = self.inner.lock().map_err(|e| format!("doctor lock: {e}"))?;
        let now_ms = crate::slo::now_ms();
        if state.circuit.is_open(now_ms) {
            return Ok(RepairOutcome {
                accepted: false,
                code: code.to_string(),
                reason: "WG_INSTALL_LOOP breaker is open; waiting out backoff".to_string(),
                retry_after_secs: state.circuit.retry_after_secs(now_ms),
            });
        }
        let diagnostic = state
            .last_report
            .as_ref()
            .and_then(|r| r.diagnostics.iter().find(|d| d.code == code))
            .cloned();
        let Some(diagnostic) = diagnostic else {
            return Ok(RepairOutcome {
                accepted: false,
                code: code.to_string(),
                reason: "diagnostic code not active in the latest report".to_string(),
                retry_after_secs: 0,
            });
        };
        let Some(repair) = diagnostic.repair.as_ref() else {
            return Ok(RepairOutcome {
                accepted: false,
                code: code.to_string(),
                reason: "no repair action defined for this code".to_string(),
                retry_after_secs: 0,
            });
        };
        if !repair.auto_repairable {
            return Ok(RepairOutcome {
                accepted: false,
                code: code.to_string(),
                reason: repair.description.clone(),
                retry_after_secs: 0,
            });
        }
        state.counters.repairs_attempted = state.counters.repairs_attempted.saturating_add(1);
        self.repair_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(RepairOutcome {
            accepted: true,
            code: code.to_string(),
            reason: repair.description.clone(),
            retry_after_secs: 0,
        })
    }

    /// Called by the agent loop after an accepted repair triggered a reconcile.
    pub fn note_repair_result(&self, ok: bool) {
        if !ok {
            return;
        }
        if let Ok(mut state) = self.inner.lock() {
            state.counters.repairs_succeeded = state.counters.repairs_succeeded.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(interface_state: Option<(&str, Option<&str>)>) -> DoctorInput {
        DoctorInput {
            now_ms: 1_000_000,
            interface: "wg-mlt-wg-mdc44".to_string(),
            interfaces: interface_state
                .map(|(state, ipv4)| InterfaceObservation {
                    name: "wg-mlt-wg-mdc44".to_string(),
                    oper_state: state.to_string(),
                    ipv4: ipv4.map(str::to_string),
                })
                .into_iter()
                .collect(),
            apply_failure: None,
            stats_handle_error: None,
            socket_present: true,
            control_plane_failures: 0,
            ui_diagnostics: Vec::new(),
        }
    }

    #[test]
    fn data_plane_and_stats_handle_are_independent() {
        // The 2026-12-25 shape: Windows reports "connected" and the stats
        // handle still had 1168 — the tunnel is reachable, not down.
        let mut i = input(Some(("connected", Some("10.240.0.8/16"))));
        i.stats_handle_error = Some("open adapter: 找不到元素 (os error 1168)".to_string());
        let report = evaluate(&i, &CircuitState::default(), &DoctorCounters::default());
        assert!(report.data_plane_reachable);
        assert!(!report.stats_handle_available);
        assert!(report.healthy);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == CODE_DATA_PLANE_REACHABLE));
        let stats = report
            .diagnostics
            .iter()
            .find(|d| d.code == CODE_STATS_HANDLE_UNAVAILABLE)
            .unwrap();
        assert_eq!(stats.severity, Severity::Warning);
        assert!(stats.evidence["data_plane_impact"].contains("none"));
    }

    #[test]
    fn missing_adapter_is_critical_and_repairable() {
        let report = evaluate(
            &input(None),
            &CircuitState::default(),
            &DoctorCounters::default(),
        );
        assert!(!report.healthy);
        assert!(!report.data_plane_reachable);
        let d = report
            .diagnostics
            .iter()
            .find(|x| x.code == CODE_WG_ADAPTER_MISSING)
            .unwrap();
        assert_eq!(d.severity, Severity::Critical);
        let repair = d.repair.as_ref().unwrap();
        assert!(repair.auto_repairable);
        assert_eq!(repair.kind, RepairKind::ReconcileTunnel);
    }

    #[test]
    fn modern_abi_adapter_alias_is_recognised_as_managed_interface() {
        // WireGuardNT SDK 1.1 creates `wg-mlt-<handle>` while the configured
        // dataplane.interface remains `wg-meshlet`. This must NOT be reported
        // as a missing adapter (which previously triggered endless repairs).
        let mut i = input(Some(("connected", Some("10.240.0.8/16"))));
        i.interface = "wg-meshlet".to_string();
        let report = evaluate(&i, &CircuitState::default(), &DoctorCounters::default());
        assert!(report.healthy);
        assert!(report.data_plane_reachable);
        assert!(report
            .diagnostics
            .iter()
            .all(|d| d.code != CODE_WG_ADAPTER_MISSING));
        let reachable = report
            .diagnostics
            .iter()
            .find(|d| d.code == CODE_DATA_PLANE_REACHABLE)
            .unwrap();
        assert_eq!(reachable.evidence["interface"], "wg-mlt-wg-mdc44");
        assert_eq!(reachable.evidence["expected_interface"], "wg-meshlet");
        assert_eq!(reachable.evidence["ipv4"], "10.240.0.8/16");
    }

    #[test]
    fn modern_abi_adapter_down_is_data_plane_down_not_adapter_missing() {
        let mut i = input(Some(("disconnected", None)));
        i.interface = "wg-meshlet".to_string();
        let report = evaluate(&i, &CircuitState::default(), &DoctorCounters::default());
        assert!(!report.healthy);
        assert!(!report.data_plane_reachable);
        assert!(report
            .diagnostics
            .iter()
            .all(|d| d.code != CODE_WG_ADAPTER_MISSING));
        let down = report
            .diagnostics
            .iter()
            .find(|d| d.code == CODE_DATA_PLANE_DOWN)
            .unwrap();
        assert_eq!(down.evidence["interface"], "wg-mlt-wg-mdc44");
        assert_eq!(down.evidence["expected_interface"], "wg-meshlet");
    }

    #[test]
    fn repeated_failures_open_breaker_with_exponential_backoff() {
        let mut circuit = CircuitState::default();
        assert!(!circuit.record_failure(1000));
        assert!(!circuit.record_failure(2000));
        assert!(circuit.record_failure(3000));
        assert_eq!(circuit.trips, 1);
        assert_eq!(circuit.retry_after_secs(3000), BACKOFF_BASE_SECS);
        assert!(circuit.is_open(3000));

        let mut i = input(Some(("connected", Some("10.240.0.8/16"))));
        i.now_ms = 3000;
        i.apply_failure = Some("apply rejected".to_string());
        let report = evaluate(&i, &circuit, &DoctorCounters::default());
        assert!(!report.healthy); // breaker is critical even while data plane is up
        let loop_diag = report
            .diagnostics
            .iter()
            .find(|d| d.code == CODE_WG_INSTALL_LOOP)
            .unwrap();
        assert_eq!(
            loop_diag.repair.as_ref().unwrap().kind,
            RepairKind::BackoffAndWait
        );
        assert!(!loop_diag.repair.as_ref().unwrap().auto_repairable);

        // Once the window expires, another failure re-opens with doubled
        // backoff; any success clears the streak and the breaker.
        let after_window = 3000 + BACKOFF_BASE_SECS * 1000 + 1;
        assert!(circuit.record_failure(after_window));
        assert_eq!(circuit.trips, 2);
        assert_eq!(
            circuit.retry_after_secs(after_window),
            BACKOFF_BASE_SECS * 2
        );
        circuit.record_success();
        assert_eq!(circuit.consecutive_failures, 0);
        assert!(!circuit.is_open(0));
    }

    #[test]
    fn runtime_repair_is_bounded_and_refused_while_breaker_open() {
        let runtime = DoctorRuntime::new();
        runtime.observe(input(Some(("connected", Some("10.240.0.8/16")))));
        let outcome = runtime.request_repair(CODE_DATA_PLANE_REACHABLE).unwrap();
        assert!(!outcome.accepted); // ok diagnostic has no repair
        assert!(!runtime.take_repair_request());
        assert!(!runtime.request_repair("UNKNOWN_CODE").unwrap().accepted);

        // A missing adapter can be repaired once per accepted request.
        runtime.observe(input(None));
        let outcome = runtime.request_repair(CODE_WG_ADAPTER_MISSING).unwrap();
        assert!(outcome.accepted);
        assert!(runtime.take_repair_request());
        assert!(!runtime.take_repair_request());
        assert_eq!(runtime.counters().repairs_attempted, 1);
        runtime.note_repair_result(true);
        assert_eq!(runtime.counters().repairs_succeeded, 1);

        // Open breaker refuses even a repairable code. Use a real-time base
        // because request_repair reads the wall clock.
        let base = crate::slo::now_ms();
        for at in [base - 2000, base - 1000, base] {
            let mut i = input(Some(("connected", Some("10.240.0.8/16"))));
            i.now_ms = at;
            i.apply_failure = Some("Tunnel already installed and running".to_string());
            runtime.observe(i);
        }
        let outcome = runtime.request_repair(CODE_WG_ADAPTER_MISSING).unwrap();
        assert!(!outcome.accepted);
        assert!(outcome.retry_after_secs > 0);
        assert!(runtime.counters().circuit_breaker_trips >= 1);
    }
}
