//! NET-DIAG-2 netcheck: one reproducible pipeline that answers "where is the
//! network fault" instead of dumping raw tables.
//!
//! Three evidence sources are combined by the pure [classify] function:
//! 1. the link image ([crate::link::LinkDiagnostics], task #85) — drift-prone
//!    local conditions (multiple default routes, tunnel stacking, weak Wi-Fi,
//!    interface errors);
//! 2. connectivity probes ([ProbeOutcomes], collected by the platform layer) —
//!    gateway / public / DNS, which locate the fault **layer** (local link →
//!    upstream egress → DNS);
//! 3. the wg readings already inside [crate::types::NetworkDiagnostics] — a
//!    stale handshake means the tunnel itself is broken even when the underlay
//!    is fine.
//!
//! Every finding carries a `cause` and a **targeted `remediation`**, so the
//! accumulated ledger (meshlet-netjournal) can later answer "which situations
//! keep causing instability" with an actionable fix per situation.
//!
//! Discipline (same as [crate::link::assess_link] and [crate::doctor]): pure
//! verdicts are separated from collection; missing evidence is `None` and
//! never guessed into a verdict (§7.5); no evidence at all degrades to
//! [Overall::Unknown], never to "healthy".

use crate::link::{assess_link, is_proxy_tun, LinkDiagnostics, MediaType};
use crate::types::NetworkDiagnostics;
use serde::{Deserialize, Serialize};

/// Severity of one finding. `Fault` = the fault is observed (a probe failed or
/// the tunnel is stale); `Warn` = risk conditions in place; `Info` = context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum Severity {
    Info,
    Warn,
    Fault,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Fault => "fault",
        }
    }
}

/// Overall verdict of one netcheck run.
/// `Unknown` = no evidence at all was collected — absence of evidence is not
/// health (§7.5), so it is explicitly distinct from [Overall::Healthy].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum Overall {
    Healthy,
    Degraded,
    Down,
    Unknown,
}

impl Overall {
    pub fn as_str(&self) -> &'static str {
        match self {
            Overall::Healthy => "healthy",
            Overall::Degraded => "degraded",
            Overall::Down => "down",
            Overall::Unknown => "unknown",
        }
    }
}

/// One named root-cause finding with its targeted fix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Finding {
    /// Stable identifier (the ledger aggregates by it).
    pub id: String,
    pub severity: Severity,
    /// One-line verdict.
    pub title: String,
    /// Why this leads to instability / breakage.
    pub cause: String,
    /// The targeted fix for this exact situation.
    pub remediation: String,
}

impl Finding {
    fn new(
        id: &str,
        severity: Severity,
        title: impl Into<String>,
        cause: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            severity,
            title: title.into(),
            cause: cause.into(),
            remediation: remediation.into(),
        }
    }
}

/// Connectivity probe readings (collected by the platform layer; every field
/// `None` = not probed, no guessing). Finding ids derive from which leg fails:
/// gateway → local link, public → upstream egress, DNS → resolver.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProbeOutcomes {
    /// Gateway IP that was probed (from the first physical default route).
    pub gateway: Option<String>,
    pub gateway_ok: Option<bool>,
    /// Public IP probed (an anycast resolver address, always reachable).
    pub public_target: Option<String>,
    pub public_ok: Option<bool>,
    /// Domain resolved through the system resolver.
    pub dns_target: Option<String>,
    pub dns_ok: Option<bool>,
}

impl ProbeOutcomes {
    /// The "probes did not run" value (agent heartbeat path skips probing to
    /// stay fast; the CLI `netcheck` runs the full set).
    pub fn not_probed() -> Self {
        Self::default()
    }

    /// Whether any leg actually produced a verdict.
    pub fn has_evidence(&self) -> bool {
        self.gateway_ok.is_some() || self.public_ok.is_some() || self.dns_ok.is_some()
    }
}

/// A durable journal entry carried by the acknowledged heartbeat protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetCheckReport {
    pub id: String,
    pub verdict: NetCheckVerdict,
}

/// The verdict of one netcheck run, attached to [NetworkDiagnostics] as an
/// additive optional field so older snapshots still decode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetCheckVerdict {
    /// Copy of the diagnostics collection time (`None` = not stamped).
    pub collected_at: Option<String>,
    pub overall: Overall,
    /// 0–100 explainable score: starts from the link assessment, probe faults
    /// and stale handshakes cap it.
    pub score: u8,
    pub findings: Vec<Finding>,
    /// `None` = probes did not run on this pass (heartbeat path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<ProbeOutcomes>,
}

/// A wg peer whose last handshake is older than this is treated as stale —
/// WireGuard rekeys every 120 s under traffic, so >180 s of silence means the
/// path is not carrying packets.
pub const WG_STALE_HANDSHAKE_SECS: u64 = 180;

/// Score cap applied per probe fault (explainable, additive-none):
/// gateway dead is the deepest fault, DNS-only failure the shallowest.
pub const SCORE_CAP_GATEWAY_FAULT: u8 = 10;
pub const SCORE_CAP_PUBLIC_FAULT: u8 = 25;
pub const SCORE_CAP_DNS_FAULT: u8 = 45;
pub const SCORE_CAP_WG_STALE: u8 = 60;

/// Userspace proxy-TUN findings (Clash TUN / sing-box / mihomo, …): the one
/// coexistence conflict with real field evidence (2026-12-14, Clash Verge
/// `Meta Tunnel` hosting `0.0.0.0/0` while meshlet's egress manager kept
/// re-weighting the physical NIC metrics). Two signals, strictly evidence-
/// backed (no guessing, §7.5):
/// 1. the proxy adapter hosts a default route — it has taken over the egress,
///    which breaks direct-connect probes and full-tunnel pinning;
/// 2. the proxy adapter is present alongside multiple default routes — the
///    host may flip between the proxy and the physical uplink.
///
/// Pure; unit-tested.
fn proxy_tun_findings(link: &LinkDiagnostics) -> Vec<Finding> {
    let proxies: Vec<&String> = link
        .tunnels
        .iter()
        .filter(|name| is_proxy_tun(name))
        .collect();
    if proxies.is_empty() {
        return Vec::new();
    }
    let names = proxies
        .iter()
        .map(|n| n.as_str())
        .collect::<Vec<_>>()
        .join("、");
    let proxy_default = link
        .default_routes
        .iter()
        .any(|r| proxies.iter().any(|p| **p == r.interface));
    let mut out = Vec::new();
    if proxy_default {
        out.push(Finding::new(
            "proxy-tun-egress-takeover",
            Severity::Warn,
            format!("代理 TUN（{names}）已接管默认路由"),
            "代理类 TUN 适配器持有 0.0.0.0/0 时，全部流量先经过代理再出网：meshlet 的直连探测、egress 出口选择和 full-tunnel pin 都会被代理截流，表现为「开着代理时 meshlet 直连/中继时通时断」",
            "在代理软件里把 meshlet 的 server 地址与 hub 端点加入直连/绕过规则（clash 可配 interface-name 钉住物理网卡）；或临时关闭代理的 TUN 模式后复测 meshlet 连通性",
        ));
    } else if link.default_routes.len() > 1 {
        out.push(Finding::new(
            "proxy-tun-egress-competition",
            Severity::Info,
            format!("检测到代理 TUN（{names}）与多条默认路由并存"),
            "代理适配器与物理网卡同时持有默认路由时，系统出口可能在代理与物理网卡之间漂移；meshlet 的出口探测与代理的 auto-route 各自重加权 metric，可能互相干扰",
            "确认代理是否需要 TUN 模式；若需要，把 meshlet 出口网卡固定进代理的绕过列表，并在 [dataplane.egress] active_backup 中只列物理网卡",
        ));
    } else {
        out.push(Finding::new(
            "proxy-tun-present",
            Severity::Info,
            format!("检测到代理 TUN 适配器（{names}）"),
            "代理类 TUN 与 meshlet 并存本身可以共存，但代理切换节点/开关 TUN 时会瞬时改变出口，期间 meshlet 的直连与心跳可能出现短暂抖动",
            "无需处理；若 meshlet 连通性出现与代理操作时间相关的抖动，可参考代理软件的绕过配置把 meshlet 流量固定走物理网卡",
        ));
    }
    out
}

/// The root-cause table for link-image conditions (task #85 signals turned
/// into named findings). Pure; unit-tested.
fn link_findings(link: &LinkDiagnostics) -> Vec<Finding> {
    let mut out = proxy_tun_findings(link);
    if link.default_routes.len() > 1 {
        out.push(Finding::new(
            "multi-default-routes",
            Severity::Warn,
            format!(
                "存在 {} 条默认路由，出口可能漂移",
                link.default_routes.len()
            ),
            "多条 0.0.0.0/0 并存时，系统按 metric 选路；metric 接近或隧道 DHCP 抢注会造成默认出口漂移，表现为时通时断",
            "收敛默认路由：在 agent.toml [dataplane.egress] active_backup 里只列物理网卡，删除或降权多余默认路由",
        ));
    }
    if link.tunnels.len() >= 3 {
        out.push(Finding::new(
            "tunnel-overload",
            Severity::Warn,
            format!("{} 条隧道/虚拟网卡并存", link.tunnels.len()),
            "多个 overlay 叠加会互相借道（隧道套隧道）、抢默认路由并放大 MTU 分片风险",
            "关停不用的 overlay（ZeroTier/Tailscale/WSL 虚拟网卡等），只保留 meshlet 隧道",
        ));
    }
    for wifi in &link.wifi {
        if let Some(rssi) = wifi.rssi_dbm {
            if rssi < -70 {
                out.push(Finding::new(
                    "weak-wifi",
                    Severity::Warn,
                    format!("{} 信号弱（{} dBm）", wifi.interface, rssi),
                    "低于 -70 dBm 时丢包率与重传显著上升，是无线链路抖动的直接原因",
                    "靠近 AP、移除遮挡，或切换到 5 GHz 的独立 SSID；多 AP 环境固定连接信号最好的一个",
                ));
            } else if rssi < -60 {
                out.push(Finding::new(
                    "marginal-wifi",
                    Severity::Info,
                    format!("{} 信号边际（{} dBm）", wifi.interface, rssi),
                    "-60 ～ -70 dBm 区间速率与稳定性开始下降，仍可用",
                    "留意信号变化趋势；持续走低再按弱信号处置",
                ));
            }
        }
    }
    for counters in &link.interface_errors {
        let total = counters.recv_discards
            + counters.send_discards
            + counters.recv_errors
            + counters.send_errors;
        if total > 0 {
            out.push(Finding::new(
                "interface-errors",
                Severity::Warn,
                format!("{} 有 {} 个错误/丢弃包", counters.name, total),
                "网卡层错误计数非零说明驱动/链路层在丢包，上层表现为吞吐波动",
                "更新网卡驱动；有线口检查网线/端口，无线口观察是否集中在弱信号时段",
            ));
        }
    }
    out
}

/// Map probe outcomes to layered findings. The layer is decided by which leg
/// failed first: gateway → local link; public → upstream egress; DNS →
/// resolver. All three `None` = not probed, no findings.
fn probe_findings(probes: &ProbeOutcomes) -> Vec<Finding> {
    let mut out = Vec::new();
    match probes.gateway_ok {
        Some(false) => out.push(Finding::new(
            "gateway-unreachable",
            Severity::Fault,
            format!(
                "网关 {} 不通，本地链路故障",
                probes.gateway.as_deref().unwrap_or("?")
            ),
            "网关 ping 失败说明问题在最底层：Wi-Fi 断连、网线松脱或路由器宕机，上层一切结论都不可信",
            "检查 Wi-Fi 关联状态/网线，必要时重连 Wi-Fi 或重启路由器；恢复后重跑 netcheck 确认",
        )),
        Some(true) => {}
        None => {}
    }
    if probes.gateway_ok == Some(true) && probes.public_ok == Some(false) {
        out.push(Finding::new(
            "public-unreachable",
            Severity::Fault,
            "网关可达但公网不通，上游出口故障",
            "本机到路由器是好的，故障在光猫/运营商侧，属于上行链路问题而非本地配置",
            "若配置了 egress active-backup，确认是否已切到备用出口；未配置则重启光猫，持续失败联系运营商",
        ));
    }
    if probes.public_ok == Some(true) && probes.dns_ok == Some(false) {
        out.push(Finding::new(
            "dns-failure",
            Severity::Fault,
            "公网可达但域名解析失败",
            "IP 层是通的，故障在 DNS：运营商 DNS 故障或本机 DNS 配置被改坏，表现为「能 ping 通但打不开网页」",
            "把本机 DNS 换成公共解析（223.5.5.5 / 119.29.29.29）后重跑 netcheck 验证",
        ));
    }
    out
}

/// Tunnel-staleness findings from the wg readings already in the snapshot.
fn wg_findings(diag: &NetworkDiagnostics, now_secs: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    for peer in &diag.wg {
        if peer.last_handshake == 0 {
            continue;
        }
        let age = now_secs.saturating_sub(peer.last_handshake);
        if age > WG_STALE_HANDSHAKE_SECS {
            out.push(Finding::new(
                "wg-stale-handshake",
                Severity::Warn,
                format!("隧道握手已 {}s 未刷新", age),
                "WireGuard 在有流量时每 120s 重握手；超过 180s 无握手说明隧道已断流，与物理链路是否正常无关",
                "检查对端/hub 可达性与候选面（meshlet agent diag --peers）；若出口刚切换，等待自动重握手后复测",
            ));
        }
    }
    out
}

/// Whether the snapshot carries any evidence worth judging.
fn has_evidence(diag: &NetworkDiagnostics, probes: Option<&ProbeOutcomes>) -> bool {
    let link_rich = diag.link.as_ref().is_some_and(|l| {
        !l.media.is_empty()
            || !l.default_routes.is_empty()
            || !l.wifi.is_empty()
            || !l.interface_errors.is_empty()
            || !l.tunnels.is_empty()
    });
    link_rich || !diag.wg.is_empty() || probes.is_some_and(ProbeOutcomes::has_evidence)
}

/// Run the whole pipeline (pure, no IO): link image + probes + wg readings →
/// overall verdict with named findings and targeted remediations.
pub fn classify(
    diag: &NetworkDiagnostics,
    probes: Option<&ProbeOutcomes>,
    now_secs: u64,
) -> NetCheckVerdict {
    let mut findings = Vec::new();
    findings.extend(link_findings_from(diag));
    if let Some(probes) = probes {
        findings.extend(probe_findings(probes));
    }
    findings.extend(wg_findings(diag, now_secs));

    // Explainable score: start from the link assessment (100 when no link
    // image), then every probe fault / stale handshake caps it.
    let mut score = 100u8;
    if let Some(link) = &diag.link {
        if !(link.media.is_empty()
            && link.default_routes.is_empty()
            && link.wifi.is_empty()
            && link.interface_errors.is_empty()
            && link.tunnels.is_empty())
        {
            score = score.min(assess_link(link).score);
        }
    }
    if let Some(probes) = probes {
        if probes.gateway_ok == Some(false) {
            score = score.min(SCORE_CAP_GATEWAY_FAULT);
        }
        if probes.public_ok == Some(false) {
            score = score.min(SCORE_CAP_PUBLIC_FAULT);
        }
        if probes.dns_ok == Some(false) {
            score = score.min(SCORE_CAP_DNS_FAULT);
        }
    }
    let wg_stale = diag.wg.iter().any(|p| {
        p.last_handshake > 0 && now_secs.saturating_sub(p.last_handshake) > WG_STALE_HANDSHAKE_SECS
    });
    if wg_stale {
        score = score.min(SCORE_CAP_WG_STALE);
    }

    // Overall: faults → Down; warns / low score → Degraded; nothing observed
    // at all → Unknown; only then Healthy.
    let overall = if !has_evidence(diag, probes) {
        Overall::Unknown
    } else if findings.iter().any(|f| f.severity == Severity::Fault) {
        Overall::Down
    } else if findings.iter().any(|f| f.severity == Severity::Warn) || score < 70 {
        Overall::Degraded
    } else {
        Overall::Healthy
    };

    NetCheckVerdict {
        collected_at: diag.collected_at.clone(),
        overall,
        score,
        findings,
        probes: probes.cloned(),
    }
}

/// Link-image findings; `None` link (older snapshots) yields none — the
/// absence of the image is not a fault.
fn link_findings_from(diag: &NetworkDiagnostics) -> Vec<Finding> {
    match &diag.link {
        Some(link) => link_findings(link),
        None => Vec::new(),
    }
}

/// The default-route interface whose media is physical (WiFi/Ethernet), best
/// metric first. Used by the probe collector so gateway probes ride the real
/// uplink, never a virtual overlay (the #86 discipline).
pub fn physical_default_route(link: &LinkDiagnostics) -> Option<&crate::link::DefaultRoute> {
    let mut physical: Vec<&crate::link::DefaultRoute> = link
        .default_routes
        .iter()
        .filter(|r| {
            let media = link
                .media
                .iter()
                .find(|m| m.name == r.interface)
                .map(|m| m.media)
                .unwrap_or(MediaType::Unknown);
            matches!(media, MediaType::Wifi | MediaType::Ethernet)
        })
        .collect();
    physical.sort_by_key(|r| r.metric);
    physical.first().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::{DefaultRoute, InterfaceErrorCounters, InterfaceMedia, WifiLink};

    fn now() -> u64 {
        1_800_000_000
    }

    fn route(iface: &str, metric: u32) -> DefaultRoute {
        DefaultRoute {
            via: "192.168.88.1".into(),
            interface: iface.into(),
            metric,
        }
    }

    /// The cuihaitao scene (#85): dual default routes + 4 tunnels + interface
    /// errors → degraded, three named findings, each carrying a remediation.
    #[test]
    fn cuihaitao_snapshot_is_degraded_with_named_findings() {
        let diag = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                default_routes: vec![route("WLAN 7", 35), route("ZeroTier", 10034)],
                tunnels: vec![
                    "Tailscale".into(),
                    "wg-meshlet".into(),
                    "ZeroTier One".into(),
                    "vEthernet (Default Switch)".into(),
                ],
                interface_errors: vec![InterfaceErrorCounters {
                    name: "wg-meshlet".into(),
                    send_errors: 42,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&diag, None, now());
        assert_eq!(verdict.overall, Overall::Degraded);
        assert_eq!(verdict.score, 60);
        let ids: Vec<&str> = verdict.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "multi-default-routes",
                "tunnel-overload",
                "interface-errors"
            ]
        );
        for finding in &verdict.findings {
            assert!(!finding.remediation.is_empty(), "{}", finding.id);
        }
    }

    /// Probe layering: gateway dead → local-link fault; gateway up + public
    /// dead → upstream fault; public up + DNS dead → resolver fault.
    #[test]
    fn probe_faults_locate_the_layer() {
        let diag = NetworkDiagnostics::default();
        let gateway = ProbeOutcomes {
            gateway: Some("192.168.88.1".into()),
            gateway_ok: Some(false),
            ..Default::default()
        };
        let verdict = classify(&diag, Some(&gateway), now());
        assert_eq!(verdict.overall, Overall::Down);
        assert_eq!(verdict.findings[0].id, "gateway-unreachable");
        assert_eq!(verdict.score, SCORE_CAP_GATEWAY_FAULT);

        let upstream = ProbeOutcomes {
            gateway: Some("192.168.88.1".into()),
            gateway_ok: Some(true),
            public_target: Some("223.5.5.5".into()),
            public_ok: Some(false),
            ..Default::default()
        };
        let verdict = classify(&diag, Some(&upstream), now());
        assert_eq!(verdict.overall, Overall::Down);
        assert_eq!(verdict.findings[0].id, "public-unreachable");
        assert!(verdict.findings[0].remediation.contains("active-backup"));

        let dns = ProbeOutcomes {
            public_target: Some("223.5.5.5".into()),
            public_ok: Some(true),
            dns_target: Some("www.baidu.com".into()),
            dns_ok: Some(false),
            ..Default::default()
        };
        let verdict = classify(&diag, Some(&dns), now());
        assert_eq!(verdict.overall, Overall::Down);
        assert_eq!(verdict.findings[0].id, "dns-failure");
        assert!(verdict.findings[0].remediation.contains("223.5.5.5"));
    }

    /// All legs pass → healthy even though the link image is absent (the
    /// probes themselves are direct evidence).
    #[test]
    fn all_probes_pass_is_healthy() {
        let diag = NetworkDiagnostics::default();
        let probes = ProbeOutcomes {
            gateway: Some("192.168.88.1".into()),
            gateway_ok: Some(true),
            public_target: Some("223.5.5.5".into()),
            public_ok: Some(true),
            dns_target: Some("www.baidu.com".into()),
            dns_ok: Some(true),
        };
        let verdict = classify(&diag, Some(&probes), now());
        assert_eq!(verdict.overall, Overall::Healthy);
        assert_eq!(verdict.score, 100);
        assert!(verdict.findings.is_empty());
    }

    /// No evidence at all → Unknown, never "healthy" (§7.5).
    #[test]
    fn no_evidence_is_unknown_not_healthy() {
        let diag = NetworkDiagnostics::default();
        let verdict = classify(&diag, None, now());
        assert_eq!(verdict.overall, Overall::Unknown);
        assert!(!verdict
            .findings
            .iter()
            .any(|f| f.severity == Severity::Fault));
    }

    /// A stale wg handshake flags degraded even when the link image is clean.
    #[test]
    fn stale_handshake_flags_degraded() {
        let diag = NetworkDiagnostics {
            collected_at: Some("2026-12-07T00:00:00Z".into()),
            wg: vec![crate::types::WgPeerDiagnostic {
                public_key: "pk".into(),
                last_handshake: now() - 300,
                ..Default::default()
            }],
            ..Default::default()
        };
        let verdict = classify(&diag, None, now());
        assert_eq!(verdict.overall, Overall::Degraded);
        assert_eq!(verdict.score, SCORE_CAP_WG_STALE);
        assert_eq!(verdict.findings[0].id, "wg-stale-handshake");
        // Fresh handshake does not flag.
        let fresh = NetworkDiagnostics {
            wg: vec![crate::types::WgPeerDiagnostic {
                public_key: "pk".into(),
                last_handshake: now() - 10,
                ..Default::default()
            }],
            ..Default::default()
        };
        let verdict = classify(&fresh, None, now());
        assert_eq!(verdict.overall, Overall::Healthy);
    }

    /// A never-handshaked peer (last_handshake == 0) is "no evidence yet",
    /// not stale.
    #[test]
    fn zero_handshake_is_not_stale() {
        let diag = NetworkDiagnostics {
            wg: vec![crate::types::WgPeerDiagnostic {
                public_key: "pk".into(),
                last_handshake: 0,
                ..Default::default()
            }],
            ..Default::default()
        };
        let verdict = classify(&diag, None, now());
        assert_eq!(verdict.overall, Overall::Healthy);
    }

    /// Weak Wi-Fi is a warn (degrades, does not kill); marginal is info only.
    #[test]
    fn wifi_signal_severity_ladder() {
        let weak = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                media: vec![InterfaceMedia {
                    name: "WLAN 7".into(),
                    media: MediaType::Wifi,
                }],
                wifi: vec![WifiLink {
                    rssi_dbm: Some(-75),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&weak, None, now());
        assert_eq!(verdict.overall, Overall::Degraded);
        assert_eq!(verdict.findings[0].severity, Severity::Warn);

        let marginal = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                wifi: vec![WifiLink {
                    rssi_dbm: Some(-65),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&marginal, None, now());
        assert_eq!(verdict.findings[0].severity, Severity::Info);
        assert_eq!(
            verdict.overall,
            Overall::Healthy,
            "info alone stays healthy"
        );
    }

    /// The 2026-12-14 field scene: Clash Verge's `Meta Tunnel` adapter hosting
    /// the default route. Before the fix the adapter name matched no classifier
    /// token, so it never entered the tunnels list and the conflict stayed
    /// invisible; now it is classified virtual (hence in `tunnels`) and the
    /// takeover produces a named warn with targeted remediation.
    #[test]
    fn clash_meta_tunnel_takeover_warns() {
        let diag = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                tunnels: vec!["Meta Tunnel".into(), "wg-meshlet".into()],
                default_routes: vec![route("Meta Tunnel", 0)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&diag, None, now());
        let hit = verdict
            .findings
            .iter()
            .find(|f| f.id == "proxy-tun-egress-takeover")
            .expect("takeover finding present");
        assert_eq!(hit.severity, Severity::Warn);
        assert!(hit.title.contains("Meta Tunnel"));
        assert!(hit.remediation.contains("interface-name"));
        assert_eq!(verdict.overall, Overall::Degraded);
    }

    /// Proxy adapter present but not hosting the default route: with multiple
    /// default routes it is an egress-drift info; with a single physical route
    /// it is a plain presence info — never a guessed fault.
    #[test]
    fn proxy_tun_without_takeover_is_informational() {
        let competing = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                tunnels: vec!["sing-box-tun".into()],
                default_routes: vec![route("WLAN 7", 35), route("Ethernet 2", 100)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&competing, None, now());
        assert!(verdict
            .findings
            .iter()
            .any(|f| f.id == "proxy-tun-egress-competition"));

        let coexisting = NetworkDiagnostics {
            link: Some(LinkDiagnostics {
                tunnels: vec!["sing-box-tun".into()],
                default_routes: vec![route("WLAN 7", 35)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let verdict = classify(&coexisting, None, now());
        let hit = verdict
            .findings
            .iter()
            .find(|f| f.id == "proxy-tun-present")
            .expect("presence finding present");
        assert_eq!(hit.severity, Severity::Info);
    }

    /// Ordinary overlay names (ZeroTier, wg-meshlet) and empty tunnel lists
    /// must NOT trigger any proxy finding — the word list is the boundary.
    #[test]
    fn non_proxy_overlays_do_not_trigger_proxy_findings() {
        for name in ["ZeroTier One [db64858]", "wg-meshlet", "Tailscale"] {
            let diag = NetworkDiagnostics {
                link: Some(LinkDiagnostics {
                    tunnels: vec![name.into()],
                    default_routes: vec![route(name, 0)],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let verdict = classify(&diag, None, now());
            assert!(
                !verdict
                    .findings
                    .iter()
                    .any(|f| f.id.starts_with("proxy-tun")),
                "{name} must not match the proxy word list"
            );
        }
    }

    /// Old snapshots without the `netcheck` key must still decode (additive
    /// field, §7.5 rolling upgrades).
    #[test]
    fn legacy_diagnostics_decode_without_netcheck() {
        let legacy = r#"{"route_table":[],"interfaces":[],"wg":[]}"#;
        let diag: NetworkDiagnostics = serde_json::from_str(legacy).unwrap();
        assert_eq!(diag.netcheck, None);
        // Round-trip keeps the field when present.
        let diag = NetworkDiagnostics {
            netcheck: Some(NetCheckVerdict {
                collected_at: None,
                overall: Overall::Degraded,
                score: 60,
                findings: vec![],
                probes: None,
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&diag).unwrap();
        let back: NetworkDiagnostics = serde_json::from_str(&json).unwrap();
        assert_eq!(back.netcheck.unwrap().overall, Overall::Degraded);
    }

    /// Gateway probing must ride the physical uplink, never a virtual overlay
    /// (the #86 discipline): virtual default routes are skipped even when
    /// their metric is lower.
    #[test]
    fn physical_default_route_skips_virtual_overlays() {
        let link = LinkDiagnostics {
            media: vec![
                InterfaceMedia {
                    name: "ZeroTier".into(),
                    media: MediaType::Virtual,
                },
                InterfaceMedia {
                    name: "WLAN 7".into(),
                    media: MediaType::Wifi,
                },
            ],
            default_routes: vec![route("ZeroTier", 100), route("WLAN 7", 200)],
            ..Default::default()
        };
        let picked = physical_default_route(&link).unwrap();
        assert_eq!(picked.interface, "WLAN 7");
        // No physical route at all → None (not guessed).
        let virtual_only = LinkDiagnostics {
            media: vec![InterfaceMedia {
                name: "ZeroTier".into(),
                media: MediaType::Virtual,
            }],
            default_routes: vec![route("ZeroTier", 100)],
            ..Default::default()
        };
        assert!(physical_default_route(&virtual_only).is_none());
    }
}
