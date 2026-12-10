//! STUN-supplied NAT behavior evidence (NET-STAB-11): what the local NAT does
//! to our own sockets, observed through STUN bindings — and the honest verdict
//! on whether a public hole punch is worth spending probes on.
//!
//! Pure logic, no IO: the STUN client (RFC 5389 wire codec, UDP sockets) and the
//! probe scheduling belong to the meshlet-network / agent execution layer. This
//! module only absorbs their answers.
//!
//! Acceptance mapping ([todo.md](../../../todo.md) NET-STAB-11):
//! - "以 STUN 补充公网映射和 NAT 行为证据" — [punch_suitability] classifies RFC 4787
//!   mapping behavior from ≥2 server observations;
//! - "减少无效打洞" — a symmetric NAT ([NatMappingBehavior::AddressAndPortDependent])
//!   is named as such so the executor can spend its probe budget elsewhere;
//! - "打洞失败有明确原因和退避" — every verdict carries a diagnostic [PunchSuitability::reason]
//!   the executor can log next to its probe backoff;
//! - "STUN 不可用、对称 NAT 和 UDP 不通均返回真实状态，不伪造公网候选" — failures are
//!   enumerated statuses ([StunFailure]), and [PunchSuitability] structurally carries
//!   **no endpoint candidate**: a STUN answer can never mint, mutate or withdraw a
//!   public candidate (hub observation remains the only candidate source);
//! - "IPv6/STUN 失败不得影响 IPv4 或 relay" — the evidence is advisory only and takes
//!   no candidate, policy or relay input, so it has no path into any switching decision
//!   (same red line as the relay-quality measurement slice).
//!
//! The IPv6 half of the row is explicitly gated on the address model / API / routes /
//! firewall being fully IPv6-capable first — not touched here
//! ([EndpointCandidate] stays IPv4).
//!
//! With fewer than two agreeing answers the verdict stays honest
//! ([PunchSuitability::Undetermined] / [PunchSuitability::NoEvidence]) —
//! a single STUN answer proves that a mapping exists, not that it is stable.

use std::net::SocketAddrV4;

/// One STUN server's answer about the public mapping of one local socket.
/// Not serializable on purpose: it is a probe-round detail, the shared verdict
/// ([PunchSuitability]) is the wire fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunProbeOutcome {
    /// The binding succeeded: the server saw this source address (XOR-MAPPED-ADDRESS).
    Mapped {
        server: SocketAddrV4,
        mapped: SocketAddrV4,
    },
    /// The probe produced no mapping — a real observed status (see [StunFailure]).
    Failed {
        server: SocketAddrV4,
        failure: StunFailure,
    },
}

/// Why a STUN probe produced no mapping. Every variant is a real status the
/// probe observed — the acceptance line forbids dressing any of these up as a
/// usable public endpoint. Serde so the failure label rides the shared
/// [PunchSuitability] verdict over the presence channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StunFailure {
    /// No answer within the probe budget — covers silently blocked UDP.
    Timeout,
    /// The server was unreachable (ICMP error / socket error on the way there).
    Unreachable,
    /// Something answered, but it is not a valid STUN binding response
    /// (captive portal or middlebox answering on the wire).
    NotStun,
}

impl StunFailure {
    /// Lowercase snake_case label for SLO / log surfaces.
    pub fn as_str(self) -> &'static str {
        match self {
            StunFailure::Timeout => "timeout",
            StunFailure::Unreachable => "unreachable",
            StunFailure::NotStun => "not_stun",
        }
    }
}

/// RFC 4787 NAT mapping behavior, derived from ≥2 server observations of the
/// same local socket. Serde so the behavior label rides the shared
/// [PunchSuitability] verdict over the presence channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatMappingBehavior {
    /// Every server sees the same ip:port — endpoint-independent mapping.
    /// One send from the mapped socket toward the peer's endpoint opens the punch.
    EndpointIndependent,
    /// Same public ip, one port per server ip — address-dependent mapping.
    /// Punches need sends toward the exact peer endpoint from the involved sockets.
    AddressDependent,
    /// One ip:port per server ip — address-and-port-dependent ("symmetric").
    /// A blind punch almost never lands; only coordinated simultaneous sends have
    /// a chance. Evidence for reducing wasteful hole-punch attempts.
    AddressAndPortDependent,
}

impl NatMappingBehavior {
    /// Lowercase snake_case label for SLO / log surfaces.
    pub fn as_str(self) -> &'static str {
        match self {
            NatMappingBehavior::EndpointIndependent => "endpoint_independent",
            NatMappingBehavior::AddressDependent => "address_dependent",
            NatMappingBehavior::AddressAndPortDependent => "address_and_port_dependent",
        }
    }
}

/// Punch-suitability verdict for one local socket — advisory evidence only.
/// The type carries no [`EndpointCandidate`](super::EndpointCandidate) and takes no
/// candidate, policy or relay input, so it structurally cannot feed a switching
/// decision: STUN evidence never affects the IPv4 candidates or relay traffic.
/// Serde so the verdict rides the presence channel (`DirectEndpointReport`
/// heartbeat → hub → `PeerEndpoints` distribution): sharing both ends' verdicts
/// is the prerequisite for an honest punch-budget decision — one side's
/// `Costly` only kills the *inbound* punch direction, both sides' `Costly`
/// kills both (see [punch_worth_attempting]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
        feature = "openapi",
        derive(utoipa::ToSchema),
        schema(
            description = "Evidence about whether a hole punch is worth attempting: `suitable` (a stable mapping agreed by several servers), `undetermined` (only one server answered), `costly` (servers disagree, so the mapping is per-destination), or `no_evidence` (no usable probe result).",
            example = json!({"suitable": {"mapping": "203.0.113.7:51820"}})
        )
    )]
pub enum PunchSuitability {
    /// ≥2 servers agree on one stable mapping — the punch is a reasonable spend.
    /// (Agreement on ip:port across servers is the definition of endpoint-independent
    /// mapping, so no separate behavior field: it cannot disagree.)
    Suitable {
        // `SocketAddrV4` has no `ToSchema` in utoipa 6; it serializes as a
        // `"ip:port"` string, which is what the contract states.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        mapping: SocketAddrV4,
    },
    /// Exactly one server answered: a public mapping exists but its stability is
    /// unproven. Not suitable, not costly — just honestly under-evidenced.
    Undetermined {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        mapping: SocketAddrV4,
    },
    /// ≥2 servers disagree — the mapping is per-destination and blind punches
    /// waste the probe budget (the "减少无效打洞" evidence).
    Costly {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        behavior: NatMappingBehavior,
    },
    /// No usable evidence at all. `failure` names the real probe status; `None`
    /// means no STUN servers were configured. Existing candidates stay as they are.
    NoEvidence {
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        failure: Option<StunFailure>,
    },
}

impl PunchSuitability {
    /// One-line diagnostic reason for the decision log — the named cause the
    /// executor can pair with its probe backoff.
    pub fn reason(&self) -> String {
        match self {
            PunchSuitability::Suitable { mapping } => format!(
                "nat mapping is endpoint-independent ({mapping}): hole punch is a reasonable spend"
            ),
            PunchSuitability::Undetermined { mapping } => format!(
                "single stun answer ({mapping}): mapping exists but stability is unproven"
            ),
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressDependent,
            } => "address-dependent nat mapping (one port per server): punches need sends toward the exact peer endpoint".into(),
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressAndPortDependent,
            } => "symmetric nat (address-and-port-dependent mapping): blind hole punch almost never lands — spend the probe budget elsewhere".into(),
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::EndpointIndependent,
            } => unreachable!("EndpointIndependent is carried by Suitable, never Costly"),
            PunchSuitability::NoEvidence { failure: None } => {
                "no stun evidence: no servers configured; candidates unchanged".into()
            }
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Timeout),
            } => "no stun evidence: probes timed out (udp may be blocked); candidates unchanged".into(),
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Unreachable),
            } => "no stun evidence: servers unreachable; candidates unchanged".into(),
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::NotStun),
            } => "no stun evidence: responses are not stun (captive portal or middlebox); candidates unchanged".into(),
        }
    }
}

/// Classify NAT mapping behavior from a batch of STUN probe outcomes and return
/// the punch-suitability evidence. Deterministic: outcome order does not matter
/// (servers are sorted for the stable failure pick).
pub fn punch_suitability(outcomes: &[StunProbeOutcome]) -> PunchSuitability {
    let mut mapped: Vec<(SocketAddrV4, SocketAddrV4)> = outcomes
        .iter()
        .filter_map(|o| match *o {
            StunProbeOutcome::Mapped { server, mapped } => Some((server, mapped)),
            StunProbeOutcome::Failed { .. } => None,
        })
        .collect();
    let mut failed: Vec<(SocketAddrV4, StunFailure)> = outcomes
        .iter()
        .filter_map(|o| match *o {
            StunProbeOutcome::Failed { server, failure } => Some((server, failure)),
            StunProbeOutcome::Mapped { .. } => None,
        })
        .collect();
    mapped.sort();
    // Sort by server only: the failure pick is "lowest server", and the failure
    // taxonomy itself has no meaningful order.
    failed.sort_by_key(|(server, _)| *server);

    if mapped.len() >= 2 {
        let (ip, port) = (mapped[0].1.ip(), mapped[0].1.port());
        let ips_agree = mapped.iter().all(|(_, m)| m.ip() == ip);
        let ports_agree = mapped.iter().all(|(_, m)| m.port() == port);
        if ips_agree && ports_agree {
            return PunchSuitability::Suitable {
                mapping: mapped[0].1,
            };
        }
        let behavior = if ips_agree {
            NatMappingBehavior::AddressDependent
        } else {
            NatMappingBehavior::AddressAndPortDependent
        };
        return PunchSuitability::Costly { behavior };
    }
    if let Some(&(_, mapping)) = mapped.first() {
        return PunchSuitability::Undetermined { mapping };
    }
    PunchSuitability::NoEvidence {
        failure: failed.first().map(|&(_, failure)| failure),
    }
}

/// The punch-budget rule over **both** ends' NAT evidence (NET-STAB-11: the
/// verdicts shared over the presence channel make this decidable; one side's
/// evidence alone does not — see below). `false` = skip the punch attempt and
/// spend the probe budget elsewhere; `true` = punch as usual.
///
/// Why both ends: a public punch dials the **hub-observed** endpoint. That
/// endpoint is valid toward the dialer only when the dialed side's mapping is
/// endpoint-independent (its per-destination mappings differ, so its
/// hub-observed ip:port is the wrong door for us). Applying the round-14
/// analysis (`docs/acceptance-evidence/netstab11-punch-reason-2026-12-06.md`)
/// per direction:
/// - **we → peer** lands iff the *remote* mapping is endpoint-independent;
/// - **peer → us** lands iff the *local* mapping is endpoint-independent;
/// - a WG session needs only one livable initiation direction (the initiator's
///   own mapping is open by construction — the reply rides the mapping the
///   outbound packet just opened).
///
/// So the punch is truly hopeless only when **both** sides report per-destination
/// mapping (`Costly`): both doors are wrong, neither initiation can land, and
/// every retry just burns the probe budget ("减少无效打洞"). Any other combination
/// keeps at least one direction alive:
/// - exactly one side `Costly` → the *other* side's dial direction can land;
/// - `Undetermined` on a side → that side's mapping is unproven, not proven bad;
/// - `NoEvidence` or `None` (no verdict shared / no STUN configured / probes
///   failed) → absence of evidence is not evidence of absence: the row's red
///   line ("STUN 失败不得影响 IPv4 或 relay") forbids letting STUN failures
///   kill the IPv4 punch, and a missing report must not either.
///
/// Pure evidence arithmetic: the caller decides where a `false` verdict applies
/// (only public [`crate::p2p::DirectDecision::HolePunch`] paths punch through
/// NAT mappings; LAN / trusted-underlay / memory faces do not).
pub fn punch_worth_attempting(
    local: Option<&PunchSuitability>,
    remote: Option<&PunchSuitability>,
) -> bool {
    let costly = |v: Option<&PunchSuitability>| matches!(v, Some(PunchSuitability::Costly { .. }));
    !(costly(local) && costly(remote))
}

#[cfg(test)]
mod tests {
    use super::{
        punch_suitability, punch_worth_attempting, NatMappingBehavior, PunchSuitability,
        StunFailure, StunProbeOutcome,
    };
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn sa(ip: &str, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip.parse::<Ipv4Addr>().unwrap(), port)
    }
    fn mapped(server: &str, sport: u16, mapped_ip: &str, mport: u16) -> StunProbeOutcome {
        StunProbeOutcome::Mapped {
            server: sa(server, sport),
            mapped: sa(mapped_ip, mport),
        }
    }
    fn failed(server: &str, failure: StunFailure) -> StunProbeOutcome {
        StunProbeOutcome::Failed {
            server: sa(server, 3478),
            failure,
        }
    }

    #[test]
    fn endpoint_independent_mapping_is_suitable() {
        let out = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            mapped("203.0.113.2", 3478, "198.51.100.7", 40000),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::Suitable {
                mapping: sa("198.51.100.7", 40000)
            }
        );
    }

    #[test]
    fn address_dependent_mapping_costs_the_punch() {
        let out = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            mapped("203.0.113.2", 3478, "198.51.100.7", 40001),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressDependent
            }
        );
        assert!(punch_suitability(&out)
            .reason()
            .contains("address-dependent"));
    }

    #[test]
    fn symmetric_nat_evidence_names_the_waste() {
        let out = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            mapped("203.0.113.9", 3478, "198.51.100.9", 40001),
        ];
        let verdict = punch_suitability(&out);
        assert_eq!(
            verdict,
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressAndPortDependent
            }
        );
        // The reason must name symmetric NAT so the executor can back off its
        // probe budget — the "减少无效打洞" evidence.
        assert!(verdict.reason().contains("symmetric nat"));
    }

    #[test]
    fn single_answer_is_undetermined_not_suitable() {
        let out = [mapped("203.0.113.1", 3478, "198.51.100.7", 40000)];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::Undetermined {
                mapping: sa("198.51.100.7", 40000)
            }
        );
    }

    #[test]
    fn one_answer_plus_one_failure_stays_undetermined() {
        let out = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            failed("203.0.113.2", StunFailure::Timeout),
        ];
        assert!(matches!(
            punch_suitability(&out),
            PunchSuitability::Undetermined { .. }
        ));
    }

    #[test]
    fn stun_unreachable_returns_the_real_status() {
        let out = [
            failed("203.0.113.1", StunFailure::Unreachable),
            failed("203.0.113.2", StunFailure::Unreachable),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Unreachable)
            }
        );
        assert!(punch_suitability(&out)
            .reason()
            .contains("candidates unchanged"));
    }

    #[test]
    fn udp_blocked_reports_timeout_as_real_status() {
        let out = [
            failed("203.0.113.1", StunFailure::Timeout),
            failed("203.0.113.2", StunFailure::Timeout),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Timeout)
            }
        );
        assert!(punch_suitability(&out).reason().contains("udp"));
    }

    #[test]
    fn captive_portal_answer_is_named_not_stun() {
        let out = [
            failed("203.0.113.1", StunFailure::NotStun),
            failed("203.0.113.2", StunFailure::NotStun),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::NotStun)
            }
        );
    }

    #[test]
    fn no_servers_configured_is_no_evidence_with_no_failure() {
        assert_eq!(
            punch_suitability(&[]),
            PunchSuitability::NoEvidence { failure: None }
        );
        assert!(punch_suitability(&[])
            .reason()
            .contains("no servers configured"));
    }

    #[test]
    fn partial_failure_still_classifies_from_two_answers() {
        let out = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            failed("203.0.113.2", StunFailure::Timeout),
            mapped("203.0.113.3", 3478, "198.51.100.7", 40000),
        ];
        assert_eq!(
            punch_suitability(&out),
            PunchSuitability::Suitable {
                mapping: sa("198.51.100.7", 40000)
            }
        );
    }

    #[test]
    fn outcome_order_does_not_change_the_verdict() {
        let a = [
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
            mapped("203.0.113.2", 3478, "198.51.100.7", 40001),
            failed("203.0.113.3", StunFailure::NotStun),
        ];
        let b = [
            failed("203.0.113.3", StunFailure::NotStun),
            mapped("203.0.113.2", 3478, "198.51.100.7", 40001),
            mapped("203.0.113.1", 3478, "198.51.100.7", 40000),
        ];
        assert_eq!(punch_suitability(&a), punch_suitability(&b));
    }

    #[test]
    fn labels_are_snake_case_for_snapshot_surfaces() {
        assert_eq!(
            NatMappingBehavior::EndpointIndependent.as_str(),
            "endpoint_independent"
        );
        assert_eq!(
            NatMappingBehavior::AddressDependent.as_str(),
            "address_dependent"
        );
        assert_eq!(
            NatMappingBehavior::AddressAndPortDependent.as_str(),
            "address_and_port_dependent"
        );
        assert_eq!(StunFailure::Timeout.as_str(), "timeout");
        assert_eq!(StunFailure::Unreachable.as_str(), "unreachable");
        assert_eq!(StunFailure::NotStun.as_str(), "not_stun");
    }

    #[test]
    fn failure_pick_is_the_lowest_server_deterministically() {
        let a = [
            failed("203.0.113.9", StunFailure::Timeout),
            failed("203.0.113.2", StunFailure::Unreachable),
        ];
        let b = [
            failed("203.0.113.2", StunFailure::Unreachable),
            failed("203.0.113.9", StunFailure::Timeout),
        ];
        let expected = PunchSuitability::NoEvidence {
            failure: Some(StunFailure::Unreachable),
        };
        assert_eq!(punch_suitability(&a), expected);
        assert_eq!(punch_suitability(&b), expected);
    }

    // ------------------------------------ punch budget over shared verdicts ----

    fn costly(behavior: NatMappingBehavior) -> Option<PunchSuitability> {
        Some(PunchSuitability::Costly { behavior })
    }

    #[test]
    fn punch_is_only_hopeless_when_both_ends_are_costly() {
        // Both per-destination: the hub-observed endpoint is the wrong door for
        // both dials — every retry just burns the probe budget.
        assert!(!punch_worth_attempting(
            costly(NatMappingBehavior::AddressAndPortDependent).as_ref(),
            costly(NatMappingBehavior::AddressDependent).as_ref()
        ));
        assert!(!punch_worth_attempting(
            costly(NatMappingBehavior::AddressDependent).as_ref(),
            costly(NatMappingBehavior::AddressAndPortDependent).as_ref()
        ));
    }

    #[test]
    fn one_costly_side_leaves_the_other_dial_direction_alive() {
        // Local symmetric: peer→us dies, but our dial lands on the peer's
        // endpoint-independent mapping (reply rides the mapping we just opened).
        assert!(punch_worth_attempting(
            costly(NatMappingBehavior::AddressAndPortDependent).as_ref(),
            Some(PunchSuitability::Suitable {
                mapping: sa("198.51.100.7", 40000)
            })
            .as_ref()
        ));
        // Remote symmetric: our dial misses, but the peer's dial into our
        // endpoint-independent mapping can land.
        assert!(punch_worth_attempting(
            Some(PunchSuitability::Suitable {
                mapping: sa("198.51.100.7", 40000)
            })
            .as_ref(),
            costly(NatMappingBehavior::AddressDependent).as_ref()
        ));
    }

    #[test]
    fn undetermined_or_missing_evidence_never_kills_the_punch() {
        let sym = costly(NatMappingBehavior::AddressAndPortDependent);
        let undetermined = Some(PunchSuitability::Undetermined {
            mapping: sa("198.51.100.7", 40000),
        });
        // Unproven is not proven bad — the dial direction stays worth trying.
        assert!(punch_worth_attempting(sym.as_ref(), undetermined.as_ref()));
        assert!(punch_worth_attempting(undetermined.as_ref(), sym.as_ref()));
        // Missing verdicts (no STUN configured / not yet probed / peer on an
        // older version): absence of evidence must not suppress the punch.
        assert!(punch_worth_attempting(sym.as_ref(), None));
        assert!(punch_worth_attempting(None, sym.as_ref()));
        assert!(punch_worth_attempting(None, None));
    }

    #[test]
    fn stun_failures_do_not_colour_the_punch_budget() {
        // The row's red line: STUN failure must not affect IPv4 punching —
        // NoEvidence on either side keeps the attempt.
        let no_evidence = Some(PunchSuitability::NoEvidence {
            failure: Some(StunFailure::Timeout),
        });
        let sym = costly(NatMappingBehavior::AddressAndPortDependent);
        assert!(punch_worth_attempting(no_evidence.as_ref(), sym.as_ref()));
        assert!(punch_worth_attempting(sym.as_ref(), no_evidence.as_ref()));
        assert!(punch_worth_attempting(
            no_evidence.as_ref(),
            no_evidence.as_ref()
        ));
        let no_servers = Some(PunchSuitability::NoEvidence { failure: None });
        assert!(punch_worth_attempting(no_servers.as_ref(), sym.as_ref()));
    }

    #[test]
    fn shared_verdict_roundtrips_over_the_presence_channel() {
        let verdicts = [
            PunchSuitability::Suitable {
                mapping: sa("198.51.100.7", 40000),
            },
            PunchSuitability::Undetermined {
                mapping: sa("198.51.100.7", 40001),
            },
            PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressAndPortDependent,
            },
            PunchSuitability::NoEvidence { failure: None },
            PunchSuitability::NoEvidence {
                failure: Some(StunFailure::NotStun),
            },
        ];
        for verdict in verdicts {
            let encoded = serde_json::to_string(&verdict).unwrap();
            let decoded: PunchSuitability = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, verdict);
        }
        // Labels are the snake_case wire names (same vocabulary as as_str()).
        assert_eq!(
            serde_json::to_string(&PunchSuitability::Costly {
                behavior: NatMappingBehavior::AddressAndPortDependent
            })
            .unwrap(),
            r#"{"costly":{"behavior":"address_and_port_dependent"}}"#
        );
        assert_eq!(
            serde_json::to_string(&PunchSuitability::NoEvidence {
                failure: Some(StunFailure::Timeout)
            })
            .unwrap(),
            r#"{"no_evidence":{"failure":"timeout"}}"#
        );
    }
}
