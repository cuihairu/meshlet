//! `meshlet doctor` — the user-facing surface of the agent's built-in host
//! doctor. All readings and repairs go over `meshlet-local-ipc`; the CLI
//! never probes the kernel itself.

use serde_json::Value;

use super::agent_ipc::value_or_exit;
use meshlet_local_ipc::Request;

pub(crate) fn cmd_doctor(rest: &[String]) {
    let json_output = rest.iter().any(|a| a == "--json");
    let repair_code = parse_repair_code(rest);

    if let Some(code) = repair_code {
        let outcome = value_or_exit(Request::DoctorRepair { code: code.clone() }, 1);
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&outcome).unwrap_or_default()
            );
        } else {
            let accepted = outcome["accepted"].as_bool().unwrap_or(false);
            let reason = outcome["reason"].as_str().unwrap_or("");
            let retry = outcome["retry_after_secs"].as_u64().unwrap_or(0);
            println!(
                "repair {code}: {}",
                if accepted { "accepted" } else { "rejected" }
            );
            if !reason.is_empty() {
                println!("  reason: {reason}");
            }
            if retry > 0 {
                println!("  retry_after_secs: {retry}");
            }
        }
    }

    let report = value_or_exit(Request::DoctorCheck, 1);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        print_report(&report);
    }
}

fn parse_repair_code(rest: &[String]) -> Option<String> {
    rest.iter()
        .find_map(|arg| arg.strip_prefix("--repair=").map(str::to_string))
        .or_else(|| {
            let idx = rest.iter().position(|arg| arg == "--repair")?;
            rest.get(idx + 1).cloned()
        })
}

fn print_report(report: &Value) {
    let healthy = report["healthy"].as_bool().unwrap_or(false);
    let dp = report["data_plane_reachable"].as_bool().unwrap_or(false);
    let stats = report["stats_handle_available"].as_bool().unwrap_or(false);
    println!(
        "doctor: {} (data_plane={}, stats_handle={})",
        if healthy { "healthy" } else { "degraded" },
        if dp { "reachable" } else { "down" },
        if stats { "ok" } else { "unavailable" }
    );
    if let Some(items) = report["diagnostics"].as_array() {
        for item in items {
            let severity = item["severity"].as_str().unwrap_or("info");
            let code = item["code"].as_str().unwrap_or("UNKNOWN");
            let title = item["title"].as_str().unwrap_or("");
            println!("  [{severity:<8}] {code}  {title}");
            if let Some(evidence) = item["evidence"].as_object() {
                for (k, v) in evidence {
                    println!("      {k}: {}", v.as_str().unwrap_or(""));
                }
            }
            if let Some(repair) = item["repair"].as_object() {
                let auto = repair["auto_repairable"].as_bool().unwrap_or(false);
                let desc = repair["description"].as_str().unwrap_or("");
                if !desc.is_empty() {
                    println!(
                        "      repair ({}): {desc}",
                        if auto { "auto" } else { "manual" }
                    );
                }
            }
        }
    }
    if let Some(counters) = report["counters"].as_object() {
        println!(
            "counters: checks={}, repairs_attempted={}, repairs_succeeded={}, breaker_trips={}",
            counters["checks_total"].as_u64().unwrap_or(0),
            counters["repairs_attempted"].as_u64().unwrap_or(0),
            counters["repairs_succeeded"].as_u64().unwrap_or(0),
            counters["circuit_breaker_trips"].as_u64().unwrap_or(0),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_code_accepts_both_flag_shapes() {
        assert_eq!(
            parse_repair_code(&["--repair=WG_ADAPTER_MISSING".to_string()]),
            Some("WG_ADAPTER_MISSING".to_string())
        );
        assert_eq!(
            parse_repair_code(&[
                "--repair".to_string(),
                "DATA_PLANE_DOWN".to_string(),
                "--json".to_string()
            ]),
            Some("DATA_PLANE_DOWN".to_string())
        );
        assert_eq!(parse_repair_code(&["--json".to_string()]), None);
    }

    #[test]
    fn report_renderer_separates_data_plane_and_stats_handle() {
        let report = serde_json::json!({
            "healthy": true,
            "data_plane_reachable": true,
            "stats_handle_available": false,
            "diagnostics": [{
                "severity": "warning",
                "code": "STATS_HANDLE_UNAVAILABLE",
                "title": "WireGuard 统计句柄读取失败",
                "evidence": {"data_plane_impact": "none (overlay interface is up)"},
                "repair": {"auto_repairable": false, "description": "check ABI"}
            }],
            "counters": {"checks_total": 3, "repairs_attempted": 1, "repairs_succeeded": 1, "circuit_breaker_trips": 0}
        });
        // print_report writes to stdout; calling it here verifies no panic on
        // the full report shape (including evidence/repair/counters branches).
        print_report(&report);
    }
}
