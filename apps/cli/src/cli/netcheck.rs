//! NET-DIAG-2 `meshlet agent netcheck`: the one-command check pipeline.
//!
//! Three modes:
//! - default: ask the **agent** to run the full pipeline (`Request::Netcheck`
//!   = fresh snapshot → gateway/public/DNS probes → classify) and print the
//!   named findings **with targeted remediations**, then record one ledger row
//!   (`--analyze` reads the whole ledger back);
//! - `--history [N]`: the most recent ledger rows (defaults to 20);
//! - `--analyze`: aggregate "which situations co-occur with instability",
//!   ranked, each with its fix — the input for targeted solutions.
//!
//! Collection and probing happen inside the agent (directive 2026-12-11: the
//! CLI never spawns `ping`/`wg`/`sc` and never falls back to a local
//! backend). The ledger lives at `{state_dir}/netcheck.sqlite3` — a local
//! record query, not a network reading, so `--history` / `--analyze` and the
//! append after a run still touch it directly (the agent appends here on
//! every heartbeat, so offline periods accumulate rows and the `reported`
//! flag flips as soon as the hub is reachable again).
//!
//! Exit code: `1` when the overall verdict is Down or the agent cannot be
//! reached (gates for scripts), `2` when the agent reports the diagnostics
//! snapshot itself could not be collected.

use meshlet_local_ipc::Request;
use meshlet_netjournal::{NetJournal, LEDGER_DEDUP_SECS};
use meshlet_network::{Finding, NetCheckVerdict, Overall, Severity};

use crate::cli::agent_ipc;

pub(crate) fn cmd_agent_netcheck(rest: &[String]) {
    // `--history [N]`: optional count directly after the flag.
    if let Some(pos) = rest.iter().position(|arg| arg == "--history") {
        let count = rest
            .get(pos + 1)
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(20);
        cmd_history(count);
        return;
    }
    if rest.iter().any(|arg| arg == "--analyze") {
        cmd_agent_analyze();
        return;
    }
    cmd_run_now();
}

/// Full pipeline on the agent: verdict over IPC → print → record locally.
fn cmd_run_now() {
    // The agent's reply carries the structured verdict; a snapshot-collection
    // failure on its side arrives as an IPC error (exit 2: the check itself
    // could not run), a dead agent as the unreachable message (exit 1).
    let verdict: NetCheckVerdict = match agent_ipc::try_typed(Request::Netcheck) {
        Ok(verdict) => verdict,
        Err(error) if error.contains("诊断快照采集失败") => {
            eprintln!("netcheck: 诊断快照采集失败: {error}");
            std::process::exit(2);
        }
        Err(error) => agent_ipc::exit_unreachable(&error, 1),
    };
    print_verdict(&verdict);
    record_verdict(&verdict, epoch_secs());
    if verdict.overall == Overall::Down {
        std::process::exit(1);
    }
}

fn print_verdict(verdict: &NetCheckVerdict) {
    println!(
        "== meshlet agent netcheck ({}) ==",
        verdict.collected_at.as_deref().unwrap_or("时间未采集")
    );
    println!(
        "总评: {}  得分: {}/100",
        overall_label(verdict.overall),
        verdict.score
    );

    if let Some(probes) = &verdict.probes {
        println!("\n== 连通性探测 ==");
        println!(
            "  网关 {:<16} {}",
            probes.gateway.as_deref().unwrap_or("(无物理默认路由)"),
            leg_label(probes.gateway_ok)
        );
        println!(
            "  公网 {:<16} {}",
            probes.public_target.as_deref().unwrap_or("?"),
            leg_label(probes.public_ok)
        );
        println!(
            "  DNS  {:<16} {}",
            probes.dns_target.as_deref().unwrap_or("?"),
            leg_label(probes.dns_ok)
        );
    } else {
        println!("\n== 连通性探测 ==");
        println!("  (本轮未执行探测)");
    }

    println!("\n== 发现与针对性方案 ==");
    if verdict.findings.is_empty() {
        println!("  (无发现)");
    } else {
        for finding in &verdict.findings {
            println!(
                "  [{}] {}: {}",
                severity_badge(finding),
                finding.id,
                finding.title
            );
            println!("        成因: {}", finding.cause);
            println!("        方案: {}", finding.remediation);
        }
    }
}

fn record_verdict(verdict: &NetCheckVerdict, now_secs: i64) {
    let state_dir = crate::cli::local_state::state_dir();
    let journal = match NetJournal::open_in(&state_dir) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("台账打开失败（不影响体检本身）: {error}");
            return;
        }
    };
    match journal.append_if_changed(verdict, now_secs, LEDGER_DEDUP_SECS) {
        Ok(Some(id)) => println!(
            "台账: 已记录 id={id} -> {}",
            NetJournal::path_in(&state_dir).display()
        ),
        Ok(None) => println!("台账: 情形未变化，10 分钟内去重未记录"),
        Err(error) => eprintln!("台账写入失败（不影响体检本身）: {error}"),
    }
    match journal.pending_count() {
        Ok(pending) if pending > 0 => {
            println!("台账: {pending} 条待汇报（有网时由心跳自动带上）")
        }
        Ok(_) => println!("台账: 无待汇报积压"),
        Err(error) => eprintln!("台账读取失败: {error}"),
    }
}

fn cmd_history(count: usize) {
    let state_dir = crate::cli::local_state::state_dir();
    let journal = match NetJournal::open_in(&state_dir) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("台账打开失败: {error}");
            std::process::exit(2);
        }
    };
    let rows = match journal.recent(count) {
        Ok(rows) => rows,
        Err(error) => {
            eprintln!("台账读取失败: {error}");
            std::process::exit(2);
        }
    };
    println!(
        "== 台账最近 {} 条 ({}) ==",
        rows.len(),
        NetJournal::path_in(&state_dir).display()
    );
    if rows.is_empty() {
        println!("(空 — 还没有体检记录)");
        return;
    }
    println!(
        "{:<5} {:<20} {:<9} {:>4}  {:<7} FINDINGS",
        "ID", "TIME", "OVERALL", "SCORE", "REPORTED"
    );
    for row in &rows {
        let ids: Vec<&str> = row.verdict.findings.iter().map(|f| f.id.as_str()).collect();
        println!(
            "{:<5} {:<20} {:<9} {:>4}  {:<7} {}",
            row.id,
            row.collected_at,
            row.overall,
            row.score,
            if row.reported { "yes" } else { "no" },
            ids.join(",")
        );
    }
}

fn cmd_agent_analyze() {
    let state_dir = crate::cli::local_state::state_dir();
    let journal = match NetJournal::open_in(&state_dir) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("台账打开失败: {error}");
            std::process::exit(2);
        }
    };
    let stats = match journal.analyze() {
        Ok(stats) => stats,
        Err(error) => {
            eprintln!("台账分析失败: {error}");
            std::process::exit(2);
        }
    };
    println!(
        "== 台账分析: 共 {} 次体检，不稳定 {} 次，待汇报 {} 条 ==",
        stats.total_runs, stats.unhealthy_runs, stats.pending_report
    );
    if stats.stats.is_empty() {
        println!("(无发现记录 — 无法归因)");
        return;
    }
    println!("\n按「与不稳定共现次数」排序:");
    for (rank, stat) in stats.stats.iter().enumerate() {
        println!(
            "{}. {}（不稳定运行出现 {}/健康运行出现 {}）— {}",
            rank + 1,
            stat.id,
            stat.unhealthy_runs,
            stat.healthy_runs,
            stat.title
        );
        println!("   针对性方案: {}", stat.remediation);
    }
    if stats.unhealthy_runs == 0 {
        println!("\n结论: 观测窗口内没有不稳定运行 — 上述发现均为风险条件而非已发故障。");
    }
}

fn overall_label(overall: Overall) -> &'static str {
    match overall {
        Overall::Healthy => "健康 (healthy)",
        Overall::Degraded => "降级 (degraded)",
        Overall::Down => "断网/故障 (down)",
        Overall::Unknown => "证据不足 (unknown)",
    }
}

fn severity_badge(finding: &Finding) -> &'static str {
    match finding.severity {
        Severity::Fault => "FAULT",
        Severity::Warn => "WARN ",
        Severity::Info => "INFO ",
    }
}

fn leg_label(outcome: Option<bool>) -> &'static str {
    match outcome {
        Some(true) => "通 ✓",
        Some(false) => "不通 ✗",
        None => "未探测",
    }
}

fn epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
