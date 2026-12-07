// ---------------------------------------------------------------------------
// NET-DIAG-3: per-device netcheck verdict ledger + cross-device aggregation.
// ---------------------------------------------------------------------------
//
// The agent classifies each heartbeat's network snapshot into a
// `meshlet_network::NetCheckVerdict` (overall + score + named findings) and
// ships it inside `NetworkDiagnostics.netcheck`. The heartbeat handler writes
// one row per verdict; this module persists it and reads back layered fault
// statistics across all devices of a network.
//
// `findings` is stored as a JSON array of `{id, severity, title}` — only the
// aggregation keys; cause/remediation text stays in the client, never
// duplicated per row (the same economy as `diagnostics_runs`).

use sqlx::SqlitePool;

/// One finding's aggregation projection (the shape persisted per row).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetCheckFindingRow {
    pub id: String,
    pub severity: String,
    pub title: String,
}

/// Aggregate projection: one finding id and how often it co-occurred with
/// unhealthy (degraded/down) vs healthy verdicts, plus its last severity.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NetCheckFindingStat {
    pub id: String,
    pub title: String,
    pub severity: String,
    /// Runs where this finding appeared and the overall was degraded/down.
    pub unhealthy_runs: i64,
    /// Runs where this finding appeared and the overall was healthy.
    pub healthy_runs: i64,
    /// Latest affected device count (distinct devices that ever reported it).
    pub devices: i64,
}

/// The full aggregation returned by the console endpoint.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NetCheckAggregate {
    pub total_runs: i64,
    /// overall → run count (healthy / degraded / down / unknown).
    pub overall_counts: serde_json::Value,
    /// Findings ranked by (unhealthy_runs desc, total desc).
    pub findings: Vec<NetCheckFindingStat>,
    /// Per-device latest + average score, newest first.
    pub devices: Vec<NetCheckDeviceStat>,
    /// Score timeline bucketed by day (ISO date → {avg, min, runs}).
    pub timeline: Vec<NetCheckTimelineBucket>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetCheckDeviceStat {
    pub device_id: String,
    pub name: String,
    pub latest_score: i64,
    pub latest_overall: String,
    pub avg_score: f64,
    pub runs: i64,
    pub last_reported_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NetCheckTimelineBucket {
    pub day: String,
    pub avg_score: f64,
    pub min_score: i64,
    pub runs: i64,
}

/// Column values for one `netcheck_runs` row. Borrowed fields keep the insert
/// allocation-free at the heartbeat call site; grouping them also keeps the
/// insert under clippy's argument-count lint.
#[derive(Debug, Clone, Copy)]
pub struct NetCheckRunDraft<'a> {
    pub network_id: &'a str,
    pub device_id: &'a str,
    pub collected_at: Option<&'a str>,
    pub overall: &'a str,
    pub score: u8,
    pub findings: &'a [NetCheckFindingRow],
    pub reported_at: &'a str,
}

/// Append one verdict row. `reported_at` is the hub's receipt time (ISO-8601);
/// `collected_at` is the agent's own stamp (may be null). `findings` is only
/// the aggregation projection, not the full finding text.
pub async fn insert_netcheck_run(
    pool: &SqlitePool,
    run: &NetCheckRunDraft<'_>,
) -> Result<(), sqlx::Error> {
    let findings_json = serde_json::to_string(run.findings).unwrap_or_else(|_| "[]".to_string());
    sqlx::query(
        "INSERT INTO netcheck_runs \
         (network_id, device_id, collected_at, overall, score, findings, reported_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(run.network_id)
    .bind(run.device_id)
    .bind(run.collected_at)
    .bind(run.overall)
    .bind(run.score as i64)
    .bind(findings_json)
    .bind(run.reported_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Latest `limit` netcheck rows for a network (newest first), decoded enough
/// for aggregation (overall / score / findings / device_id).
async fn recent_runs(
    pool: &SqlitePool,
    network_id: &str,
    limit: u32,
) -> Result<Vec<(String, String, i64, Vec<NetCheckFindingRow>, String)>, sqlx::Error> {
    let rows: Vec<(String, String, i64, String, String)> = sqlx::query_as(
        "SELECT overall, device_id, score, findings, collected_at \
         FROM netcheck_runs WHERE network_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(network_id)
    .bind(limit as i64)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(overall, device_id, score, findings, collected_at)| {
            let findings: Vec<NetCheckFindingRow> =
                serde_json::from_str(&findings).unwrap_or_default();
            (overall, device_id, score, findings, collected_at)
        })
        .collect())
}

/// Names of the devices that ever reported a netcheck verdict (id → name, via
/// the registry joined later by the caller; here only ids are fetched).
async fn device_names(
    pool: &SqlitePool,
    network_id: &str,
) -> Result<std::collections::HashMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id, name FROM devices WHERE network_id = ?")
            .bind(network_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}

/// Compute the layered aggregation over the latest `window` runs of a network.
/// Pure read; a network with no rows returns an empty aggregate (not an error).
pub async fn aggregate_netcheck(
    pool: &SqlitePool,
    network_id: &str,
    window: u32,
) -> Result<NetCheckAggregate, sqlx::Error> {
    let runs = recent_runs(pool, network_id, window).await?;
    let names = device_names(pool, network_id).await?;

    let total_runs = runs.len() as i64;

    // overall distribution
    let mut overall_counts = std::collections::BTreeMap::<String, i64>::new();
    for (overall, ..) in &runs {
        *overall_counts.entry(overall.clone()).or_default() += 1;
    }

    // findings co-occurrence
    let mut stats: std::collections::BTreeMap<String, NetCheckFindingStat> =
        std::collections::BTreeMap::new();
    for (overall, _device, _score, findings, _collected) in &runs {
        let unhealthy = matches!(overall.as_str(), "degraded" | "down");
        for f in findings {
            let entry = stats
                .entry(f.id.clone())
                .or_insert_with(|| NetCheckFindingStat {
                    id: f.id.clone(),
                    title: f.title.clone(),
                    severity: f.severity.clone(),
                    unhealthy_runs: 0,
                    healthy_runs: 0,
                    devices: 0,
                });
            if unhealthy {
                entry.unhealthy_runs += 1;
            } else {
                entry.healthy_runs += 1;
            }
        }
    }

    // distinct devices per finding (across the whole window)
    {
        let mut seen: std::collections::HashMap<String, std::collections::BTreeSet<String>> =
            std::collections::HashMap::new();
        for (_overall, device, _score, findings, _collected) in &runs {
            for f in findings {
                seen.entry(f.id.clone()).or_default().insert(device.clone());
            }
        }
        for stat in stats.values_mut() {
            stat.devices = seen.get(&stat.id).map(|s| s.len() as i64).unwrap_or(0);
        }
    }

    let mut findings: Vec<NetCheckFindingStat> = stats.into_values().collect();
    findings.sort_by(|a, b| {
        b.unhealthy_runs
            .cmp(&a.unhealthy_runs)
            .then_with(|| {
                (b.unhealthy_runs + b.healthy_runs).cmp(&(a.unhealthy_runs + a.healthy_runs))
            })
            .then_with(|| a.id.cmp(&b.id))
    });

    // per-device stats (latest + average)
    let mut per_device: std::collections::BTreeMap<String, (i64, i64, String, String, i64)> =
        std::collections::BTreeMap::new(); // device_id -> (latest_score, sum, latest_overall, latest_collected, count)
    for (overall, device, score, _findings, collected) in &runs {
        let entry =
            per_device
                .entry(device.clone())
                .or_insert((0, 0, String::new(), String::new(), 0));
        if entry.4 == 0 {
            entry.0 = *score;
            entry.2 = overall.clone();
            entry.3 = collected.clone();
        }
        entry.1 += *score;
        entry.4 += 1;
    }
    let mut devices: Vec<NetCheckDeviceStat> = per_device
        .into_iter()
        .map(
            |(device_id, (latest_score, sum, latest_overall, latest_collected, count))| {
                let name = names.get(&device_id).cloned().unwrap_or_default();
                NetCheckDeviceStat {
                    device_id,
                    name,
                    latest_score,
                    latest_overall,
                    avg_score: sum as f64 / count as f64,
                    runs: count,
                    last_reported_at: if latest_collected.is_empty() {
                        None
                    } else {
                        Some(latest_collected)
                    },
                }
            },
        )
        .collect();
    devices.sort_by(|a, b| b.last_reported_at.cmp(&a.last_reported_at));

    // timeline (by UTC day, oldest first within the window)
    let mut days: std::collections::BTreeMap<String, (i64, i64, i64)> =
        std::collections::BTreeMap::new(); // day -> (sum, min, count)
    for (_overall, _device, score, _findings, collected) in &runs {
        if collected.is_empty() {
            continue;
        }
        let day = collected.chars().take(10).collect::<String>();
        let entry = days.entry(day).or_insert((0, i64::MAX, 0));
        entry.0 += *score;
        entry.1 = entry.1.min(*score);
        entry.2 += 1;
    }
    let timeline = days
        .into_iter()
        .map(|(day, (sum, min, count))| NetCheckTimelineBucket {
            day,
            avg_score: sum as f64 / count as f64,
            min_score: min,
            runs: count,
        })
        .collect();

    Ok(NetCheckAggregate {
        total_runs,
        overall_counts: serde_json::to_value(overall_counts).unwrap_or_default(),
        findings,
        devices,
        timeline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: &str) -> NetCheckFindingRow {
        NetCheckFindingRow {
            id: id.into(),
            severity: severity.into(),
            title: format!("{id} title"),
        }
    }

    async fn pool() -> SqlitePool {
        crate::store::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn aggregate_counts_overall_and_ranks_findings_by_unhealthy_runs() {
        let pool = pool().await;
        // net-1 device rows so device_names resolves a name.
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO devices (id, network_id, name, virtual_ipv4, public_key, platform, status, created_at, labels) VALUES ('dev-1','net-1','node-a','10.240.0.2','pk','linux','active','2026-10-01T00:00:00Z','{}')")
            .execute(&pool).await.unwrap();

        // Three runs: two degraded (with a shared finding), one healthy.
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                network_id: "net-1",
                device_id: "dev-1",
                collected_at: Some("2026-12-01T00:00:00Z"),
                overall: "degraded",
                score: 60,
                findings: &[finding("weak-wifi", "warn")],
                reported_at: "2026-12-01T00:01:00Z",
            },
        )
        .await
        .unwrap();
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                network_id: "net-1",
                device_id: "dev-1",
                collected_at: Some("2026-12-01T00:02:00Z"),
                overall: "degraded",
                score: 55,
                findings: &[
                    finding("weak-wifi", "warn"),
                    finding("multi-default-routes", "warn"),
                ],
                reported_at: "2026-12-01T00:03:00Z",
            },
        )
        .await
        .unwrap();
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                network_id: "net-1",
                device_id: "dev-1",
                collected_at: Some("2026-12-02T00:00:00Z"),
                overall: "healthy",
                score: 100,
                findings: &[],
                reported_at: "2026-12-02T00:01:00Z",
            },
        )
        .await
        .unwrap();

        let agg = aggregate_netcheck(&pool, "net-1", 100).await.unwrap();

        assert_eq!(agg.total_runs, 3);
        assert_eq!(agg.overall_counts["degraded"], 2);
        assert_eq!(agg.overall_counts["healthy"], 1);

        // weak-wifi co-occurred with 2 degraded runs; multi-default-routes with 1.
        assert_eq!(agg.findings.len(), 2);
        assert_eq!(agg.findings[0].id, "weak-wifi");
        assert_eq!(agg.findings[0].unhealthy_runs, 2);
        assert_eq!(agg.findings[0].devices, 1);
        assert_eq!(agg.findings[1].id, "multi-default-routes");
        assert_eq!(agg.findings[1].unhealthy_runs, 1);

        // One device, name resolved.
        assert_eq!(agg.devices.len(), 1);
        assert_eq!(agg.devices[0].name, "node-a");
        assert_eq!(agg.devices[0].latest_score, 100);
        assert_eq!(agg.devices[0].latest_overall, "healthy");
        assert_eq!(agg.devices[0].runs, 3);

        // Two day buckets.
        assert_eq!(agg.timeline.len(), 2);
        assert_eq!(agg.timeline[0].day, "2026-12-01");
        assert_eq!(agg.timeline[0].runs, 2);
        assert_eq!(agg.timeline[1].day, "2026-12-02");
    }

    #[tokio::test]
    async fn empty_ledger_returns_an_empty_aggregate_not_an_error() {
        let pool = pool().await;
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();

        let agg = aggregate_netcheck(&pool, "net-1", 100).await.unwrap();
        assert_eq!(agg.total_runs, 0);
        assert!(agg.findings.is_empty());
        assert!(agg.devices.is_empty());
        assert!(agg.timeline.is_empty());
    }
}
