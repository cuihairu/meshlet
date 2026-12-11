// ---------------------------------------------------------------------------
// NET-DIAG-3: per-device netcheck verdict ledger + cross-device aggregation.
// ---------------------------------------------------------------------------
//
// This ledger stores acknowledged netcheck batches from agent journals and
// still accepts live snapshots from older agents. Aggregation uses collection
// time to compare verdicts across all devices of a network.
//
// `findings` is stored as a JSON array of `{id, severity, title}` — only the
// aggregation keys; cause/remediation text stays in the client, never
// duplicated per row (the same economy as `diagnostics_runs`).

use sqlx::SqlitePool;

/// One finding's aggregation projection (the shape persisted per row).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetCheckFindingRow {
    pub id: String,
    pub severity: String,
    pub title: String,
}

/// Aggregate projection: one finding id and how often it co-occurred with
/// unhealthy (degraded/down) vs healthy verdicts, plus its last severity.
#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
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
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetCheckAggregate {
    pub total_runs: i64,
    /// overall → run count (healthy / degraded / down / unknown).
    // A free-form object: the keys are the runtime's overall verdicts, which vary
    // with the checks that ran.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub overall_counts: serde_json::Value,
    /// Findings ranked by (unhealthy_runs desc, total desc).
    pub findings: Vec<NetCheckFindingStat>,
    /// Per-device live verdict (or latest historical verdict) and historical rollup.
    pub devices: Vec<NetCheckDeviceStat>,
    /// Score timeline bucketed by day (ISO date → {avg, min, runs}).
    pub timeline: Vec<NetCheckTimelineBucket>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetCheckDeviceStat {
    pub device_id: String,
    /// Registry name; empty when the device no longer exists (see `registered`).
    pub name: String,
    /// Whether the device still exists in the `devices` registry.
    ///
    /// `netcheck_runs.device_id` carries no foreign key (NET-DIAG-3 kept the
    /// ledger append-only for agent retries), so deleting a device leaves its
    /// historical rows behind. Without this flag the aggregation returned an
    /// entry with an empty `name` — a "ghost device" indistinguishable from a
    /// never-named one. Removed devices stay in the history (their runs are
    /// real) but are labeled, never counted as live members.
    pub registered: bool,
    pub latest_score: i64,
    pub latest_overall: String,
    pub avg_score: f64,
    pub runs: i64,
    pub latest_collected_at: Option<String>,
    pub last_reported_at: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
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

/// Store a heartbeat batch atomically. Stable report IDs make a retry after
/// a lost response safe. Legacy rows have a NULL report ID and can coexist.
pub async fn insert_netcheck_runs(
    pool: &SqlitePool,
    runs: &[(Option<&str>, NetCheckRunDraft<'_>)],
) -> Result<(), sqlx::Error> {
    if runs.is_empty() {
        return Ok(());
    }
    let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "INSERT INTO netcheck_runs \
         (report_id, network_id, device_id, collected_at, overall, score, findings, reported_at) ",
    );
    query.push_values(runs, |mut row, (report_id, run)| {
        row.push_bind(*report_id)
            .push_bind(run.network_id)
            .push_bind(run.device_id)
            .push_bind(run.collected_at)
            .push_bind(run.overall)
            .push_bind(i64::from(run.score))
            .push_bind(serde_json::to_string(run.findings).expect("findings contain only strings"))
            .push_bind(run.reported_at);
    });
    query.push(" ON CONFLICT(network_id, device_id, report_id) DO NOTHING");
    query.build().persistent(false).execute(pool).await?;
    Ok(())
}

/// Rows kept per device in `netcheck_runs` (NET-STAB-01 bounded red line).
///
/// Both aggregate surfaces are already windowed reads (the console reads the
/// latest `NETCHECK_AGGREGATE_WINDOW = 2000` rows, local analysis reads at
/// most 10 000), so a device that keeps reporting eventually produces rows
/// nothing reads. Retention keeps a rolling window comfortably larger than
/// the 2 000-row read window — a 100-device network would need 20 rows per
/// device on average to fill it — while giving a single chatty device a hard
/// ceiling. Deliberately **no age rule on the server**: device clocks are
/// untrusted, `collected_at` can be years away, and the ledger is the
/// replay buffer an offline agent flushes on reconnect; trimming by age
/// could silently drop the only copy of a real incident.
pub const NETCHECK_MAX_ROWS_PER_DEVICE: usize = 5_000;

/// Bound the ledger to [`NETCHECK_MAX_ROWS_PER_DEVICE`] rows per device,
/// keeping the newest and deleting the rest.
///
/// The agent journal's pending backlog is capped at 100 rows per heartbeat
/// batch and drains oldest-first, so by the time a row is old enough to be
/// trimmed here it has already been acknowledged (or is about to be, since
/// acks ride every heartbeat). Acknowledged history is re-sent only as
/// `netcheck_backlog`, which the server ingests but never acks — nothing
/// durable depends on keeping more than this window.
///
/// The retention order mirrors the aggregation read order exactly (the same
/// clamped-clock `CASE` expression), so "keep the newest N" always means "keep
/// the N rows the console would actually see".
pub async fn prune_netcheck_runs(
    pool: &SqlitePool,
    network_id: &str,
    per_device: usize,
) -> Result<u64, sqlx::Error> {
    if per_device == 0 {
        return Ok(0);
    }
    // ROW_NUMBER() is 1-based: keep rn <= per_device (the newest N per device).
    let keep = per_device as i64;
    let result = sqlx::query(
        "DELETE FROM netcheck_runs WHERE network_id = ? AND id NOT IN (\
         SELECT id FROM (\
           SELECT id, ROW_NUMBER() OVER (\
             PARTITION BY device_id ORDER BY CASE \
               WHEN julianday(collected_at) <= julianday(reported_at, '+5 minutes') \
               THEN julianday(collected_at) ELSE julianday(reported_at) END DESC, id DESC\
           ) AS rn FROM netcheck_runs WHERE network_id = ?\
         ) WHERE rn <= ?)",
    )
    .bind(network_id)
    .bind(network_id)
    .bind(keep)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Save the live snapshot without adding a run to the acknowledged history.
pub async fn upsert_current_netcheck(
    pool: &SqlitePool,
    network_id: &str,
    device_id: &str,
    verdict: &meshlet_network::NetCheckVerdict,
    reported_at: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO netcheck_current (network_id, device_id, collected_at, overall, score, reported_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(network_id, device_id) DO UPDATE SET
            collected_at = excluded.collected_at, overall = excluded.overall,
            score = excluded.score, reported_at = excluded.reported_at
         WHERE excluded.reported_at >= netcheck_current.reported_at",
    )
    .bind(network_id)
    .bind(device_id)
    .bind(verdict.collected_at.as_deref())
    .bind(verdict.overall.as_str())
    .bind(i64::from(verdict.score))
    .bind(reported_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Latest `limit` netcheck rows for a network (newest first), decoded enough
/// for aggregation (overall / score / findings / device_id).
type RecentRun = (
    String,
    String,
    i64,
    Vec<NetCheckFindingRow>,
    Option<String>,
    String,
);

async fn recent_runs(
    pool: &SqlitePool,
    network_id: &str,
    limit: u32,
) -> Result<Vec<RecentRun>, sqlx::Error> {
    let rows: Vec<(String, String, i64, String, Option<String>, String)> = sqlx::query_as(
        "SELECT overall, device_id, score, findings, \
                strftime('%Y-%m-%dT%H:%M:%fZ', collected_at), \
                strftime('%Y-%m-%dT%H:%M:%fZ', reported_at) \
         FROM netcheck_runs WHERE network_id = ? \
         ORDER BY CASE \
             WHEN julianday(collected_at) <= julianday(reported_at, '+5 minutes') \
             THEN julianday(collected_at) ELSE julianday(reported_at) END DESC, id DESC LIMIT ?",
    )
    .bind(network_id)
    .bind(limit as i64)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(overall, device_id, score, findings, collected_at, reported_at)| {
                let findings = serde_json::from_str(&findings).unwrap_or_default();
                (
                    overall,
                    device_id,
                    score,
                    findings,
                    collected_at,
                    reported_at,
                )
            },
        )
        .collect())
}

/// Names of the devices that still exist in the registry (id → name). A
/// device id absent from this map has been deleted; its ledger rows stay in
/// the aggregate but must be labeled `registered = false` (the ghost口径).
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

#[derive(sqlx::FromRow)]
struct CurrentVerdict {
    device_id: String,
    overall: String,
    score: i64,
    collected_at: Option<String>,
    reported_at: String,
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
    for (overall, _, _, findings, _, _) in &runs {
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
        for (_, device, _, findings, _, _) in &runs {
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

    // The first row for each device carries the latest verdict by event time.
    let mut device_indices = std::collections::HashMap::<&str, usize>::new();
    let mut devices = Vec::<NetCheckDeviceStat>::new();
    for (overall, device, score, _, collected_at, reported_at) in &runs {
        let index = *device_indices.entry(device).or_insert_with(|| {
            let index = devices.len();
            devices.push(NetCheckDeviceStat {
                device_id: device.clone(),
                name: names.get(device).cloned().unwrap_or_default(),
                registered: names.contains_key(device),
                latest_score: *score,
                latest_overall: overall.clone(),
                avg_score: 0.0,
                runs: 0,
                latest_collected_at: collected_at.clone(),
                last_reported_at: reported_at.clone(),
            });
            index
        });
        let stats = &mut devices[index];
        stats.avg_score += *score as f64;
        stats.runs += 1;
        if reported_at > &stats.last_reported_at {
            stats.last_reported_at.clone_from(reported_at);
        }
    }
    for device in &mut devices {
        device.avg_score /= device.runs as f64;
    }

    let current: Vec<CurrentVerdict> = sqlx::query_as(
        "SELECT device_id, overall, score, strftime('%Y-%m-%dT%H:%M:%fZ', collected_at) AS collected_at,
                strftime('%Y-%m-%dT%H:%M:%fZ', reported_at) AS reported_at
         FROM netcheck_current WHERE network_id = ?",
    )
    .bind(network_id)
    .fetch_all(pool)
    .await?;
    for verdict in current {
        if let Some(&index) = device_indices.get(verdict.device_id.as_str()) {
            let device = &mut devices[index];
            device.latest_score = verdict.score;
            device.latest_overall = verdict.overall;
            device.latest_collected_at = verdict.collected_at;
            if verdict.reported_at > device.last_reported_at {
                device.last_reported_at = verdict.reported_at;
            }
        } else {
            devices.push(NetCheckDeviceStat {
                name: names.get(&verdict.device_id).cloned().unwrap_or_default(),
                registered: names.contains_key(&verdict.device_id),
                device_id: verdict.device_id,
                latest_score: verdict.score,
                latest_overall: verdict.overall,
                avg_score: 0.0,
                runs: 0,
                latest_collected_at: verdict.collected_at,
                last_reported_at: verdict.reported_at,
            });
        }
    }
    devices.sort_by(|a, b| {
        b.last_reported_at
            .cmp(&a.last_reported_at)
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    // timeline (by UTC day, oldest first within the window)
    let mut days: std::collections::BTreeMap<String, (i64, i64, i64)> =
        std::collections::BTreeMap::new(); // day -> (sum, min, count)
    for (_, _, score, _, collected, _) in &runs {
        let Some(collected) = collected else { continue };
        let day = collected[..10].to_owned();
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
    use meshlet_network::{NetCheckVerdict, Overall};

    fn verdict(collected_at: Option<&str>, overall: Overall, score: u8) -> NetCheckVerdict {
        NetCheckVerdict {
            collected_at: collected_at.map(str::to_owned),
            overall,
            score,
            findings: Vec::new(),
            probes: None,
        }
    }

    fn finding(id: &str, severity: &str) -> NetCheckFindingRow {
        NetCheckFindingRow {
            id: id.into(),
            severity: severity.into(),
            title: format!("{id} title"),
        }
    }

    async fn insert_netcheck_run(
        pool: &SqlitePool,
        run: &NetCheckRunDraft<'_>,
    ) -> Result<(), sqlx::Error> {
        insert_netcheck_runs(pool, &[(None, *run)]).await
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
    async fn history_uses_receive_time_when_the_device_clock_is_far_ahead() {
        let pool = pool().await;
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        let first = NetCheckRunDraft {
            network_id: "net-1",
            device_id: "dev-1",
            collected_at: Some("2026-12-20T12:00:00Z"),
            reported_at: "2026-12-01T08:00:00Z",
            overall: "down",
            score: 20,
            findings: &[],
        };
        insert_netcheck_run(&pool, &first).await.unwrap();
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                collected_at: Some("2026-12-01T08:01:00Z"),
                reported_at: "2026-12-01T08:01:00Z",
                overall: "healthy",
                score: 100,
                ..first
            },
        )
        .await
        .unwrap();
        let agg = aggregate_netcheck(&pool, "net-1", 2).await.unwrap();
        assert_eq!(agg.devices[0].latest_overall, "healthy");
        let raw: Option<String> =
            sqlx::query_scalar("SELECT collected_at FROM netcheck_runs WHERE overall = 'down'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(raw.as_deref(), first.collected_at);
    }

    #[tokio::test]
    async fn older_live_write_cannot_replace_a_newer_live_verdict() {
        let pool = pool().await;
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO devices (id, network_id, name, virtual_ipv4, public_key, platform, status, created_at, labels) VALUES ('dev-1','net-1','node-a','10.240.0.2','pk','linux','active','2026-10-01T00:00:00Z','{}')")
            .execute(&pool).await.unwrap();
        let healthy = verdict(Some("2026-12-01T08:01:00Z"), Overall::Healthy, 100);
        let down = verdict(Some("2026-12-01T12:00:00Z"), Overall::Down, 20);
        upsert_current_netcheck(
            &pool,
            "net-1",
            "dev-1",
            &healthy,
            "2026-12-01T08:01:00.400000000Z",
        )
        .await
        .unwrap();
        upsert_current_netcheck(
            &pool,
            "net-1",
            "dev-1",
            &down,
            "2026-12-01T08:01:00.300000000Z",
        )
        .await
        .unwrap();
        let agg = aggregate_netcheck(&pool, "net-1", 100).await.unwrap();
        assert_eq!(agg.total_runs, 0);
        assert_eq!(agg.devices[0].latest_overall, "healthy");
        assert_eq!(agg.devices[0].runs, 0);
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

    /// The ghost-device口径 (task #112): `netcheck_runs.device_id` has no
    /// foreign key, so a deleted device's history rows survive. They must be
    /// labeled `registered = false` with an empty name — never presented as a
    /// live, unnamed member of the network — while a still-registered device
    /// in the same window keeps `registered = true`.
    #[tokio::test]
    async fn deleted_device_history_is_labeled_unregistered() {
        let pool = pool().await;
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO devices (id, network_id, name, virtual_ipv4, public_key, platform, status, created_at, labels) VALUES ('dev-live','net-1','node-a','10.240.0.2','pk','linux','active','2026-10-01T00:00:00Z','{}')")
            .execute(&pool).await.unwrap();
        // dev-gone was deleted from `devices` after its runs were recorded —
        // only its netcheck rows remain (no FK enforces otherwise).
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                network_id: "net-1",
                device_id: "dev-live",
                collected_at: Some("2026-12-01T00:00:00Z"),
                overall: "healthy",
                score: 100,
                findings: &[],
                reported_at: "2026-12-01T00:01:00Z",
            },
        )
        .await
        .unwrap();
        insert_netcheck_run(
            &pool,
            &NetCheckRunDraft {
                network_id: "net-1",
                device_id: "dev-gone",
                collected_at: Some("2026-12-01T00:02:00Z"),
                overall: "degraded",
                score: 60,
                findings: &[finding("weak-wifi", "warn")],
                reported_at: "2026-12-01T00:03:00Z",
            },
        )
        .await
        .unwrap();

        let agg = aggregate_netcheck(&pool, "net-1", 100).await.unwrap();
        assert_eq!(agg.total_runs, 2);

        let live = agg
            .devices
            .iter()
            .find(|d| d.device_id == "dev-live")
            .expect("live device present");
        assert!(live.registered);
        assert_eq!(live.name, "node-a");

        let ghost = agg
            .devices
            .iter()
            .find(|d| d.device_id == "dev-gone")
            .expect("deleted device's history stays visible");
        assert!(
            !ghost.registered,
            "deleted device must be labeled unregistered"
        );
        assert_eq!(ghost.name, "", "no registry name to invent");
        assert_eq!(ghost.runs, 1, "its historical runs still count");

        // The finding it reported still contributes, but via its own device
        // count — the ghost is a distinct id, not a second copy of node-a.
        let wifi = agg
            .findings
            .iter()
            .find(|f| f.id == "weak-wifi")
            .expect("finding present");
        assert_eq!(wifi.devices, 1);
    }

    /// NET-STAB-01 bounded red line (task #113): a chatty device must not grow
    /// `netcheck_runs` forever. Retention keeps the newest N rows per device —
    /// the same rows the console's windowed read would see — leaves quiet
    /// devices alone, and trims each device independently.
    #[tokio::test]
    async fn retention_keeps_the_newest_rows_per_device() {
        let pool = pool().await;
        sqlx::query("INSERT INTO networks (id, name, overlay_cidr, status, created_at, updated_at) VALUES ('net-1','home','10.240.0.0/16','active','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO devices (id, network_id, name, virtual_ipv4, public_key, platform, status, created_at, labels) VALUES ('dev-chatty','net-1','node-a','10.240.0.2','pk','linux','active','2026-10-01T00:00:00Z','{}')")
            .execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO devices (id, network_id, name, virtual_ipv4, public_key, platform, status, created_at, labels) VALUES ('dev-quiet','net-1','node-b','10.240.0.3','pk','linux','active','2026-10-01T00:00:00Z','{}')")
            .execute(&pool).await.unwrap();

        let run = |device: &'static str, at: &'static str, score: u8| NetCheckRunDraft {
            network_id: "net-1",
            device_id: device,
            collected_at: Some(at),
            overall: "healthy",
            score,
            findings: &[],
            reported_at: at,
        };
        // 6 rows for the chatty device, 1 for the quiet one.
        for (at, score) in [
            ("2026-12-01T01:00:00Z", 100u8),
            ("2026-12-01T02:00:00Z", 99),
            ("2026-12-01T03:00:00Z", 98),
            ("2026-12-01T04:00:00Z", 97),
            ("2026-12-01T05:00:00Z", 96),
            ("2026-12-01T06:00:00Z", 95),
        ] {
            insert_netcheck_run(&pool, &run("dev-chatty", at, score))
                .await
                .unwrap();
        }
        insert_netcheck_run(&pool, &run("dev-quiet", "2026-12-01T01:30:00Z", 90))
            .await
            .unwrap();

        // Retention window of 3: the chatty device keeps its 3 newest rows
        // and drops the other 3; the quiet device's single row survives.
        let trimmed = prune_netcheck_runs(&pool, "net-1", 3).await.unwrap();
        assert_eq!(trimmed, 3, "6 chatty rows keep 3, drop 3");

        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT device_id, score FROM netcheck_runs WHERE network_id = 'net-1'
             ORDER BY device_id, score",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![
                ("dev-chatty".to_string(), 95),
                ("dev-chatty".to_string(), 96),
                ("dev-chatty".to_string(), 97),
                ("dev-quiet".to_string(), 90),
            ],
            "newest chatty scores kept (95..97), oldest (98..100) trimmed, quiet untouched"
        );

        // Idempotent: nothing left to trim, and the quiet device never drops
        // below its single row no matter how tight the window is.
        assert_eq!(prune_netcheck_runs(&pool, "net-1", 3).await.unwrap(), 0);
        assert_eq!(prune_netcheck_runs(&pool, "net-1", 0).await.unwrap(), 0);
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM netcheck_runs WHERE network_id = 'net-1'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 4);
    }
}
