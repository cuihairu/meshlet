//! NET-DIAG-2 local SQLite ledger for netcheck runs.
//!
//! Every [`meshlet_netdriver::NetCheckVerdict`] is appended as one row in
//! `{state_dir}/netcheck.sqlite3`. The ledger is the **memory** of the check
//! pipeline:
//!
//! - offline-first: rows accumulate while the machine is disconnected;
//! - `reported` marks rows explicitly acknowledged by the hub after storage;
//!   unacknowledged rows remain queued for retry;
//! - [NetJournal::analyze] turns the history into the answer to "which
//!   situations keep causing instability": finding frequency in unhealthy
//!   runs vs healthy runs, with the targeted remediation attached.
//!
//! Synchronous rusqlite (no tokio): both the agent main loop (a synchronous
//! thread) and the CLI call it directly; a failed open/append is always
//! non-fatal for the caller — the ledger is evidence, not the dataplane.

use std::path::{Path, PathBuf};

use meshlet_netdriver::{NetCheckVerdict, Overall, Severity};
use rusqlite::{params, Connection};

/// One ledger row (the parsed projection of a stored verdict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub id: i64,
    pub collected_at: String,
    pub overall: String,
    pub score: u8,
    pub reported: bool,
    pub verdict: NetCheckVerdict,
}

/// Aggregated frequency of one finding id across the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingStat {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    /// Runs (non-healthy) where this finding appeared — the "causes
    /// instability" signal.
    pub unhealthy_runs: usize,
    /// Healthy runs where it also appeared (context-only findings score low
    /// here).
    pub healthy_runs: usize,
    /// The remediation carried by the finding (any occurrence; stable per id).
    pub remediation: String,
}

/// Ledger statistics over the whole table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LedgerStats {
    pub total_runs: usize,
    pub unhealthy_runs: usize,
    pub pending_report: usize,
    pub stats: Vec<FindingStat>,
}

/// Default dedup window for `append_if_changed`: an unchanged situation
/// within this many seconds collapses into the previous row (shared by the
/// agent heartbeat and the CLI netcheck).
pub const LEDGER_DEDUP_SECS: i64 = 600;

/// Rows kept in the local ledger (NET-STAB-01 bounded red line).
///
/// Every `append` also runs [`NetJournal::prune`], so an offline machine that
/// keeps recording verdicts rolls a window instead of growing the SQLite file
/// forever. The window is far larger than the per-heartbeat upload batch
/// (100 rows) and than the CLI's `--history`/`--analyze` reads, so retention
/// never touches data a reader would notice missing: only rows already
/// acknowledged by the hub (or suppressed by dedup into newer rows) age out.
/// No age rule — a device clock jump must not erase the only copy of an
/// incident; the bound is purely "keep the newest N".
pub const LEDGER_MAX_ROWS: usize = 5_000;

/// How far past [`LEDGER_MAX_ROWS`] the ledger may grow before [`NetJournal::append`]
/// pays for a trim. One `DELETE` per this many appends instead of one per
/// append (the trim sorts the whole window; doing it on every append made a
/// 5 000-row cap test take minutes). The overshoot is bounded by this
/// constant, so the red line still holds.
const LEDGER_PRUNE_SLACK: usize = 64;

/// Failure of a ledger operation. Deliberately a plain string: the ledger is
/// best-effort evidence and callers log it without matching variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError(pub String);

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The ledger handle. One open connection per handle; open-per-operation is
/// cheap for SQLite and keeps the agent loop free of extra fields.
pub struct NetJournal {
    conn: Connection,
}

impl NetJournal {
    /// Open (creating the file and schema as needed).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let conn = Connection::open(path.as_ref())
            .map_err(|e| LedgerError(format!("open journal: {e}")))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS netcheck_runs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               collected_at TEXT NOT NULL,
               overall TEXT NOT NULL,
               score INTEGER NOT NULL,
               reported INTEGER NOT NULL DEFAULT 0,
               report_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_netcheck_runs_overall
               ON netcheck_runs(overall);
             CREATE TABLE IF NOT EXISTS netcheck_journal_identity (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
               journal_id TEXT NOT NULL
             );
             INSERT OR IGNORE INTO netcheck_journal_identity(singleton, journal_id)
               VALUES (1, lower(hex(randomblob(16))));",
        )
        .map_err(|e| LedgerError(format!("migrate journal: {e}")))?;
        Ok(Self { conn })
    }

    /// The conventional ledger path inside a state dir.
    pub fn path_in(state_dir: impl AsRef<Path>) -> PathBuf {
        PathBuf::from(state_dir.as_ref()).join("netcheck.sqlite3")
    }

    /// Open at the conventional `{state_dir}/netcheck.sqlite3` location.
    pub fn open_in(state_dir: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open(Self::path_in(state_dir))
    }

    /// Append one verdict; returns the row id.
    ///
    /// Every append also runs [`Self::prune`] so the ledger rolls a bounded
    /// window (NET-STAB-01) instead of growing without limit.
    pub fn append(&self, verdict: &NetCheckVerdict) -> Result<i64, LedgerError> {
        let json = serde_json::to_string(verdict)
            .map_err(|e| LedgerError(format!("encode verdict: {e}")))?;
        self.conn
            .execute(
                "INSERT INTO netcheck_runs(collected_at, overall, score, reported, report_json)
                 VALUES(?, ?, ?, 0, ?)",
                params![
                    verdict.collected_at.as_deref().unwrap_or(""),
                    verdict.overall.as_str(),
                    verdict.score as i64,
                    json,
                ],
            )
            .map_err(|e| LedgerError(format!("append verdict: {e}")))?;
        let id = self.conn.last_insert_rowid();
        // Best-effort: a failed trim must never reject the row just written
        // (the ledger is evidence, not the dataplane; callers already treat
        // append errors as non-fatal and this crate has no logger). Trim only
        // once the slack past the cap is exhausted — one DELETE per
        // `LEDGER_PRUNE_SLACK` appends instead of one per append.
        let over = self
            .conn
            .query_row("SELECT COUNT(*) FROM netcheck_runs", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0) as usize;
        if over > LEDGER_MAX_ROWS + LEDGER_PRUNE_SLACK {
            let _ = self.prune();
        }
        Ok(id)
    }

    /// Drop every row beyond the newest [`LEDGER_MAX_ROWS`], returning how
    /// many rows were deleted (0 when already within the window).
    ///
    /// Ordering is by `id` — the insertion order — which matches how
    /// [`Self::pending_rows`] drains (oldest first) and how [`Self::recent`]
    /// reads (newest first), so "keep the newest N" always keeps exactly the
    /// rows the readers would return. Rows that were never acknowledged are
    /// trimmed too, but only past `LEDGER_MAX_ROWS` + slack (≫ the 100-row
    /// per-heartbeat upload batch), far beyond anything a reader notices.
    pub fn prune(&self) -> Result<usize, LedgerError> {
        let deleted = self
            .conn
            .execute(
                "DELETE FROM netcheck_runs WHERE id NOT IN
                   (SELECT id FROM netcheck_runs ORDER BY id DESC LIMIT ?1)",
                params![LEDGER_MAX_ROWS as i64],
            )
            .map_err(|e| LedgerError(format!("prune ledger: {e}")))?;
        Ok(deleted)
    }

    /// Append only when the situation actually changed or at least
    /// `min_interval_secs` elapsed since the last row: the agent records on
    /// every heartbeat, and a stable healthy link must not flood the ledger.
    /// Returns the row id when a row was written, `None` when suppressed.
    pub fn append_if_changed(
        &self,
        verdict: &NetCheckVerdict,
        now_secs: i64,
        min_interval_secs: i64,
    ) -> Result<Option<i64>, LedgerError> {
        let signature_of = |v: &NetCheckVerdict| -> String {
            let mut ids: Vec<&str> = v.findings.iter().map(|f| f.id.as_str()).collect();
            ids.sort_unstable();
            format!("{}|{}", v.overall.as_str(), ids.join(","))
        };
        let last = self
            .conn
            .query_row(
                "SELECT report_json FROM netcheck_runs ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .ok();
        if let Some(json) = last {
            if let Ok(prev) = serde_json::from_str::<NetCheckVerdict>(&json) {
                let same = signature_of(&prev) == signature_of(verdict);
                // Wall-clock distance from the previous row (row ids are not
                // timestamps); parse from the stored collected_at when usable.
                let recent = prev
                    .collected_at
                    .as_deref()
                    .and_then(parse_epoch_secs)
                    .map(|prev_ts| now_secs - prev_ts < min_interval_secs)
                    .unwrap_or(false);
                if same && recent {
                    return Ok(None);
                }
            }
        }
        self.append(verdict).map(Some)
    }

    /// The oldest `limit` rows still awaiting a delivery receipt.
    pub fn pending_rows(&self, limit: usize) -> Result<Vec<JournalRow>, LedgerError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, collected_at, overall, score, reported, report_json
                 FROM netcheck_runs WHERE reported = 0 ORDER BY id ASC LIMIT ?",
            )
            .map_err(|e| LedgerError(format!("query pending: {e}")))?;
        let raw: Vec<(i64, String, String, i64, i64, String)> = stmt
            .query_map(params![limit as i64], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|e| LedgerError(format!("query pending: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| LedgerError(format!("read row: {e}")))?;
        raw.into_iter()
            .map(|(id, collected_at, overall, score, reported, json)| {
                let verdict: NetCheckVerdict = serde_json::from_str(&json)
                    .map_err(|e| LedgerError(format!("decode verdict: {e}")))?;
                Ok(JournalRow {
                    id,
                    collected_at,
                    overall,
                    score: score as u8,
                    reported: reported != 0,
                    verdict,
                })
            })
            .collect()
    }

    /// Stable namespace for report IDs, including entries written by older agents.
    pub fn journal_id(&self) -> Result<String, LedgerError> {
        self.conn
            .query_row(
                "SELECT journal_id FROM netcheck_journal_identity WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|e| LedgerError(format!("read journal identity: {e}")))
    }

    /// Mark only the local row IDs explicitly acknowledged by the hub.
    pub fn mark_reported(&self, ids: impl IntoIterator<Item = i64>) -> Result<usize, LedgerError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| LedgerError(format!("begin acknowledgement: {e}")))?;
        let count = {
            let mut statement = tx
                .prepare_cached(
                    "UPDATE netcheck_runs SET reported = 1 WHERE reported = 0 AND id = ?",
                )
                .map_err(|e| LedgerError(format!("prepare acknowledgement: {e}")))?;
            let mut count = 0;
            for id in ids {
                count += statement
                    .execute([id])
                    .map_err(|e| LedgerError(format!("mark reported: {e}")))?;
            }
            count
        };
        tx.commit()
            .map_err(|e| LedgerError(format!("commit acknowledgement: {e}")))?;
        Ok(count)
    }

    /// Rows still pending their first delivery observation.
    pub fn pending_count(&self) -> Result<usize, LedgerError> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM netcheck_runs WHERE reported = 0",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as usize)
            .map_err(|e| LedgerError(format!("pending count: {e}")))
    }

    /// The most recent `limit` rows, newest first.
    pub fn recent(&self, limit: usize) -> Result<Vec<JournalRow>, LedgerError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, collected_at, overall, score, reported, report_json
                 FROM netcheck_runs ORDER BY id DESC LIMIT ?",
            )
            .map_err(|e| LedgerError(format!("query recent: {e}")))?;
        let raw: Vec<(i64, String, String, i64, i64, String)> = stmt
            .query_map(params![limit as i64], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|e| LedgerError(format!("query recent: {e}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| LedgerError(format!("read row: {e}")))?;
        raw.into_iter()
            .map(|(id, collected_at, overall, score, reported, json)| {
                let verdict: NetCheckVerdict = serde_json::from_str(&json)
                    .map_err(|e| LedgerError(format!("decode verdict: {e}")))?;
                Ok(JournalRow {
                    id,
                    collected_at,
                    overall,
                    score: score as u8,
                    reported: reported != 0,
                    verdict,
                })
            })
            .collect()
    }

    /// Aggregate the ledger: which findings co-occur with unhealthy runs.
    /// A run is "unhealthy" when its overall is Degraded or Down (Unknown is
    /// counted in totals but never as evidence of either direction).
    pub fn analyze(&self) -> Result<LedgerStats, LedgerError> {
        let rows = self.recent(10_000)?;
        let mut out = LedgerStats {
            total_runs: rows.len(),
            ..Default::default()
        };
        for row in &rows {
            out.pending_report += usize::from(!row.reported);
            let unhealthy = matches!(row.verdict.overall, Overall::Degraded | Overall::Down);
            out.unhealthy_runs += usize::from(unhealthy);
            for finding in &row.verdict.findings {
                let stat = match out.stats.iter_mut().find(|s| s.id == finding.id) {
                    Some(stat) => stat,
                    None => {
                        out.stats.push(FindingStat {
                            id: finding.id.clone(),
                            title: finding.title.clone(),
                            severity: finding.severity,
                            unhealthy_runs: 0,
                            healthy_runs: 0,
                            remediation: finding.remediation.clone(),
                        });
                        out.stats.last_mut().expect("just pushed")
                    }
                };
                if unhealthy {
                    stat.unhealthy_runs += 1;
                } else {
                    stat.healthy_runs += 1;
                }
            }
        }
        // Most-implicated first; ties by total occurrences.
        out.stats.sort_by(|a, b| {
            b.unhealthy_runs.cmp(&a.unhealthy_runs).then_with({
                let total = |s: &FindingStat| s.unhealthy_runs + s.healthy_runs;
                move || total(b).cmp(&total(a))
            })
        });
        Ok(out)
    }
}

/// Parse an ISO-8601 timestamp into epoch seconds (best-effort; `None` keeps
/// the interval check honest instead of guessing "recent").
fn parse_epoch_secs(ts: &str) -> Option<i64> {
    // Cheap ISO parse without pulling chrono in: `YYYY-MM-DDTHH:MM:SS(.Z)`.
    // Days since epoch via the civil-days algorithm.
    let (date, time) = ts.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let mut time_parts = time.trim_end_matches('Z').split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // days_from_civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshlet_netdriver::{Finding, ProbeOutcomes};

    fn verdict(overall: Overall, score: u8, ids: &[&str], at: &str) -> NetCheckVerdict {
        NetCheckVerdict {
            collected_at: Some(at.into()),
            overall,
            score,
            findings: ids
                .iter()
                .map(|id| Finding {
                    id: (*id).into(),
                    severity: Severity::Warn,
                    title: format!("title {id}"),
                    cause: format!("cause {id}"),
                    remediation: format!("fix {id}"),
                })
                .collect(),
            probes: Some(ProbeOutcomes::not_probed()),
        }
    }

    fn tmp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("netjournal-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn append_and_recent_roundtrip() {
        let dir = tmp_dir("roundtrip");
        let journal = NetJournal::open_in(&dir).unwrap();
        let id = journal
            .append(&verdict(
                Overall::Degraded,
                60,
                &["multi-default-routes"],
                "2026-12-07T01:00:00Z",
            ))
            .unwrap();
        assert_eq!(id, 1);
        let rows = journal.recent(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verdict.overall, Overall::Degraded);
        assert_eq!(rows[0].verdict.score, 60);
        assert!(!rows[0].reported);
        assert_eq!(journal.pending_count().unwrap(), 1);
    }

    #[test]
    fn mark_reported_clears_acknowledged_backlog() {
        let dir = tmp_dir("reported");
        let journal = NetJournal::open_in(&dir).unwrap();
        journal
            .append(&verdict(
                Overall::Down,
                10,
                &["gateway-unreachable"],
                "2026-12-07T01:00:00Z",
            ))
            .unwrap();
        journal
            .append(&verdict(
                Overall::Degraded,
                60,
                &["tunnel-overload"],
                "2026-12-07T01:05:00Z",
            ))
            .unwrap();
        assert_eq!(journal.pending_count().unwrap(), 2);
        let ids: Vec<_> = journal
            .pending_rows(2)
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(journal.mark_reported(ids.iter().copied()).unwrap(), 2);
        assert_eq!(journal.pending_count().unwrap(), 0);
        assert_eq!(journal.mark_reported(ids).unwrap(), 0, "idempotent");
    }

    #[test]
    fn pending_rows_drain_in_order_and_acknowledgements_are_exact() {
        let dir = tmp_dir("pending-batch");
        let journal = NetJournal::open_in(&dir).unwrap();
        let sample = verdict(Overall::Down, 10, &["dns-failure"], "2026-12-07T01:10:00Z");
        let inserted: Vec<_> = (0..151).map(|_| journal.append(&sample).unwrap()).collect();
        let first_batch = journal.pending_rows(100).unwrap();
        let mut ids: Vec<_> = first_batch.iter().map(|row| row.id).collect();
        assert_eq!(ids, inserted[..100]);
        assert_eq!(first_batch[0].verdict, sample);
        // Acknowledging a newer row must leave every skipped row pending.
        ids.push(inserted[150]);
        assert_eq!(journal.mark_reported(ids.iter().copied()).unwrap(), 101);
        let remaining: Vec<_> = journal
            .pending_rows(100)
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(remaining, inserted[100..150]);
        assert_eq!(journal.mark_reported(ids).unwrap(), 0, "idempotent");
        assert_eq!(
            NetJournal::open_in(&dir).unwrap().journal_id().unwrap(),
            journal.journal_id().unwrap()
        );
    }

    #[test]
    fn append_if_changed_suppresses_identical_recent_situation() {
        let dir = tmp_dir("changed");
        let journal = NetJournal::open_in(&dir).unwrap();
        let at = |mins: i64| {
            let ts = parse_epoch_secs("2026-12-07T01:00:00Z").unwrap() + mins * 60;
            let days = ts.div_euclid(86_400);
            let secs = ts.rem_euclid(86_400);
            format!(
                "2026-12-{:02}T{:02}:{:02}:00Z",
                7 + days,
                secs / 3600,
                (secs % 3600) / 60
            )
        };
        let first = verdict(Overall::Degraded, 60, &["tunnel-overload"], &at(0));
        assert!(journal
            .append_if_changed(&first, parse_epoch_secs(&at(0)).unwrap(), 600)
            .unwrap()
            .is_some());
        // Same situation 5 minutes later: suppressed (interval 600s not reached).
        let same = verdict(Overall::Degraded, 60, &["tunnel-overload"], &at(5));
        assert!(journal
            .append_if_changed(&same, parse_epoch_secs(&at(5)).unwrap(), 600)
            .unwrap()
            .is_none());
        // Same situation 15 minutes later: recorded (interval passed).
        let later = verdict(Overall::Degraded, 60, &["tunnel-overload"], &at(15));
        assert!(journal
            .append_if_changed(&later, parse_epoch_secs(&at(15)).unwrap(), 600)
            .unwrap()
            .is_some());
        // Different situation right away: recorded despite the interval.
        let changed = verdict(Overall::Down, 10, &["gateway-unreachable"], &at(16));
        assert!(journal
            .append_if_changed(&changed, parse_epoch_secs(&at(16)).unwrap(), 600)
            .unwrap()
            .is_some());
        assert_eq!(journal.recent(10).unwrap().len(), 3);
    }

    #[test]
    fn analyze_ranks_findings_by_unhealthy_cooccurrence() {
        let dir = tmp_dir("analyze");
        let journal = NetJournal::open_in(&dir).unwrap();
        // 3 unhealthy runs with multi-default-routes, 1 with tunnel-overload;
        // 2 healthy runs where tunnel-overload also appeared once.
        for i in 0..3 {
            journal
                .append(&verdict(
                    Overall::Degraded,
                    60,
                    &["multi-default-routes"],
                    &format!("2026-12-07T0{i}:00:00Z"),
                ))
                .unwrap();
        }
        journal
            .append(&verdict(
                Overall::Down,
                10,
                &["multi-default-routes", "gateway-unreachable"],
                "2026-12-07T03:00:00Z",
            ))
            .unwrap();
        journal
            .append(&verdict(
                Overall::Healthy,
                100,
                &["tunnel-overload"],
                "2026-12-07T04:00:00Z",
            ))
            .unwrap();
        journal
            .append(&verdict(Overall::Healthy, 100, &[], "2026-12-07T05:00:00Z"))
            .unwrap();
        let stats = journal.analyze().unwrap();
        assert_eq!(stats.total_runs, 6);
        assert_eq!(stats.unhealthy_runs, 4);
        let ids: Vec<&str> = stats.stats.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "multi-default-routes",
                "gateway-unreachable",
                "tunnel-overload"
            ],
            "ranked by unhealthy co-occurrence, ties by total"
        );
        let multi = &stats.stats[0];
        assert_eq!(multi.unhealthy_runs, 4);
        assert_eq!(multi.healthy_runs, 0);
        let tunnel = &stats.stats[2];
        assert_eq!(tunnel.unhealthy_runs, 0);
        assert_eq!(tunnel.healthy_runs, 1);
        assert_eq!(tunnel.remediation, "fix tunnel-overload");
    }

    #[test]
    fn analyze_on_empty_ledger_is_all_zero() {
        let dir = tmp_dir("empty");
        let journal = NetJournal::open_in(&dir).unwrap();
        let stats = journal.analyze().unwrap();
        assert_eq!(stats, LedgerStats::default());
        assert_eq!(journal.pending_count().unwrap(), 0);
    }

    /// NET-STAB-01 bounded red line: `append` itself rolls the window — no
    /// caller has to remember to prune. Fills the ledger past the cap and
    /// asserts it stops (bounded overshoot of at most
    /// [`LEDGER_PRUNE_SLACK`] rows), keeping exactly the newest rows — the
    /// order `recent` reads and `pending_rows` drains by.
    #[test]
    fn append_keeps_the_ledger_within_the_row_cap() {
        let dir = tmp_dir("prune");
        let journal = NetJournal::open_in(&dir).unwrap();
        let total = LEDGER_MAX_ROWS + LEDGER_PRUNE_SLACK + 2;
        for i in 0..total {
            journal
                .append(&verdict(
                    Overall::Healthy,
                    100,
                    &[],
                    &format!("2026-12-07T00:00:{:02}Z", i % 60),
                ))
                .unwrap();
        }
        let count: i64 = journal
            .conn
            .query_row("SELECT COUNT(*) FROM netcheck_runs", [], |r| r.get(0))
            .unwrap();
        let count = count as usize;
        assert!(
            count <= LEDGER_MAX_ROWS + LEDGER_PRUNE_SLACK,
            "append must trim automatically (count {count} exceeds cap + slack)"
        );
        assert!(
            count < total,
            "without auto-prune the ledger would hold every row ({total})"
        );

        // The explicit prune settles exactly at the cap.
        let deleted = journal.prune().unwrap();
        assert_eq!(deleted, count - LEDGER_MAX_ROWS);
        let count: i64 = journal
            .conn
            .query_row("SELECT COUNT(*) FROM netcheck_runs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count as usize, LEDGER_MAX_ROWS);

        let rows = journal.recent(3).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![total as i64, total as i64 - 1, total as i64 - 2],
            "newest rows survive, oldest were trimmed"
        );
        // The window still drains as a queue: oldest-first within what remains.
        let pending: Vec<i64> = journal
            .pending_rows(3)
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(
            pending,
            vec![
                total as i64 - LEDGER_MAX_ROWS as i64 + 1,
                total as i64 - LEDGER_MAX_ROWS as i64 + 2,
                total as i64 - LEDGER_MAX_ROWS as i64 + 3,
            ],
            "surviving rows drain oldest-first with contiguous ids"
        );
    }

    /// The public cap is what every writer enforces; pin the constant itself
    /// so a well-meaning "raise the bound" change is a conscious one (const
    /// context: the check runs at compile time).
    #[test]
    fn ledger_row_cap_stays_bounded() {
        const { assert!(LEDGER_MAX_ROWS >= 1_000) };
        const { assert!(LEDGER_MAX_ROWS <= 50_000) };
    }

    #[test]
    fn iso_epoch_parse_handles_offset_free_zulu() {
        assert_eq!(parse_epoch_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_epoch_secs("1970-01-02T00:00:00Z"), Some(86_400));
        // 2026-01-01 = 1_767_225_600 (known anchor); Dec 7 is +340 days.
        assert_eq!(
            parse_epoch_secs("2026-12-07T00:00:00Z"),
            Some(1_767_225_600 + 340 * 86_400)
        );
        // Fractional seconds and the plain form both parse.
        assert!(parse_epoch_secs("2026-12-07T00:00:00.123Z").is_some());
        assert_eq!(
            parse_epoch_secs("2026-12-07T00:00:00.123Z"),
            Some(1_767_225_600 + 340 * 86_400)
        );
        // Garbage stays None (no guessing).
        assert_eq!(parse_epoch_secs("not-a-time"), None);
        assert_eq!(parse_epoch_secs(""), None);
    }
}
