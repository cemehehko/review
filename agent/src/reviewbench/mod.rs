//! Ревью-бенчмарк (`agr:review-benchmark`, мера #6): golden-диффы с известными
//! дефектами прогоняются реальной моделью на фикстурном GitLab, отчёт сверяется
//! с эталоном. Recall/precision/severity-точность — вместо проверки правок на
//! живых MR.
//!
//! Запуск — только явной командой `agent reviewbench`, не в наблюдение и не в
//! CI: прогон реальной модели стоит токенов. Каждый кейс прогоняется `runs` раз
//! (модель стохастична — один прогон даёт шум); состояние — свежий временный
//! SQLite на прогон, реальный журнал агента не трогается. Затем `score::score`.

pub mod cases;
pub mod fixture;
pub mod score;

use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};

use crate::App;
use crate::config::{AgentConfig, RoleConfig};
use crate::gitlab::Gitlab;
use crate::llm::Route;
use crate::review::ReviewReport;
use crate::run::{self, ReviewRequest};
use crate::store::Store;

#[derive(Serialize)]
pub struct BenchmarkResult {
    #[serde(flatten)]
    score: score::BenchmarkScore,
    pub quality_passed: bool,
    prefetch_files: bool,
    runs: Vec<Value>,
}

/// Прогон на отдельном SQLite для каждого повтора. Маршруты привязаны к этому
/// журналу, поэтому в расходы входят и вызовы с оборванным ответом.
pub async fn run(
    config: &AgentConfig,
    role: &RoleConfig,
    build_route: impl Fn(&Arc<Store>) -> Result<Route, String>,
    prefetch_files: bool,
    only: Option<&str>,
    runs_per_case: usize,
) -> Result<BenchmarkResult, String> {
    let selected: Vec<_> = cases::cases()
        .into_iter()
        .filter(|case| only.is_none_or(|name| name == case.name))
        .collect();
    if selected.is_empty() || runs_per_case == 0 {
        return Err("нужны существующий кейс и хотя бы один прогон".into());
    }
    let mut reports = Vec::new();
    let mut measurements = Vec::new();
    let mut quality_passed = true;
    for case in &selected {
        let mut case_reports = Vec::new();
        for index in 1..=runs_per_case {
            let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
            let store = Arc::new(Store::open(&dir.path().join("bench.sqlite3"))?);
            let review = build_route(&store)?;
            let started = std::time::Instant::now();
            let state = run_once(config, role, &review, prefetch_files, &store, case).await;
            let elapsed = started.elapsed().as_millis();
            let memory = store.review_memory_latest("bench/repo", &case.iid);
            let report = memory
                .map(|m| serde_json::from_value(m.report))
                .transpose()
                .map_err(|e| e.to_string())?;
            let plan_accepted: bool = store
                .connection
                .lock()
                .expect("store mutex")
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM decision_log WHERE kind='plan_accepted')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            let observed = report.as_ref().map(|report| score::score_run(case, report));
            let passed = score::accepts_run(&state, observed.as_ref());
            quality_passed &= passed;
            measurements.push(json!({
                "case": case.name,
                "run": index,
                "state": state,
                "elapsed_ms": elapsed,
                "has_report": report.is_some(),
                "quality_passed": passed,
                "score": observed,
                "comments": report.as_ref().map(|r| &r.comments),
                "plan_accepted": plan_accepted,
                "usage": usage(&store)?,
            }));
            case_reports.push(report.unwrap_or_else(empty_report));
        }
        reports.push(case_reports);
    }
    Ok(BenchmarkResult {
        score: score::score(&selected, &reports),
        quality_passed,
        prefetch_files,
        runs: measurements,
    })
}

fn usage(store: &Store) -> Result<Vec<serde_json::Value>, String> {
    let db = store.connection.lock().expect("store mutex");
    let mut stmt = db
        .prepare(
            "SELECT route, backend, model, count(*), sum(input), sum(output), sum(cache_read),
                sum(cache_write), CASE WHEN count(cost) = count(*) THEN sum(cost) END
         FROM cost_log GROUP BY route, backend, model ORDER BY route, backend, model",
        )
        .map_err(|e| e.to_string())?;
    stmt.query_map([], |row| {
        Ok(json!({
            "route": row.get::<_, String>(0)?,
            "backend": row.get::<_, String>(1)?,
            "model": row.get::<_, String>(2)?,
            "calls": row.get::<_, i64>(3)?,
            "input": row.get::<_, i64>(4)?,
            "output": row.get::<_, i64>(5)?,
            "cache_read": row.get::<_, i64>(6)?,
            "cache_write": row.get::<_, i64>(7)?,
            "cost_usd": row.get::<_, Option<f64>>(8)?,
        }))
    })
    .and_then(Iterator::collect)
    .map_err(|e| e.to_string())
}

async fn run_once(
    config: &AgentConfig,
    role: &RoleConfig,
    route: &Route,
    prefetch_files: bool,
    store: &Arc<Store>,
    case: &cases::GoldenCase,
) -> String {
    let bot_login = "reviewer-bot";
    let bot = crate::gitlab::handlers::Bot {
        api: Arc::new(fixture::BenchGitLab::new(case.clone(), bot_login)),
        config: default_bot_config(),
        zone: None,
        masker: crate::gitlab::masking::Masker::builtin(),
        client_label: "reviewbench",
    };
    let gitlab = Gitlab::with_parts(bot);
    let app = Arc::new(App {
        config: config.clone(),
        store: Arc::clone(store),
        gitlab,
        gitlab_login: bot_login.to_string(),
        busy: run::BusyMrs::default(),
        activity: Default::default(),
        rag: Default::default(),
        host: None,
        monitor: std::sync::Mutex::new(
            crate::temporal::Monitor::new(
                crate::temporal::Params::default(),
                &role.temporal.properties,
            )
            .expect("свойства роли собираются"),
        ),
    });
    let result = run::run_review_inner(
        &app,
        role,
        route,
        ReviewRequest {
            project: "bench/repo".to_string(),
            mr_iid: case.iid.clone(),
            requested_by: Some("reviewbench".to_string()),
            comment: None,
            force: true,
        },
        prefetch_files,
    )
    .await;
    result.state
}

fn empty_report() -> ReviewReport {
    serde_json::from_value(json!({
        "verdict": "inconclusive",
        "comments": [],
        "not_checked": [{"area": "exploratory", "reason": "ревьювер систему не запускает"}],
        "checklist": [{"area": "correctness", "status": "not_checked", "note": "нет отчёта"}]
    }))
    .expect("пустой отчёт")
}

/// Минимальный конфиг Bot: для фикстуры важны только поле, остальное — заглушки
/// без сети. `token_file` обязателен по схеме, но не читается.
fn default_bot_config() -> crate::gitlab::config::Config {
    serde_yaml_ng::from_str("url: http://bench\ntoken_file: /unused")
        .expect("bot config")
}
