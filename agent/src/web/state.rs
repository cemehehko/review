//! Данные страниц: снимок текущего состояния и пул моделей с расходом.
//! Читают только хранилище, реестр задач и конфиг — в GitLab и к модели не ходят.
use serde::Serialize;
use serde_json::{json, Value};

use crate::config::RouteConfig;
use crate::store::{now, ModelUsage};
use crate::App;

const DAY: i64 = 24 * 3600;
/// Скользящие окна статистики: сутки, неделя, месяц.
const WINDOWS: [(&str, i64); 3] = [("day", DAY), ("week", 7 * DAY), ("month", 30 * DAY)];
/// Маршруты, которые собирает `agent watch`.
const ROUTES: [&str; 2] = ["review", "thread"];

fn link(app: &App, project: &str, iid: &str) -> Option<String> {
    // Проект, названный номером, адреса страницы не имеет.
    (project.contains('/') && !iid.is_empty()).then(|| {
        format!(
            "{}/{project}/-/merge_requests/{iid}",
            app.gitlab.url().trim_end_matches('/')
        )
    })
}

/// Полный снимок для главной страницы. Текущего времени в нём нет: он меняется,
/// только когда меняется состояние.
pub(super) fn snapshot(
    app: &App,
    connections: &[crate::host::Connection],
) -> Result<String, String> {
    let mut tasks = Vec::new();
    let mut scans = 0;
    for task in app.activity.list() {
        if task.kind == crate::activity::Kind::Scan {
            scans += 1;
            continue;
        }
        let progress = task.progress();
        let spent = app.store.runs_spent(&progress.runs)?;
        tasks.push(json!({
            "id": task.id,
            "kind": task.kind,
            "project": task.project,
            "iid": task.iid,
            "url": link(app, &task.project, &task.iid),
            "started": task.started,
            "phase": progress.phase,
            "can_abort": progress.can_abort,
            "spent": spent,
        }));
    }
    let queue: Vec<Value> = app
        .store
        .queued_reviews()?
        .into_iter()
        .map(|row| {
            let url = link(app, &row.project, &row.iid);
            let mut value = json!(row);
            value["url"] = json!(url);
            value
        })
        .collect();
    let approvals: Vec<Value> = app
        .store
        .approvals_pending()?
        .into_iter()
        .map(|row| {
            let url = link(app, &row.path, &row.iid);
            let mut value = json!(row);
            value["url"] = json!(url);
            value
        })
        .collect();
    let paused = app.web_paused();
    let model_paused_until = app
        .store
        .meta_get("model_paused_until")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|until| now() < *until);
    let status = if paused {
        "paused"
    } else if model_paused_until.is_some() {
        "model_paused"
    } else if tasks.is_empty() {
        "idle"
    } else {
        "working"
    };
    Ok(json!({
        "status": status,
        "paused": paused,
        "model_paused_until": model_paused_until,
        "tasks": tasks,
        "scans": scans,
        "queue": queue,
        "approvals": approvals,
        "connections": connections,
        // По нему страница моделей узнаёт, что расход вырос.
        "usage_rev": app.store.usage_revision()?,
    })
    .to_string())
}

const PER_PAGE: i64 = 20;

/// Страница истории по строке запроса `page`, `project`, `iid`.
pub(super) fn history(app: &App, query: &str) -> Result<Value, String> {
    let url = reqwest::Url::parse(&format!("http://local/?{query}")).map_err(|e| e.to_string())?;
    let (mut project, mut iid, mut page) = (String::new(), String::new(), 1);
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "project" => project = value.trim().to_string(),
            "iid" => iid = value.trim().trim_start_matches('!').to_string(),
            "page" => page = value.parse::<i64>().unwrap_or(1).max(1),
            _ => {}
        }
    }
    let (rows, total) = app.store.finished_runs(&project, &iid, page, PER_PAGE)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            // Ответ ведёт на заметку, с которой он начался: он стоит в том же треде.
            let note = row.note.as_deref().and_then(|note| note.parse::<u64>().ok());
            let url = link(app, &row.project, &row.iid).map(|url| match note {
                Some(note) => format!("{url}#note_{note}"),
                None => url,
            });
            let mut value = json!(row);
            value["url"] = json!(url);
            value
        })
        .collect();
    Ok(json!({"rows": rows, "total": total, "page": page, "per_page": PER_PAGE}))
}

#[derive(Default, Serialize, Clone)]
struct Totals {
    calls: i64,
    input: i64,
    output: i64,
    cache_read: i64,
    cache_write: i64,
    cost: f64,
    unpriced: i64,
}

impl Totals {
    fn add(&mut self, row: &ModelUsage) {
        self.calls += row.calls;
        self.input += row.input;
        self.output += row.output;
        self.cache_read += row.cache_read;
        self.cache_write += row.cache_write;
        self.cost += row.cost;
        self.unpriced += row.unpriced;
    }
}

struct Entry {
    identity: String,
    route: RouteConfig,
    uses: Vec<Value>,
    usage: [Totals; 3],
}

/// Уровни цепочек из конфига без повторов: один провайдер, адрес и модель —
/// одна строка пула.
fn pool(app: &App) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    for name in ROUTES {
        let mut next = app.config.route(name);
        let mut level = 0;
        while let Some(route) = next {
            next = route.fallback.as_deref().cloned();
            let identity = route.identity();
            let place = json!({"route": name, "level": level});
            match entries.iter_mut().find(|e| e.identity == identity) {
                Some(entry) => entry.uses.push(place),
                None => entries.push(Entry {
                    identity,
                    route,
                    uses: vec![place],
                    usage: Default::default(),
                }),
            }
            level += 1;
        }
    }
    entries
}

/// Хост и порт без пути и учётных данных.
fn host(endpoint: &str) -> String {
    reqwest::Url::parse(endpoint)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_default()
}

pub(super) fn models(app: &App) -> Result<Value, String> {
    let mut entries = pool(app);
    // Расход, который не относится ни к одному уровню пула.
    let mut others: Vec<((String, String), [Totals; 3])> = Vec::new();
    let time = now();
    for (window, (_, seconds)) in WINDOWS.iter().enumerate() {
        for row in app.store.model_usage(time - seconds)? {
            let found = match &row.identity {
                Some(identity) => entries.iter().position(|e| &e.identity == identity),
                // Старые строки без идентичности: только однозначное совпадение.
                None => {
                    let mut same = entries.iter().enumerate().filter(|(_, e)| {
                        e.route.backend == row.backend && e.route.model == row.model
                    });
                    match (same.next(), same.next()) {
                        (Some((at, _)), None) => Some(at),
                        _ => None,
                    }
                }
            };
            match found {
                Some(at) => entries[at].usage[window].add(&row),
                None => {
                    let key = (row.backend.clone(), row.model.clone());
                    let at = others.iter().position(|(k, _)| k == &key).unwrap_or_else(|| {
                        others.push((key, Default::default()));
                        others.len() - 1
                    });
                    others[at].1[window].add(&row);
                }
            }
        }
    }
    let by_window = |usage: &[Totals; 3]| {
        Value::Object(
            WINDOWS
                .iter()
                .zip(usage)
                .map(|((name, _), totals)| (name.to_string(), json!(totals)))
                .collect(),
        )
    };
    let pool: Vec<Value> = entries
        .iter()
        .map(|entry| {
            let route = &entry.route;
            // Ключ читается, как при сборке маршрута; наружу — только факт.
            let key = route
                .read_api_key(|path| crate::read_secret_file(path, "ключ модели"))
                .is_ok();
            let sticky = app
                .store
                .meta_get(&format!("model_sticky:{}", entry.identity))
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|until| *until > time);
            json!({
                "backend": route.backend,
                "model": route.model,
                "host": host(route.endpoint()),
                "uses": entry.uses,
                "prices": route.prices.as_ref().map(|p| json!({
                    "input": p.input, "output": p.output,
                    "cache_read": p.cache_read, "cache_write": p.cache_write,
                })),
                "key": key,
                // Основной недоступен, вызовы идут сразу в запасной.
                "bypassed_until": sticky,
                "usage": by_window(&entry.usage),
            })
        })
        .collect();
    let others: Vec<Value> = others
        .iter()
        .map(|((backend, model), usage)| {
            json!({"backend": backend, "model": model, "usage": by_window(usage)})
        })
        .collect();
    Ok(json!({"pool": pool, "others": others, "rag": rag(app, time)?}))
}

/// Подключённые индексы знаний и их использование за окна статистики.
/// Обращения к индексам, которых нет в конфиге (или без найденного), — в `others`.
fn rag(app: &App, time: i64) -> Result<Value, String> {
    let mut usage: Vec<Vec<crate::store::RagUsage>> = Vec::new();
    for (_, seconds) in WINDOWS {
        usage.push(app.store.rag_usage(time - seconds)?);
    }
    let by_window = |name: &str| {
        Value::Object(
            WINDOWS
                .iter()
                .zip(&usage)
                .map(|((window, _), rows)| {
                    (window.to_string(), json!(rows.iter().find(|row| row.rag == name)))
                })
                .collect(),
        )
    };
    let indexes = app.rag.list();
    let known: Vec<&str> = indexes.iter().map(|info| info.name.as_str()).collect();
    let mut stray: Vec<&str> = usage
        .iter()
        .flatten()
        .map(|row| row.rag.as_str())
        .filter(|name| !known.contains(name))
        .collect();
    stray.sort_unstable();
    stray.dedup();
    Ok(json!({
        "indexes": indexes.iter().map(|info| {
            let mut value = json!(info);
            value["usage"] = by_window(&info.name);
            value
        }).collect::<Vec<_>>(),
        "others": stray.iter().map(|name| json!({"name": name, "usage": by_window(name)})).collect::<Vec<_>>(),
        "recent": app.store.rag_recent(15)?,
    }))
}
