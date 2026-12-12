//! Наблюдение (`agent watch`): цикл опроса открытых MR проектов зоны и отбор
//! вниманием (`req:review-attention`, `agr:review-attention`). Внимание решает
//! код, не модель: сначала метаданные MR — автор из людей роли или явно
//! запрошенное ревью на логин бота; если нет — blame целевой ветки по
//! изменённым файлам: строки людей роли среди добавленных. Черновики (Draft/WIP)
//! пропускаются — автор ещё готовит код. Прошлое ревью актуально, пока не
//! сменился head: ушедшая вперёд целевая ветка — не повод (решение,
//! `review_is_current`). Каждое решение «взялся/мимо» пишется
//! в журнал с причиной (`req:audit`). Отбор идёт до постановки: сверка кладёт в
//! очередь только MR, которым нужно ревью, и убирает переставшие подходить;
//! поставленное событием проверяется сразу (`vet_queued`), а исполнитель перед
//! прогоном повторяет отбор. Ручная постановка отбор минует. Очередь сохраняется;
//! независимые исполнители ограничены `max_concurrent_reviews`. Опрос ставит
//! найденные MR проекта от старых к новым, очередь берёт их в порядке
//! постановки. Строка взятия остаток очереди не называет (в постоянной очереди
//! лежат все открытые MR, число было бы неверным), а переход в простой — одно
//! сообщение «очередь пуста», не по каждому пустому циклу. Важные вехи —
//! людям (`agr:ops-room`), мелкие решения остаются в журнале.

//! Без списка людей наблюдение ограничено списком проектов оператора.
//! Внутри этого списка обрабатываются открытые MR вне Draft любого возраста.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::config::{AttentionPerson, RoleConfig, WatchConfig};
use crate::llm::Route;
use crate::run::{self, ReviewRequest};
use crate::store::Store;
use crate::App;

/// Почему MR в поле внимания.
#[derive(Debug, Clone, PartialEq)]
pub enum Attention {
    /// Оператор включил наблюдение за всеми готовыми MR этого проекта.
    ConfiguredProject,
    /// Автор — человек роли.
    Author(String),
    /// Ревью на аккаунт бота запрошено явно.
    ReviewerRequested,
    /// MR меняет строки, написанные человеком роли.
    Lines(String),
}

impl Attention {
    pub fn reason(&self) -> String {
        match self {
            Attention::ConfiguredProject => "проект в списке наблюдения".into(),
            Attention::Author(who) => format!("автор {who}"),
            Attention::ReviewerRequested => "ревью запрошено на аккаунт бота".into(),
            Attention::Lines(who) => format!("меняет строки {who}"),
        }
    }
}

/// «ё» и регистр не должны терять совпадение: коммиты пишут и «Березкин»,
/// и «Берёзкин».
pub fn normalize(name: &str) -> String {
    name.to_lowercase().replace('ё', "е").replace('Ё', "Е")
}

/// Черновик (Draft/WIP) автономно не ревьюится (`req:review-attention`,
/// решение пользователя): автор ещё готовит MR, замечания по
/// полусырому коду — шум и впустую потраченные прогоны. GitLab отдаёт оба
/// поля-синонима. Явная просьба человека ограничением не встречает.
pub fn is_draft(mr: &Value) -> bool {
    mr.get("draft").and_then(Value::as_bool) == Some(true)
        || mr.get("work_in_progress").and_then(Value::as_bool) == Some(true)
}

/// Прошлое ревью актуально, пока head не менялся (`req:review-attention`,
/// решение пользователя, отменяет решение): ушедшая вперёд
/// целевая ветка ревизию не меняет, а каждый мёрж в target раньше пересматривал
/// все открытые MR. Тот же критерий, что у короткого пути `run_review`
/// (`run::same_revision`); принудительный запуск (`/review`) идёт мимо наблюдения.
pub fn review_is_current(memory_head: &str, head_sha: &str) -> bool {
    memory_head == head_sha
}

/// Фамилия человека роли: в русском порядке имён — первое слово («Вазов
/// Сигизмунд»), в латинском — последнее («Ivan Petrov»).
fn surname(person: &AttentionPerson) -> String {
    let words: Vec<&str> = person.name.split_whitespace().collect();
    let cyrillic = person
        .name
        .chars()
        .any(|c| ('а'..='я').contains(&c) || ('А'..='Я').contains(&c));
    if cyrillic {
        words.first().copied().unwrap_or(&person.name)
    } else {
        words.last().copied().unwrap_or(&person.name)
    }
    .to_string()
}

/// Совпадение автора коммита с человеком роли: фамилия в имени автора или
/// логин в локальной части почты.
pub fn person_matches(person: &AttentionPerson, author_name: &str, author_email: &str) -> bool {
    let surname = normalize(&surname(person));
    if !surname.is_empty() && normalize(author_name).contains(&surname) {
        return true;
    }
    let local = author_email.split('@').next().unwrap_or_default();
    normalize(local) == normalize(&person.username)
}

/// Первая отсечка по метаданным MR: автор или явно запрошенное ревью.
pub fn attention_from_metadata(
    mr: &Value,
    people: &[AttentionPerson],
    bot_login: &str,
) -> Option<Attention> {
    let author = mr
        .get("author")
        .and_then(|a| a.get("username"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if let Some(person) = people.iter().find(|p| p.username == author) {
        return Some(Attention::Author(person.name.clone()));
    }
    let reviewers = mr
        .get("reviewers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if reviewers
        .iter()
        .any(|r| r.get("username").and_then(Value::as_str) == Some(bot_login))
    {
        return Some(Attention::ReviewerRequested);
    }
    None
}

/// Добавленные строки новой версии по файлам из diff-ответа GitLab.
pub fn added_lines(diffs: &[Value]) -> BTreeMap<String, BTreeSet<u64>> {
    let mut lines: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    for diff in diffs {
        let Some(path) = diff.get("new_path").and_then(Value::as_str) else {
            continue;
        };
        let Some(text) = diff.get("diff").and_then(Value::as_str) else {
            continue;
        };
        let mut current = 0u64;
        for raw in text.lines() {
            if raw.starts_with("@@") {
                current = hunk_new_start(raw);
                continue;
            }
            let marker = raw.chars().next().unwrap_or(' ');
            match marker {
                '+' => {
                    lines.entry(path.to_string()).or_default().insert(current);
                    current += 1;
                }
                '-' => {}
                _ => current += 1,
            }
        }
    }
    lines
}

fn hunk_new_start(line: &str) -> u64 {
    let bytes = line.as_bytes();
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'+' {
            let mut value: u64 = 0;
            let mut seen = false;
            position += 1;
            while position < bytes.len() && bytes[position].is_ascii_digit() {
                value = value * 10 + (bytes[position] - b'0') as u64;
                seen = true;
                position += 1;
            }
            return if seen { value.max(1) } else { 1 };
        }
        position += 1;
    }
    1
}

/// Blame целевой ветки: покрывают ли диапазоны людей роли добавленные строки.
/// Диапазоны идут подряд с первой строки файла; `lines` — номера добавленных.
pub fn blame_attention(
    blame: &Value,
    people: &[AttentionPerson],
    lines: &BTreeMap<String, BTreeSet<u64>>,
) -> Option<Attention> {
    let ranges = blame.as_array()?;
    let wanted: BTreeSet<u64> = lines.values().flatten().cloned().collect();
    if wanted.is_empty() {
        return None;
    }
    let mut line = 1u64;
    for range in ranges {
        let count = range
            .get("lines")
            .and_then(Value::as_array)
            .map(|l| l.len())
            .unwrap_or(0) as u64;
        let commit = range.get("commit").cloned().unwrap_or(Value::Null);
        let author_name = commit
            .get("author_name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let author_email = commit
            .get("author_email")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let covers = (line..line + count).any(|n| wanted.contains(&n));
        if covers {
            if let Some(person) = people
                .iter()
                .find(|p| person_matches(p, author_name, author_email))
            {
                return Some(Attention::Lines(person.name.clone()));
            }
        }
        line += count;
    }
    None
}

/// Вторая отсечка: blame изменённых файлов целевой ветки. Первые
/// `blame_files` файлов; файл, которого нет в целевой ветке, пропускается.
async fn blame_attention_of_mr(
    app: &Arc<App>,
    project: &str,
    mr: &Value,
    people: &[AttentionPerson],
    blame_files: usize,
) -> Option<Attention> {
    let iid = mr.get("iid").and_then(Value::as_i64)?;
    let target = mr.get("target_branch").and_then(Value::as_str)?.to_string();
    let files = app
        .gitlab
        .call(
            "list_merge_request_changed_files",
            &json!({"project_id": project, "merge_request_iid": iid.to_string()}),
        )
        .await
        .ok()?;
    let paths: Vec<String> = files
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|f| {
                    f.get("new_path")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .take(blame_files)
                .collect()
        })
        .unwrap_or_default();
    if paths.is_empty() {
        return None;
    }
    let diffs = app
        .gitlab
        .call(
            "get_merge_request_file_diff",
            &json!({"project_id": project, "merge_request_iid": iid.to_string(), "file_paths": paths}),
        )
        .await
        .ok()?;
    let lines = added_lines(diffs.as_array().unwrap_or(&vec![]));
    for path in &paths {
        let blame = app
            .gitlab
            .call(
                "get_file_blame",
                &json!({"project_id": project, "file_path": path, "ref": target}),
            )
            .await;
        if let Ok(blame) = blame {
            if let Some(attention) = blame_attention(&blame, people, &lines) {
                return Some(attention);
            }
        }
    }
    None
}

/// Unix-время из `2026-11-03T10:50:02.278Z` без зависимостей: дни от гражданской
/// даты по алгоритму Ховарда Хиннанта, затем время суток.
pub fn iso_to_unix(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let digits = |from: usize, to: usize| -> Option<i64> {
        let slice = bytes.get(from..to)?;
        if slice.iter().all(|b| b.is_ascii_digit()) {
            Some(std::str::from_utf8(slice).ok()?.parse().ok()?)
        } else {
            None
        }
    };
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let minute = digits(14, 16)?;
    let second = digits(17, 19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (y, m) = if month <= 2 {
        (year - 1, month + 12)
    } else {
        (year, month)
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m - 3) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Путь проекта из ответа списка MR (`references.full` без «!iid»).
fn project_of(mr: &Value) -> String {
    mr.get("references")
        .and_then(|r| r.get("full"))
        .and_then(Value::as_str)
        .and_then(|full| full.split('!').next())
        .unwrap_or_default()
        .to_string()
}

/// Решение отбора по неудачам на том же head SHA (`agr:review-retry`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RetryGate {
    Take,
    /// Пауза между попытками не прошла: Unix-время, когда можно снова.
    Wait(i64),
    /// Потолок попыток исчерпан: ждёт нового пуша или явной просьбы человека.
    Park,
}

pub(crate) fn retry_gate(
    failures: usize,
    last_failed: i64,
    max_attempts: usize,
    backoff_base: u64,
    now: i64,
) -> RetryGate {
    if failures >= max_attempts {
        return RetryGate::Park;
    }
    if failures == 0 {
        return RetryGate::Take;
    }
    // Пауза растёт вдвое от попытки к попытке; экспонента ограничена, чтобы
    // конфиг с огромным потолком не переполнил время.
    let growth = 1u64 << (failures - 1).min(16);
    let ready = last_failed + (backoff_base.saturating_mul(growth) as i64);
    if now < ready {
        RetryGate::Wait(ready)
    } else {
        RetryGate::Take
    }
}

/// Общий актуальный снимок для webhook, сканера и исполнителей.
pub type Projects = Arc<std::sync::RwLock<Vec<String>>>;

fn restrict_projects(projects: &mut Vec<String>, config: Option<&crate::gitlab::config::Config>) {
    if let Some(config) = config.filter(|c| !c.projects.is_empty()) {
        projects.retain(|p| {
            config
                .projects
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(p))
        });
    }
    projects.sort();
    projects.dedup();
}

/// Без списка людей зона — заданные проекты, а не старый снимок членства.
fn initial_watch_projects(
    watch: &WatchConfig,
    store: &Store,
    snapshot_key: &str,
    gitlab: Option<&crate::gitlab::config::Config>,
    fixed_scope: bool,
) -> Vec<String> {
    let mut projects = if fixed_scope {
        watch.projects.clone()
    } else {
        store.meta_get(snapshot_key)
            .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
            .unwrap_or_else(|| watch.projects.clone())
    };
    restrict_projects(&mut projects, gitlab);
    projects
}

pub async fn watch(app: Arc<App>, role: RoleConfig, route: Arc<Route>) -> Result<(), String> {
    let watch = app
        .config
        .attention
        .watch
        .clone()
        .ok_or("конфиг: для наблюдения нужен attention.watch")?
        .or_defaults();
    // Без списка людей зона наблюдения — ровно перечисленные проекты.
    let fixed_scope = app.config.attention.people.is_empty();
    if fixed_scope && watch.projects.is_empty() {
        return Err("для наблюдения без attention.people нужен список attention.watch.projects".into());
    }
    let snapshot_key = format!(
        "watch.projects:{}:{}",
        app.config
            .gitlab
            .as_ref()
            .map(|g| g.url.as_str())
            .unwrap_or(""),
        app.gitlab_login
    );
    let initial = initial_watch_projects(
        &watch, &app.store, &snapshot_key, app.config.gitlab.as_ref(), fixed_scope,
    );
    let projects = Arc::new(std::sync::RwLock::new(initial));
    let wake = Arc::new(tokio::sync::Notify::new());
    let receiver = match &app.config.webhook {
        Some(config) => Some(
            crate::webhook::Receiver::bind(
                config,
                projects.clone(),
                app.store.clone(),
                wake.clone(),
            )
            .await?,
        ),
        None => None,
    };
    app.store.recover_review_queue()?;
    let server = match &app.config.web {
        Some(_) => Some(crate::web::Server::bind(app.clone(), projects.clone(), wake.clone()).await?),
        None => None,
    };
    if app.web_paused() {
        announce(&app, "новые ревью и ответы на паузе — снять в веб-интерфейсе");
    }
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(server) = server {
        announce(&app, &format!("веб-интерфейс: http://{}", server.address()));
        tasks.spawn(server.serve());
    }
    if let Some(receiver) = receiver {
        tasks.spawn(receiver.serve());
    }
    {
        let app = app.clone();
        let projects = projects.clone();
        let wake = wake.clone();
        let watch = watch.clone();
        tasks.spawn(async move { scan_loop(app, projects, wake, watch).await });
    }
    if !fixed_scope {
        let app = app.clone();
        let projects = projects.clone();
        let wake = wake.clone();
        tasks.spawn(async move { project_loop(app, projects, wake, snapshot_key).await });
    }
    let stop_reason = Arc::new(std::sync::OnceLock::new());
    for _ in 0..watch.max_reviews_per_cycle {
        let app = app.clone();
        let role = role.clone();
        let route = route.clone();
        let watch = watch.clone();
        let wake = wake.clone();
        let projects = projects.clone();
        tasks.spawn(run::WATCH_STOP.scope(stop_reason.clone(), review_worker(app, role, route, watch, projects, wake)));
    }
    let reason = match tasks.join_next().await {
        Some(Ok(Err(error))) => error,
        Some(Err(error)) => format!("наблюдение: задача остановлена: {error}"),
        _ => "наблюдение: задача неожиданно завершилась".into(),
    };
    let _ = stop_reason.set(format!("Наблюдение остановлено: {reason}"));
    tasks.shutdown().await;
    Err(reason)
}

/// Членство проверяется отдельной задачей, независимо от скана MR и модели.
async fn project_loop(
    app: Arc<App>,
    projects: Projects,
    wake: Arc<tokio::sync::Notify>,
    snapshot_key: String,
) -> Result<(), String> {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            app.gitlab.member_projects(),
        )
        .await
        .map_err(|_| "таймаут обновления членства GitLab".to_string())
        .and_then(|r| r);
        match result {
            Ok(next) => {
                let previous = projects.read().expect("projects lock").clone();
                let added: Vec<_> = next
                    .iter()
                    .filter(|p| !previous.contains(p))
                    .cloned()
                    .collect();
                let removed: Vec<_> = previous
                    .iter()
                    .filter(|p| !next.contains(p))
                    .cloned()
                    .collect();
                {
                    // Пока транзакция добавляет работу, сканер не должен увидеть
                    // её с прежней зоной и ошибочно удалить как чужой проект.
                    let mut current = projects.write().expect("projects lock");
                    app.store
                        .save_project_snapshot(&snapshot_key, &next, &added)
                        .map_err(|e|format!("save_project_snapshot: {e}"))?;
                    *current = next;
                }
                app.store.log(crate::store::LogEntry {kind:"watch_projects_refreshed",role:"reviewer",run:None,
                    data:json!({"count":projects.read().expect("projects lock").len(),"added":added,"removed":removed})});
            }
            Err(error) => app.store.log(crate::store::LogEntry {
                kind: "watch_projects_refresh_failed",
                role: "reviewer",
                run: None,
                data: json!({"error":error}),
            }),
        }
        wake.notify_waiters();
    }
}

/// Сверка MR независима от обнаружения проектов и слотов модели.
async fn scan_loop(
    app: Arc<App>,
    projects: Projects,
    wake: Arc<tokio::sync::Notify>,
    mut watch: WatchConfig,
) -> Result<(), String> {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(watch.interval_seconds));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let snapshot = projects.read().expect("projects lock").clone();
                for project in snapshot {
                    app.store.ensure_review(&project, "").map_err(|e|format!("ensure_review {project}: {e}"))?;
                }
            }
            _ = wake.notified() => {}
            // Секундный опрос задуман: задания с отложенным повтором (`ready` в
            // будущем) никто не будит, а `claim_review` — один
            // запрос к локальной SQLite, GitLab и модель в простое не трогаются.
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
        }
        while let Some(job) = app.store.claim_review(true).map_err(|e|format!("claim_review проектов: {e}"))? {
            let allowed = projects
                .read()
                .expect("projects lock")
                .contains(&job.project);
            let result = if allowed {
                let task = app.activity.start(crate::activity::Kind::Scan, &job.project, "");
                task.set_phase("сверка");
                watch.projects = projects.read().expect("projects lock").clone();
                scan_project(&app, &watch, &job.project).await
            } else {
                Ok(())
            };
            if let Err(error) = &result {
                queue_error(&app, error);
            }
            app.store
                .finish_review_job(&job, result.err().map(|_| crate::store::now() + 30))
                .map_err(|e|format!("finish_review_job {}: {e}",job.project))?;
            wake.notify_waiters();
        }
        let scope = projects.read().expect("projects lock").clone();
        watch.projects = scope.clone();
        vet_queued(&app, &watch, &scope).await?;
    }
}

/// Номера MR для постановки в очередь: от старых к новым. GitLab отдаёт список
/// «свежие первыми», и без сортировки очередь (FIFO по постановке) брала бы
/// новейший MR раньше старых; в стопке MR нижний должен проверяться раньше
/// верхнего (`agr:review-attention`).
fn queue_order(mrs: &[Value]) -> Result<Vec<i64>, String> {
    let mut iids = Vec::with_capacity(mrs.len());
    for mr in mrs {
        let iid = mr["iid"]
            .as_i64()
            .filter(|iid| *iid > 0)
            .ok_or("GitLab: MR без iid")?;
        iids.push(iid);
    }
    iids.sort_unstable();
    iids.dedup();
    Ok(iids)
}

async fn scan_project(app: &Arc<App>, watch: &WatchConfig, project: &str) -> Result<(), String> {
    // Снимок до чтения списка: поставленное событием во время сверки не трогаем.
    let before: Vec<String> = app
        .store
        .queued_reviews()?
        .into_iter()
        .filter(|item| item.project == project && !item.iid.is_empty() && !item.active && !item.manual)
        .map(|item| item.iid)
        .collect();
    let mut page = 1;
    let mut open = Vec::new();
    loop {
        let response = app.gitlab.call("list_merge_requests",&json!({
            "project_id":project,"state":"opened","order_by":"updated_at","sort":"desc","per_page":100,"page":page
        })).await?;
        let mrs = response.as_array().ok_or("GitLab: список MR не массив")?;
        open.extend(mrs.iter().cloned());
        if mrs.len() < 100 {
            break;
        }
        page += 1;
    }
    // Порядок задаёт весь проект, а не страница.
    let mut kept = BTreeMap::new();
    for iid in queue_order(&open)? {
        let Some(mr) = open.iter().find(|mr| mr["iid"].as_i64() == Some(iid)) else {
            continue;
        };
        if !matches!(select(app, watch, project, mr).await?, Selection::Drop) {
            kept.insert(iid.to_string(), mr["updated_at"].as_str().unwrap_or_default());
            app.store.ensure_review(project, &iid.to_string())?;
        }
    }
    for (iid, updated) in &kept {
        app.store.set_queue_updated(project, iid, updated)?;
    }
    for iid in before.iter().filter(|iid| !kept.contains_key(*iid)) {
        app.store.drop_review(project, iid)?;
    }
    Ok(())
}

/// MR, поставленные событием мимо сверки, проходят тот же отбор, не дожидаясь
/// свободного исполнителя. Сбой чтения оставляет задание: исполнитель проверит.
async fn vet_queued(app: &Arc<App>, watch: &WatchConfig, projects: &[String]) -> Result<(), String> {
    let fresh = app.store.queued_reviews()?.into_iter().filter(|item| {
        item.updated.is_none() && !item.iid.is_empty() && !item.active && !item.manual
            && projects.contains(&item.project)
    });
    for item in fresh {
        let mr = app
            .gitlab
            .call(
                "get_merge_request",
                &json!({"project_id":item.project,"merge_request_iid":item.iid}),
            )
            .await;
        let selected = match &mr {
            Ok(mr) if mr["state"].as_str() != Some("opened") => Ok(Selection::Drop),
            Ok(mr) => select(app, watch, &item.project, mr).await,
            Err(error) => Err(error.clone()),
        };
        match selected {
            Ok(Selection::Drop) => app.store.drop_review(&item.project, &item.iid)?,
            Ok(_) => {
                let updated = mr.as_ref().ok().and_then(|mr| mr["updated_at"].as_str());
                app.store.set_queue_updated(&item.project, &item.iid, updated.unwrap_or_default())?;
            }
            Err(error) => {
                queue_error(app, &error);
                app.store.set_queue_updated(&item.project, &item.iid, "")?;
            }
        }
    }
    Ok(())
}

fn queue_error(app: &App, error: &str) {
    app.store.log(crate::store::LogEntry {
        kind: "watch_queue_error",
        role: "reviewer",
        run: None,
        data: json!({"error":error}),
    });
}

async fn review_worker(
    app: Arc<App>,
    role: RoleConfig,
    route: Arc<Route>,
    mut watch: WatchConfig,
    projects: Projects,
    wake: Arc<tokio::sync::Notify>,
) -> Result<(), String> {
    loop {
        // Регистрация до проверки очереди исключает потерю уведомления между ними.
        let notified = wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !crate::llm::model_paused(app.store.as_ref()) && !app.web_paused() {
            if let Some(job) = app.store.claim_review(false).map_err(|e|format!("claim_review MR: {e}"))? {
                watch.projects = projects.read().expect("projects lock").clone();
                let task = app.activity.start(crate::activity::Kind::Review, &job.project, &job.iid);
                let outcome = task
                    .run(async {
                        if job.manual {
                            Ok(manual_review(&app, &role, &route, &watch, &job.project, &job.iid).await)
                        } else {
                            process_mr(&app, &role, &route, &watch, &job.project, &job.iid).await
                        }
                    })
                    .await;
                let retry = match outcome {
                    Some(Ok(retry)) => retry,
                    Some(Err(error)) => {
                        queue_error(&app, &error);
                        Some(crate::store::now() + 30)
                    }
                    None => {
                        app.store.cancel_runs(&task.progress().runs);
                        None
                    }
                };
                drop(task);
                app.store.finish_review_job(&job, retry)
                    .map_err(|e|format!("finish_review_job {}!{}: {e}",job.project,job.iid))?;
                wake.notify_waiters();
                continue;
            }
        }
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
        }
    }
}

/// UTC+3 без перехода: московское время «HH:MM».
pub(crate) fn moscow_time(unix: i64) -> String {
    let seconds = (unix + 3 * 3600).rem_euclid(86_400);
    format!("{:02}:{:02}", seconds / 3600, seconds % 3600 / 60)
}







/// Веха работы наблюдения — строкой в stderr; подробности пишет журнал.
pub(crate) fn announce(app: &App, text: &str) {
    eprintln!("agent: {text}");
    if let (Some(host), Ok(runtime)) = (app.host.clone(), tokio::runtime::Handle::try_current()) {
        let text = text.to_string();
        runtime.spawn(async move { host.notice(&text).await });
    }
}

/// Ручной запрос из веб-интерфейса: без отбора по вниманию, черновикам и
/// прошлому ревью. Повторяется, только пока MR или модель заняты: `force`
/// обходит `retry_gate`, и повтор после сбоя шёл бы без конца.
async fn manual_review(
    app: &Arc<App>,
    role: &RoleConfig,
    route: &Route,
    watch: &WatchConfig,
    project: &str,
    iid: &str,
) -> Option<i64> {
    if !watch.projects.iter().any(|p| p == project) {
        return None;
    }
    announce(app, &format!(
        "ревью {project}!{iid}: запрос из веб-интерфейса, модель {}",
        route.planned_model()
    ));
    let request = ReviewRequest {
        project: project.to_string(),
        mr_iid: iid.to_string(),
        requested_by: Some("веб-интерфейс".into()),
        comment: None,
        force: true,
    };
    let result = run::run_review(app, role, route, request).await;
    app.store.log(crate::store::LogEntry {
        kind: "watch_reviewed",
        role: "reviewer",
        run: None,
        data: json!({"project": project, "mr": iid, "state": result.state, "verdict": result.verdict}),
    });
    matches!(result.state.as_str(), "busy" | "model_down").then(|| crate::store::now() + 30)
}

/// Итог отбора одного открытого MR.
enum Selection {
    /// Ревью не нужно: в очереди такому MR не место.
    Drop,
    /// Нужно, но не раньше этого времени.
    Wait(i64),
    Take {
        project_path: String,
        iid: String,
        sha: String,
        updated: String,
        attention: Attention,
    },
}

/// Отбор кодом, без модели (`agr:review-attention`). `mr` — объект из списка MR
/// или из чтения одного MR: нужные поля есть в обоих.
async fn select(
    app: &Arc<App>,
    watch: &WatchConfig,
    project: &str,
    mr: &Value,
) -> Result<Selection, String> {
    let people = &app.config.attention.people;
    let iid = mr
        .get("iid")
        .and_then(Value::as_i64)
        .unwrap_or_default()
        .to_string();
    let sha = mr
        .get("sha")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let updated = mr
        .get("updated_at")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let project_path = project_of(mr);
    if project_path.is_empty() {
        return Err("GitLab: MR без пути проекта".into());
    }
    if app.store.review_skipped(&project_path, &iid, &sha) {
        app.store.log(crate::store::LogEntry {
            kind: "watch_skipped",
            role: "reviewer",
            run: None,
            data: json!({"project": project_path, "mr": iid, "reason": "снят из веб-интерфейса: жду нового коммита или ручного запроса"}),
        });
        return Ok(Selection::Drop);
    }
    // Решение пользователя: MR старше max_age_days по updated_at не берём.
    if let Some(updated_ts) = iso_to_unix(&updated).filter(|_| !people.is_empty()) {
        if crate::store::now() - updated_ts > (watch.max_age_days as i64) * 86_400 {
            app.store.log(crate::store::LogEntry {
                        kind: "watch_skipped",
                        role: "reviewer",
                        run: None,
                        data: json!({"project": project_path, "mr": iid, "reason": format!("последние изменения старше {} дней", watch.max_age_days)}),
                    });
            return Ok(Selection::Drop);
        }
    }
    // Черновик готовит автор — замечания по полусырому коду не нужны
    // (`req:review-attention`, решение пользователя).
    if is_draft(mr) {
        app.store.log(crate::store::LogEntry {
                    kind: "watch_skipped",
                    role: "reviewer",
                    run: None,
                    data: json!({"project": project_path, "mr": iid, "reason": "черновик (Draft/WIP): автор ещё готовит MR"}),
                });
        return Ok(Selection::Drop);
    }
    let attention = if people.is_empty() {
        Some(Attention::ConfiguredProject)
    } else {
        match attention_from_metadata(mr, people, &app.gitlab_login) {
            Some(attention) => Some(attention),
            None => blame_attention_of_mr(app, project, mr, people, watch.blame_files).await,
        }
    };
    let Some(attention) = attention else {
        app.store.log(crate::store::LogEntry {
                    kind: "watch_skipped",
                    role: "reviewer",
                    run: None,
                    data: json!({"project": project_path, "mr": iid, "reason": "вне внимания: автор, строки и запрос ревью не наши"}),
                });
        return Ok(Selection::Drop);
    };
    // Прошлое ревью актуально, пока не сменился head (`req:review-attention`,
    // решение пользователя): ушедшая вперёд целевая ветка — не повод.
    if let Some(memory) = app.store.review_memory_latest(&project_path, &iid) {
        if review_is_current(&memory.head_sha, &sha) {
            app.store.log(crate::store::LogEntry {
                        kind: "watch_skipped",
                        role: "reviewer",
                        run: None,
                        data: json!({"project": project_path, "mr": iid, "reason": "без изменений с прошлого ревью"}),
                    });
            return Ok(Selection::Drop);
        }
    }
    // Потолок попыток и пауза между ними (`agr:review-retry`).
    let (failures, last_failed) = app.store.run_failures(&project_path, &iid, &sha);
    match retry_gate(
        failures,
        last_failed,
        watch.max_attempts,
        watch.retry_backoff_seconds,
        crate::store::now(),
    ) {
        RetryGate::Take => {}
        RetryGate::Wait(ready) => {
            app.store.log(crate::store::LogEntry {
                        kind: "watch_skipped",
                        role: "reviewer",
                        run: None,
                        data: json!({"project": project_path, "mr": iid, "reason": format!("пауза между попытками до {} по Москве", moscow_time(ready))}),
                    });
            return Ok(Selection::Wait(ready));
        }
        RetryGate::Park => {
            app.store.log(crate::store::LogEntry {
                        kind: "watch_skipped",
                        role: "reviewer",
                        run: None,
                        data: json!({"project": project_path, "mr": iid, "reason": format!("потолок попыток: {failures} неудач на этом SHA, жду нового пуша или явной просьбы")}),
                    });
            return Ok(Selection::Drop);
        }
    }
    Ok(Selection::Take { project_path, iid, sha, updated, attention })
}

async fn process_mr(
    app: &Arc<App>,
    role: &RoleConfig,
    route: &Route,
    watch: &WatchConfig,
    project: &str,
    iid: &str,
) -> Result<Option<i64>, String> {
    if !watch.projects.iter().any(|p| p == project) {
        return Ok(None);
    }
    let mr = app
        .gitlab
        .call(
            "get_merge_request",
            &json!({"project_id":project,"merge_request_iid":iid}),
        )
        .await?;
    if mr["state"].as_str() != Some("opened") {
        return Ok(None);
    }
    let (project_path, iid, sha, updated, attention) =
        match select(app, watch, project, &mr).await? {
            Selection::Take { project_path, iid, sha, updated, attention } => {
                (project_path, iid, sha, updated, attention)
            }
            Selection::Wait(ready) => return Ok(Some(ready)),
            Selection::Drop => return Ok(None),
        };
    app.store.log(crate::store::LogEntry {
                kind: "watch_candidate",
                role: "reviewer",
                run: None,
                data: json!({"project": project_path, "mr": iid, "attention": attention.reason(), "updated": updated}),
            });
    let take = crate::temporal::TraceEvent::watch_take(
        &format!("{project_path}!{iid}"),
        &sha,
        crate::store::now(),
    );
    let violations = app.temporal_guard(&take);
    if !violations.is_empty() {
        crate::temporal::report(app, None, &violations).await;
        return Ok(Some(crate::store::now() + 30));
    }
    let _ = app.temporal_commit(&take);

    announce(app, &format!(
        "ревью {project_path}!{iid}: {}, модель {}",
        attention.reason(),
        route.planned_model()
    ));
    let request = ReviewRequest {
        project: project.to_string(),
        mr_iid: iid.clone(),
        requested_by: Some(format!("watch: {}", attention.reason())),
        comment: None,
        force: false,
    };
    let result = run::run_review(app, role, route, request).await;
    app.store.log(crate::store::LogEntry {
            kind: "watch_reviewed",
            role: "reviewer",
            run: None,
            data: json!({"project": project_path, "mr": iid, "state": result.state, "verdict": result.verdict}),
        });
    if !matches!(result.state.as_str(), "failed" | "model_down" | "busy" | "retry_wait") {
        Ok(None)
    } else {
        Ok(Some(crate::store::now() + 30))
    }
}

#[cfg(test)]
mod tests {
    /// `agr:review-attention`: GitLab отдаёт MR «свежие первыми», очередь берёт
    /// старые первыми — иначе стопка MR проверялась бы сверху вниз.
    #[test]
    fn queues_open_mrs_oldest_first_whatever_order_gitlab_returns() {
        let mrs: Vec<Value> = [23, 21, 22, 15, 21].iter().map(|i| json!({"iid": i})).collect();
        assert_eq!(queue_order(&mrs).unwrap(), [15, 21, 22, 23]);
        assert!(queue_order(&[json!({"title": "без номера"})]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&dir.path().join("queue.db")).unwrap();
        for iid in queue_order(&mrs).unwrap() {
            store.ensure_review("g/p", &iid.to_string()).unwrap();
        }
        let mut claimed = Vec::new();
        while let Some(job) = store.claim_review(false).unwrap() {
            claimed.push(job.iid.clone());
            store.finish_review_job(&job, None).unwrap();
        }
        assert_eq!(claimed, ["15", "21", "22", "23"]);
    }
    use super::*;
    use crate::config::AttentionPerson;
    use serde_json::json;

    /// `agr:review-attention`, `agr:gateway`: старый кэш не расширяет новую зону.
    #[test]
    fn restricts_cached_membership_before_starting_webhook_and_workers() {
        let config = serde_json::from_value(json!({"url":"http://gitlab.test",
            "token_file":"unused", "projects":["g/keep", "42"]}))
        .unwrap();
        let mut projects = vec![
            "g/removed".into(),
            "g/keep".into(),
            "42".into(),
            "g/keep".into(),
        ];
        restrict_projects(&mut projects, Some(&config));
        assert_eq!(projects, vec!["42", "g/keep"]);
        restrict_projects(&mut projects, None);
        assert_eq!(projects, vec!["42", "g/keep"]);
    }

    /// Восстановление никогда не подменяет заданные проекты снимком членства.
    #[test]
    fn watches_the_configured_projects_even_if_membership_cache_is_stale() {
        let dir = tempfile::tempdir().unwrap();
        let db = Store::open(&dir.path().join("watch.db")).unwrap();
        db.meta_set("snapshot", r#"["group/outside"]"#);
        let watch: WatchConfig = serde_json::from_value(json!({"projects":["group/alpha","group/beta"]})).unwrap();
        assert_eq!(initial_watch_projects(&watch, &db, "snapshot", None, true),
                   ["group/alpha", "group/beta"]);
    }

    fn people() -> Vec<AttentionPerson> {
        vec![
            AttentionPerson {
                username: "sigismund".into(),
                name: "Вазов Сигизмунд".into(),
            },
            AttentionPerson {
                username: "apollon".into(),
                name: "Березкин Аполлон".into(),
            },
            AttentionPerson {
                username: "petrov".into(),
                name: "Ivan Petrov".into(),
            },
        ]
    }

    fn mr(author: &str, reviewers: &[&str]) -> Value {
        json!({
            "iid": 42,
            "sha": "abc",
            "updated_at": "2026-11-05T10:00:00Z",
            "author": {"username": author},
            "reviewers": reviewers.iter().map(|r| json!({"username": r})).collect::<Vec<_>>(),
            "references": {"full": "group/service!42"}
        })
    }


    /// `agr:review-attention`: автор из людей роли и явно запрошенное ревью
    /// дают внимание; чужой автор без запроса — мимо без blame.
    #[test]
    fn metadata_gives_attention_for_authors_and_requests() {
        let people = people();
        assert_eq!(
            attention_from_metadata(&mr("sigismund", &[]), &people, "petrov"),
            Some(Attention::Author("Вазов Сигизмунд".into()))
        );
        assert_eq!(
            attention_from_metadata(
                &mr("gvidon", &["saltan", "petrov"]),
                &people,
                "petrov"
            ),
            Some(Attention::ReviewerRequested)
        );
        assert_eq!(
            attention_from_metadata(&mr("gvidon", &["saltan"]), &people, "petrov"),
            None
        );
    }

    /// `agr:review-attention`: черновик (Draft/WIP) не берётся — любое из
    /// полей-синонимов; обычный MR и отсутствие полей — берётся.
    #[test]
    fn skips_draft_mrs() {
        assert!(is_draft(&json!({"draft": true, "work_in_progress": false})));
        assert!(is_draft(&json!({"work_in_progress": true})));
        assert!(!is_draft(
            &json!({"draft": false, "work_in_progress": false})
        ));
        assert!(!is_draft(&json!({"iid": 42})), "нет полей — не черновик");
        // Заголовок с «Draft:» без флагов GitLab — не догадываемся: поле
        // выставляет сам автор при создании, доверяем ему.
        assert!(!is_draft(&json!({"title": "Draft: переписать всё"})));
    }

    /// `agr:review-attention`: прошлое ревью актуально, пока head не менялся;
    /// ушедшая вперёд целевая ветка наблюдение не будит.
    #[test]
    fn only_a_new_head_invalidates_the_previous_review() {
        assert!(review_is_current("a1", "a1"));
        assert!(!review_is_current("a1", "a2"));
    }

    /// «ё» и регистр не теряют совпадение фамилии; логин ищется в почте.
    #[test]
    fn matches_surnames_regardless_of_yo() {
        let people = people();
        let apollon = &people[1];
        assert!(person_matches(apollon, "Берёзкин Аполлон", ""));
        assert!(person_matches(apollon, "Березкин А.В.", ""));
        let ivan2 = &people[2];
        assert!(person_matches(ivan2, "petrov ivan", ""));
        assert!(!person_matches(apollon, "Вазов Сигизмунд", ""));
        let ivan = &people[2];
        assert!(person_matches(ivan, "Ivan Petrov", ""));
        assert!(person_matches(ivan, "", "petrov@example.com"));
    }

    /// `agr:review-attention`: строки людей роли среди добавленных дают
    /// внимание, чужие строки — нет.
    #[test]
    fn blame_ranges_cover_added_lines_of_attention_people() {
        let people = people();
        let blame = json!([
            {"commit": {"author_name": "Вазов Сигизмунд", "author_email": "ok@example.com"}, "lines": ["a", "b"]},
            {"commit": {"author_name": "Ivan Ivanov", "author_email": "ivan@example.com"}, "lines": ["c"]}
        ]);
        let lines: BTreeMap<String, BTreeSet<u64>> =
            [("src/x.rs".to_string(), BTreeSet::from([2u64]))]
                .into_iter()
                .collect();
        assert_eq!(
            blame_attention(&blame, &people, &lines),
            Some(Attention::Lines("Вазов Сигизмунд".into()))
        );
        let other: BTreeMap<String, BTreeSet<u64>> =
            [("src/x.rs".to_string(), BTreeSet::from([3u64]))]
                .into_iter()
                .collect();
        assert_eq!(blame_attention(&blame, &people, &other), None);
    }

    /// Решение пользователя: MR старше недели не берётся; свежесть читается из
    /// `updated_at` без зависимостей.
    #[test]
    fn parses_iso_time_and_marks_stale_mrs() {
        assert_eq!(iso_to_unix("2026-11-05T10:50:02.278Z"), Some(1_793_875_802));
        assert_eq!(iso_to_unix("2024-02-29T12:00:00Z"), Some(1_709_208_000)); // високосный день
        assert_eq!(iso_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_to_unix("не дата"), None);
        let stale = iso_to_unix("2026-10-01T00:00:00Z").unwrap();
        let now = 1_793_900_000i64;
        assert!(now - stale > 7 * 86_400);
        let fresh = iso_to_unix("2026-11-04T00:00:00Z").unwrap();
        assert!(now - fresh <= 7 * 86_400);
    }

    /// Явный тычок смотрит заново при совпавшем ключе памяти, наблюдение —
    /// пометка «без изменений» (решение пользователя).
    #[test]
    fn explicit_requests_skip_the_unchanged_shortcut() {
        use crate::run::unchanged_shortcut;
        assert!(unchanged_shortcut(false), "наблюдение: пометка");
        assert!(!unchanged_shortcut(true), "явная просьба: свежий прогон");
    }

    /// Московское время без зависимостей: UTC+3, без перехода.
    #[test]
    fn formats_moscow_time() {
        // 2026-11-06 03:06:40 UTC → 06:06 по Москве.
        assert_eq!(moscow_time(1_793_934_400), "06:06");
        assert_eq!(moscow_time(0), "03:00"); // полночь UTC = 03:00 МСК
    }

    /// Номера добавленных строк читаются из diff по заголовкам hunk.
    #[test]
    fn reads_added_line_numbers_from_the_diff() {
        let diffs = vec![json!({
            "new_path": "src/x.rs",
            "diff": "@@ -10,3 +10,4 @@ fn a() {\n ctx\n+new line\n+another\n ctx2"
        })];
        let lines = added_lines(&diffs);
        assert_eq!(lines["src/x.rs"], BTreeSet::from([11u64, 12u64]));
    }

    /// `agr:review-retry`: без неудач — берём, после неудачи — пауза, которая
    /// растёт вдвое от попытки к попытке, после потолка — мимо до нового SHA.
    #[test]
    fn gates_a_candidate_by_failures_and_backoff() {
        let now = 1_000_000i64;
        let base = 1800u64;
        assert_eq!(retry_gate(0, 0, 3, base, now), RetryGate::Take);
        // Одна неудача минуту назад: пауза 30 минут не прошла.
        assert_eq!(
            retry_gate(1, now - 60, 3, base, now),
            RetryGate::Wait(now - 60 + 1800)
        );
        // Та же неудача, пауза прошла — берём.
        assert_eq!(retry_gate(1, now - 1801, 3, base, now), RetryGate::Take);
        // Вторая неудача: пауза уже час, не 30 минут.
        assert_eq!(
            retry_gate(2, now - 1800, 3, base, now),
            RetryGate::Wait(now - 1800 + 3600)
        );
        assert_eq!(retry_gate(2, now - 3601, 3, base, now), RetryGate::Take);
        // Третья неудача — потолок попыток: ждёт человека, время уже неважно.
        assert_eq!(retry_gate(3, 0, 3, base, now), RetryGate::Park);
    }





    /// Модель, которая не отвечает: ревью висит в запросе, пока его не прервут.
    struct Hanging(Arc<tokio::sync::Notify>, Arc<std::sync::atomic::AtomicUsize>);
    impl crate::llm::ModelBackend for Hanging {
        fn call<'a>(
            &'a self,
            _: &'a [model_api::Message],
            _: &'a [model_api::ToolDef],
        ) -> crate::llm::BoxedFuture<'a, Result<model_api::Response, String>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.notify_one();
            Box::pin(std::future::pending())
        }
    }

    fn state_of_runs(app: &App) -> Vec<String> {
        let connection = app.store.connection.lock().unwrap();
        let mut query = connection.prepare("SELECT state FROM runs ORDER BY id").unwrap();
        let rows = query.query_map([], |r| r.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    }

    async fn until(mut done: impl FnMut() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !done() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("условие за 5 секунд");
    }

    /// Пауза не даёт взять задание; прерванное ревью не считается неудачей,
    /// освобождает MR и само не начинается заново.
    #[tokio::test]
    async fn pause_holds_the_queue_and_an_aborted_review_is_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let (app, role) = crate::web::tests::fixture_app(dir.path());
        let entered = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let route = Arc::new(Route {
            identity: "test".into(),
            name: "review".into(),
            backend: "fixture".into(),
            model: "fixture".into(),
            prices: None,
            fallback_prices: vec![],
            backend_impl: Box::new(Hanging(entered.clone(), calls.clone())),
        });
        let watch = app.config.attention.watch.clone().unwrap().or_defaults();
        let wake = Arc::new(tokio::sync::Notify::new());
        app.store.set_web_paused(true).unwrap();
        app.store.enqueue_manual("g/s", "5", "g/s").unwrap();
        let worker = tokio::spawn(review_worker(
            app.clone(),
            role.clone(),
            route.clone(),
            watch.clone(),
            Arc::new(std::sync::RwLock::new(vec!["g/s".to_string()])),
            wake.clone(),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(state_of_runs(&app).is_empty(), "на паузе задание не берётся");

        app.store.set_web_paused(false).unwrap();
        wake.notify_waiters();
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let task = app.activity.list().pop().unwrap();
        task.abort(|runs| {
            for (project, iid, sha) in app.store.run_targets(runs)? {
                app.store.skip_review(&project, &iid, &sha)?;
            }
            Ok(())
        })
        .unwrap();
        until(|| app.activity.list().is_empty()).await;
        until(|| app.store.queued_reviews().unwrap().is_empty()).await;
        assert_eq!(state_of_runs(&app), ["cancelled"]);
        assert_eq!(app.store.run_failures("g/s", "5", "dab6abc").0, 0);
        assert!(!app.busy.contains("g/s!5"));
        let violations: i64 = app
            .store
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM decision_log WHERE kind LIKE 'temporal%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(violations, 0);

        // Сверка не возвращает снятую ревизию, отбор её не берёт.
        scan_project(&app, &watch, "g/s").await.unwrap();
        assert!(app.store.queued_reviews().unwrap().is_empty());
        let retry = process_mr(&app, &role, &route, &watch, "g/s", "5").await.unwrap();
        assert_eq!(retry, None);
        assert_eq!(state_of_runs(&app), ["cancelled"]);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        worker.abort();
    }

    /// `agr:review-attention`: не прошедший отбор MR в очередь не попадает, а
    /// стоявший в ней убирается; поставленный человеком остаётся.
    #[tokio::test]
    async fn scan_queues_only_merge_requests_that_need_a_review() {
        let dir = tempfile::tempdir().unwrap();
        let (fixture, _) = crate::web::tests::fixture_app(dir.path());
        let mut app = Arc::into_inner(fixture).unwrap();
        app.gitlab = crate::tools::tests::gitlab_fixture_with(|path, _| {
            let mr = |iid: i64, draft: bool| {
                json!({"iid":iid,"state":"opened","draft":draft,"sha":"abc",
                    "updated_at":"2026-02-03T10:01:34.542Z","references":{"full":format!("g/s!{iid}")}})
            };
            path.ends_with("/merge_requests")
                .then(|| json!([mr(5, false), mr(6, true), mr(7, false)]))
        });
        let app = Arc::new(app);
        let watch = app.config.attention.watch.clone().unwrap().or_defaults();
        app.store.ensure_review("g/s", "6").unwrap();
        app.store.ensure_review("g/s", "9").unwrap();
        app.store.enqueue_manual("g/s", "8", "g/s").unwrap();
        app.store.skip_review("g/s", "7", "abc").unwrap();

        scan_project(&app, &watch, "g/s").await.unwrap();

        let mut queued: Vec<String> =
            app.store.queued_reviews().unwrap().into_iter().map(|item| item.iid).collect();
        queued.sort();
        assert_eq!(queued, ["5", "8"], "черновик, снятый и закрытый в очереди не нужны");
    }
}

