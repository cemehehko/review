//! Статистика ревью по реакциям людей (`agr:review-stats`, `req:review-stats`).
//!
//! Зачем: без измерения любые правки промпта слепые. Для каждой заметки бота в
//! MR сборщик читает тред в GitLab и пишет в `review_feedback` (SQLite агента)
//! сигналы — закрыт ли тред и кем, что ответили люди, применено ли
//! предложение, менялась ли строка после заметки; по ним чистая функция
//! [`classify`] выводит исход. Исход — оценка по косвенным признакам, а не
//! истина: точность правил проверяется ручной выборкой, а доля принятых без
//! неё — не «точность ревьювера».
//!
//! Заметку к замечанию связывает скрытая метка `tb-review:rNNN` в теле
//! (`agr:review-publish`): номер — id прогона, по нему берутся модели из
//! `cost_log`. Тексты ответов людей остаются только в локальной SQLite агента
//! (усечены) и в репозиторий не попадают.

use std::collections::{BTreeMap, HashMap};

use rusqlite::params;
use serde_json::{json, Value};

use crate::gitlab::Gitlab;
use crate::review_sample::{Calibration, CALIBRATION_KEY};
use crate::store::{now, Store};

/// Моложе — исход ещё неизвестен: людям нужно время.
pub const PENDING_SECONDS: i64 = 2 * 86_400;
const REPLY_CHARS: usize = 600;
const MAX_DISCUSSION_PAGES: i64 = 5;

/// Что стало с замечанием по косвенным признакам.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Исправлено: применено предложение либо строка изменена и тред закрыт.
    Accepted,
    /// Человек возразил в ответе («ложное», «так задумано»).
    Rejected,
    /// Прошло время, ответа и правки нет, тред открыт.
    Ignored,
    /// Слишком свежее для оценки.
    Pending,
    /// Закрыто молча, спор без вывода, не удалось сравнить версии.
    Unclear,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Accepted => "accepted",
            Outcome::Rejected => "rejected",
            Outcome::Ignored => "ignored",
            Outcome::Pending => "pending",
            Outcome::Unclear => "unclear",
        }
    }
}

/// Признаки одного треда.
#[derive(Debug, Clone, Default)]
pub struct Signals {
    pub resolved: bool,
    pub resolved_by_bot: bool,
    pub suggestion_applied: bool,
    /// Менялась ли строка после заметки; `None` — сравнить версии не удалось.
    pub line_touched: Option<bool>,
    pub human_replies: Vec<String>,
    pub age_seconds: i64,
}

const REJECT_MARKERS: &[&str] = &[
    "ложн",
    "false positive",
    "не баг",
    "не ошибка",
    "так задумано",
    "так и задумано",
    "это норм",
    "не нужно",
    "не актуальн",
    "не согласен",
    "несогласн",
    "не буду",
    "неверн",
    "выдум",
    "ерунд",
    "бред",
    "не существует",
    "нет такого",
];

const AGREE_MARKERS: &[&str] = &[
    "исправил",
    "поправил",
    "поправлено",
    "исправлено",
    "fixed",
    "done",
    "готово",
    "согласен",
    "принято",
    "верно",
    "точно",
    "учту",
];

/// Ответ автора признаёт замечание («исправил», «fixed», «принято»): общий признак
/// для статистики и для издателя (`agr:review-publish`).
/// Возражение («не согласен», «ложное срабатывание») согласием не считается, как и
/// маркер с отрицанием перед ним («не исправил», «not fixed»). Маркер должен
/// начинать слово: «несогласен» и «abandoned» («done» внутри) согласием не считаются.
pub(crate) fn reply_agrees(reply: &str) -> bool {
    let lower = reply.to_lowercase();
    if REJECT_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return false;
    }
    AGREE_MARKERS.iter().any(|marker| {
        lower.match_indices(marker).any(|(at, _)| {
            if lower[..at].chars().next_back().is_some_and(char::is_alphabetic) {
                return false;
            }
            let word = lower[..at].split_whitespace().next_back().unwrap_or_default();
            !(word == "не" || word == "not" || word.ends_with("n't"))
        })
    })
}

fn has_marker(replies: &[String], markers: &[&str]) -> bool {
    replies.iter().any(|reply| {
        let lower = reply.to_lowercase();
        markers.iter().any(|marker| lower.contains(marker))
    })
}

/// Исход по признакам. Порядок правил важен: сначала возражение («не согласен»
/// содержит «согласен»), затем явные признаки исправления, затем бездействие.
pub fn classify(signals: &Signals) -> Outcome {
    let rejects = has_marker(&signals.human_replies, REJECT_MARKERS);
    let agrees = has_marker(&signals.human_replies, AGREE_MARKERS);
    let touched = signals.line_touched == Some(true);
    if signals.suggestion_applied {
        return Outcome::Accepted;
    }
    if rejects && !touched {
        return Outcome::Rejected;
    }
    if touched && (signals.resolved || agrees) {
        return Outcome::Accepted;
    }
    if !signals.resolved && signals.human_replies.is_empty() && !touched {
        return if signals.age_seconds >= PENDING_SECONDS {
            Outcome::Ignored
        } else {
            Outcome::Pending
        };
    }
    Outcome::Unclear
}

/// `**MAJOR** (факт) — …` → (`major`, `fact`).
pub fn parse_note_header(body: &str) -> Option<(String, String)> {
    let mut body = crate::review::without_note_heading(body.trim_start());
    // Путь общей заметки может стоять перед severity или перед пояснением о переносе.
    if let Some((path_line, rest)) = body.split_once(" — ") {
        if (rest.starts_with("**") || rest.starts_with("_строка "))
            && path_line.rsplit_once(':').is_some_and(|(_, line)| line.parse::<u64>().is_ok())
        {
            body = rest;
        }
    }
    if body.starts_with("_строка ") {
        body = body.split_once("_\n\n")?.1;
    }
    let rest = body.strip_prefix("**")?;
    let (severity, rest) = rest.split_once("**")?;
    let severity = severity.trim().to_lowercase();
    if !crate::review::SEVERITIES.contains(&severity.as_str()) {
        return None;
    }
    let kind = if rest.trim_start().starts_with("(факт)") {
        "fact"
    } else {
        "assumption"
    };
    Some((severity, kind.into()))
}

/// Номер прогона из скрытой метки `tb-review:rNNN`.
pub fn review_run(body: &str) -> Option<i64> {
    let start = body.find("tb-review:r")? + "tb-review:r".len();
    let digits: String = body[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Менялась ли строка `old_line` (номер в версии, на которой стояла заметка)
/// в сравнении версий `compare` (ответ `get_branch_diffs`): удалена или
/// переписана строка в пределах одной от неё, либо файл удалён или переименован.
pub fn line_touched(compare: &Value, path: &str, old_line: u64) -> bool {
    let Some(diffs) = compare.get("diffs").and_then(Value::as_array) else {
        return false;
    };
    for diff in diffs {
        let old_path = diff.get("old_path").and_then(Value::as_str).unwrap_or("");
        if old_path != path {
            continue;
        }
        if diff.get("deleted_file").and_then(Value::as_bool) == Some(true)
            || diff.get("renamed_file").and_then(Value::as_bool) == Some(true)
        {
            return true;
        }
        let Some(text) = diff.get("diff").and_then(Value::as_str) else {
            continue;
        };
        let mut old_now: Option<u64> = None;
        for raw in text.lines() {
            if raw.starts_with('\\') {
                continue;
            }
            if raw.starts_with("@@") {
                old_now = hunk_old_start(raw);
                continue;
            }
            let Some(current) = old_now else { continue };
            match raw.chars().next().unwrap_or(' ') {
                '-' => {
                    if current.abs_diff(old_line) <= 1 {
                        return true;
                    }
                    old_now = Some(current + 1);
                }
                '+' => {
                    // Вставка между строками рядом с заметкой.
                    if current.abs_diff(old_line) <= 1 {
                        return true;
                    }
                }
                _ => old_now = Some(current + 1),
            }
        }
    }
    false
}

fn hunk_old_start(header: &str) -> Option<u64> {
    let old = header.split_whitespace().nth(1)?.strip_prefix('-')?;
    old.split(',').next()?.parse().ok()
}

/// `2026-11-12T06:34:03.091Z` → секунды Unix.
pub fn parse_timestamp(text: &str) -> Option<i64> {
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (d.next()??, d.next()??, d.next()??);
    let mut t = time
        .trim_end_matches('Z')
        .split(['.', '+'])
        .next()?
        .split(':')
        .map(|p| p.parse::<i64>().ok());
    let (hour, minute, second) = (t.next()??, t.next()??, t.next()??);
    // Гражданская дата → дни от 1970-01-01 (алгоритм Говарда Хиннанта).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Тред бота: заметка к замечанию и всё, что сказали после неё.
#[derive(Debug, Clone)]
pub struct Thread {
    pub discussion_id: String,
    pub run: Option<i64>,
    pub severity: String,
    pub kind: String,
    pub file: String,
    pub line: u64,
    /// Версия, на которой стояла заметка (`position.head_sha`).
    pub note_head: String,
    /// id первой заметки: ссылка на тред в GitLab (`#note_<id>`).
    pub note_id: Option<u64>,
    pub note_ts: i64,
    pub text: String,
    pub resolved: bool,
    pub resolved_by: String,
    pub resolved_by_bot: bool,
    pub suggestion_applied: bool,
    pub human_replies: Vec<String>,
}

/// Тред, начатый заметкой ревью; чужие треды и заметки без метки — `None`.
/// Бот определяется по метке и заголовку заметки, а не по логину: раньше
/// заметки писал аккаунт владельца. Ответы с аккаунта, начавшего тред, реакцией
/// человека не считаются — по ним не отличить человека от ответа бота (реакции
/// в тредах шли с того же аккаунта).
pub fn parse_thread(discussion: &Value, bot_login: &str) -> Option<Thread> {
    let notes = discussion.get("notes")?.as_array()?;
    let first = notes.first()?;
    let author = first.pointer("/author/username").and_then(Value::as_str)?;
    let body = first.get("body").and_then(Value::as_str)?;
    if !body.contains("tb-review:r") {
        return None;
    }
    let (severity, kind) = parse_note_header(body)?;
    let position = first.get("position");
    let file = position
        .and_then(|p| p.get("new_path"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let line = position
        .and_then(|p| p.get("new_line").or_else(|| p.get("old_line")))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let note_head = position
        .and_then(|p| p.get("head_sha"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let human_replies = notes
        .iter()
        .skip(1)
        .filter(|note| note.get("system").and_then(Value::as_bool) != Some(true))
        .filter(|note| {
            let who = note.pointer("/author/username").and_then(Value::as_str);
            who != Some(bot_login) && who != Some(author)
        })
        .filter_map(|note| note.get("body").and_then(Value::as_str))
        .map(|text| text.trim().chars().take(REPLY_CHARS).collect::<String>())
        .filter(|text| !text.is_empty())
        .collect();
    let resolved_by = notes
        .iter()
        .find_map(|note| {
            note.pointer("/resolved_by/username")
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_string();
    let resolved = notes
        .iter()
        .any(|note| note.get("resolved").and_then(Value::as_bool) == Some(true));
    let suggestion_applied = notes.iter().any(|note| {
        note.get("suggestions")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .any(|s| s.get("applied").and_then(Value::as_bool) == Some(true))
            })
    });
    Some(Thread {
        discussion_id: discussion
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        run: review_run(body),
        severity,
        kind,
        file,
        line,
        note_head,
        note_id: first.get("id").and_then(|id| match id {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.parse().ok(),
            _ => None,
        }),
        note_ts: first
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp)
            .unwrap_or(0),
        text: body.split("<!--").next().unwrap_or(body).trim().to_string(),
        resolved,
        resolved_by_bot: resolved && resolved_by == bot_login,
        resolved_by,
        suggestion_applied,
        human_replies,
    })
}

/// Итог сбора.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CollectSummary {
    pub mrs: usize,
    pub mrs_failed: usize,
    pub threads: usize,
    pub compares_failed: usize,
}

impl Store {
    /// MR, где бот публиковал заметки: проект, номер, последнее ревью.
    pub fn mrs_with_notes(&self, since_ts: i64, limit: usize) -> Vec<(String, String)> {
        let connection = self.connection.lock().expect("store mutex");
        let Ok(mut statement) = connection.prepare(
            "SELECT project, mr_iid, MAX(created_ts) AS latest FROM review_memory
             WHERE created_ts > ?1 AND COALESCE(json_extract(published, '$.posted'), 0) > 0
             GROUP BY project, mr_iid ORDER BY latest DESC LIMIT ?2",
        ) else {
            return vec![];
        };
        statement
            .query_map(params![since_ts, limit as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn feedback_upsert(
        &self,
        project: &str,
        mr_iid: &str,
        mr_author: &str,
        thread: &Thread,
        models: &str,
        line_touched: Option<bool>,
        outcome: Outcome,
    ) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "INSERT INTO review_feedback (project, mr_iid, discussion_id, run, review_id,
                    severity, kind, file, line, models, mr_author, note_ts, text, resolved,
                    resolved_by, resolved_by_bot, suggestion_applied, line_touched,
                    human_replies, replies_text, outcome, collected_ts, note_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
                 ON CONFLICT(project, mr_iid, discussion_id) DO UPDATE SET
                    models=excluded.models, mr_author=excluded.mr_author, resolved=excluded.resolved,
                    resolved_by=excluded.resolved_by, resolved_by_bot=excluded.resolved_by_bot,
                    suggestion_applied=excluded.suggestion_applied, line_touched=excluded.line_touched,
                    human_replies=excluded.human_replies, replies_text=excluded.replies_text,
                    outcome=excluded.outcome, collected_ts=excluded.collected_ts,
                    note_id=excluded.note_id",
                params![
                    project,
                    mr_iid,
                    thread.discussion_id,
                    thread.run,
                    thread.run.map(|r| format!("r{r}")).unwrap_or_default(),
                    thread.severity,
                    thread.kind,
                    thread.file,
                    thread.line as i64,
                    models,
                    mr_author,
                    thread.note_ts,
                    thread.text,
                    thread.resolved,
                    thread.resolved_by,
                    thread.resolved_by_bot,
                    thread.suggestion_applied,
                    line_touched,
                    thread.human_replies.len() as i64,
                    thread.human_replies.join("\n---\n"),
                    outcome.as_str(),
                    now(),
                    thread.note_id.map(|id| id as i64),
                ],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Прочитать треды бота по MR из GitLab и обновить `review_feedback`.
pub async fn collect(
    gitlab: &Gitlab,
    store: &Store,
    bot_login: &str,
    since_days: i64,
    max_mrs: usize,
) -> Result<CollectSummary, String> {
    let mut summary = CollectSummary::default();
    let since = now() - since_days * 86_400;
    for (project, mr_iid) in store.mrs_with_notes(since, max_mrs) {
        summary.mrs += 1;
        let meta = match gitlab
            .call(
                "get_merge_request",
                &json!({"project_id": project, "merge_request_iid": mr_iid}),
            )
            .await
        {
            Ok(meta) => meta,
            Err(_) => {
                summary.mrs_failed += 1;
                continue;
            }
        };
        let current_head = meta
            .get("sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mr_author = meta
            .pointer("/author/username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut threads = Vec::new();
        let mut failed = false;
        for page in 1..=MAX_DISCUSSION_PAGES {
            let response = gitlab
                .call(
                    "mr_discussions",
                    &json!({"project_id": project, "merge_request_iid": mr_iid,
                            "per_page": 100, "page": page}),
                )
                .await;
            let Ok(response) = response else {
                failed = true;
                break;
            };
            let list = crate::publish::discussion_list(&response);
            threads.extend(
                list.iter()
                    .filter_map(|discussion| parse_thread(discussion, bot_login)),
            );
            if list.len() < 100 {
                break;
            }
        }
        if failed && threads.is_empty() {
            summary.mrs_failed += 1;
            continue;
        }
        // Одно сравнение на пару (версия заметки → текущая версия).
        let mut compares: HashMap<String, Option<Value>> = HashMap::new();
        for thread in &threads {
            let touched =
                if thread.note_head.is_empty() || current_head.is_empty() || thread.file.is_empty()
                {
                    None
                } else if thread.note_head == current_head {
                    Some(false)
                } else {
                    if !compares.contains_key(&thread.note_head) {
                        let compare = gitlab
                            .call(
                                "get_branch_diffs",
                                &json!({"project_id": project, "from": thread.note_head,
                                    "to": current_head, "straight": true}),
                            )
                            .await
                            .ok();
                        if compare.is_none() {
                            summary.compares_failed += 1;
                        }
                        compares.insert(thread.note_head.clone(), compare);
                    }
                    compares[&thread.note_head]
                        .as_ref()
                        .map(|compare| line_touched(compare, &thread.file, thread.line))
                };
            let signals = Signals {
                resolved: thread.resolved,
                resolved_by_bot: thread.resolved_by_bot,
                suggestion_applied: thread.suggestion_applied,
                line_touched: touched,
                human_replies: thread.human_replies.clone(),
                age_seconds: now() - thread.note_ts,
            };
            let models = thread
                .run
                .map(|run| store.run_models(run).join(" → "))
                .unwrap_or_default();
            store.feedback_upsert(
                &project,
                &mr_iid,
                &mr_author,
                thread,
                &models,
                touched,
                classify(&signals),
            )?;
            summary.threads += 1;
        }
    }
    Ok(summary)
}

type Counts = BTreeMap<&'static str, i64>;

/// Оценка полезности среза: исходы взвешены долями «по делу или мелочь» из
/// ручной разметки. «Отклонено» — 0 (словесное возражение, в выборке не было);
/// исход без размеченных примеров оценки не даёт.
fn useful_estimate(counts: &Counts, calibration: Option<&Calibration>) -> Option<String> {
    let calibration = calibration?;
    let (mut good, mut total) = (0.0, 0.0);
    for (outcome, count) in counts {
        let rate = match *outcome {
            "pending" => continue,
            "rejected" => 0.0,
            name => {
                let (k, n) = *calibration.rates.get(name)?;
                if n == 0 {
                    return None;
                }
                k as f64 / n as f64
            }
        };
        good += rate * *count as f64;
        total += *count as f64;
    }
    (total > 0.0).then(|| format!("  полезно ≈ {:.0}%", 100.0 * good / total))
}

fn share(counts: &Counts, calibration: Option<&Calibration>) -> String {
    let get = |key: &str| counts.get(key).copied().unwrap_or(0);
    let total: i64 = counts.values().sum();
    // Доли — от оценённых: «ждёт» исхода ещё не имеет. Отношение «принято к
    // принято+отклонено» не показывается: возражения словами люди пишут редко,
    // и оно выходило бы почти 100%.
    let judged = (total - get("pending")).max(1);
    let percent = |key: &str| format!("{:.0}%", 100.0 * get(key) as f64 / judged as f64);
    let estimate = useful_estimate(counts, calibration).unwrap_or_default();
    format!(
        "{total:>4}  принято {:>3} ({:>3})  отклонено {:>3}  проигнорировано {:>3} ({:>3})  неясно {:>3} ({:>3})  ждёт {:>3}{estimate}",
        get("accepted"),
        percent("accepted"),
        get("rejected"),
        get("ignored"),
        percent("ignored"),
        get("unclear"),
        percent("unclear"),
        get("pending"),
    )
}

/// `agr:review-token-budget`: расход по фактической модели и этапу за полуоткрытый интервал.
pub fn stage_usage(store: &Store, from: i64, until: i64) -> rusqlite::Result<String> {
    let db = store.connection.lock().expect("store mutex");
    let mut query = db.prepare("WITH usage AS (
        SELECT backend, model, coalesce(phase,'unknown') AS phase, count(*) calls,
               sum(input+cache_write) fresh, sum(cache_read) cached FROM cost_log
        WHERE route='review' AND ts>=?1 AND ts<?2 GROUP BY 1,2,3
    ), phases(phase) AS (VALUES ('plan_first'),('plan_next'),('review_first'),('review_next'),('unknown'))
    SELECT backend, model, phase, coalesce(calls,0), coalesce(fresh,0), coalesce(cached,0)
    FROM (SELECT DISTINCT backend,model FROM usage) CROSS JOIN phases
    LEFT JOIN usage USING(backend,model,phase)
    WHERE phase!='unknown' OR calls IS NOT NULL ORDER BY backend,model,phase")?;
    let mut out = format!("Расход маршрута review за [{from}, {until}) Unix\nПровайдер | Модель | Этап | Вызовы | Свежий вход | Чтение кеша\n");
    for row in query.query_map([from, until], |r| Ok(format!("{} | {} | {} | {} | {} | {}\n",
        r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?,
        r.get::<_,i64>(3)?, r.get::<_,i64>(4)?, r.get::<_,i64>(5)?)))? {
        out.push_str(&row?);
    }
    Ok(out)
}

/// Отчёт по сохранённым исходам: срезы и повторяющиеся находки без реакции.
/// `people` — логины людей внимания: отдельный срез «MR наших людей».
pub fn report(store: &Store, since_days: i64, people: &[String]) -> String {
    let since = now() - since_days * 86_400;
    let calibration: Option<Calibration> = store
        .meta_get(CALIBRATION_KEY)
        .and_then(|text| serde_json::from_str(&text).ok());
    let connection = store.connection.lock().expect("store mutex");
    let mut out = String::new();
    if let Some(c) = &calibration {
        out.push_str(&format!(
            "Калибровка: ручная разметка {} ({} замечаний). «Полезно ≈» — оценка по ней, а не по \
             исходу: «принято» занижает пользу, «без реакции» не значит «плохо». Только для строки «Всего»: \
             калибровка зависит от исхода, а не от среза, и по срезам (у blocker, например) врала бы; \
             срезы — по ручной разметке, `review-stats analyze`.\n",
            c.sample_id, c.labelled
        ));
    }
    let mut group = |title: &str, column: &str, only_people: bool| {
        let filter = if only_people && !people.is_empty() {
            format!(
                " AND mr_author IN ({})",
                people
                    .iter()
                    .map(|p| format!("'{}'", p.replace('\'', "")))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        } else {
            String::new()
        };
        let sql = format!(
            "SELECT {column}, outcome, count(*) FROM review_feedback
             WHERE note_ts >= ?1{filter} GROUP BY 1, 2 ORDER BY 1"
        );
        let Ok(mut statement) = connection.prepare(&sql) else {
            return;
        };
        let mut rows: BTreeMap<String, Counts> = BTreeMap::new();
        let result = statement.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        });
        for (label, outcome, count) in result.into_iter().flatten().flatten() {
            let key: &'static str = match outcome.as_str() {
                "accepted" => "accepted",
                "rejected" => "rejected",
                "ignored" => "ignored",
                "pending" => "pending",
                _ => "unclear",
            };
            *rows.entry(label).or_default().entry(key).or_insert(0) += count;
        }
        out.push_str(&format!("\n{title}\n"));
        for (label, counts) in rows {
            let label = if label.is_empty() {
                "—".into()
            } else {
                label
            };
            out.push_str(&format!("  {label:<34} {}\n", share(&counts, calibration.as_ref().filter(|_| title == "Всего"))));
        }
    };
    group("Всего", "'все'", false);
    group("По severity", "severity", false);
    group(
        "По виду (fact — факт, assumption — предположение)",
        "kind",
        false,
    );
    group("По модели", "models", false);
    group("По дню заметки", "date(note_ts, 'unixepoch')", false);
    if !people.is_empty() {
        group("Только MR людей внимания: по severity", "severity", true);
    }
    let mut repeats = String::new();
    if let Ok(mut statement) = connection.prepare(
        "SELECT file, substr(text, 1, 90), count(*) AS n FROM review_feedback
         WHERE note_ts >= ?1 AND outcome IN ('rejected','ignored') AND file <> ''
         GROUP BY file, substr(text, 1, 90) HAVING n >= 2 ORDER BY n DESC LIMIT 10",
    ) {
        if let Ok(rows) = statement.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        }) {
            for (file, text, n) in rows.flatten() {
                repeats.push_str(&format!("  {n}× {file}: {}\n", text.replace('\n', " ")));
            }
        }
    }
    if !repeats.is_empty() {
        out.push_str("\nПовторяющиеся замечания без принятия (файл, начало текста)\n");
        out.push_str(&repeats);
    }
    let last: Option<i64> = connection
        .query_row("SELECT max(collected_ts) FROM review_feedback", [], |r| {
            r.get(0)
        })
        .ok()
        .flatten();
    out.push_str(&format!(
        "\nСобрано: {}. Исход — оценка по косвенным признакам, не истина. Проценты — доля от \
         оценённых (без «ждёт»). «Принято» — нижняя оценка пользы (молчаливые правки и закрытия \
         падают в «неясно»), «отклонено» — только словесные возражения; это не точность ревьювера \
         без ручной проверки выборки.\n",
        last.map(|ts| format!("{ts} (Unix)")).unwrap_or_else(|| {
            "ещё не собиралось: сначала `agent review-stats collect`".into()
        })
    ));
    out
}

#[cfg(test)]
mod tests {
    /// `agr:review-publish`: возражение и отрицание согласием не считаются
    /// («не согласен» содержит «согласен», «не исправил» — «исправил»).
    #[test]
    fn an_objection_or_a_negated_marker_is_not_agreement() {
        for reply in [
            "Не согласен: это ложное срабатывание", "не исправил, так задумано", "Not fixed", "isn't done", "не принято",
            // Слитное написание и маркер внутри другого слова.
            "Несогласен", "несогласна с замечанием", "abandoned", "Неисправил",
        ] {
            assert!(!super::reply_agrees(reply), "{reply}");
        }
        for reply in ["Исправил, спасибо", "fixed", "Принято", "готово", "да, согласен"] {
            assert!(super::reply_agrees(reply), "{reply}");
        }
    }

    use super::*;

    fn signals() -> Signals {
        Signals {
            age_seconds: 10 * 86_400,
            ..Default::default()
        }
    }

    /// `req:review-stats`: исход по признакам — принято, отклонено, проигнорировано,
    /// ждёт, неясно; возражение сильнее слова «согласен» внутри него.
    #[test]
    fn classifies_threads_by_indirect_signals() {
        let outcome = |f: &dyn Fn(&mut Signals)| {
            let mut s = signals();
            f(&mut s);
            classify(&s)
        };
        assert_eq!(outcome(&|s| s.suggestion_applied = true), Outcome::Accepted);
        assert_eq!(
            outcome(&|s| {
                s.resolved = true;
                s.line_touched = Some(true);
            }),
            Outcome::Accepted
        );
        assert_eq!(
            outcome(&|s| {
                s.line_touched = Some(true);
                s.human_replies = vec!["Исправил, спасибо".into()];
            }),
            Outcome::Accepted
        );
        assert_eq!(
            outcome(&|s| s.human_replies = vec!["Не согласен: ложное срабатывание".into()]),
            Outcome::Rejected
        );
        assert_eq!(outcome(&|_| {}), Outcome::Ignored);
        assert_eq!(outcome(&|s| s.age_seconds = 3_600), Outcome::Pending);
        // Закрыто человеком молча и без правки — неясно, не отклонение.
        assert_eq!(
            outcome(&|s| {
                s.resolved = true;
                s.line_touched = Some(false);
            }),
            Outcome::Unclear
        );
        // Версии сравнить не удалось, тред закрыт — неясно.
        assert_eq!(
            outcome(&|s| {
                s.resolved = true;
                s.line_touched = None;
            }),
            Outcome::Unclear
        );
        // Спор без вывода — неясно.
        assert_eq!(
            outcome(&|s| s.human_replies = vec!["а почему так?".into()]),
            Outcome::Unclear
        );
    }

    /// `req:review-stats`: severity и вид — из заголовка заметки, прогон — из метки.
    #[test]
    fn reads_severity_kind_and_run_from_the_note() {
        assert_eq!(
            parse_note_header("**MINOR** (факт) — текст"),
            Some(("minor".into(), "fact".into()))
        );
        assert_eq!(
            parse_note_header("**MAJOR** (предположение) — текст"),
            Some(("major".into(), "assumption".into()))
        );
        assert_eq!(parse_note_header("просто текст"), None);
        assert_eq!(parse_note_header("**БОЛЬШОЕ** (факт)"), None);
        assert_eq!(review_run("текст\n\n<!-- tb-review:r5 -->"), Some(5));
        assert_eq!(review_run("без метки"), None);
    }

    /// `req:review-stats`: строка считается тронутой при удалении, замене или
    /// вставке рядом; далёкие правки и чужие файлы — нет; удаление файла — да.
    #[test]
    fn detects_a_changed_line_in_a_comparison() {
        let compare = json!({"diffs": [
            {"old_path": "a.rs", "new_path": "a.rs",
             "diff": "@@ -10,4 +10,4 @@\n c10\n-old11\n+new11\n c12\n c13"},
            {"old_path": "gone.rs", "new_path": "gone.rs", "deleted_file": true, "diff": ""},
        ]});
        assert!(line_touched(&compare, "a.rs", 11));
        assert!(line_touched(&compare, "a.rs", 12), "соседняя с заменённой");
        assert!(!line_touched(&compare, "a.rs", 40));
        assert!(!line_touched(&compare, "b.rs", 11));
        assert!(line_touched(&compare, "gone.rs", 5));
        assert!(!line_touched(&json!({}), "a.rs", 1));
    }

    #[test]
    fn parses_gitlab_timestamps() {
        assert_eq!(parse_timestamp("1970-01-02T00:00:00.000Z"), Some(86_400));
        assert_eq!(
            parse_timestamp("2026-11-12T06:34:03.091Z"),
            Some(1_794_465_243)
        );
        assert_eq!(parse_timestamp("мусор"), None);
    }

    fn discussion(first_body: &str, bot: &str) -> Value {
        json!({"id": "abc", "notes": [
            {"author": {"username": bot}, "body": first_body, "system": false,
             "created_at": "2026-11-12T06:34:03.091Z", "resolved": true,
             "resolved_by": {"username": "petrov"},
             "position": {"new_path": "src/x.rs", "new_line": 7, "head_sha": "aaa"},
             "suggestions": [{"applied": true}]},
            {"author": {"username": "petrov"}, "body": " Исправил ", "system": false},
            {"author": {"username": bot}, "body": "спасибо", "system": false},
            {"author": {"username": "gitlab"}, "body": "resolved", "system": true},
        ]})
    }

    /// `req:review-stats`: тред бота разбирается в признаки; чужой тред и
    /// заметка без метки ревью — нет.
    #[test]
    fn parses_only_threads_started_by_a_review_note() {
        let thread = parse_thread(
            &discussion("**NIT** (факт) — мелочь\n\n<!-- tb-review:r12 -->", "bot"),
            "bot",
        )
        .expect("тред бота");
        assert_eq!(
            (thread.severity.as_str(), thread.kind.as_str()),
            ("nit", "fact")
        );
        assert_eq!(
            (thread.file.as_str(), thread.line, thread.run),
            ("src/x.rs", 7, Some(12))
        );
        assert!(thread.resolved && !thread.resolved_by_bot && thread.suggestion_applied);
        assert_eq!(thread.human_replies, vec!["Исправил".to_string()]);
        assert_eq!(thread.text, "**NIT** (факт) — мелочь");
        // Заметка старого аккаунта (владельца) тоже тред ревью; его собственные
        // ответы реакцией человека не считаются.
        let legacy = parse_thread(
            &discussion("**NIT** (факт) — x\n<!-- tb-review:r1 -->", "petrov"),
            "reviewer-bot",
        )
        .expect("тред старого аккаунта");
        assert!(legacy.human_replies.is_empty() && legacy.run == Some(1));
        assert!(parse_thread(&discussion("обычная заметка", "bot"), "bot").is_none());
    }

    /// `req:review-stats`: исходы пишутся в таблицу идемпотентно, отчёт делит
    /// их по срезам и называет повторяющиеся находки без принятия.
    #[test]
    fn stores_feedback_and_reports_by_slices() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.db")).unwrap();
        let thread = |id: &str, severity: &str, file: &str| Thread {
            discussion_id: id.into(),
            run: Some(5),
            severity: severity.into(),
            kind: "fact".into(),
            file: file.into(),
            line: 3,
            note_head: "h".into(),
            note_id: Some(1),
            note_ts: now() - 10 * 86_400,
            text: "повторяющийся текст замечания".into(),
            resolved: false,
            resolved_by: String::new(),
            resolved_by_bot: false,
            suggestion_applied: false,
            human_replies: vec![],
        };
        store.cost_log(
            "claude",
            "glm-4.7",
            "review",
            Some(5),
            &crate::llm::Usage::default(),
            Some(0.0),
        );
        for (id, severity, outcome) in [
            ("1", "major", Outcome::Accepted),
            ("2", "nit", Outcome::Ignored),
            ("3", "nit", Outcome::Ignored),
            ("4", "major", Outcome::Rejected),
        ] {
            let file = if severity == "nit" { "doc.md" } else { "a.rs" };
            store
                .feedback_upsert(
                    "g/p",
                    "1",
                    "petrov",
                    &thread(id, severity, file),
                    "glm-4.7",
                    Some(false),
                    outcome,
                )
                .unwrap();
        }
        // Повторный сбор того же треда обновляет строку, а не множит.
        store
            .feedback_upsert(
                "g/p",
                "1",
                "petrov",
                &thread("1", "major", "a.rs"),
                "glm-4.7",
                Some(true),
                Outcome::Accepted,
            )
            .unwrap();
        let text = report(&store, 30, &["petrov".to_string()]);
        assert!(text.contains("принято   1 (25%)"), "{text}");
        assert!(text.contains("проигнорировано   2 (50%)"), "{text}");
        assert!(text.contains("nit") && text.contains("major"), "{text}");
        assert!(text.contains("glm-4.7"), "{text}");
        assert!(text.contains("2× doc.md"), "повторы без принятия: {text}");
        assert!(!text.contains("принято/(принято+отклонено)"), "{text}");
        assert!(text.contains("не истина"), "оговорка про оценку: {text}");
        assert_eq!(store.mrs_with_notes(0, 10), Vec::<(String, String)>::new());
    }
}
