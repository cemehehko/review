//! Публикация ревью в GitLab (`agr:review-publish`, `agr:review-line-position`).
//! Публикует код, по одной заметке, с id ревью в скрытой метке; перед публикацией
//! сверяется с `mr_discussions` и не дублирует уже опубликованное — в том числе
//! после рестарта. Слитый или закрытый MR публикацию не принимает. Первый
//! блокирующий вопрос ревью публикуется заметкой в MR. Позицию заметки код берёт
//! из полученного diff и diff_refs MR, а не из аргументов модели; строки вне diff
//! привязываются к ближайшей строке. Точное место показывается маскированным
//! фрагментом и ссылкой на SHA; без файла в diff заметка общая.
//!
//! Заметка начинается с заголовка и severity, где бы она ни стояла. Строки,
//! которых нет в прочитанном прогоном diff, берутся из diff MR, чтобы GitLab
//! показал код; место и фрагмент пишутся после текста и только там, где окошка
//! у строки нет или оно показывает другую.

use serde_json::{json, Value};

use crate::evidence::{LineSeen, Registry};
use crate::gitlab::Gitlab;
use crate::review::{self, ReviewReport};
use crate::store::Store;

/// Заметка к публикации: позиция вычислена кодом.
#[derive(Debug, Clone, PartialEq)]
pub struct NotePlan {
    pub body: String,
    /// Тело общего комментария, когда позиция к строке невозможна.
    pub general_body: String,
    /// Хеш заметки к строке: от рендера без метки — так читается из
    /// опубликованной линейной заметки.
    pub body_sha256: String,
    /// Хеш общего комментария: от его текста без метки (`файл:строка — рендер`)
    /// — заметка вне diff и упавшая в общий комментарий фолбэком дедупится той
    /// же сверкой, что и линейная.
    pub general_sha256: String,
    /// Формы до добавления фрагмента: совместимость с опубликованными заметками.
    pub legacy_hashes: Vec<String>,
    pub position: Option<Value>,
}

/// Чистая часть публикации: план заметок и отсев дублей. Тестируется на
/// фикстурах без GitLab.
pub fn plan_notes(
    report: &ReviewReport,
    registry: &Registry,
    diff_refs: Option<&Value>,
    review_id: &str,
    max_notes: usize,
) -> Vec<NotePlan> {
    plan_notes_with_sources(report, registry, diff_refs, review_id, max_notes)
        .into_iter()
        .map(|(_, plan)| plan)
        .collect()
}

/// `agr:review-line-position`: план и его источник проходят один отбор вместе.
fn plan_notes_with_sources<'a>(
    report: &'a ReviewReport,
    registry: &Registry,
    diff_refs: Option<&Value>,
    review_id: &str,
    max_notes: usize,
) -> Vec<(&'a review::Comment, NotePlan)> {
    let mut comments: Vec<_> = report.comments.iter().collect();
    // Свёрнутое в открытый тред публикацией не становится (`req:review-publish`)
    // — оно уже стоит в MR; текст остаётся в отчёте и журнале.
    comments.retain(|comment| comment.covered_by.is_none());
    comments.sort_by_key(|comment| severity_rank(&comment.severity));
    comments.truncate(max_notes);
    let label = review::review_label(review_id);
    let mut plans = Vec::new();
    for comment in comments {
        // Позиция — только к строке diff. Строка вне hunk привязывается к
        // ближайшей видимой строке этого файла, точная ссылка остаётся в тексте
        // (решение пользователя); файла в diff нет вовсе — общий
        // комментарий.
        let seen = registry.location_for_evidence(&comment.evidence, &comment.file, comment.line);
        // Собственной строкой — только строка diff; строка прочитанного файла
        // вне hunk (InFile) и старая сторона привязываются к ближайшей видимой.
        let base_side = seen == LineSeen::DiffOld || registry.get(comment.evidence.split(['#', ' ', ':']).next().unwrap_or_default())
            .is_some_and(|item| item.payload["review_head_file"] == false);
        let base_position = if base_side { registry.nearest_base_position(&comment.file, comment.line) } else { None };
        let (anchor, nearest) = if base_side {
            let line = base_position.as_ref().map(|(line, _)| *line);
            (line, line.filter(|n| *n != comment.line))
        } else if seen == LineSeen::DiffNew {
            (Some(comment.line), None)
        } else {
            registry
                .nearest_diff_line(&comment.file, comment.line)
                .map(|line| (Some(line), (line != comment.line).then_some(line)))
                .unwrap_or((None, None))
        };
        // `req:review-publish`: «Apply suggestion» заменяет якорную строку. Код,
        // который не относится к этой строке, ломает файл (было так: заменял
        // `continue;` заголовком метода и `cachedKeys.clear();` присваиванием),
        // поэтому такой suggestion не публикуется, остаётся текст замечания.
        let mut shown;
        let comment_for_render = match (&comment.suggestion, anchor) {
            (Some(_), _) if base_side => {
                shown = comment.clone();
                shown.suggestion = None;
                &shown
            }
            (Some(suggestion), Some(line))
                if nearest.is_some()
                    || !suggestion_fits_line(
                        suggestion,
                        registry
                            .new_side_lines(&comment.file)
                            .iter()
                            .find(|(n, _)| *n == line)
                            .map(|(_, text)| text.as_str()),
                    ) =>
            {
                shown = comment.clone();
                shown.suggestion = None;
                &shown
            }
            _ => comment,
        };
        let heading = review::note_heading(&comment.title);
        let mut rendered = review::render_comment_body(comment_for_render);
        // Общему комментарию пометка о привязке не нужна: ему нужно место.
        let general_head = format!("{rendered}\n\n_Место: {}:{}_", comment.file, comment.line);
        if let Some(nearest_line) = nearest {
            rendered = format!(
                "{rendered}\n\n_строка {} вне diff; ближайшая строка diff: {} — привязано к ней_",
                comment.line, nearest_line
            );
        }
        let body = format!("{heading}{rendered}\n\n{label}");
        let position = match (diff_refs, anchor) {
            (Some(refs), _) if base_side => base_position.map(|(_, mut position)| {
                for key in ["base_sha","start_sha","head_sha"] { position[key] = refs[key].clone(); }
                position["position_type"] = json!("text");
                position
            }),
            (Some(refs), Some(new_line)) => {
                let mut position = json!({
                    "base_sha": refs.get("base_sha"),
                    "start_sha": refs.get("start_sha"),
                    "head_sha": refs.get("head_sha"),
                    "position_type": "text",
                    "new_path": comment.file,
                    "new_line": new_line,
                });
                // Контекстная строка: GitLab требует обе стороны.
                if let Some(old_line) = registry.old_line_of(&comment.file, new_line) {
                    position["old_path"] = json!(comment.file);
                    position["old_line"] = json!(old_line);
                }
                Some(position)
            }
            _ => None,
        };
        let general_body = format!("{heading}{general_head}\n\n{label}");
        plans.push((
            comment,
            NotePlan {
                body,
                general_body,
                body_sha256: note_hash(&rendered),
                general_sha256: note_hash(&general_head),
                legacy_hashes: vec![],
                position,
            },
        ));
    }
    plans
}

/// `agr:review-line-position`: источник — файл на SHA, не соседний hunk.
/// Окно фрагмента вокруг строки замечания. Бывает «видна одна
/// строка, а речь о следующей» — вниз окно шире, чем вверх.
const CONTEXT_ABOVE: u64 = 3;
const CONTEXT_BELOW: u64 = 6;

fn source_context(
    mr: &Value,
    file: &str,
    line: u64,
    sha: &str,
    payload: Option<&Value>,
    redactor: &crate::redact::Redactor,
) -> String {
    if line == 0 {
        return "_Проблемная строка не указана; точный фрагмент и ссылка недоступны._".into();
    }
    let content = payload
        .filter(|v| v["encoding"] != "base64")
        .and_then(|v| v["content"].as_str());
    let lines: Vec<_> = content.unwrap_or_default().lines().collect();
    let first = payload.and_then(|v| v["start_line"].as_u64()).unwrap_or(1);
    let valid = line >= first && line - first < lines.len() as u64;
    let last = first.saturating_add(lines.len() as u64).saturating_sub(1);
    let start = if valid {
        line.saturating_sub(CONTEXT_ABOVE).max(first)
    } else {
        line
    };
    let end = if valid {
        line.saturating_add(CONTEXT_BELOW).min(last)
    } else {
        line
    };
    let mut result = format!("Проблемная строка: {file}:{line}.");
    if let Some((project_url, _)) = mr["web_url"]
        .as_str()
        .and_then(|u| u.rsplit_once("/-/merge_requests/"))
    {
        if valid && !sha.is_empty() {
            let path = file
                .split('/')
                .map(crate::gitlab::handlers::repo::encode_segment)
                .collect::<Vec<_>>()
                .join("/");
            let sha = crate::gitlab::handlers::repo::encode_segment(sha);
            result.push_str(&format!(" [Открыть строки {start}–{end}]({project_url}/-/blob/{sha}/{path}#L{start}-{end})."));
        }
    }
    if sha.is_empty() {
        result.push_str(
            "\n\n_SHA прочитанной версии неизвестен; ссылка на другую версию не подставляется._",
        );
    }
    if valid {
        // Indented code cannot be closed by backticks embedded in source.
        result.push_str("\n\nФрагмент проверенной версии (секреты скрыты):\n\n");
        for number in start..=end {
            let masked = redactor.mask(lines[(number - first) as usize]);
            result.push_str(&format!("    {number}: {}\n", masked.text));
        }
    } else {
        result.push_str("\n\n_Точный фрагмент получить не удалось: источник недоступен, неоднозначен или не содержит указанную строку._");
    }
    result
}

/// `agr:review-line-position`: фрагмент InFile берётся из прочитанного артефакта.
/// При нескольких версиях без однозначного evidence не угадываем источник.
fn file_source<'a>(
    registry: &'a Registry,
    comment: &review::Comment,
) -> Option<&'a crate::evidence::Artifact> {
    let matches = |item: &&crate::evidence::Artifact| matches!(&item.kind, crate::evidence::Kind::FileContent { path, .. } if path == &comment.file);
    let id = comment
        .evidence
        .split(['#', ' ', ':'])
        .next()
        .unwrap_or_default();
    if let Some(item) = registry.get(id).filter(|item| matches(item)) {
        return Some(item);
    }
    let mut sources = registry.items.iter().filter(matches);
    let first = sources.next()?;
    if sources.next().is_some() {
        None
    } else {
        Some(first)
    }
}

fn source_sha(item: &crate::evidence::Artifact) -> &str {
    let sha = item.payload["commit_id"].as_str().unwrap_or_default();
    if !sha.is_empty() {
        return sha;
    }
    if let crate::evidence::Kind::FileContent { reference, .. } = &item.kind {
        if reference.len() == 40 && reference.bytes().all(|c| c.is_ascii_hexdigit()) {
            return reference;
        }
    }
    ""
}

/// Отпечаток текста замечания без того, что говорит о месте: прежнего префикса
/// «файл:строка — », пометки о переносе и строки «Место». Одно замечание, по
/// строке оно стоит или общим комментарием, — не новое.
fn note_hash(rendered: &str) -> String {
    let text = match rendered.split_once(" — ") {
        Some((head, rest))
            if !head.contains(char::is_whitespace)
                && head.rsplit_once(':').is_some_and(|(_, n)| n.parse::<u64>().is_ok()) => rest,
        _ => rendered,
    };
    let kept: Vec<&str> = text
        .split("\n\n")
        .filter(|part| {
            !part.starts_with("_Место: ") && !(part.starts_with("_строка ") && part.contains(" вне diff;"))
        })
        .collect();
    crate::sha256_hex(&kept.join("\n\n"))
}

/// Фрагмент кода к заметке: общему комментарию всегда, заметке у строки — когда
/// она стоит не у своей строки и окошко GitLab покажет не то.
fn append_context(plan: &mut NotePlan, context: &str, inline_too: bool) {
    plan.legacy_hashes = vec![plan.body_sha256.clone(), plan.general_sha256.clone()];
    let mut targets = vec![(&mut plan.general_body, &mut plan.general_sha256)];
    if inline_too {
        targets.push((&mut plan.body, &mut plan.body_sha256));
    }
    for (body, hash) in targets {
        if let Some((rendered, label)) = body.rsplit_once("\n\n<!-- tb-review:") {
            // Фрагмент называет файл и строку сам.
            let rendered = rendered.rsplit_once("\n\n_Место: ").map_or(rendered, |(text, _)| text);
            let rendered = format!("{rendered}\n\n{context}");
            *hash = note_hash(review::without_note_heading(rendered.trim_end()));
            *body = format!("{rendered}\n\n<!-- tb-review:{label}");
        }
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "blocker" => 0,
        "major" => 1,
        "minor" => 2,
        _ => 3,
    }
}

/// Отсев дублей: заметка с тем же хешем текста уже стоит в MR — повтор не нужен
/// (`agr:review-publish`, рестарт не дублирует). Проверяются обе формы: заметка
/// к строке могла в прошлый раз не встать на позицию и уйти общим комментарием
/// (`note_fell_back`) — тогда в MR стоит её общий текст.
pub fn drop_duplicates(
    plans: Vec<NotePlan>,
    existing_body_hashes: &std::collections::BTreeSet<String>,
) -> (Vec<NotePlan>, usize) {
    let mut kept = Vec::new();
    let mut skipped = 0;
    for plan in plans {
        if existing_body_hashes.contains(&plan.body_sha256)
            || existing_body_hashes.contains(&plan.general_sha256)
            || plan
                .legacy_hashes
                .iter()
                .any(|hash| existing_body_hashes.contains(hash))
        {
            skipped += 1;
        } else {
            kept.push(plan);
        }
    }
    (kept, skipped)
}

/// Обсуждения приходят массивом или объектом со списком — оба варианта валидны.
pub fn discussion_list(discussions: &Value) -> Vec<&Value> {
    discussions
        .as_array()
        .map(|list| list.iter().collect())
        .or_else(|| {
            discussions
                .get("discussions")
                .and_then(Value::as_array)
                .map(|list| list.iter().collect())
        })
        .unwrap_or_default()
}

/// Хеши заметок ревьювера из текущих обсуждений MR.
pub fn existing_note_hashes(
    discussions: &Value,
    bot_login: &str,
) -> std::collections::BTreeSet<String> {
    let mut hashes = std::collections::BTreeSet::new();
    let list = discussion_list(discussions);
    for discussion in list {
        let Some(notes) = discussion.get("notes").and_then(Value::as_array) else {
            continue;
        };
        if !notes.iter().any(|note| {
            note.get("author")
                .and_then(|author| author.get("username"))
                .and_then(Value::as_str)
                .is_some_and(|login| login == bot_login)
        }) {
            continue;
        }
        for note in notes {
            let Some(body) = note.get("body").and_then(Value::as_str) else {
                continue;
            };
            let Some((rendered, _)) = body.rsplit_once("<!-- tb-review:") else {
                continue;
            };
            hashes.insert(note_hash(review::without_note_heading(rendered.trim_end())));
        }
    }
    hashes
}

/// Открыт ли MR для публикации (`req:review-publish`): заметки, вопрос и
/// request changes в слитом или закрытом MR — шум о уже решённом коде.
pub fn mr_allows_publish(mr: &Value) -> bool {
    mr.get("state").and_then(Value::as_str) == Some("opened")
}

/// Тело заметки-вопроса в MR (`req:review-publish`, решение пользователя):
/// первый блокирующий вопрос ревью автор увидит в GitLab. Метка ревью делает тред
/// своим — для реакций и дедупа.
pub fn question_note_body(question: &str, label: &str) -> String {
    format!(
        "❓ {question}\n\n_Блокирующий вопрос ревью — ответить можно здесь._\n\n{label}"
    )
}

/// Маркеры явного повтора: модель сама признала, что замечание уже стояло
/// («осталось с прошлого ревью»). Тогда ищем открытый свой тред в любом файле
/// и достаточно пересечения слов — перефразирование и смена файла дубля не
/// должны упускать его.
const REPEAT_MARKERS: &[&str] = &[
    "осталось с прошлого",
    "то же замечание",
    "прошлое ревью",
    "уже замечал",
    "повтор прошлого",
    "не исправлено",
    "не устранено",
    "not addressed",
    "status of the previous",
    "update on the previous",
    "follow-up on my prior",
    "follow-up on the previous",
];

/// Слова 5+ символов текста заметки без метки прогона.
fn finding_words(text: &str) -> std::collections::BTreeSet<String> {
    text.split("<!-- tb-review:")
        .next()
        .unwrap_or_default()
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| w.chars().count() >= 5)
        .map(str::to_string)
        .collect()
}

/// Id обсуждений GitLab, названные в тексте замечания: шестнадцатеричные слова
/// от 8 символов (модель пишет «Status of the previous remark (fedcba98)»).
/// Совпадение с настоящим тредом проверяет вызывающий: слово — лишь префикс id.
fn thread_id_references(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| (8..=40).contains(&w.len()) && w.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_lowercase)
        .collect()
}

fn same_wording(
    mine: &std::collections::BTreeSet<String>,
    theirs: &std::collections::BTreeSet<String>,
    repeats: bool,
) -> Option<usize> {
    let common = mine.intersection(theirs).count();
    let smaller = mine.len().min(theirs.len());
    let pass = if repeats {
        common >= 3
    } else {
        common >= 3 && common * 10 >= smaller * 4
    };
    pass.then_some(common)
}

fn first_note(discussion: &Value) -> Option<&Value> {
    discussion
        .get("notes")
        .and_then(Value::as_array)
        .and_then(|notes| notes.first())
}

fn note_author(note: &Value) -> Option<&str> {
    note.get("author")
        .and_then(|a| a.get("username"))
        .and_then(Value::as_str)
}

/// Свой открытый тред с тем же выводом. Тред, id которого назван в тексте
/// замечания, — сразу, без сравнения слов. Иначе слова 5+ символов: явный повтор
/// (маркер `REPEAT_MARKERS`) — в любом файле и по пересечению слов; иначе — в
/// том же файле и не менее 40% меньшего набора (перефразирование). Возвращает
/// id треда с наибольшим пересечением.
pub fn open_own_thread_with_same_finding(
    discussions: &Value,
    bot_login: &str,
    comment: &review::Comment,
) -> Option<String> {
    let mine = finding_words(&comment.text);
    if mine.is_empty() {
        return None;
    }
    let references = thread_id_references(&comment.text);
    let repeats = {
        let lower = comment.text.to_lowercase();
        REPEAT_MARKERS.iter().any(|marker| lower.contains(marker))
    };
    let mut best: Option<(usize, String)> = None;
    for discussion in discussion_list(discussions) {
        let Some(first) = first_note(discussion) else {
            continue;
        };
        let own = note_author(first) == Some(bot_login);
        let open = first.get("resolved").and_then(Value::as_bool) == Some(false);
        if !(own && open) {
            continue;
        }
        let id = discussion.get("id").and_then(Value::as_str);
        if let Some(id) = id {
            if references.iter().any(|prefix| id.starts_with(prefix.as_str())) {
                return Some(id.to_string());
            }
        }
        let same_file = first
            .get("position")
            .and_then(|p| p.get("new_path"))
            .and_then(Value::as_str)
            == Some(comment.file.as_str());
        // Явный повтор ищется в любом файле (модель могла привязать к соседнему);
        // без маркера — только тот же файл.
        if !repeats && !same_file {
            continue;
        }
        let theirs = finding_words(first.get("body").and_then(Value::as_str).unwrap_or_default());
        if let Some(common) = same_wording(&mine, &theirs, repeats) {
            if best.as_ref().is_none_or(|(best_common, _)| common > *best_common) {
                if let Some(id) = id {
                    best = Some((common, id.to_string()));
                }
            }
        }
    }
    best.map(|(_, id)| id)
}

/// Свой тред, который человек закрыл, не приняв замечания (`req:review-publish`):
/// автор ответил и не признал его («намеренное решение», «ничего не менялось»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DismissedThread {
    pub id: String,
    pub file: String,
    /// Начало заметки бота.
    pub head: String,
    /// Полный текст заметки бота без метки прогона: по нему ищется повтор.
    pub body: String,
    /// Первый ответ человека, усечённый.
    pub reply: String,
}

/// Закрытые людьми свои треды с ответом, не признающим замечание. «Человек» — любой
/// участник, не бот: ответ автора MR и коллеги-ревьюера читаются одинаково
/// (`req:review-dedup`: «закрытый человеком»). Закрыл бот,
/// ответов нет или есть признак согласия («исправил», `fixed`) — не такой тред:
/// там замечание принято, а новое по тому же месту — следующая находка.
pub fn dismissed_own_threads(discussions: &Value, bot_login: &str) -> Vec<DismissedThread> {
    let mut threads = Vec::new();
    for discussion in discussion_list(discussions) {
        let Some(notes) = discussion.get("notes").and_then(Value::as_array) else {
            continue;
        };
        let Some(first) = notes.first() else {
            continue;
        };
        if note_author(first) != Some(bot_login)
            || first.get("system").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let resolved = notes
            .iter()
            .any(|note| note.get("resolved").and_then(Value::as_bool) == Some(true));
        let resolver = notes
            .iter()
            .find_map(|note| note.pointer("/resolved_by/username").and_then(Value::as_str))
            .unwrap_or_default();
        if !resolved || resolver.is_empty() || resolver == bot_login {
            continue;
        }
        let applied = notes.iter().any(|note| {
            note.get("suggestions")
                .and_then(Value::as_array)
                .is_some_and(|list| {
                    list.iter()
                        .any(|s| s.get("applied").and_then(Value::as_bool) == Some(true))
                })
        });
        let replies: Vec<&str> = notes
            .iter()
            .skip(1)
            .filter(|note| {
                note.get("system").and_then(Value::as_bool) != Some(true)
                    && note_author(note) != Some(bot_login)
            })
            .filter_map(|note| note.get("body").and_then(Value::as_str))
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .collect();
        if applied || replies.is_empty() || replies.iter().any(|r| crate::review_stats::reply_agrees(r)) {
            continue;
        }
        let (Some(id), Some(body)) = (
            discussion.get("id").and_then(Value::as_str),
            first.get("body").and_then(Value::as_str),
        ) else {
            continue;
        };
        let body = body.split("<!-- tb-review:").next().unwrap_or_default().trim();
        threads.push(DismissedThread {
            id: id.to_string(),
            file: first
                .get("position")
                .and_then(|p| p.get("new_path"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            head: body.chars().take(120).collect(),
            body: body.to_string(),
            reply: replies[0].chars().take(200).collect(),
        });
    }
    threads
}

/// Заметка бота была доказанным фактом major/blocker: «**MAJOR** (факт) — …». Метка стоит в начале
/// отрисованного замечания, но перед ней бывает префикс: «_строка N вне diff; … привязано к ней_»
/// (перенесённая заметка) или «файл:строка — » (общий комментарий), поэтому ищется в начале текста.
fn was_proven_fact(text: &str) -> bool {
    let early: String = review::without_note_heading(text).chars().take(300).collect();
    early.contains("**MAJOR** (факт)") || early.contains("**BLOCKER** (факт)")
}

/// Закрытый человеком тред с тем же выводом: замечание уже получило «нет» от
/// автора, поднимать его заново на соседней строке — шум («намеренное
/// решение», а следующий прогон повторил). Тот же файл и то же пересечение слов,
/// что у открытого треда; или id треда назван в тексте. Доказанный вывод — факт
/// уровня major/blocker — тредом, где автор отклонил догадку, не гасится: отклонённая
/// догадка не должна молча заглушать находку с доказательством. Если же автор
/// отклонил сам доказанный факт major/blocker, повтор — прежний шум и гасится
/// (`req:review-dedup`).
pub fn dismissed_thread_with_same_finding(
    discussions: &Value,
    bot_login: &str,
    comment: &review::Comment,
) -> Option<String> {
    let proven = comment.kind == "fact" && matches!(comment.severity.as_str(), "blocker" | "major");
    let mine = finding_words(&comment.text);
    if mine.is_empty() {
        return None;
    }
    let references = thread_id_references(&comment.text);
    let mut best: Option<(usize, String)> = None;
    for thread in dismissed_own_threads(discussions, bot_login) {
        // Автор отклонил догадку, а не доказательство: доказанный вывод её не гасит.
        if proven && !was_proven_fact(&thread.body) {
            continue;
        }
        if references.iter().any(|prefix| thread.id.starts_with(prefix.as_str())) {
            return Some(thread.id);
        }
        if thread.file != comment.file {
            continue;
        }
        if let Some(common) = same_wording(&mine, &finding_words(&thread.body), false) {
            if best.as_ref().is_none_or(|(best_common, _)| common > *best_common) {
                best = Some((common, thread.id));
            }
        }
    }
    best.map(|(_, id)| id)
}

/// Относится ли предлагаемый код к якорной строке: делит с ней хотя бы одно
/// слово (3+ символов). Строки нет в прочитанном — не мешаем.
pub fn suggestion_fits_line(suggestion: &str, anchored: Option<&str>) -> bool {
    let Some(anchored) = anchored else {
        return true;
    };
    let words = |text: &str| -> std::collections::BTreeSet<String> {
        text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| w.chars().count() >= 3)
            .map(str::to_string)
            .collect()
    };
    let line = words(anchored);
    line.is_empty() || !line.is_disjoint(&words(suggestion))
}

/// Есть ли свой вопрос ревью без ответа человека (`req:review-publish`): после
/// последней своей заметки-вопроса («❓» и метка ревью) нет несистемной заметки
/// другого автора. Дедуп по хешу текста модель обходила перефразированием.
pub fn has_unanswered_own_question(discussions: &Value, bot_login: &str) -> bool {
    let (mut last_question, mut last_human): (Option<&str>, Option<&str>) = (None, None);
    for discussion in discussion_list(discussions) {
        let Some(notes) = discussion.get("notes").and_then(Value::as_array) else {
            continue;
        };
        for note in notes {
            let Some(at) = note.get("created_at").and_then(Value::as_str) else {
                continue;
            };
            if note.get("system").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            let own = note
                .get("author")
                .and_then(|a| a.get("username"))
                .and_then(Value::as_str)
                == Some(bot_login);
            let body = note.get("body").and_then(Value::as_str).unwrap_or_default();
            if own {
                if review::without_note_heading(body).starts_with('❓') && body.contains("<!-- tb-review:") {
                    last_question = last_question.max(Some(at));
                }
            } else {
                last_human = last_human.max(Some(at));
            }
        }
    }
    match (last_question, last_human) {
        (Some(question), Some(human)) => human < question,
        (Some(_), None) => true,
        _ => false,
    }
}

pub struct PublishOutcome {
    pub posted: usize,
    pub skipped: usize,
    pub resolved: usize,
    /// Заметки, снятые часовым лимитом: без строки в сводке они терялись
    /// молча — человек видел только провалы отправки.
    pub hour_dropped: usize,
    /// Не вставшие заметки: провал виден человеку в сводке, не только в журнале.
    pub failed: usize,
    /// MR уже не открыт (`merged`/`closed`): публикация пропущена целиком,
    /// сводка скажет об этом, request changes не спрашивается.
    pub mr_state: Option<String>,
}

/// Строка о провалах для сводки людям (`agr:review-summary`): без
/// неё замечание теряется до чтения журнала.
pub fn failures_line(failed: usize, hour_dropped: usize) -> Option<String> {
    let mut parts = Vec::new();
    if failed > 0 {
        parts.push(format!(
            "не опубликовано заметок: {failed} — ошибки в журнале (note_failed)"
        ));
    }
    if hour_dropped > 0 {
        parts.push(format!(
            "снято часовым лимитом заметок: {hour_dropped} (note_hour_limited)"
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// Публикация: заметки к строкам, закрытие своих исправленных замечаний прошлого
/// круга. Итог ревью — сводка людям (`agr:review-summary`), не
/// комментарий в MR.
/// Параметры публикации — весь контекст заметки; группировать их в структуру
/// раньше времени не хочется.
#[allow(clippy::too_many_arguments)]
pub async fn publish_review(
    gitlab: &Gitlab,
    store: &Store,
    role: &str,
    run: i64,
    review_id: &str,
    report: &ReviewReport,
    mr: &Value,
    registry: &Registry,
    max_notes: usize,
    notes_per_hour: usize,
    bot_login: &str,
    redactor: &crate::redact::Redactor,
) -> Result<PublishOutcome, String> {
    let project = mr
        .get("project_id")
        .and_then(Value::as_i64)
        .map(|id| id.to_string())
        .unwrap_or_default();
    let iid = mr
        .get("iid")
        .and_then(Value::as_i64)
        .map(|id| id.to_string())
        .unwrap_or_default();
    // Слитый или закрытый MR публикацию не принимает (`req:review-publish`).
    // Состояние свежее: объект MR прочитан до цикла модели, за прогон MR могли
    // смёржить; ошибка чтения состояния публикацию не блокирует.
    let mut head_unchanged = false;
    if let Ok(mr_now) = gitlab
        .call(
            "get_merge_request",
            &json!({"project_id": project, "merge_request_iid": iid}),
        )
        .await
    {
        head_unchanged = mr_now.get("sha") == mr.get("sha");
        if !mr_allows_publish(&mr_now) {
            let state = mr_now
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            store.log(crate::store::LogEntry {
                kind: "publish_skipped_state",
                role,
                run: Some(run),
                data: json!({"state": state}),
            });
            return Ok(PublishOutcome {
                posted: 0,
                skipped: 0,
                resolved: 0,
                hour_dropped: 0,
                failed: 0,
                mr_state: Some(state),
            });
        }
    }
    let discussions = crate::run::read_discussions(gitlab, &project, &iid).await?;
    let existing = existing_note_hashes(&discussions, bot_login);
    // `req:review-publish`: то же замечание другими словами уже стоит открытым
    // тредом — новая заметка не нужна (повторы одного вывода с
    // растущей severity). Модель сама covered_by не ставит.
    let mut deduped_report = report.clone();
    for (index, comment) in deduped_report.comments.iter_mut().enumerate() {
        if comment.covered_by.is_none() {
            if let Some(thread) = open_own_thread_with_same_finding(&discussions, bot_login, comment) {
                store.log(crate::store::LogEntry {
                    kind: "note_deduped",
                    role,
                    run: Some(run),
                    data: json!({"comment": index, "thread": thread}),
                });
                comment.covered_by = Some(thread);
            } else if let Some(thread) =
                dismissed_thread_with_same_finding(&discussions, bot_login, comment)
            {
                store.log(crate::store::LogEntry {
                    kind: "note_dismissed",
                    role,
                    run: Some(run),
                    data: json!({"comment": index, "thread": thread}),
                });
                comment.covered_by = Some(thread);
            }
        }
    }
    let report = &deduped_report;
    // Повторное ревью читает diff только нового пуша: строки остального MR
    // берутся из его diff, иначе замечание уходит без окошка с кодом.
    let mut anchors = registry.clone();
    let missing: Vec<String> = report
        .comments
        .iter()
        .filter(|c| c.covered_by.is_none() && registry.nearest_diff_line(&c.file, c.line) != Some(c.line))
        .map(|c| c.file.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if head_unchanged && !missing.is_empty() {
        let args = json!({"project_id": project, "merge_request_iid": iid, "file_paths": missing});
        match gitlab.call("get_merge_request_file_diff", &args).await {
            Ok(diffs) => {
                anchors.register("get_merge_request_file_diff", &args, diffs);
            }
            Err(error) => store.log(crate::store::LogEntry {
                kind: "note_anchor_unread",
                role,
                run: Some(run),
                data: json!({"error": error}),
            }),
        }
    }
    let registry = &anchors;
    let mut plans =
        plan_notes_with_sources(report, registry, mr.get("diff_refs"), review_id, max_notes);
    let mut files = std::collections::BTreeMap::new();
    for (comment, plan) in &mut plans {
        let seen = registry.location_for_evidence(&comment.evidence, &comment.file, comment.line);
        if seen == LineSeen::DiffNew {
            continue;
        }
        if seen == LineSeen::InFile {
            let source = file_source(registry, comment);
            let sha = source.map(source_sha).unwrap_or_default();
            let context = source_context(
                mr,
                &comment.file,
                comment.line,
                sha,
                source.map(|item| &item.payload),
                redactor,
            );
            // Своя строка той же версии видна в окошке GitLab.
            let shown = sha == mr["diff_refs"]["head_sha"].as_str().unwrap_or_default()
                && plan.position.as_ref().is_some_and(|p| p["new_line"] == comment.line);
            append_context(plan, &context, !shown);
            continue;
        }
        let side = if seen == LineSeen::DiffOld {
            "base_sha"
        } else {
            "head_sha"
        };
        let sha = mr["diff_refs"][side].as_str().unwrap_or_default();
        let key = (comment.file.clone(), sha.to_string());
        if !files.contains_key(&key) && !sha.is_empty() {
            let result = gitlab
                .call(
                    "get_file_contents",
                    &json!({
                        "project_id": project, "file_path": comment.file, "ref": sha
                    }),
                )
                .await
                .ok();
            files.insert(key.clone(), result);
        }
        let payload = files.get(&key).and_then(Option::as_ref);
        let context = source_context(mr, &comment.file, comment.line, sha, payload, redactor);
        append_context(plan, &context, true);
    }
    let (plans, skipped) =
        drop_duplicates(plans.into_iter().map(|(_, plan)| plan).collect(), &existing);

    let hour_budget = notes_per_hour.saturating_sub(store.notes_last_hour());
    let mut hour_dropped = plans.len().saturating_sub(hour_budget);
    if hour_dropped > 0 {
        store.log(crate::store::LogEntry {
            kind: "note_hour_limited",
            role,
            run: Some(run),
            data: json!({"dropped": hour_dropped}),
        });
    }
    let mut posted = 0usize;
    let mut failed = 0usize;

    for plan in plans.into_iter().take(hour_budget) {
        // Линейная заметка, чью позицию GitLab не принял, уходит общим
        // комментарием со ссылкой файл:строка — замечание не теряется.
        let mut call = if let Some(position) = &plan.position {
            gitlab.call(
                "create_merge_request_thread",
                &json!({"project_id": project, "merge_request_iid": iid, "body": plan.body, "position": position}),
            )
            .await
        } else {
            Err("нет позиции".to_string())
        };
        if let Err(line_error) = &call {
            if plan.position.is_some() {
                store.log(crate::store::LogEntry {
                    kind: "note_fell_back",
                    role,
                    run: Some(run),
                    data: json!({"reason": line_error}),
                });
            }
            call = gitlab
                .call(
                    "create_merge_request_note",
                    &json!({"project_id": project, "merge_request_iid": iid, "body": plan.general_body}),
                )
                .await;
        }
        match call {
            Ok(_) => {
                posted += 1;
                store.log(crate::store::LogEntry {
                    kind: "note_posted",
                    role,
                    run: Some(run),
                    data: json!({"sha256": plan.body_sha256, "line_note": plan.position.is_some()}),
                });
            }
            Err(error) => {
                failed += 1;
                store.log(crate::store::LogEntry {
                    kind: "note_failed",
                    role,
                    run: Some(run),
                    data: json!({"error": error}),
                });
            }
        }
    }

    // Первый блокирующий вопрос — заметкой в MR (`req:review-publish`): автор
    // замечания может не быть в чате; тред со меткой ревью свой, ответ автора
    // в нём поднимет реакцию. Дедуп тот же, что у заметок: хеш текста до метки.
    if let Some(question) = report
        .questions_for_humans
        .iter()
        .find(|question| question.blocking)
    {
        let label = review::review_label(review_id);
        let body = format!("{}{}", review::note_heading(&question.title), question_note_body(&question.question, &label));
        let head = body
            .rsplit_once("<!-- tb-review:")
            .map(|(head, _)| head.trim_end())
            .unwrap_or(body.as_str());
        let question_hash = crate::sha256_hex(review::without_note_heading(head));
        if existing.contains(&question_hash) {
            store.log(crate::store::LogEntry {
                kind: "question_skipped",
                role,
                run: Some(run),
                data: json!({"reason": "вопрос уже стоит в MR"}),
            });
        } else if has_unanswered_own_question(&discussions, bot_login) {
            store.log(crate::store::LogEntry {
                kind: "question_skipped",
                role,
                run: Some(run),
                data: json!({"reason": "прошлый вопрос ревью без ответа человека"}),
            });
        } else if posted < hour_budget {
            match gitlab
                .call(
                    "create_merge_request_note",
                    &json!({"project_id": project, "merge_request_iid": iid, "body": body}),
                )
                .await
            {
                Ok(_) => {
                    posted += 1;
                    store.log(crate::store::LogEntry {
                        kind: "question_posted",
                        role,
                        run: Some(run),
                        data: json!({"sha256": question_hash}),
                    });
                }
                Err(error) => {
                    failed += 1;
                    store.log(crate::store::LogEntry {
                        kind: "question_failed",
                        role,
                        run: Some(run),
                        data: json!({"error": error}),
                    });
                }
            }
        } else {
            hour_dropped += 1;
            store.log(crate::store::LogEntry {
                kind: "note_hour_limited",
                role,
                run: Some(run),
                data: json!({"dropped": 1, "reason": "блокирующий вопрос снят часовым лимитом"}),
            });
        }
    }

    // Итог ревью — сводка людям, не комментарий в MR
    // (`agr:review-summary`): заметки уже стоят на строках.

    // Свои исправленные замечания прошлого круга ревьювер закрывает сам.
    let mut resolved = 0usize;
    let own_ids = own_discussion_ids(&discussions, bot_login);
    for previous in &report.previous_comments {
        if previous.status != "fixed" {
            continue;
        }
        if !own_ids.contains(&previous.discussion_id) {
            store.log(crate::store::LogEntry {
                kind: "resolve_skipped",
                role,
                run: Some(run),
                data: json!({"discussion": previous.discussion_id, "reason": "не наше обсуждение"}),
            });
            continue;
        }
        match gitlab
            .call(
                "resolve_merge_request_thread",
                &json!({"project_id": project, "merge_request_iid": iid, "discussion_id": previous.discussion_id, "resolved": true}),
            )
            .await
        {
            Ok(_) => resolved += 1,
            Err(error) => store.log(crate::store::LogEntry { kind: "resolve_failed", role, run: Some(run), data: json!({"error": error}) }),
        }
    }

    Ok(PublishOutcome {
        posted,
        failed,
        skipped,
        resolved,
        hour_dropped,
        mr_state: None,
    })
}

fn own_discussion_ids(discussions: &Value, bot_login: &str) -> std::collections::BTreeSet<String> {
    let mut ids = std::collections::BTreeSet::new();
    let list = discussion_list(discussions);
    for discussion in list {
        let own = discussion
            .get("notes")
            .and_then(Value::as_array)
            .is_some_and(|notes| {
                notes.iter().any(|note| {
                    note.get("author")
                        .and_then(|a| a.get("username"))
                        .and_then(Value::as_str)
                        == Some(bot_login)
                })
            });
        if own {
            if let Some(id) = discussion.get("id").and_then(Value::as_str) {
                ids.insert(id.to_string());
            }
        }
    }
    ids
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::review::Comment;
    use serde_json::json;

    fn registry() -> Registry {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{
                "old_path": "src/x.rs", "new_path": "src/x.rs",
                "diff": "@@ -5,2 +5,3 @@\n ctx\n+добавленная строка\n ctx2"
            }]),
        );
        registry
    }

    fn report_with(comment: Comment) -> ReviewReport {
        serde_json::from_value(json!({
            "mr": {"id": "!42", "repo": "g/s", "title": "t"},
            "verdict": "changes_requested",
            "comments": [comment],
            "not_checked": [{"area": "exploratory", "reason": "ревьювер систему не запускает"}],
            "questions_for_humans": [{"question": "что делать?", "blocking": true}]
        }))
        .unwrap()
    }

    fn comment(file: &str, line: u64, severity: &str) -> Comment {
        Comment {
            title: String::new(),
            file: file.into(),
            line,
            kind: "fact".into(),
            severity: severity.into(),
            text: "нет проверки".into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        }
    }

    /// `agr:review-publish`: заголовок идёт перед пояснениями и путём. Дедуп и статистика
    /// одинаково узнают прежнюю заметку и новую, включая общий комментарий с контекстом.
    #[test]
    fn titles_lead_both_note_forms_without_changing_their_identity() {
        let mut report = report_with(comment("src/record.rs", 12, "major"));
        let plans = |r: &ReviewReport| plan_notes(r, &Registry::default(), None, "r1", 1).remove(0);
        let mut old = plans(&report);
        report.comments[0].title = "Устаревший\nлимит *записи*".into();
        let mut new = plans(&report);
        for plan in [&mut old, &mut new] {
            append_context(plan, "проверенный фрагмент", true);
        }
        for (before, after) in [(&old.body, &new.body), (&old.general_body, &new.general_body)] {
            assert!(after.starts_with("**Устаревший лимит \\*записи\\***\n\n"));
            assert_eq!(review::without_note_heading(after), before);
            assert_eq!(crate::review_stats::parse_note_header(after), Some(("major".into(), "fact".into())));
            let existing = existing_note_hashes(&json!([{"notes":[{"author":{"username":"bot"},"body":after}]}]), "bot");
            assert_eq!(drop_duplicates(vec![old.clone(), new.clone()], &existing).1, 2);
        }
    }

    /// `agr:review-line-position`: равная severity, фильтр и лимит не смещают источник.
    #[test]
    fn keeps_each_plan_bound_to_its_source_after_filtering_sorting_and_limiting() {
        let mut report = report_with(comment("first.yml", 10, "minor"));
        let mut covered = comment("covered.yml", 20, "blocker");
        covered.covered_by = Some("thread".into());
        report.comments.push(covered);
        report.comments.push(comment("urgent.yml", 30, "major"));
        report.comments.push(comment("second.yml", 40, "minor"));
        report.comments.push(comment("limited.yml", 50, "nit"));
        for note in &mut report.comments {
            note.text = format!("finding for {}", note.file);
        }
        let registry = Registry::default();
        let mut plans = plan_notes_with_sources(&report, &registry, None, "r1", 3);
        assert_eq!(
            plans
                .iter()
                .map(|(c, _)| c.file.as_str())
                .collect::<Vec<_>>(),
            vec!["urgent.yml", "first.yml", "second.yml"]
        );
        for (comment, plan) in &mut plans {
            append_context(plan, &format!("source {}:{}", comment.file, comment.line), true);
            assert!(plan.body.contains(&comment.text));
            assert!(plan
                .general_body
                .contains(&format!("source {}:{}", comment.file, comment.line)));
            assert!(plan
                .body
                .contains(&format!("source {}:{}", comment.file, comment.line)));
            assert!(report
                .comments
                .iter()
                .any(|original| std::ptr::eq(original, *comment)));
        }
        assert!(plan_notes_with_sources(&report, &registry, None, "r1", 0).is_empty());
    }

    /// `agr:review-line-position`: evidence выбирает прочитанную версию, не head MR.
    #[test]
    fn infile_context_uses_the_evidence_commit_and_content() {
        let mut registry = Registry::default();
        let evidence = registry.register(
            "get_file_contents",
            &json!({"file_path":"x.yml", "ref":"main"}),
            json!({"commit_id":"read-sha", "content":"alpha: old"}),
        );
        registry.register(
            "get_file_contents",
            &json!({"file_path":"x.yml", "ref":"head"}),
            json!({"commit_id":"head-sha", "content":"unrelated: new"}),
        );
        let mut note = comment("x.yml", 1, "minor");
        note.evidence = format!("{evidence}#L1");
        let source = file_source(&registry, &note).unwrap();
        let context = source_context(
            &json!({"web_url":"http://gitlab/project/-/merge_requests/1"}),
            &note.file,
            note.line,
            source_sha(source),
            Some(&source.payload),
            &crate::redact::Redactor::new(vec![]),
        );
        assert!(context.contains("/-/blob/read-sha/x.yml#L1-1"));
        assert!(context.contains("alpha: old"));
        assert!(!context.contains("head-sha"));
        assert!(!context.contains("unrelated"));
        note.evidence = "ev-unknown".into();
        assert!(
            file_source(&registry, &note).is_none(),
            "multiple versions must not be guessed"
        );
    }

    /// `agr:review-line-position`: неизвестный SHA не подменяется текущим head.
    #[test]
    fn infile_without_a_commit_keeps_the_snapshot_but_does_not_invent_a_link() {
        let mut registry = Registry::default();
        registry.register(
            "get_file_contents",
            &json!({"file_path":"x.yml", "ref":"main"}),
            json!({"content":"alpha"}),
        );
        let note = comment("x.yml", 1, "minor");
        let source = file_source(&registry, &note).unwrap();
        assert_eq!(source_sha(source), "");
        let mr = json!({"web_url":"http://gitlab/project/-/merge_requests/1"});
        let context = source_context(
            &mr,
            &note.file,
            note.line,
            source_sha(source),
            Some(&source.payload),
            &crate::redact::Redactor::new(vec![]),
        );
        assert!(context.contains("alpha"));
        assert!(context.contains("SHA прочитанной версии неизвестен"));
        assert!(!context.contains("/-/blob/"));
    }

    /// `agr:review-publish`: обновление рендера не дублирует старые комментарии.
    #[test]
    fn enriched_notes_match_legacy_inline_and_general_comments() {
        let report = report_with(comment("outside.rs", 280, "minor"));
        let old = plan_notes(&report, &registry(), None, "r-old", 10);
        let mut new = plan_notes(&report, &registry(), None, "r-new", 10);
        append_context(&mut new[0], "source context", true);
        for body in [&old[0].body, &old[0].general_body] {
            let existing = existing_note_hashes(
                &json!([{"notes":[{"author":{"username":"bot"},"body":body}]}]),
                "bot",
            );
            assert_eq!(drop_duplicates(new.clone(), &existing).1, 1);
        }
        let unrelated = std::collections::BTreeSet::from(["unrelated".into()]);
        assert_eq!(drop_duplicates(new, &unrelated).1, 0);
    }

    /// `agr:review-line-position`: нулевая строка не получает невалидный URL.
    #[test]
    fn zero_line_has_no_source_link() {
        let context = source_context(
            &json!({"web_url":"http://gitlab/project/-/merge_requests/1"}),
            "x.yml",
            0,
            "head",
            Some(&json!({"content":"alpha"})),
            &crate::redact::Redactor::new(vec![]),
        );
        assert!(!context.contains("#L0"));
        assert!(!context.contains("/-/blob/"));
        assert!(context.contains("строка не указана"));
    }

    /// `agr:review-line-position`: фрагмент показывает точное место, не якорь.
    #[test]
    fn relocated_note_contains_masked_source_and_pinned_link() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path":"a b.yml", "new_path":"a b.yml", "diff":"@@ -1 +1 @@\n+anchor"}]),
        );
        let report = report_with(comment("a b.yml", 5, "major"));
        let refs = json!({"base_sha":"base", "head_sha":"head", "start_sha":"start"});
        let mut plans = plan_notes(&report, &registry, Some(&refs), "r1", 10);
        let payload = json!({"encoding":"utf8", "content":"one\ntwo\nthree\nfour\nalpha: known-secret\nsix\n```\neight"});
        let context = source_context(
            &json!({"web_url":"http://gitlab/project/-/merge_requests/1"}),
            "a b.yml",
            5,
            "head",
            Some(&payload),
            &crate::redact::Redactor::new(vec!["known-secret".into()]),
        );
        append_context(&mut plans[0], &context, true);
        let plan = &plans[0];
        assert_eq!(plan.position.as_ref().unwrap()["new_line"], 1);
        assert!(plan.body.contains("    5: alpha: [СЕКРЕТ]"));
        assert!(!plan.body.contains("known-secret"));
        assert!(plan.body.contains("/-/blob/head/a%20b.yml#L2-8"));
        assert!(plan.body.contains("    7: ```"));
        assert!(plan.body.contains("    8: eight"));
        assert!(!plan.body.contains("    1: one"));
        assert!(plan.general_body.contains(&context));
        let existing = existing_note_hashes(
            &json!([{"notes":[{"author":{"username":"bot"},"body":plan.body}]}]),
            "bot",
        );
        assert_eq!(drop_duplicates(plans.clone(), &existing).1, 1);
        let existing = existing_note_hashes(
            &json!([{"notes":[{"author":{"username":"bot"},"body":plan.general_body}]}]),
            "bot",
        );
        assert_eq!(drop_duplicates(plans, &existing).1, 1);
    }

    /// `agr:review-line-position`: недоступный файл не заменяется чужим кодом.
    #[test]
    fn missing_or_out_of_bounds_source_has_no_line_link_or_fragment() {
        let mr = json!({"web_url":"http://gitlab/project/-/merge_requests/1"});
        let redactor = crate::redact::Redactor::new(vec![]);
        for payload in [
            None,
            Some(json!({"encoding":"base64", "content":"secret"})),
            Some(json!({"content":"short"})),
            Some(json!({"content":""})),
        ] {
            let context = source_context(&mr, "x.yml", 280, "base", payload.as_ref(), &redactor);
            assert!(!context.contains("/-/blob/"));
            assert!(!context.contains("Открыть строки"));
            assert!(context.contains("получить не удалось"));
            assert!(!context.contains("    280:"));
        }
        let context = source_context(
            &mr,
            "x.yml",
            1,
            "head",
            Some(&json!({"content":"alpha\nlast"})),
            &redactor,
        );
        assert!(context.contains("#L1-2"));
        assert!(context.contains("    1: alpha"));
    }

    /// `agr:review-line-position`: позиция берётся из полученного diff.
    #[test]
    fn positions_line_notes_from_the_received_diff_only() {
        let report = report_with(comment("src/x.rs", 6, "blocker"));
        let diff_refs = json!({"base_sha": "b", "start_sha": "s", "head_sha": "h"});
        let plans = plan_notes(&report, &registry(), Some(&diff_refs), "r1", 10);
        assert_eq!(plans.len(), 1);
        let position = plans[0].position.as_ref().unwrap();
        assert_eq!(position["new_line"], json!(6));
        assert_eq!(position["new_path"], json!("src/x.rs"));
        assert_eq!(position["head_sha"], json!("h"));
        assert!(plans[0].body.contains("tb-review:r1"));

        let outside = report_with(comment("src/other.rs", 100, "major"));
        let plans = plan_notes(&outside, &registry(), Some(&diff_refs), "r1", 10);
        assert!(plans[0].position.is_none());
        // Severity — первой, как у заметки у строки; место — после текста.
        assert!(review::without_note_heading(&plans[0].general_body).starts_with("**MAJOR**"));
        assert!(plans[0].general_body.contains("_Место: src/other.rs:100_"));
        assert!(plans[0].general_body.contains("tb-review:r1"));
    }

    /// `agr:review-publish`: лимит заметок на ревью держит самые важные.
    #[test]
    fn keeps_the_most_severe_notes_within_the_limit() {
        let mut report = report_with(comment("src/x.rs", 6, "nit"));
        report.comments.push(comment("src/x.rs", 6, "blocker"));
        report.comments.push(comment("src/x.rs", 6, "major"));
        let plans = plan_notes(&report, &registry(), None, "r1", 2);
        assert_eq!(plans.len(), 2);
        assert!(plans
            .iter()
            .all(|plan| plan.body.contains("BLOCKER") || plan.body.contains("MAJOR")));
    }

    /// Контекстная строка получает в позиции обе стороны; добавленная — только
    /// новую.
    #[test]
    fn context_line_positions_carry_both_sides() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "x.rs", "new_path": "x.rs", "diff": "@@ -20,3 +50,4 @@\n ctx\n-removed\n ctx2\n+added"}]),
        );
        let report = report_with(comment("x.rs", 51, "minor")); // ctx2
        let diff_refs = json!({"base_sha": "b", "start_sha": "s", "head_sha": "h"});
        let plans = plan_notes(&report, &registry, Some(&diff_refs), "r1", 10);
        let position = plans[0].position.as_ref().unwrap();
        assert_eq!(position["new_line"], json!(51));
        assert_eq!(position["old_line"], json!(22));
        assert_eq!(position["old_path"], json!("x.rs"));

        let added = report_with(comment("x.rs", 52, "minor"));
        let plans = plan_notes(&added, &registry, Some(&diff_refs), "r1", 10);
        let position = plans[0].position.as_ref().unwrap();
        assert_eq!(position["new_line"], json!(52));
        assert!(position.get("old_line").is_none());
    }

    /// `agr:review-line-position`: базовая строка сохраняет путь и сторону даже после переименования.
    #[test]
    fn anchors_base_evidence_on_removed_context_and_nearest_old_lines() {
        let mut registry = Registry::default();
        let base = registry.register("get_file_contents", &json!({"file_path":"old.rs","ref":"b"}),
            json!({"content":"line\n".repeat(60),"review_head_file":false}));
        registry.register("get_merge_request_file_diff",&json!({}),
            json!([{"old_path":"old.rs","new_path":"new.rs","diff":"@@ -10,2 +30,2 @@\n-removed\n+added\n context"}]));
        let refs = json!({"base_sha":"b","start_sha":"s","head_sha":"h"});
        for (requested, old, new) in [(10,10,None),(11,11,Some(31)),(40,11,Some(31))] {
            let mut finding = comment("old.rs",requested,"minor");
            finding.evidence = base.clone();
            let report = report_with(finding);
            let plan = plan_notes(&report,&registry,Some(&refs),"r1",1);
            let pos = plan[0].position.as_ref().unwrap();
            assert_eq!(pos["old_path"],"old.rs");
            assert_eq!(pos["new_path"],"new.rs");
            assert_eq!(pos["old_line"],old);
            assert_eq!(pos["new_line"].as_u64(),new);
            assert_eq!(plan[0].body.contains("вне diff"),requested != old);
        }
    }

    /// `agr:review-line-position`: строка прочитанного файла вне hunk (InFile) привязывается к ближайшей
    /// видимой строке diff, не к самой себе (строка 280).
    #[test]
    fn infile_lines_anchor_to_the_nearest_diff_line() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "x.rs", "new_path": "x.rs", "diff": "@@ -20,3 +50,4 @@\n ctx\n-removed\n ctx2\n+added"}]),
        );
        registry.register(
            "get_file_contents",
            &json!({"file_path": "x.rs", "ref": "main"}),
            json!({"content": vec!["line"; 300].join("\n")}),
        );
        let mut report = report_with(comment("x.rs", 280, "minor"));
        report.comments[0].title = "Потерянная запись".into();
        let diff_refs = json!({"base_sha": "b", "start_sha": "s", "head_sha": "h"});
        let plans = plan_notes(&report, &registry, Some(&diff_refs), "r1", 10);
        let position = plans[0].position.as_ref().unwrap();
        // Ближайшая видимая: 52 (добавленная), не 280.
        assert_eq!(position["new_line"], json!(52));
        assert!(plans[0].body.contains("строка 280 вне diff"));
        for body in [&plans[0].body, &plans[0].general_body] {
            assert_eq!(crate::review_stats::parse_note_header(body), Some(("minor".into(), "fact".into())));
        }
    }

    /// `agr:review-publish`: повторная публикация не дублирует уже стоящие заметки.
    #[test]
    fn skips_notes_already_standing_in_the_mr() {
        let report = report_with(comment("src/x.rs", 6, "blocker"));
        let plans = plan_notes(&report, &registry(), None, "r1", 10);
        let first = plans.clone();
        let mut existing = std::collections::BTreeSet::new();
        existing.insert(first[0].body_sha256.clone());
        let (kept, skipped) = drop_duplicates(plans, &existing);
        assert_eq!(kept.len(), 0);
        assert_eq!(skipped, 1);
    }

    /// `agr:review-publish` (`req:audit`): свёрнутое в открытый тред замечание
    /// планом заметок не становится — оно уже стоит в MR; сам отчёт текст не
    /// теряет, пропуск делает издатель.
    #[test]
    fn covered_comments_do_not_become_notes() {
        let mut report = report_with(comment("src/x.rs", 6, "blocker"));
        let mut covered = comment("src/x.rs", 6, "major");
        covered.covered_by = Some("d-открытый".into());
        report.comments.push(covered);
        let plans = plan_notes(&report, &registry(), None, "r1", 10);
        assert_eq!(
            plans.len(),
            1,
            "свёрнутое публикацией не становится, новое — становится"
        );
        assert!(plans[0].body.contains("BLOCKER"));
    }

    /// `agr:review-line-position`: diff файла, который прогон не читал, издатель
    /// берёт из MR сам, и замечание встаёт к своей строке без пометок о переносе.
    #[tokio::test]
    async fn anchors_a_note_whose_diff_the_run_did_not_read() {
        let posts = crate::tools::tests::Posts::default();
        let gitlab = crate::tools::tests::gitlab_fixture_posting(
            |path, query| {
                if path.ends_with("/merge_requests/5") {
                    Some(json!({"iid":5,"state":"opened","sha":"h"}))
                } else if path.ends_with("/discussions") {
                    Some(json!([]))
                } else if path.ends_with("/diffs") {
                    let first = query.iter().any(|(k, v)| k == "page" && v == "1");
                    Some(if first {
                        json!([{"new_path":"REQ.md","old_path":"REQ.md",
                            "diff":"@@ -1,1 +1,3 @@\n a\n+b\n+c\n"}])
                    } else {
                        json!([])
                    })
                } else {
                    None
                }
            },
            Some(posts.clone()),
        );
        let mut registry = Registry::default();
        registry.register(
            "get_file_contents",
            &json!({"file_path":"REQ.md","ref":"h"}),
            json!({"file_path":"REQ.md","content":"a\nb\nc\n","commit_id":"h"}),
        );
        let report = report_with(comment("REQ.md", 2, "minor"));
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("p.db")).unwrap();
        let mr = json!({"project_id":7,"iid":5,"sha":"h",
            "diff_refs":{"base_sha":"b","start_sha":"s","head_sha":"h"}});
        let redactor = crate::redact::Redactor::new(vec![]);
        publish_review(&gitlab, &store, "reviewer", 1, "r1", &report, &mr, &registry, 10, 10, "bot", &redactor)
            .await
            .unwrap();

        let posts = posts.lock().unwrap();
        let (path, body) = &posts[0];
        assert!(path.ends_with("/discussions"), "{path}");
        assert_eq!(body["position"]["new_line"], 2);
        let text = body["body"].as_str().unwrap();
        assert!(!text.contains("вне diff") && !text.contains("Проблемная строка"), "{text}");
    }

    /// `agr:review-publish`: общий комментарий дедупится своим хешем — заметка
    /// вне diff и заметка, упавшая в общий комментарий фолбэком, при повторном
    /// ревью не публикуются заново.
    #[test]
    fn skips_general_comments_already_standing_in_the_mr() {
        let outside = report_with(comment("src/other.rs", 100, "major"));
        let plans = plan_notes(&outside, &registry(), None, "r1", 10);
        assert!(
            plans[0].position.is_none(),
            "фикстура — про общий комментарий"
        );
        assert_eq!(
            plans[0].general_sha256, plans[0].body_sha256,
            "место не делает замечание другим"
        );
        // Прежняя форма с файлом впереди — то же замечание.
        let text = review::without_note_heading(&plans[0].body);
        let (text, label) = text.rsplit_once("\n\n<!-- tb-review:").unwrap();
        let former = format!("src/other.rs:100 — {text}\n\n<!-- tb-review:{label}");
        let existing = existing_note_hashes(
            &json!([{"id": "d0", "notes": [{"author": {"username": "bot"}, "body": former}]}]),
            "bot",
        );
        assert!(existing.contains(&plans[0].general_sha256));
        // В MR уже стоит общий комментарий: existing читает его текст до метки.
        let discussions = json!({"discussions": [
            {"id": "d1", "notes": [
                {"author": {"username": "bot"}, "body": plans[0].general_body.clone()}
            ]}
        ]});
        let existing = existing_note_hashes(&discussions, "bot");
        let (kept, skipped) = drop_duplicates(plans, &existing);
        assert_eq!(kept.len(), 0, "дубль общего комментария отсеян");
        assert_eq!(skipped, 1);
    }

    /// `agr:review-summary`: провал публикации виден в сводке, а не только в журнале.
    #[test]
    fn publication_failures_get_a_summary_line() {
        assert!(
            failures_line(0, 0).is_none(),
            "без провалов строка не нужна"
        );
        let line = failures_line(2, 0).unwrap();
        assert!(line.contains('2') && line.contains("note_failed"));
        // Снятое лимитом — отдельная строка той же сводки, не молчаливая потеря.
        let limited = failures_line(0, 3).unwrap();
        assert!(limited.contains('3') && limited.contains("note_hour_limited"));
        let both = failures_line(1, 2).unwrap();
        assert!(both.contains("note_failed") && both.contains("note_hour_limited"));
    }

    /// `agr:review-publish`: публикация идёт только в открытый MR — слитый и
    /// закрытый уже не принимают ни заметок, ни вопросов.
    #[test]
    fn publishes_only_into_an_open_mr() {
        let opened = json!({"state": "opened"});
        assert!(mr_allows_publish(&opened));
        for closed in ["merged", "closed", "locked"] {
            assert!(
                !mr_allows_publish(&json!({"state": closed})),
                "{closed} — не открыт"
            );
        }
        assert!(
            !mr_allows_publish(&json!({})),
            "без состояния — не публикуем"
        );
    }

    /// `agr:review-publish`: блокирующий вопрос — заметка с меткой ревью; её
    /// дедуплирует тот же механизм, что и заметки к строкам.
    #[test]
    fn renders_a_blocking_question_as_a_labelled_note() {
        let label = review::review_label("r9");
        let body = question_note_body("эндпоинт уходит в v2?", &label);
        assert!(body.starts_with("❓ эндпоинт уходит в v2?"), "{body}");
        assert!(body.contains("<!-- tb-review:r9 -->"));
        // Дедуп: хеш вопроса читается из MR тем же разбором, что у заметок.
        let discussions = json!({"discussions": [
            {"id": "d1", "notes": [
                {"author": {"username": "bot"}, "body": body}
            ]}
        ]});
        let hashes = existing_note_hashes(&discussions, "bot");
        let head = body
            .rsplit_once("<!-- tb-review:")
            .map(|(head, _)| head.trim_end())
            .unwrap_or(body.as_str());
        assert!(hashes.contains(&crate::sha256_hex(head)));
        // Неблокирующих вопросов в MR не бывает.
        assert!(!body.contains("blocking"), "флаг — внутренний: {body}");
    }

    /// Хеши берутся только из своих заметок с меткой ревью.
    #[test]
    fn collects_hashes_of_own_labelled_notes_only() {
        let rendered = "**BLOCKER** (факт) — нет проверки";
        let discussions = json!({"discussions": [
            {"id": "d1", "notes": [
                {"author": {"username": "bot"}, "body": format!("{rendered}\n\n<!-- tb-review:r1 -->")}
            ]},
            {"id": "d2", "notes": [
                {"author": {"username": "someone"}, "body": format!("{rendered}\n\n<!-- tb-review:r1 -->")}
            ]}
        ]});
        let hashes = existing_note_hashes(&discussions, "bot");
        assert_eq!(hashes.len(), 1);
        assert!(hashes.contains(&crate::sha256_hex(rendered)));
    }

    /// `agr:review-publish`: request changes идёт с разрешением, привязанным к
    /// MR, SHA и хешу state+note; чужой текст или SHA сервер отклоняет.
    /// `req:review-publish`: пока на свой вопрос никто не ответил, новый не ставится.
    #[test]
    fn holds_a_new_question_while_the_last_one_is_unanswered() {
        let note = |author: &str, at: &str, body: &str, system: bool| {
            json!({"author": {"username": author}, "created_at": at, "system": system, "body": body})
        };
        let question = "❓ вопрос\n\n<!-- tb-review:r1 -->";
        let asked = json!({"discussions": [
            {"id": "a", "notes": [note("bot", "2026-11-12T10:00:00Z", question, false)]},
            {"id": "b", "notes": [note("apollon", "2026-11-12T11:00:00Z", "added 1 commit", true)]},
        ]});
        assert!(has_unanswered_own_question(&asked, "bot"));
        let titled = format!("**Граница снапшота**\n\n{question}");
        let also_asked = json!([{"notes": [note("bot", "2026-11-12T10:00:00Z", &titled, false)]}]);
        assert!(has_unanswered_own_question(&also_asked, "bot"));
        assert_eq!(existing_note_hashes(&also_asked, "bot"), existing_note_hashes(&asked, "bot"));
        let answered = json!({"discussions": [
            {"id": "a", "notes": [note("bot", "2026-11-12T10:00:00Z", question, false)]},
            {"id": "b", "notes": [note("apollon", "2026-11-12T11:00:00Z", "да, намеренно", false)]},
        ]});
        assert!(!has_unanswered_own_question(&answered, "bot"));
        assert!(!has_unanswered_own_question(&json!({"discussions": []}), "bot"));
    }

    /// `req:review-publish`: suggestion, не относящийся к якорной строке, не публикуется.
    #[test]
    fn rejects_a_suggestion_that_does_not_belong_to_the_line() {
        assert!(!suggestion_fits_line("private void onBatch(Channel ch) {", Some("            continue;")));
        assert!(!suggestion_fits_line("nextKey = 1;", Some("cachedKeys.clear();")));
        assert!(suggestion_fits_line("param.left = value;", Some("param.right = value;")));
        assert!(suggestion_fits_line("anything", None));
    }

    /// `req:review-publish`: тот же вывод другими словами — в открытый тред.
    #[test]
    fn folds_a_reworded_finding_into_the_open_own_thread() {
        let discussions = json!({"discussions": [{"id": "d1", "notes": [{
            "author": {"username": "bot"}, "resolved": false,
            "position": {"new_path": "B.java"},
            "body": "**MINOR** (факт) — В onGroupBatch переменная acc объявлена до цикла групп, значение item.acc протекает на следующие группы\n\n<!-- tb-review:r1 -->"}]}]});
        let mut comment = review::Comment {
            title: String::new(),
            file: "B.java".into(), line: 5, kind: "fact".into(), severity: "blocker".into(),
            text: "В onGroupBatch переменная acc объявлена перед циклом групп: значение item.acc протекает между группами".into(),
            evidence: String::new(), suggestion: None, covered_by: None, subject: None, area: None,
        };
        assert_eq!(open_own_thread_with_same_finding(&discussions, "bot", &comment).as_deref(), Some("d1"));
        comment.file = "Other.java".into();
        assert!(open_own_thread_with_same_finding(&discussions, "bot", &comment).is_none());
        comment.file = "B.java".into();
        comment.text = "Совсем другая находка про логирование запросов".into();
        assert!(open_own_thread_with_same_finding(&discussions, "bot", &comment).is_none());
    }

    /// `req:review-publish`: явный повтор («осталось с прошлого ревью») сворачивается
    /// в открытый тред и при другом файле — модель привязала дубль к соседнему
    /// файлу, но вывод тот же (просроченный список).
    #[test]
    fn folds_an_explicit_repeat_into_an_open_thread_in_another_file() {
        let discussions = json!({"discussions": [{"id": "d-stale", "notes": [{
            "author": {"username": "bot"}, "resolved": false,
            "position": {"new_path": "queue.rs"},
            "body": "**MINOR** (факт) — список считается просроченным по двум причинам — смена темы и пустой кеш значков. render_list для просроченного всегда пишет «содержимое списка изменилось», при второй причине список не менялся\n\n<!-- tb-review:r11 -->"}]}]});
        let comment = review::Comment {
            title: String::new(),
            file: "service.rs".into(), line: 490, kind: "fact".into(), severity: "minor".into(),
            text: "Осталось с прошлого ревью (r11, то же замечание): список считается просроченным по двум причинам — смена темы и пустой кеш. render_list для любого просроченного пишет «содержимое списка изменилось», хотя при второй причине список не менялся".into(),
            evidence: String::new(), suggestion: None, covered_by: None, subject: None, area: None,
        };
        assert_eq!(
            open_own_thread_with_same_finding(&discussions, "bot", &comment).as_deref(),
            Some("d-stale"),
            "явный повтор сворачивается в тред другого файла"
        );
    }

    fn plain_comment(file: &str, text: &str) -> review::Comment {
        review::Comment {
            title: String::new(),
            file: file.into(), line: 10, kind: "assumption".into(), severity: "minor".into(),
            text: text.into(), evidence: String::new(), suggestion: None, covered_by: None,
            subject: None, area: None,
        }
    }

    /// `req:review-publish`: статус прошлого замечания, где модель назвала id
    /// треда («Status of the previous remark (fedcba98)»), — повтор этого треда,
    /// даже когда слов в общем мало .
    #[test]
    fn folds_a_status_note_that_names_the_open_thread_id() {
        let discussions = json!({"discussions": [{"id": "fedcba9800000000000000000000000000000000", "notes": [{
            "author": {"username": "bot"}, "resolved": false,
            "position": {"new_path": "templates/theme/defaults.yaml"},
            "body": "**MINOR** (предположение) — размер, шрифт и цвет скопированы из примера другой темы\n\n<!-- tb-review:r13 -->"}]}]});
        let comment = plain_comment(
            "somewhere/else.yaml",
            "Status of the previous remark (fedcba98): unchanged, a side-by-side comparison has not been done.",
        );
        assert_eq!(
            open_own_thread_with_same_finding(&discussions, "bot", &comment).as_deref(),
            Some("fedcba9800000000000000000000000000000000")
        );
        // Префикс чужого id никого не сворачивает.
        let other = plain_comment("somewhere/else.yaml", "Status of the previous remark (deadbeef): unchanged.");
        assert_eq!(open_own_thread_with_same_finding(&discussions, "bot", &other), None);
    }

    /// `req:review-publish`: английский статус «Not addressed by the author yet»
    /// — явный повтор: сворачивается в открытый тред другого файла по словам
    #[test]
    fn folds_an_english_not_addressed_restatement_into_another_file() {
        let discussions = json!({"discussions": [{"id": "d-sum", "notes": [{
            "author": {"username": "bot"}, "resolved": false,
            "position": {"new_path": "plugins/pages/etag.py"},
            "body": "**MINOR** (предположение) — the stored \"etag\" is built from the file name and truncated to 4 bytes — a deterministic function of the name itself, so the index rendered from the filter cannot detect changed content of the file\n\n<!-- tb-review:r14 -->"}]}]});
        let comment = plain_comment(
            "templates/index.json.j2",
            "Not addressed by the author yet: confirmed by reading the filter and template — the stored 'etag' is built from the file name, a deterministic function of the name, so changed content of the file silently keeps the etag",
        );
        assert_eq!(
            open_own_thread_with_same_finding(&discussions, "bot", &comment).as_deref(),
            Some("d-sum")
        );
    }

    fn dismissed_discussion(resolved_by: &str, reply: &str) -> Value {
        json!({"discussions": [{"id": "d-seq", "notes": [
            {"author": {"username": "bot"}, "resolved": true, "resolved_by": {"username": resolved_by},
             "position": {"new_path": "worker/TaskRunner.java"},
             "body": "**MINOR** (предположение) — Перенос `lastMark = task.getMark();` в конец runTask меняет семантику: раньше метка фиксировалась до обработки, и сообщение, на котором разбор или обработчик бросил исключение, всё равно засчитывалось (пропускалось при рестарте). Теперь при исключении lastMark не продвигается, а callback `resume.mark` отдаёт lastMark+1\n\n<!-- tb-review:r15 -->"},
            {"author": {"username": "sigismund"}, "resolved": true, "body": reply}
        ]}]})
    }

    fn reraised_seq_comment() -> review::Comment {
        plain_comment(
            "worker/TaskRunner.java",
            "Предположение: перенос `lastMark = task.getMark()` в конец runTask меняет семантику: если обработчик сообщения упадёт после частичной обработки, метка не сдвинется и при рестарте сообщение будет обработано повторно (раньше метка фиксировалась до обработки), callback resume.mark отдаёт lastMark+1",
        )
    }

    /// `req:review-dedup`: тред, закрытый человеком без согласия, гасит повтор догадки и
    /// факт слабее major, но не доказанный вывод — факт major/blocker публикуется, даже
    /// если слова совпали или id закрытого треда назван в тексте.
    #[test]
    fn a_dismissed_thread_does_not_silence_a_proven_major_finding() {
        let discussions = dismissed_discussion("sigismund", "намеренное решение");
        let with = |kind: &str, severity: &str| {
            let mut comment = reraised_seq_comment();
            comment.kind = kind.into();
            comment.severity = severity.into();
            comment
        };
        for (kind, severity, silenced) in [
            ("assumption", "minor", true),
            ("assumption", "major", true),
            ("fact", "minor", true),
            ("fact", "nit", true),
            ("fact", "major", false),
            ("fact", "blocker", false),
        ] {
            assert_eq!(
                dismissed_thread_with_same_finding(&discussions, "bot", &with(kind, severity)).is_some(),
                silenced,
                "{kind}/{severity}"
            );
        }
        // Явная ссылка на настоящий hex-id закрытого треда: гасит догадку и слабый факт (ветка id),
        // но доказанный вывод — нет.
        let mut by_id = discussions.clone();
        by_id["discussions"][0]["id"] = json!("fedcba9800000000000000000000000000000000");
        let named = |kind: &str, severity: &str| {
            let mut comment = with(kind, severity);
            comment.text = "Статус прошлого замечания (fedcba98): осталось.".into();
            comment.file = "worker/TaskRunner.java".into();
            dismissed_thread_with_same_finding(&by_id, "bot", &comment)
        };
        assert_eq!(named("assumption", "minor").as_deref(), Some("fedcba9800000000000000000000000000000000"));
        assert_eq!(named("fact", "major"), None);
        // Метка факта находится и за префиксом перенесённой заметки, и у общего комментария.
        for body in [
            "_строка 12 вне diff; ближайшая строка diff: 10 — привязано к ней_\n\n**MAJOR** (факт) — перенос lastMark меняет семантику runTask",
            "worker/TaskRunner.java:12 — **BLOCKER** (факт) — перенос lastMark меняет семантику runTask",
        ] {
            let mut moved = discussions.clone();
            moved["discussions"][0]["notes"][0]["body"] = json!(body);
            assert_eq!(
                dismissed_thread_with_same_finding(&moved, "bot", &with("fact", "major")).as_deref(),
                Some("d-seq"),
                "{body}"
            );
        }
        // Автор отклонил сам доказанный факт major: его повтор — прежний шум, гасится.
        let mut proven = discussions.clone();
        let head = proven["discussions"][0]["notes"][0]["body"].as_str().unwrap().replace("**MINOR** (предположение)", "**MAJOR** (факт)");
        proven["discussions"][0]["notes"][0]["body"] = json!(head);
        assert_eq!(
            dismissed_thread_with_same_finding(&proven, "bot", &with("fact", "major")).as_deref(),
            Some("d-seq")
        );
    }

    /// `req:review-publish`: автор закрыл тред словами «намеренное решение» —
    /// то же замечание на соседней строке не публикуется на следующем прогоне.
    #[test]
    fn suppresses_a_finding_the_author_dismissed() {
        let discussions = dismissed_discussion("sigismund", "намеренное решение");
        let threads = dismissed_own_threads(&discussions, "bot");
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].id, "d-seq");
        assert_eq!(threads[0].reply, "намеренное решение");
        assert!(threads[0].head.contains("lastMark"));
        assert!(!threads[0].body.contains("tb-review"));
        assert_eq!(
            dismissed_thread_with_same_finding(&discussions, "bot", &reraised_seq_comment()).as_deref(),
            Some("d-seq")
        );
        // Другой файл — другая находка.
        let mut elsewhere = reraised_seq_comment();
        elsewhere.file = "worker/Other.java".into();
        assert_eq!(dismissed_thread_with_same_finding(&discussions, "bot", &elsewhere), None);
        // Совсем другой текст в том же файле — тоже.
        let unrelated = plain_comment("worker/TaskRunner.java", "Предположение: логирование запросов дублируется в обработчике реконнекта");
        assert_eq!(dismissed_thread_with_same_finding(&discussions, "bot", &unrelated), None);
    }

    /// `req:review-publish`: ответ-возражение («Не согласен: ложное срабатывание»)
    /// содержит «согласен», но тред отклонён автором, а не принят .
    #[test]
    fn an_objection_that_contains_a_marker_still_dismisses_the_thread() {
        for reply in ["Не согласен: это ложное срабатывание", "не исправил, так задумано"] {
            let discussions = dismissed_discussion("sigismund", reply);
            assert_eq!(dismissed_own_threads(&discussions, "bot").len(), 1, "{reply}");
            assert_eq!(
                dismissed_thread_with_same_finding(&discussions, "bot", &reraised_seq_comment()).as_deref(),
                Some("d-seq"),
                "{reply}"
            );
        }
    }

    /// `req:review-publish`: закрыто ботом, закрыто с признанием («fixed») или без
    /// ответа — тред не «отклонён автором», повторы по нему не гасятся.
    #[test]
    fn does_not_treat_accepted_or_bot_closed_threads_as_dismissed() {
        for discussions in [
            dismissed_discussion("bot", "намеренное решение"),
            dismissed_discussion("sigismund", "fixed"),
            dismissed_discussion("sigismund", "Исправил, спасибо"),
        ] {
            assert!(dismissed_own_threads(&discussions, "bot").is_empty());
            assert_eq!(
                dismissed_thread_with_same_finding(&discussions, "bot", &reraised_seq_comment()),
                None
            );
        }
        let no_reply = json!({"discussions": [{"id": "d1", "notes": [
            {"author": {"username": "bot"}, "resolved": true, "resolved_by": {"username": "sigismund"},
             "position": {"new_path": "a.rs"}, "body": "**MINOR** — текст замечания"}]}]});
        assert!(dismissed_own_threads(&no_reply, "bot").is_empty());
    }

    /// `req:review-publish`: id закрытого автором треда в тексте замечания гасит
    /// его без сравнения слов.
    #[test]
    fn suppresses_a_status_note_that_names_a_dismissed_thread() {
        let mut discussions = dismissed_discussion("sigismund", "Ничего не менялось в поведении");
        discussions["discussions"][0]["id"] = json!("abcdef1200000000000000000000000000000000");
        let comment = plain_comment("x.rs", "Update on the previous note (discussion abcdef12): still the same.");
        assert_eq!(
            dismissed_thread_with_same_finding(&discussions, "bot", &comment).as_deref(),
            Some("abcdef1200000000000000000000000000000000")
        );
    }

    /// `req:review-publish`: явный повтор, но тред уже закрыт — не сворачивается,
    /// замечание публикуется заново (состояние «осталось» — новая заметка).
    #[test]
    fn does_not_fold_a_repeat_into_a_resolved_thread() {
        let discussions = json!({"discussions": [{"id": "d1", "notes": [{
            "author": {"username": "bot"}, "resolved": true,
            "position": {"new_path": "service.rs"},
            "body": "**MINOR** — ширина колонки вшита литералом и числом отступа в шаблон, напрашивается в Config\n\n<!-- tb-review:r11 -->"}]}]});
        let comment = review::Comment {
            title: String::new(),
            file: "service.rs".into(), line: 22, kind: "fact".into(), severity: "minor".into(),
            text: "Осталось с прошлого ревью: ширина колонки вшита литералом и числом отступа, в конфиг Config не перенесено".into(),
            evidence: String::new(), suggestion: None, covered_by: None, subject: None, area: None,
        };
        assert_eq!(open_own_thread_with_same_finding(&discussions, "bot", &comment), None);
    }

}
