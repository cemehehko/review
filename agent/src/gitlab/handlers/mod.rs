//! Реализация инструментов поверх [`super::api::GitLabApi`]: пути и query собирает
//! код, ответы GitLab возвращаются как есть. Чтение в [`mr`], [`repo`], [`ci`],
//! [`service`]. Ошибка — всегда причина для модели, а не паника.

pub mod ci;
pub mod mr;
pub mod repo;
pub use repo::encode_segment;
pub mod service;

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::{json, Value};

use super::api::{GitLabApi, Query, Response};
use super::config::Config;
use super::masking::Masker;

/// Сколько строк лога job возвращается без явного `limit`.
pub const MAX_JOB_TRACE_LINES: usize = 1000;
/// На сколько страниц нарезается `get_merge_request_file_diff`.
pub const DIFF_PAGE_SIZE: usize = 20;

pub struct Bot {
    pub api: Arc<dyn GitLabApi>,
    pub config: Config,
    pub zone: Option<HashSet<String>>,
    pub masker: Masker,
    /// Метка клиента в ответе health_check: кем работаем.
    pub client_label: &'static str,
}

impl Bot {
    /// Сборка из конфига секции `gitlab` агента: всё, что раньше собирал main
    /// сервера, — зона и маскирование.
    pub fn build(config: &Config) -> Result<Self, String> {
        let token = crate::read_secret_file(&config.token_file, "токен GitLab")?;
        let masker = Masker::load(config.masking_rules_file.as_deref())?;
        let api: Arc<dyn GitLabApi> = Arc::new(
            super::api::HttpGitLab::new(&config.api_base(), token, config.read_only)
                .map_err(|error| format!("GitLab: HTTP-клиент: {error}"))?,
        );
        let zone = if config.projects.is_empty() {
            None
        } else {
            Some(config.projects.iter().cloned().collect::<HashSet<_>>())
        };
        Ok(Self {
            api,
            config: config.clone(),
            zone,
            masker,
            client_label: "agent-native (reviewer)",
        })
    }
}

impl Bot {

    /// Чтение (`get_*`, `list_*`, поиск): зона не ограничивает, как у ревьювера —
    /// видимость проекта задаёт членство аккаунта в GitLab. Запись и запуск CI
    /// остаются в зоне `projects` (`agr:gateway`, решение пользователя).
    pub fn check_project_read(&self, _project: &str) -> Result<(), String> {
        Ok(())
    }

    /// Проект вне зоны — отказ до обращения к GitLab (`agr:gateway`).
    /// У сборки ревьювера зоны нет: её задаёт членство аккаунта в GitLab.
    pub fn check_project(&self, project: &str) -> Result<(), String> {
        let Some(zone) = &self.zone else {
            return Ok(());
        };
        let entry = project.trim().trim_end_matches('/');
        if entry.is_empty() {
            return Err("project_id is required".into());
        }
        let in_zone = if entry.chars().all(|c| c.is_ascii_digit()) {
            zone.iter()
                .any(|z| z.chars().all(|c| c.is_ascii_digit()) && z == entry)
        } else {
            zone.iter().any(|z| z.eq_ignore_ascii_case(entry))
        };
        if in_zone {
            Ok(())
        } else {
            Err(format!("Project {entry} is not in the bot's zone."))
        }
    }

    pub async fn get_json(&self, path: &str, query: &Query) -> Result<Value, String> {
        let response = self.api.get(path, query).await;
        self.json_response(response, path)
    }

    /// Массив из ответа GitLab; не-массив — ошибка формата.
    pub async fn get_array(&self, path: &str, query: &Query) -> Result<Vec<Value>, String> {
        let response = self.api.get(path, query).await;
        if !response.ok() {
            return Err(response.reason());
        }
        match response.body {
            Some(Value::Array(items)) => Ok(items),
            other => Err(format!("GitLab returned a non-array for {path}: {other:?}")),
        }
    }

    /// Массив плюс заголовки пагинации из того же ответа.
    pub async fn get_array_page(
        &self,
        path: &str,
        query: &Query,
    ) -> Result<(Vec<Value>, Response), String> {
        let response = self.api.get(path, query).await;
        if !response.ok() {
            return Err(response.reason());
        }
        match response.body.clone() {
            Some(Value::Array(items)) => Ok((items, response)),
            other => Err(format!("GitLab returned a non-array for {path}: {other:?}")),
        }
    }

    pub async fn get_text(&self, path: &str, query: &Query) -> Result<String, String> {
        let response = self.api.get_text(path, query).await;
        if !response.ok() {
            return Err(response.reason());
        }
        Ok(response.text.unwrap_or_default())
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let response = self.api.post(path, body).await;
        if !response.written() {
            return Err(response.reason());
        }
        Ok(response.body.unwrap_or(Value::Null))
    }

    fn json_response(&self, response: Response, path: &str) -> Result<Value, String> {
        if !response.ok() {
            return Err(response.reason());
        }
        Ok(response.body.unwrap_or_else(|| json!({"path": path})))
    }
}

/// Собирает query, пропуская пустые значения; фильтры GitLab пустой строкой сбрасываются.
pub fn query(parts: &[(&str, Option<impl ToString>)]) -> Query {
    parts
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| ((*k).to_string(), v.to_string())))
        .collect()
}

/// Добавляет `page` и `per_page`, если заданы.
pub fn with_page(query: &mut Query, page: Option<i64>, per_page: Option<i64>) {
    if let Some(page) = page.filter(|p| *p > 0) {
        query.push(("page".into(), page.to_string()));
    }
    if let Some(per_page) = per_page.filter(|p| *p > 0) {
        query.push(("per_page".into(), per_page.to_string()));
    }
}

/// Убирает файлы по шаблонам (`excluded_file_patterns`); кривой шаблон игнорируется, как
/// в TypeScript-версии.
pub fn filter_by_patterns(items: Vec<Value>, patterns: Option<&[String]>) -> Vec<Value> {
    let Some(patterns) = patterns.filter(|p| !p.is_empty()) else {
        return items;
    };
    let expressions: Vec<regex::Regex> = patterns
        .iter()
        .filter_map(|pattern| regex::Regex::new(pattern).ok())
        .collect();
    if expressions.is_empty() {
        return items;
    }
    items
        .into_iter()
        .filter(|item| {
            let path = item.get("new_path").and_then(Value::as_str).unwrap_or("");
            path.is_empty() || !expressions.iter().any(|re| re.is_match(path))
        })
        .collect()
}

/// Хвост лога: `offset` строк с конца, максимум [`MAX_JOB_TRACE_LINES`]; возвращает
/// выбранные строки и пометку об обрезке.
pub fn tail_lines(trace: &str, offset: usize, limit: Option<usize>) -> (String, Option<String>) {
    let lines: Vec<&str> = trace.split('\n').collect();
    let total = lines.len();
    let max = limit
        .unwrap_or(MAX_JOB_TRACE_LINES)
        .min(MAX_JOB_TRACE_LINES);
    let end = total.saturating_sub(offset);
    let start = end.saturating_sub(max);
    let selected = lines[start..end].join("\n");
    if start > 0 || end < total {
        let notice = format!(
            "[Log truncated: showing {} of {} lines, skipped {} from start, {} from end]",
            end - start,
            total,
            start,
            offset
        );
        (selected, Some(notice))
    } else {
        (selected, None)
    }
}

/// Поиск в логе job: строки с совпадениями и контекстом, не больше `max_matches` групп.
pub fn search_trace(
    trace: &str,
    pattern: &str,
    regex: bool,
    case_sensitive: bool,
    context_lines: usize,
    max_matches: usize,
) -> Result<String, String> {
    let expression: Option<regex::Regex> = if regex {
        let raw = if case_sensitive {
            pattern.to_string()
        } else {
            format!("(?i){pattern}")
        };
        Some(regex::Regex::new(&raw).map_err(|e| format!("Invalid pattern: {e}"))?)
    } else if case_sensitive {
        None
    } else {
        Some(regex::Regex::new(&format!("(?i){}", regex::escape(pattern))).expect("escaped"))
    };
    let matches = |line: &str| match &expression {
        Some(re) => re.is_match(line),
        None => line.contains(pattern),
    };
    let lines: Vec<&str> = trace.split('\n').collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut groups = 0;
    while i < lines.len() {
        if matches(lines[i]) {
            groups += 1;
            if groups > max_matches {
                out.push(format!("[Stopped after {max_matches} matches]"));
                break;
            }
            let start = i.saturating_sub(context_lines);
            let end = (i + context_lines + 1).min(lines.len());
            out.push(lines[start..end].join("\n"));
            out.push("—".into());
            i = end;
        } else {
            i += 1;
        }
    }
    if out.is_empty() {
        return Ok(format!("[No matches for {pattern:?}]"));
    }
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tails_the_log_from_the_end_with_a_notice() {
        let trace = (1..=15)
            .map(|i| format!("line{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (text, notice) = tail_lines(&trace, 0, Some(5));
        assert_eq!(text.lines().next(), Some("line11"));
        let notice = notice.unwrap();
        assert!(notice.contains("showing 5 of 15"), "{notice}");
        let (text, notice) = tail_lines(&trace, 20, None);
        assert_eq!(text, "");
        assert!(notice
            .unwrap()
            .contains("skipped 0 from start, 20 from end"));
        let (text, notice) = tail_lines("a\nb", 0, None);
        assert_eq!(text, "a\nb");
        assert!(notice.is_none());
    }

    #[test]
    fn searches_the_log_with_context_and_a_cap() {
        let trace = "miss\nhit one\nctx\nmiss\nhit two\ntail";
        let out = search_trace(trace, "hit", false, false, 1, 10).unwrap();
        assert!(out.contains("hit one") && out.contains("hit two") && out.contains("ctx"));
        let capped = search_trace(trace, "hit", false, false, 0, 1).unwrap();
        assert!(capped.contains("Stopped after 1 matches") && !capped.contains("hit two"));
        assert!(search_trace(trace, "nothing", false, false, 0, 5)
            .unwrap()
            .contains("No matches"));
        assert!(search_trace(trace, "(", true, false, 0, 5)
            .unwrap_err()
            .contains("Invalid pattern"));
        assert!(search_trace("HIT", "hit", false, true, 0, 5)
            .unwrap()
            .contains("No matches"));
    }

    #[test]
    fn filters_files_by_regex_patterns() {
        let items = vec![
            json!({"new_path": "src/main.rs"}),
            json!({"new_path": "docs/x.md"}),
        ];
        let kept = filter_by_patterns(items, Some(&["\\.md$".into()]));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["new_path"], "src/main.rs");
        assert_eq!(
            filter_by_patterns(vec![json!({"new_path": "a"})], None).len(),
            1
        );
        assert_eq!(
            filter_by_patterns(vec![json!({"new_path": "a"})], Some(&["(".into()])).len(),
            1
        );
    }
}
