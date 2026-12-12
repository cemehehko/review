//! Фикстурный GitLab для ревью-бенчмарка (`agr:review-benchmark`): реализует
//! `gitlab::api::GitLabApi`, отдавая один golden-кейс по его iid. Прогон идёт
//! реальной моделью, но читает diff из кейса, а не из сети; публикация заметок
//! отвечает успехом без записи куда-либо. Собирается через существующий
//! `Gitlab::with_parts(Bot)` — тот же трейт, что мокается в
//! `gitlab_handlers.rs`.

use std::pin::Pin;

use serde_json::{json, Value};

use crate::gitlab::api::{ApiFuture, GitLabApi, Query, Response};

use super::cases::GoldenCase;

/// Фикстура одного кейса: отвечает по `iid` MR, отдавая diff и метаданные кейса.
pub struct BenchGitLab {
    case: GoldenCase,
    bot_login: String,
}

impl BenchGitLab {
    pub fn new(case: GoldenCase, bot_login: &str) -> Self {
        Self {
            case,
            bot_login: bot_login.to_string(),
        }
    }

    fn ok(body: Value) -> Response {
        Response {
            status: 200,
            body: Some(body),
            text: None,
            next_page_token: None,
            next_page: None,
            error: String::new(),
        }
    }

    fn not_found() -> Response {
        Response {
            status: 404,
            body: Some(json!({"message": "404 Not Found"})),
            text: None,
            next_page_token: None,
            next_page: None,
            error: "HTTP 404".into(),
        }
    }

    /// MR-объект, из которого `run::run_review` берёт sha, ветки, описание,
    /// `references.full` и `diff_refs` для привязки заметок.
    fn mr(&self) -> Value {
        json!({
            "iid": self.case.iid.parse::<i64>().unwrap_or(1),
            "sha": "bench-head",
            "title": self.case.title,
            "description": self.case.description,
            "state": "opened",
            "source_branch": "bench-src",
            "target_branch": "main",
            "project_id": 1,
            "web_url": "http://gitlab.bench/bench/mr",
            "references": {"full": format!("bench/repo!{}", self.case.iid)},
            "diff_refs": {
                "base_sha": "bench-base",
                "start_sha": "bench-base",
                "head_sha": "bench-head",
            },
        })
    }

    /// `list_merge_request_changed_files` читает `/changes`, ожидая
    /// `{"changes": [...]}`; сборка `filter_by_patterns` оставляет `new_path`.
    fn changes(&self) -> Value {
        json!({
            "changes": self.case.diffs.iter().map(|d| json!({
                "new_path": d.get("new_path"),
                "old_path": d.get("old_path"),
                "new_file": d.get("new_file"),
                "deleted_file": d.get("deleted_file"),
                "renamed_file": d.get("renamed_file"),
            })).collect::<Vec<_>>()
        })
    }
}

impl GitLabApi for BenchGitLab {
    fn get<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a> {
        Box::pin(async move {
            let path = path.to_string();
            let iid = &self.case.iid;
            // /projects/{p}/merge_requests/{iid}
            if path.ends_with(&format!("/merge_requests/{iid}")) {
                return Self::ok(self.mr());
            }
            if path.ends_with(&format!("/merge_requests/{iid}/changes")) {
                return Self::ok(self.changes());
            }
            if path.contains(&format!("/merge_requests/{iid}/diffs")) {
                let number = |name, default| {
                    query
                        .iter()
                        .find(|(key, _)| key == name)
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                        .filter(|&value| value > 0)
                        .unwrap_or(default)
                };
                let size = number("per_page", 20);
                let start = (number("page", 1) - 1).saturating_mul(size);
                let diffs = &self.case.diffs;
                let end = start.saturating_add(size).min(diffs.len());
                return Self::ok(json!(diffs.get(start..end).unwrap_or_default()));
            }
            if path.contains(&format!("/merge_requests/{iid}/discussions")) {
                return Self::ok(json!({"discussions": []}));
            }
            if path.contains("/repository/branches/") {
                return Self::ok(json!({"commit": {"id": "bench-target"}}));
            }
            if path.contains("/repository/files/") {
                // Соглашений в кейсе нет: read_conventions переживает 404.
                return Self::not_found();
            }
            if path.contains("/approval_state") || path.contains("/approvals") {
                return Self::ok(json!({"approved": true}));
            }
            // Прочее чтение (дерево, коммиты, поиск) — пустой список, а не 404:
            // модель должна получить ответ, а не ошибку, чтобы не тратить шаги.
            Self::ok(json!([]))
        })
    }

    fn get_text<'a>(&'a self, _path: &'a str, _query: &'a Query) -> ApiFuture<'a> {
        Box::pin(async { Self::ok(json!("")) })
    }

    fn post<'a>(&'a self, _path: &'a str, _body: &'a Value) -> ApiFuture<'a> {
        Box::pin(async { Self::ok(json!({"id": 1, "username": self.bot_login.clone()})) })
    }

    fn put<'a>(&'a self, _path: &'a str, _body: &'a Value) -> ApiFuture<'a> {
        Box::pin(async { Self::ok(json!({"resolved": true})) })
    }

    fn delete<'a>(&'a self, _path: &'a str) -> ApiFuture<'a> {
        Box::pin(async { Self::ok(json!({})) })
    }
}

/// Чтобы компилятор знал размер типа, `ApiFuture` — `Pin<Box<dyn Future>>`.
#[allow(dead_code)]
fn assert_send(_: Pin<Box<dyn std::future::Future<Output = Response> + Send>>) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// `agr:review-benchmark`: при поиске отсутствующего пути обработчик
    /// GitLab дочитывает diff до первой пустой страницы.
    #[tokio::test]
    async fn diff_pages_end_after_the_last_changed_file() {
        let mut case = crate::reviewbench::cases::cases().remove(0);
        let path = format!("/projects/bench/merge_requests/{}/diffs", case.iid);
        case.diffs = vec![json!({"new_path":"a"}), json!({"new_path":"b"})];
        let api = BenchGitLab::new(case, "reviewer");
        for (page, expected) in [
            (1, json!([{"new_path":"a"}])),
            (2, json!([{"new_path":"b"}])),
            (3, json!([])),
        ] {
            let query = vec![
                ("page".into(), page.to_string()),
                ("per_page".into(), "1".into()),
            ];
            assert_eq!(api.get(&path, &query).await.body, Some(expected));
        }
    }
}
