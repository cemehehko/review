//! Merge request: чтение diff, версий, обсуждений, заметок; запись — заметка (обе сборки)
//! и тред с request changes (только ревьювер, `agr:review-publish`). Записи должны пройти

use serde_json::{json, Value};

use super::{encode_segment, filter_by_patterns, query, with_page, Bot, DIFF_PAGE_SIZE};
use crate::gitlab::api::Query;

fn mr_path(project: &str, iid: &str, suffix: &str) -> String {
    format!(
        "projects/{}/merge_requests/{iid}{suffix}",
        encode_segment(project)
    )
}

/// Имя commit status ревьювера: единственное, которое может поставить `create_commit_status`.
pub const REVIEW_STATUS_NAME: &str = "Bot review";

impl Bot {
    pub async fn get_merge_request(&self, project: &str, iid: &str) -> Result<Value, String> {
        self.check_project_read(project)?;
        let query: Query = vec![("include_diverged_commits_count".into(), "true".into())];
        self.get_json(&mr_path(project, iid, ""), &query).await
    }

    pub async fn list_merge_requests(
        &self,
        project: &str,
        filters: &Value,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let list = |key: &str| filters.get(key).and_then(Value::as_str).map(str::to_string);
        let flag = |key: &str| {
            filters
                .get(key)
                .and_then(Value::as_bool)
                .map(|b| b.to_string())
        };
        let mut query: Query = query(&[
            ("state", list("state")),
            ("scope", list("scope")),
            ("order_by", list("order_by")),
            ("sort", list("sort")),
            ("target_branch", list("target_branch")),
            ("source_branch", list("source_branch")),
            ("milestone", list("milestone")),
            (
                "author_id",
                filters
                    .get("author_id")
                    .and_then(Value::as_i64)
                    .map(|v| v.to_string()),
            ),
            ("author_username", list("author_username")),
            (
                "assignee_id",
                filters
                    .get("assignee_id")
                    .and_then(Value::as_i64)
                    .map(|v| v.to_string()),
            ),
            (
                "assignee_username",
                filters
                    .get("assignee_username")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    }),
            ),
            (
                "reviewer_id",
                filters
                    .get("reviewer_id")
                    .and_then(Value::as_i64)
                    .map(|v| v.to_string()),
            ),
            ("reviewer_username", list("reviewer_username")),
            ("search", list("search")),
            ("created_after", list("created_after")),
            ("created_before", list("created_before")),
            ("updated_after", list("updated_after")),
            ("updated_before", list("updated_before")),
            ("wip", flag("wip")),
            ("with_labels_details", flag("with_labels_details")),
            (
                "labels",
                filters.get("labels").and_then(Value::as_array).map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                }),
            ),
        ]);
        with_page(
            &mut query,
            filters.get("page").and_then(Value::as_i64),
            filters.get("per_page").and_then(Value::as_i64),
        );
        self.get_array(
            &format!("projects/{}/merge_requests", encode_segment(project)),
            &query,
        )
        .await
    }

    pub async fn list_merge_request_changed_files(
        &self,
        project: &str,
        iid: &str,
        excluded_file_patterns: Option<Vec<String>>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let changes = self
            .get_json(&mr_path(project, iid, "/changes"), &Vec::new())
            .await?;
        let mut rows = changes["changes"]
            .as_array()
            .cloned()
            .ok_or("GitLab не вернул карту MR")?;
        if changes["overflow"] == true {
            rows.clear();
            for page in 1.. {
                let batch = self
                    .list_merge_request_diffs(project, iid, Some(page), Some(100), false)
                    .await?;
                let last = batch.is_empty();
                rows.extend(batch);
                if last {
                    break;
                }
            }
        }
        let files: Vec<Value> = rows
            .iter()
            .map(|change| {
                json!({
                    "new_path": change.get("new_path"),
                    "old_path": change.get("old_path"),
                    "new_file": change.get("new_file"),
                    "deleted_file": change.get("deleted_file"),
                    "renamed_file": change.get("renamed_file"),
                })
            })
            .collect();
        Ok(filter_by_patterns(files, excluded_file_patterns.as_deref()))
    }

    pub async fn list_merge_request_diffs(
        &self,
        project: &str,
        iid: &str,
        page: Option<i64>,
        per_page: Option<i64>,
        unidiff: bool,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = Vec::new();
        with_page(&mut query, page, per_page);
        if unidiff {
            query.push(("unidiff".into(), "true".into()));
        }
        self.get_array(&mr_path(project, iid, "/diffs"), &query)
            .await
    }

    /// Diff конкретных файлов: страницы `/diffs` читаются, пока не найдены все запрошенные.
    pub async fn get_merge_request_file_diff(
        &self,
        project: &str,
        iid: &str,
        file_paths: &[String],
        unidiff: bool,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut remaining: Vec<&String> = file_paths.iter().collect();
        let mut found: Vec<Value> = Vec::new();
        let mut page = 1;
        while !remaining.is_empty() {
            let mut query: Query = vec![
                ("page".into(), page.to_string()),
                ("per_page".into(), DIFF_PAGE_SIZE.to_string()),
            ];
            if unidiff {
                query.push(("unidiff".into(), "true".into()));
            }
            let diffs = self
                .get_array(&mr_path(project, iid, "/diffs"), &query)
                .await?;
            if diffs.is_empty() {
                break;
            }
            for diff in diffs {
                let path = diff.get("new_path").and_then(Value::as_str);
                remaining.retain(|requested| Some(requested.as_str()) != path);
                if path.is_some_and(|p| file_paths.iter().any(|f| f == p)) {
                    found.push(diff);
                }
            }
            page += 1;
        }
        for path in &remaining {
            found.push(json!({"new_path": path, "error": "file is not in the merge request diff"}));
        }
        Ok(found)
    }

    pub async fn list_merge_request_versions(
        &self,
        project: &str,
        iid: &str,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        self.get_array(&mr_path(project, iid, "/versions"), &Vec::new())
            .await
    }

    pub async fn get_merge_request_version(
        &self,
        project: &str,
        iid: &str,
        version_id: &str,
        unidiff: bool,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let mut query: Query = Vec::new();
        if unidiff {
            query.push(("unidiff".into(), "true".into()));
        }
        self.get_json(
            &mr_path(project, iid, &format!("/versions/{version_id}")),
            &query,
        )
        .await
    }

    pub async fn get_merge_request_conflicts(
        &self,
        project: &str,
        iid: &str,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(&mr_path(project, iid, "/conflicts"), &Vec::new())
            .await
    }

    pub async fn list_merge_request_pipelines(
        &self,
        project: &str,
        iid: &str,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = Vec::new();
        with_page(&mut query, page, per_page);
        self.get_array(&mr_path(project, iid, "/pipelines"), &query)
            .await
    }

    /// Правила approvals — платная фича GitLab: без неё `/approval_state` отвечает
    /// 404/402/403, и сервер переходит на `/approvals`, как TypeScript-версия.
    pub async fn get_merge_request_approval_state(
        &self,
        project: &str,
        iid: &str,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let response = self
            .api
            .get(&mr_path(project, iid, "/approval_state"), &Vec::new())
            .await;
        if response.ok() {
            return Ok(response.body.unwrap_or(Value::Null));
        }
        if (402..=404).contains(&response.status) {
            return self
                .get_json(&mr_path(project, iid, "/approvals"), &Vec::new())
                .await;
        }
        Err(response.reason())
    }

    pub async fn get_merge_request_discussion(
        &self,
        project: &str,
        iid: &str,
        discussion_id: &str,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(
            &mr_path(project, iid, &format!("/discussions/{discussion_id}")),
            &Vec::new(),
        )
        .await
    }

    pub async fn mr_discussions(
        &self,
        project: &str,
        iid: &str,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let mut query: Query = Vec::new();
        with_page(&mut query, page, per_page);
        self.get_json(&mr_path(project, iid, "/discussions"), &query)
            .await
    }

    pub async fn get_merge_request_notes(
        &self,
        project: &str,
        iid: &str,
        sort: Option<&str>,
        order_by: Option<&str>,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[("sort", sort), ("order_by", order_by)]);
        with_page(&mut query, page, per_page);
        self.get_array(&mr_path(project, iid, "/notes"), &query)
            .await
    }

    /// Заметка от имени бота; уже прошла разрешение (`agr:approval-binding`).
    pub async fn create_merge_request_note(
        &self,
        project: &str,
        iid: &str,
        body: &str,
    ) -> Result<Value, String> {
        self.check_project(project)?;
        self.post_json(&mr_path(project, iid, "/notes"), &json!({ "body": body }))
            .await
    }

    /// Статус «Bot review: просмотрено полностью» на коммит (`agr:review-coverage`). Только
    /// `success` и только это имя: отметка не может стать провалом пайплайна и блокировкой
    /// слияния. GitLab кладёт статус в существующий пайплайн SHA или заводит `external`.
    pub async fn create_commit_status(
        &self,
        project: &str,
        sha: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<Value, String> {
        self.check_project(project)?;
        if sha.len() < 7 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("create_commit_status: sha должен быть hex-хешем коммита".into());
        }
        let mut payload = json!({
            "state": "success",
            "name": REVIEW_STATUS_NAME,
            "description": description.chars().take(255).collect::<String>(),
        });
        if let Some(url) = target_url.filter(|u| u.len() <= 255) {
            payload["target_url"] = json!(url);
        }
        self.post_json(
            &format!("projects/{}/statuses/{sha}", super::encode_segment(project)),
            &payload,
        )
        .await
    }

    /// Тред в MR, при `position` — заметка к строке diff; доступна сборке ревьювера.
    pub async fn create_merge_request_thread(
        &self,
        project: &str,
        iid: &str,
        body: &str,
        position: Option<&Value>,
        created_at: Option<&str>,
    ) -> Result<Value, String> {
        self.check_project(project)?;
        let mut payload = json!({ "body": body });
        if let Some(position) = position {
            payload["position"] = position.clone();
        }
        if let Some(created_at) = created_at {
            payload["created_at"] = json!(created_at);
        }
        self.post_json(&mr_path(project, iid, "/discussions"), &payload)
            .await
    }

    /// Ответ в существующий тред; сборка ревьювера, авто как заметка
    /// (`agr:review-reactions`, решение пользователя).
    pub async fn create_merge_request_discussion_note(
        &self,
        project: &str,
        iid: &str,
        discussion_id: &str,
        body: &str,
    ) -> Result<Value, String> {
        self.check_project(project)?;
        self.post_json(
            &mr_path(project, iid, &format!("/discussions/{discussion_id}/notes")),
            &json!({ "body": body }),
        )
        .await
    }

    /// Удаление СВОЕЙ заметки с запрещённым языком (`agr:review-cleanup`,
    /// решение пользователя). Правила шлюза проверяются здесь, до
    /// запроса, и обойти их вызывающему нельзя: заметка принадлежит аккаунту
    /// `own_login`, несёт метку `tb-review`, в её прозе украинские буквы или
    /// CJK, а MR открыт. Иная заметка — отказ. Возвращает начало текста для журнала.
    pub async fn delete_own_language_note(
        &self,
        project: &str,
        iid: &str,
        note_id: &str,
        own_login: &str,
    ) -> Result<String, String> {
        self.check_project(project)?;
        if own_login.is_empty() || !note_id.chars().all(|c| c.is_ascii_digit()) || note_id.is_empty()
        {
            return Err("удаление: нужны логин аккаунта и числовой id заметки".into());
        }
        // Заметки в закрытых и влитых MR не трогаем (решение пользователя).
        let mr = self.get_merge_request(project, iid).await?;
        if mr["state"].as_str() != Some("opened") {
            return Err(format!("удаление отказано: MR {project}!{iid} не открыт"));
        }
        let path = mr_path(project, iid, &format!("/notes/{note_id}"));
        let note = self.get_json(&path, &Vec::new()).await?;
        let author = note["author"]["username"].as_str().unwrap_or_default();
        let body = note["body"].as_str().unwrap_or_default();
        if author != own_login {
            return Err(format!("удаление отказано: заметка {note_id} чужая ({author})"));
        }
        if note["system"].as_bool().unwrap_or(false) || !body.contains("tb-review:") {
            return Err(format!("удаление отказано: заметка {note_id} не от ревью бота"));
        }
        if crate::review::forbidden_script(body).is_none() {
            return Err(format!("удаление отказано: в заметке {note_id} нет запрещённого языка"));
        }
        let response = self.api.delete(&path).await;
        if !response.written() {
            return Err(format!("GitLab отказал в удалении: {}", response.reason()));
        }
        Ok(body.chars().take(80).collect())
    }

    /// Закрытие обсуждения как решённого; повторное ревью закрывает свои исправленные
    /// замечания. Auto — решение пользователя.
    /// Отметка «requested changes» от ревьювера с заметкой. Не инструмент модели:
    /// зовётся из `approval::decide` после «да» человека.
    pub async fn request_changes(&self, project: &str, iid: &str, note: &str) -> Result<Value, String> {
        self.check_project(project)?;
        self.post_json(
            &mr_path(project, iid, "/draft_notes/bulk_publish"),
            &json!({"reviewer_state": "requested_changes", "note": note}),
        )
        .await
    }

    pub async fn resolve_merge_request_thread(
        &self,
        project: &str,
        iid: &str,
        discussion_id: &str,
        resolved: bool,
    ) -> Result<Value, String> {
        self.check_project(project)?;
        let path = mr_path(project, iid, &format!("/discussions/{discussion_id}"));
        let response = self.api.put(&path, &json!({ "resolved": resolved })).await;
        if !response.written() {
            return Err(format!(
                "GitLab refused to resolve the discussion: {}",
                response.reason()
            ));
        }
        Ok(json!({ "discussion_id": discussion_id, "resolved": resolved }))
    }

}
