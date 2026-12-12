//! Нативный клиент GitLab в процессе агента (`agr:gateway`,
//! `agr:reviewer-gitlab`). Токен лежит здесь; путь и тело запроса собирает код,
//! произвольного запроса к API нет. Набор инструментов задан в [`policy`]:

pub mod api;
pub mod config;
pub mod handlers;
pub mod masking;
pub mod policy;
pub mod tools;

use std::sync::Arc;

use serde_json::Value;

use handlers::Bot;

/// Клиент GitLab: набор инструментов и их исполнение. Строится один на агента.
pub struct Gitlab {
    bot: Arc<Bot>,
    specs: Vec<crate::tools::ToolSpec>,
}

impl Gitlab {
    /// Адрес GitLab из конфига: для ссылок в заметках.
    pub fn url(&self) -> &str {
        &self.bot.config.url
    }

    pub fn connect(config: &config::Config) -> Result<Arc<Self>, String> {
        config.validate()?;
        let bot = Arc::new(Bot::build(config)?);
        let specs = tools::specs();
        Ok(Arc::new(Self {
            bot,
            specs,
        }))
    }




    /// `agr:review-coverage`: издатель обновляет только собственную итоговую заметку
    /// в открытом MR на проверенном SHA. Метод недоступен через инструменты модели.
    pub async fn publish_review_receipt(
        &self, project: &str, iid: &str, sha: &str, text: &str,
    ) -> Result<(), String> {
        const MARKER: &str = "<!-- tb-review-receipt -->";
        self.bot.check_project(project)?;
        let who = self.bot.whoami().await?;
        let owner = who["id"].as_u64().ok_or("GitLab: нет id аккаунта ревьювера")?;
        let body = format!("{text}\n\n{MARKER}");
        let mut existing = None;
        let mut legacy = None;
        for page in 1.. {
            let notes = self.bot.get_merge_request_notes(
                project, iid, Some("asc"), Some("created_at"), Some(page), Some(100),
            ).await?;
            let last = notes.len() < 100;
            for note in notes {
                if note["author"]["id"].as_u64() != Some(owner) || note["system"] != false
                    || !note["type"].is_null() {
                    continue;
                }
                let content = note["body"].as_str().unwrap_or_default();
                let marker = content.lines().last().unwrap_or_default();
                if marker == MARKER {
                    existing = Some(note);
                    break;
                }
                if content.starts_with("🔎 **Ревью просмотрело не весь diff:** ")
                    && marker.strip_prefix("<!-- tb-coverage:").and_then(|s| s.strip_suffix(" -->"))
                        .is_some_and(|sha| sha.len() == 12 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    legacy = Some(note);
                }
            }
            if existing.is_some() || last {
                break;
            }
        }
        let mr = self.bot.get_merge_request(project, iid).await?;
        if mr["state"] != "opened" || sha.is_empty() || mr["sha"] != sha {
            return Err("MR закрыт или проверенный SHA уже сменился".into());
        }
        if let Some(note) = existing.or(legacy) {
            if note["body"] != body {
                let id = note["id"].as_u64().ok_or("GitLab: нет id итоговой заметки")?;
                let project = handlers::encode_segment(project);
                let path = format!("projects/{project}/merge_requests/{iid}/notes/{id}");
                let result = self.bot.api.put(&path, &serde_json::json!({"body": body})).await;
                if !result.written() {
                    return Err(result.reason());
                }
            }
        } else {
            self.bot.create_merge_request_note(project, iid, &body).await?;
        }
        Ok(())
    }

    /// `agr:review-cleanup`: заметки ревьювера с запрещённым языком в одном MR.
    /// Код, не инструмент модели. `apply = false` — только список. Возвращает
    /// (id заметки, начало текста, удалена ли).
    pub async fn delete_language_notes(
        &self,
        project: &str,
        iid: &str,
        apply: bool,
    ) -> Result<Vec<(String, String, bool)>, String> {
        // Закрытые и влитые MR не чистим (решение пользователя).
        let mr = self.bot.get_merge_request(project, iid).await?;
        if mr["state"].as_str() != Some("opened") {
            return Ok(Vec::new());
        }
        let who = self.call("whoami", &serde_json::json!({})).await?;
        let login = who["username"]
            .as_str()
            .ok_or("GitLab: whoami без username")?
            .to_string();
        let mut found = Vec::new();
        for page in 1..=20 {
            let notes = self
                .bot
                .get_merge_request_notes(project, iid, None, None, Some(page), Some(100))
                .await?;
            let last = notes.len() < 100;
            for note in notes {
                let body = note["body"].as_str().unwrap_or_default();
                if note["author"]["username"].as_str() == Some(login.as_str())
                    && !note["system"].as_bool().unwrap_or(false)
                    && body.contains("tb-review:")
                    && crate::review::forbidden_script(body).is_some()
                {
                    let id = note["id"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| note["id"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    found.push((id, body.chars().take(80).collect::<String>()));
                }
            }
            if last {
                break;
            }
        }
        let mut out = Vec::new();
        for (id, head) in found {
            let deleted = if apply {
                self.bot
                    .delete_own_language_note(project, iid, &id, &login)
                    .await?;
                true
            } else {
                false
            };
            out.push((id, head, deleted));
        }
        Ok(out)
    }

    /// Тестовая сборка с готовым [`Bot`] (фикстура API вместо сети).
    pub fn with_parts(bot: Bot) -> Arc<Self> {
        let specs = tools::specs();
        Arc::new(Self {
            bot: Arc::new(bot),
            specs,
        })
    }

    /// Список наблюдения (`agr:review-attention`): только членство аккаунта,
    /// с пересечением явной зоны шлюза. Это служебное чтение, не инструмент модели.
    pub async fn member_projects(&self) -> Result<Vec<String>, String> {
        member_projects(self.bot.api.as_ref(), self.bot.zone.as_ref()).await
    }

    /// Инструменты профиля: имя, описание и схема — то, что видит модель через
    /// whitelist роли (`agr:action-map`).
    pub fn specs(&self) -> &[crate::tools::ToolSpec] {
        &self.specs
    }

    pub(crate) async fn request_changes(&self, project: &str, iid: &str, note: &str) -> Result<(), String> {
        self.bot.request_changes(project, iid, note).await.map(drop)
    }

    /// Вызов инструмента профиля. Отказ — причина для модели, а не паника;
    /// текстовые ответы (лог job, артефакт) приходят замаскированными.
    pub async fn call(&self, name: &str, arguments: &Value) -> Result<Value, String> {
        if let Some(reason) = policy::tool_gate_error(name) {
            return Err(reason);
        }
        tools::call(&self.bot, name, arguments).await
    }
}

/// Сначала все страницы, затем замена снимка: частичный ответ не сужает зону.
async fn member_projects(
    api: &dyn api::GitLabApi,
    zone: Option<&std::collections::HashSet<String>>,
) -> Result<Vec<String>, String> {
    let mut projects = std::collections::BTreeSet::new();
    for page in 1.. {
        let query = vec![
            ("membership".into(), "true".into()),
            ("simple".into(), "true".into()),
            ("order_by".into(), "id".into()),
            ("sort".into(), "asc".into()),
            ("per_page".into(), "100".into()),
            ("page".into(), page.to_string()),
        ];
        let response = api.get("projects", &query).await;
        if !response.ok() {
            return Err(response.reason());
        }
        let items = response
            .body
            .as_ref()
            .and_then(Value::as_array)
            .ok_or("GitLab: список проектов не массив")?;
        for item in items {
            let path = item["path_with_namespace"]
                .as_str()
                .filter(|p| !p.is_empty())
                .ok_or("GitLab: проект без path_with_namespace")?;
            let id = item["id"]
                .as_i64()
                .filter(|id| *id > 0)
                .ok_or("GitLab: проект без id")?
                .to_string();
            // Сохраняем разрешённое написание: шлюз не считает id и путь
            // взаимозаменяемыми. Нельзя обнаружить по id, а затем послать путь.
            match zone {
                None => {
                    projects.insert(path.to_string());
                }
                Some(z) if z.contains(&id) => {
                    projects.insert(id);
                }
                Some(z) => {
                    if let Some(allowed) = z.iter().find(|p| p.eq_ignore_ascii_case(path)) {
                        projects.insert(allowed.clone());
                    }
                }
            }
        }
        if items.len() < 100 && response.next_page.as_deref().is_none_or(|p| p.is_empty()) {
            break;
        }
    }
    Ok(projects.into_iter().collect())
}

#[cfg(test)]
mod membership_tests {
    use super::*;
    use api::{ApiFuture, GitLabApi, Query, Response};
    use std::{
        collections::{HashSet, VecDeque},
        sync::Mutex,
    };
    struct Fixture(Mutex<VecDeque<Response>>);
    impl GitLabApi for Fixture {
        fn get<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a> {
            assert_eq!(path, "projects");
            assert!(query.contains(&("membership".into(), "true".into())));
            assert!(query.contains(&("per_page".into(), "100".into())));
            Box::pin(async { self.0.lock().unwrap().pop_front().expect("unexpected page") })
        }
        fn get_text<'a>(&'a self, _: &'a str, _: &'a Query) -> ApiFuture<'a> {
            unreachable!()
        }
        fn post<'a>(&'a self, _: &'a str, _: &'a Value) -> ApiFuture<'a> {
            unreachable!()
        }
        fn put<'a>(&'a self, _: &'a str, _: &'a Value) -> ApiFuture<'a> {
            unreachable!()
        }
    }
    fn response(body: Value) -> Response {
        Response {
            status: 200,
            body: Some(body),
            text: None,
            next_page_token: None,
            next_page: None,
            error: String::new(),
        }
    }
    fn first_page() -> Response {
        response(Value::Array(
            (1..=100)
                .map(|id| serde_json::json!({"id":id,"path_with_namespace":format!("g/p{id}")}))
                .collect(),
        ))
    }
    /// `agr:review-attention`, `agr:gateway`: все страницы членства, явная зона сохраняется.
    #[tokio::test]
    async fn discovers_projects_beyond_first_page_without_expanding_explicit_zone() {
        let fixture = Fixture(Mutex::new(VecDeque::from([
            first_page(),
            response(serde_json::json!([{"id":101,"path_with_namespace":"g/new"}])),
        ])));
        let projects = member_projects(
            &fixture,
            Some(&HashSet::from(["1".into(), "g/new".into()])),
        )
        .await
        .unwrap();
        assert_eq!(projects, vec!["1", "g/new"]);
    }
    /// `agr:review-attention`: ошибка поздней страницы не становится частичным снимком.
    #[tokio::test]
    async fn refuses_partial_membership_after_page_failure() {
        let mut failure = response(Value::Null);
        failure.status = 503;
        let fixture = Fixture(Mutex::new(VecDeque::from([first_page(), failure])));
        assert!(member_projects(&fixture, None).await.is_err());
    }
    /// `agr:review-attention`: пустое членство — полный успешный снимок, не ошибка.
    #[tokio::test]
    async fn accepts_empty_membership() {
        let fixture = Fixture(Mutex::new(VecDeque::from([response(
            serde_json::json!([]),
        )])));
        assert!(member_projects(&fixture, None).await.unwrap().is_empty());
    }
}
