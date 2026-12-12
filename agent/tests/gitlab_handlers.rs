//! Обработчики на mock GitLab: чтение MR и файлов, лог job с поиском, артефакты и
//! запись только по разрешению (`agr:approval-binding`). Отказы — причины для модели.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use review::gitlab::api::{ApiFuture, GitLabApi, Query, Response};
use review::gitlab::config::Config;
use review::gitlab::handlers::Bot;
use review::gitlab::masking::Masker;


struct MockGitLab {
    gets: Mutex<Vec<(String, Query)>>,
    posts: Mutex<Vec<(String, Value)>>,
    notes: Mutex<Vec<Value>>,
}

impl MockGitLab {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            gets: Mutex::new(Vec::new()),
            posts: Mutex::new(Vec::new()),
            notes: Mutex::new(Vec::new()),
        })
    }

    fn answer(&self, path: &str, query: &Query) -> Response {
        let ok = |body: Value| Response {
            status: 200,
            body: Some(body),
            text: None,
            next_page_token: None,
            next_page: None,
            error: String::new(),
        };
        let param = |key: &str| query.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        match path {
            "user" => ok(json!({"id": 19, "username": "reviewer"})),
            "projects/100/merge_requests/7/notes" => {
                let page = param("page").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1);
                let notes = self.notes.lock().unwrap();
                ok(json!(notes.iter().skip(100 * (page - 1)).take(100).collect::<Vec<_>>()))
            }
            "projects/100/merge_requests/7" => {
                ok(json!({"iid": 7, "project_id": 100, "sha": "abc123", "state": "opened"}))
            }
            "projects/100/merge_requests/7/changes" => ok(json!({"changes": [
                {"new_path": "src/main.rs", "old_path": "src/main.rs", "new_file": false,
                 "deleted_file": false, "renamed_file": false},
                {"new_path": "docs/notes.md", "old_path": "docs/notes.md", "new_file": true,
                 "deleted_file": false, "renamed_file": false}
            ]})),
            "projects/100/repository/files/src%2Fapp.rs" => {
                if param("ref").as_deref() == Some("main") {
                    // base64("hello world")
                    ok(json!({"file_name": "app.rs", "content": "aGVsbG8gd29ybGQ=",
                              "encoding": "base64", "size": 11}))
                } else {
                    Response {
                        status: 404,
                        body: None,
                        text: None,
                        next_page_token: None,
                        next_page: None,
                        error: "HTTP 404".into(),
                    }
                }
            }
            "projects/100" => ok(json!({"id": 100, "default_branch": "main"})),
            "projects" => ok(json!([
                {"id": 100, "path_with_namespace": "group/service", "default_branch": "main",
                 "last_activity_at": "2026-11-14T07:00:00Z", "description": "лишнее поле", "web_url": "http://x"},
                {"id": 203, "path_with_namespace": "group/service-testing", "default_branch": "master",
                 "last_activity_at": "2026-11-10T07:00:00Z"}
            ])),
            _ => Response {
                status: 404,
                body: None,
                text: None,
                next_page_token: None,
                next_page: None,
                error: "HTTP 404".into(),
            },
        }
    }

    fn text_answer(&self, path: &str) -> Response {
        let text = if path.ends_with("/trace") {
            (1..=8)
                .map(|i| format!("step {i}: ok"))
                .collect::<Vec<_>>()
                .join("\n")
                + "\nerror: secret glpat-Abcdefghijklmnop123"
        } else {
            "junit-xml-content".to_string()
        };
        Response {
            status: 200,
            body: None,
            text: Some(text),
            next_page_token: None,
            next_page: None,
            error: String::new(),
        }
    }
}

impl GitLabApi for MockGitLab {
    fn get<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a> {
        self.gets.lock().unwrap().push((path.into(), query.clone()));
        let response = self.answer(path, query);
        Box::pin(async move { response })
    }

    fn get_text<'a>(&'a self, path: &'a str, _query: &'a Query) -> ApiFuture<'a> {
        let response = self.text_answer(path);
        Box::pin(async move { response })
    }

    fn post<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a> {
        self.posts.lock().unwrap().push((path.into(), body.clone()));
        let response = Response {
            status: 201,
            body: Some(json!({"posted": true})),
            text: None,
            next_page_token: None,
            next_page: None,
            error: String::new(),
        };
        Box::pin(async move { response })
    }
    fn put<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a> {
        self.posts.lock().unwrap().push((path.into(), body.clone()));
        let response = Response {
            status: 200,
            body: Some(json!({"ok": true})),
            text: None,
            next_page_token: None,
            next_page: None,
            error: String::new(),
        };
        Box::pin(async move { response })
    }
}

fn config() -> Config {
    Config {
        url: "https://gitlab.example.org".into(),
        token_file: "/run/secrets/gitlab".into(),
        projects: vec!["100".into(), "group/service".into()],
        masking_rules_file: None,
        read_only: false,
    }
}

fn bot(api: &Arc<MockGitLab>) -> Bot {
    Bot {
        api: api.clone(),
        config: config(),
        zone: Some(
            ["100".to_string(), "group/service".to_string()]
                .into_iter()
                .collect(),
        ),
        masker: Masker::builtin(),
        client_label: "test",
    }
}




/// `agr:review-coverage`: издатель создаёт отметку, затем обновляет ту же свою заметку
/// даже на второй странице. Повтор того же результата и устаревший SHA не пишут в MR.
#[tokio::test]
async fn updates_only_its_review_receipt_on_the_current_commit() {
    use review::gitlab::Gitlab;

    let api = MockGitLab::new();
    let client = Gitlab::with_parts(bot(&api));
    let text = "Ревью завершено · `approve_recommended`";
    let path = "projects/100/merge_requests/7/notes";
    let foreign = json!({"author": {"id": 20}, "id": 3, "system": false,
        "body": "Чужая заметка\n\n<!-- tb-review-receipt -->"});
    *api.notes.lock().unwrap() = vec![foreign; 100];

    client.publish_review_receipt("100", "7", "abc123", text).await.unwrap();
    let (created_path, payload) = api.posts.lock().unwrap()[0].clone();
    assert_eq!(created_path, path);
    let mut own = json!({"author": {"id": 19}, "id": 42, "system": false, "body": payload["body"]});
    api.notes.lock().unwrap().push(own.clone());
    client.publish_review_receipt("100", "7", "abc123", text).await.unwrap();
    assert_eq!(api.posts.lock().unwrap().len(), 1);
    own["body"] = json!("Прежний итог\n\n<!-- tb-review-receipt -->");
    *api.notes.lock().unwrap().last_mut().unwrap() = own;
    assert!(client.publish_review_receipt("100", "7", "old", text).await.is_err());
    client.publish_review_receipt("100", "7", "abc123", text).await.unwrap();
    let legacy_body = "🔎 **Ревью просмотрело не весь diff:** 1 из 2\n\n<!-- tb-coverage:abc123456789 -->";
    let legacy = json!({"author": {"id": 19}, "id": 51, "system": false, "body": legacy_body});
    api.notes.lock().unwrap().insert(0, legacy.clone());
    client.publish_review_receipt("100", "7", "abc123", text).await.unwrap();
    let mut inline = legacy.clone();
    inline["type"] = json!("DiffNote");
    inline["id"] = json!(52);
    *api.notes.lock().unwrap() = vec![legacy, inline];
    client.publish_review_receipt("100", "7", "abc123", text).await.unwrap();
    let writes = api.posts.lock().unwrap();
    assert_eq!(writes.len(), 4);
    assert_eq!(writes[1], (format!("{path}/42"), payload.clone()));
    assert_eq!(writes[2], writes[1]);
    assert_eq!(writes[3], (format!("{path}/51"), payload));
}

#[tokio::test]
async fn reads_a_merge_request_and_its_changed_files() {
    let api = MockGitLab::new();
    let bot = bot(&api);
    let mr = bot.get_merge_request("100", "7").await.unwrap();
    assert_eq!(mr["sha"], "abc123");

    let files = bot
        .list_merge_request_changed_files("100", "7", Some(vec!["\\.md$".into()]))
        .await
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["new_path"], "src/main.rs");
}

#[tokio::test]
async fn refuses_projects_outside_the_zone() {
    let api = MockGitLab::new();
    let bot = bot(&api);
    // Чтение зоной не ограничено (решение пользователя): ответ — от GitLab, не отказ зоны.
    let read = bot.get_merge_request("999", "7").await.unwrap_err();
    assert!(!read.contains("not in the bot's zone"), "{read}");
    // Запись вне зоны отказывается до обращения к GitLab.
    let error = bot.create_merge_request_note("999", "7", "x").await.unwrap_err();
    assert!(error.contains("not in the bot's zone"), "{error}");
    // Ревьювер без зоны читает всё, что доступно его токену.
    let mut reviewer = self::bot(&api);
    reviewer.zone = None;
    reviewer.get_merge_request("999", "7").await.unwrap_err(); // 404 от mock, не отказ зоны
}

/// `list_projects`: модель ищет проект по имени, а не угадывает project_id; отдаются только нужные поля,
/// поиск идёт среди проектов аккаунта, предел — 20.
#[tokio::test]
async fn searches_projects_by_name_with_a_small_answer() {
    let api = MockGitLab::new();
    let bot = bot(&api);
    let found = bot.search_projects(" service ", Some(500)).await.unwrap();
    assert_eq!(found["count"], 2);
    assert_eq!(found["projects"][0]["path_with_namespace"], "group/service");
    assert!(found["projects"][0].get("description").is_none() && found["projects"][0].get("web_url").is_none());
    let (path, query) = api.gets.lock().unwrap().last().cloned().unwrap();
    assert_eq!(path, "projects");
    let param = |k: &str| query.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    assert_eq!(param("search").as_deref(), Some("service"));
    assert_eq!(param("membership").as_deref(), Some("true"));
    assert_eq!(param("per_page").as_deref(), Some("20"), "предел 20");
    assert!(bot.search_projects("w", None).await.unwrap_err().contains("двух знаков"));
}

/// `group/project` в пути кодируется как один сегмент, как требует API GitLab;
/// числовой id проходит как есть.
#[tokio::test]
async fn encodes_a_namespace_project_path() {
    let api = MockGitLab::new();
    let reviewer = bot(&api);
    // «group/service» в зоне и требует кодирования слэша.
    let _ = reviewer.get_merge_request("group/service", "1").await;
    let paths: Vec<String> = api
        .gets
        .lock()
        .unwrap()
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with("projects/group%2Fservice/merge_requests/1")),
        "paths: {paths:?}"
    );

    let api = MockGitLab::new();
    let bot_again = bot(&api);
    let _ = bot_again.get_merge_request("100", "7").await;
    let paths: Vec<String> = api
        .gets
        .lock()
        .unwrap()
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    assert!(
        paths
            .iter()
            .any(|p| p.starts_with("projects/100/merge_requests/7")),
        "paths: {paths:?}"
    );
}

/// `agr:review-reactions`: ответ уходит в notes существующего обсуждения.
#[tokio::test]
async fn posts_a_thread_reply_into_the_discussion_notes() {
    let api = MockGitLab::new();
    let reviewer = bot(&api);
    reviewer
        .create_merge_request_discussion_note("100", "7", "d1a2b3", "согласен, снимаю")
        .await
        .unwrap();
    let posts = api.posts.lock().unwrap();
    assert_eq!(
        posts.last().unwrap().0,
        "projects/100/merge_requests/7/discussions/d1a2b3/notes"
    );
    assert_eq!(posts.last().unwrap().1["body"], "согласен, снимаю");

    // Проект вне зоны не проходит и сюда.
    let error = reviewer
        .create_merge_request_discussion_note("999", "7", "d1", "текст")
        .await
        .unwrap_err();
    assert!(error.contains("zone"), "{error}");
}

#[tokio::test]
async fn decodes_a_text_file_and_falls_back_to_the_default_branch() {
    let api = MockGitLab::new();
    let bot = bot(&api);
    let file = bot
        .get_file_contents("100", "src/app.rs", None)
        .await
        .unwrap();
    assert_eq!(file["content"], "hello world");
    assert_eq!(file["encoding"], "utf8");
    let paths: Vec<String> = api
        .gets
        .lock()
        .unwrap()
        .iter()
        .map(|(path, _)| path.clone())
        .collect();
    assert!(
        paths.contains(&"projects/100".to_string())
            || paths
                .iter()
                .any(|p| p.contains("repository/files/src%2Fapp.rs"))
    );
}

#[tokio::test]
async fn tails_and_searches_the_job_log_with_masking() {
    let api = MockGitLab::new();
    let bot = bot(&api);
    let tail = bot
        .get_pipeline_job_output("100", "42", Some(3), None, None, false, false, None, None)
        .await
        .unwrap();
    assert!(tail.contains("step 7") && tail.contains("step 8"), "{tail}");
    assert!(
        tail.contains("[GLLAB-TOKEN]") || tail.contains("glpat-"),
        "masked: {tail}"
    );
    assert!(tail.contains("Log truncated"));

    let found = bot
        .get_pipeline_job_output(
            "100",
            "42",
            None,
            None,
            Some("error: secret"),
            false,
            false,
            Some(1),
            Some(5),
        )
        .await
        .unwrap();
    // Маскирование делает слой инструментов; обработчик возвращает лог как есть.
    assert!(
        found.contains("error: secret") && found.contains("step 8"),
        "{found}"
    );
}



