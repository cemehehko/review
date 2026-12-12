//! `agr:review-cleanup`: шлюз удаления заметки. Удаляется только своя заметка
//! ревью бота (метка `tb-review`) с украинским или CJK в прозе; чужая, без
//! метки, системная или на нормальном языке — отказ до запроса `DELETE`.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use review::gitlab::api::{ApiFuture, GitLabApi, Query, Response};
use review::gitlab::config::Config;
use review::gitlab::handlers::Bot;
use review::gitlab::masking::Masker;

struct Mock {
    notes: Value,
    deleted: Mutex<Vec<String>>,
}

fn response(status: u16, body: Option<Value>) -> Response {
    Response {
        status,
        body,
        text: None,
        next_page_token: None,
        next_page: None,
        error: if status < 300 { String::new() } else { format!("HTTP {status}") },
    }
}

impl GitLabApi for Mock {
    fn get<'a>(&'a self, path: &'a str, _query: &'a Query) -> ApiFuture<'a> {
        let id = path.rsplit('/').next().unwrap_or_default();
        // `…/merge_requests/<iid>` — сам MR: 7 открыт, 8 закрыт.
        let note = if path.contains("/notes/") {
            self.notes[id].clone()
        } else {
            json!({"state": if id == "8" { "closed" } else { "opened" }})
        };
        Box::pin(async move {
            if note.is_null() { response(404, None) } else { response(200, Some(note)) }
        })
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
    fn delete<'a>(&'a self, path: &'a str) -> ApiFuture<'a> {
        self.deleted.lock().unwrap().push(path.to_string());
        Box::pin(async { response(204, None) })
    }
}

fn bot(api: &Arc<Mock>) -> Bot {
    Bot {
        api: api.clone(),
        config: Config {
            url: "https://gitlab.example.org".into(),
            token_file: "/run/secrets/gitlab".into(),
            projects: vec!["g/p".into()],
            masking_rules_file: None,
            read_only: false,
        },
        zone: Some(["g/p".to_string()].into_iter().collect()),
        masker: Masker::builtin(),
        client_label: "test",
    }
}

fn note(author: &str, system: bool, body: &str) -> Value {
    json!({"author": {"username": author}, "system": system, "body": body})
}

#[tokio::test]
async fn deletes_only_own_review_notes_in_a_forbidden_language() {
    let api = Arc::new(Mock {
        notes: json!({
            "1": note("bot", false, "Перевірка артефакту\n\n<!-- tb-review:r1 -->"),
            "2": note("human", false, "Перевірка артефакту\n\n<!-- tb-review:r1 -->"),
            "3": note("bot", false, "Перевірка артефакту без метки"),
            "4": note("bot", false, "Нормальный русский текст\n\n<!-- tb-review:r1 -->"),
            "5": note("bot", true, "Перевірка <!-- tb-review:r1 -->"),
            "6": note("bot", false, "см. `привіт` в коде\n\n<!-- tb-review:r1 -->"),
        }),
        deleted: Mutex::new(Vec::new()),
    });
    let bot = bot(&api);
    for id in ["2", "3", "4", "5", "6", "99"] {
        assert!(
            bot.delete_own_language_note("g/p", "7", id, "bot").await.is_err(),
            "заметка {id} удалять нельзя"
        );
    }
    assert!(api.deleted.lock().unwrap().is_empty());
    assert!(bot.delete_own_language_note("g/p", "7", "../1", "bot").await.is_err());
    assert!(bot.delete_own_language_note("other/proj", "7", "1", "bot").await.is_err());
    // MR закрыт или влит — заметки в нём не трогаем, даже подходящие.
    assert!(bot.delete_own_language_note("g/p", "8", "1", "bot").await.is_err());
    assert!(api.deleted.lock().unwrap().is_empty());
    let head = bot.delete_own_language_note("g/p", "7", "1", "bot").await.unwrap();
    assert!(head.starts_with("Перевірка"));
    assert_eq!(
        api.deleted.lock().unwrap().as_slice(),
        ["projects/g%2Fp/merge_requests/7/notes/1"]
    );
}
