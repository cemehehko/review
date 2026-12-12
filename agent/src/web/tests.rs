use std::path::Path;
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};

use super::*;
use crate::config::{RoleConfig, WebConfig};

const SHA: &str = "dab6abc";

fn merge_request() -> Value {
    json!({"iid":5,"project_id":7,"title":"UI","state":"opened","sha":SHA,
        "target_branch":"master","updated_at":"2026-02-03T10:01:34.542Z","references":{"full":"g/s!5"},"diff_refs":{"base_sha":"base"}})
}

/// Процесс с поддельным GitLab: открытый MR `g/s!5`, зона — `g/s`.
pub(crate) fn fixture_app(dir: &Path) -> (Arc<App>, RoleConfig) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut config =
        crate::config::AgentConfig::load(&root.join("config/agent.example.yaml")).unwrap();
    config.web = Some(WebConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
    });
    config.attention.people.clear();
    let watch = config.attention.watch.as_mut().unwrap();
    watch.projects = vec!["g/s".into()];
    let role = RoleConfig::load(&root.join("roles"), "reviewer").unwrap();
    let app = App {
        config,
        store: Arc::new(crate::store::Store::open(&dir.join("review.sqlite")).unwrap()),
        gitlab: crate::tools::tests::gitlab_fixture_with(|path, _| {
            if path.ends_with("/merge_requests/5") {
                Some(merge_request())
            } else if path.ends_with("/merge_requests") {
                Some(json!([merge_request()]))
            } else if path.ends_with("/discussions") {
                Some(json!([]))
            } else {
                None
            }
        }),
        gitlab_login: "bot".into(),
        busy: Default::default(),
        activity: Default::default(),
        rag: Default::default(),
        host: None,
        monitor: std::sync::Mutex::new(
            crate::temporal::Monitor::new(Default::default(), &role.temporal.properties).unwrap(),
        ),
    };
    (Arc::new(app), role)
}

async fn serve(app: Arc<App>) -> (String, reqwest::Client) {
    let projects = Arc::new(RwLock::new(vec!["g/s".to_string()]));
    let server = Server::bind(app, projects, Default::default())
        .await
        .unwrap();
    let base = format!("http://{}", server.address());
    tokio::spawn(server.serve());
    (base, reqwest::Client::builder().no_proxy().build().unwrap())
}

fn post(client: &reqwest::Client, url: String, body: Value) -> reqwest::RequestBuilder {
    client
        .post(url)
        .header("content-type", "application/json")
        .header("x-review-action", "1")
        .body(body.to_string())
}

/// Следующее событие `state` потока; комментарии keepalive пропускаются.
async fn next_state(stream: &mut reqwest::Response, buffer: &mut String) -> Value {
    loop {
        if let Some((frame, rest)) = buffer.split_once("\n\n") {
            let data = frame.lines().find_map(|line| line.strip_prefix("data: "));
            let data = data.map(str::to_owned);
            *buffer = rest.to_string();
            if let Some(data) = data {
                return serde_json::from_str(&data).unwrap();
            }
            continue;
        }
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), stream.chunk())
            .await
            .expect("событие за 5 секунд")
            .unwrap()
            .expect("поток открыт");
        buffer.push_str(std::str::from_utf8(&chunk).unwrap());
    }
}

#[tokio::test]
async fn refuses_foreign_hosts_and_cross_site_posts() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let (base, client) = serve(app.clone()).await;

    let page = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(page.status(), 200);
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'sha256-") && policy.contains("frame-ancestors 'none'"));

    let rebound = client
        .get(format!("{base}/api/state"))
        .header("host", "evil.example:8935")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), 403);

    let pause = format!("{base}/api/pause");
    let without_header = client
        .post(&pause)
        .header("content-type", "application/json")
        .body("{}");
    let form = client.post(&pause).header("x-review-action", "1").body("{}");
    let cross_site = post(&client, pause.clone(), json!({})).header("origin", "http://evil.example");
    for request in [without_header, form, cross_site] {
        assert_eq!(request.send().await.unwrap().status(), 403);
    }
    let large = post(&client, pause.clone(), json!({"x":"a".repeat(8192)}));
    assert_eq!(large.send().await.unwrap().status(), 413);
    assert!(!app.web_paused(), "отклонённый запрос ничего не меняет");

    // Через SSH-туннель порт другой, имя то же.
    let tunnel = post(&client, pause, json!({}))
        .header("host", "localhost:9999")
        .header("origin", "http://localhost:9999");
    assert_eq!(tunnel.send().await.unwrap().status(), 200);
    assert!(app.web_paused());
}

#[tokio::test]
async fn streams_the_current_task_its_spending_and_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let (base, client) = serve(app.clone()).await;
    let mut stream = client
        .get(format!("{base}/api/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(stream.headers()["content-type"], "text/event-stream");
    let mut buffer = String::new();
    let state = next_state(&mut stream, &mut buffer).await;
    assert_eq!(state["status"], "idle");

    let run = app.store.run_create("reviewer", "g/s", "5", SHA);
    let task = app.activity.start(crate::activity::Kind::Review, "g/s", "5");
    task.add_run(run);
    let usage = crate::llm::Usage {
        input: 120,
        output: 30,
        cache_read: 7,
        cache_write: 3,
    };
    app.store
        .cost_log("claude", "m", "review", Some(run), &usage, Some(0.5));
    app.store.ensure_review("g/s", "6").unwrap();
    let state = loop {
        let state = next_state(&mut stream, &mut buffer).await;
        if state["tasks"][0]["spent"]["input"] == 120 && state["queue"][0]["iid"] == "6" {
            break state;
        }
    };
    assert_eq!(state["status"], "working");
    let task_state = &state["tasks"][0];
    assert_eq!(task_state["spent"]["output"], 30);
    assert_eq!(task_state["spent"]["model"], "m");
    assert_eq!(task_state["can_abort"], true);
    assert_eq!(
        task_state["url"],
        "http://gitlab.example.org/g/s/-/merge_requests/5"
    );
    assert!(task_state["started"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn queues_a_merge_request_by_link_then_removes_it_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let (base, client) = serve(app.clone()).await;
    let queue = format!("{base}/api/queue");

    for link in [
        "http://other.example/g/s/-/merge_requests/5",
        "http://gitlab.example.org/g/s/-/issues/5",
    ] {
        let response = post(&client, queue.clone(), json!({"link": link}));
        assert_eq!(response.send().await.unwrap().status(), 400);
    }
    let link = "http://gitlab.example.org/g/s/-/merge_requests/5/diffs?tab=1";
    let added = post(&client, queue.clone(), json!({"link": link}));
    assert_eq!(added.send().await.unwrap().status(), 200);
    let rows = app.store.queued_reviews().unwrap();
    assert!(rows.len() == 1 && rows[0].manual && rows[0].iid == "5");
    assert_eq!(rows[0].updated.as_deref(), Some("2026-02-03T10:01:34.542Z"));

    let removed = post(
        &client,
        format!("{queue}/remove"),
        json!({"project":"g/s","iid":"5"}),
    );
    assert_eq!(removed.send().await.unwrap().status(), 200);
    assert!(app.store.queued_reviews().unwrap().is_empty());
    assert!(app.store.review_skipped("g/s", "5", SHA));
    assert!(!app.store.review_skipped("g/s", "5", "newer"), "новый коммит берётся");

    let again = post(&client, queue, json!({"link": link}));
    assert_eq!(again.send().await.unwrap().status(), 200);
    assert!(!app.store.review_skipped("g/s", "5", SHA), "просьба снимает отметку");
}

#[test]
fn reads_nested_project_paths_from_links() {
    let parse = |link| super::control::parse_link("https://git.example/base/", link);
    assert_eq!(
        parse(" https://git.example/base/a/b/c/-/merge_requests/12#note_3 "),
        Some(("a/b/c".into(), "12".into()))
    );
    for wrong in [
        "https://git.example.evil/base/a/b/-/merge_requests/1",
        "https://git.example/base/a/../b/-/merge_requests/1",
        "https://git.example/base/a/b/-/merge_requests/0",
        "https://git.example/base/a/b/-/merge_requests/1x",
        "https://git.example/base/solo/-/merge_requests/1",
    ] {
        assert_eq!(parse(wrong), None, "{wrong}");
    }
}

#[test]
fn sums_spending_per_pool_model_over_day_week_and_month() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let route = app.config.route("review").unwrap();
    let usage = crate::llm::Usage {
        input: 10,
        output: 1,
        ..Default::default()
    };
    // Возраст строки в днях и идентичность; `None` — строка старой версии.
    let identity = route.identity();
    for (age, identity, model) in [
        (0, Some(identity.as_str()), "provider-name"),
        (3, None, route.model.as_str()),
        (20, Some(identity.as_str()), "provider-name"),
        (40, Some(identity.as_str()), "provider-name"),
        (0, None, "unknown"),
    ] {
        app.store.cost_log_phase(
            None, identity, &route.backend, model, "review", None, &usage, None,
        );
        app.store
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE cost_log SET ts = ts - ?1 WHERE id = (SELECT MAX(id) FROM cost_log)",
                [age * 24 * 3600],
            )
            .unwrap();
    }
    let models = super::state::models(&app).unwrap();
    let entry = &models["pool"][0];
    assert_eq!(entry["model"], route.model);
    assert_eq!(entry["usage"]["day"]["calls"], 1);
    assert_eq!(entry["usage"]["week"]["input"], 20);
    assert_eq!(entry["usage"]["month"]["calls"], 3);
    assert_eq!(entry["usage"]["month"]["unpriced"], 3);
    assert_eq!(models["others"][0]["model"], "unknown");
    let text = models.to_string();
    assert!(!text.contains("api_key") && !text.contains("/path/to"));
}

/// Страница моделей показывает подключённые индексы знаний и их использование;
/// история — число обращений прогона.
#[tokio::test]
async fn shows_connected_rag_indexes_with_usage() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, _) = fixture_app(dir.path());
    let index = dir.path().join("kb.bin");
    std::fs::write(&index, crate::rag::build_index(&["system"], &[("system", "Widget", "widget", "Widget — справка")])).unwrap();
    Arc::get_mut(&mut app).unwrap().rag = Arc::new(crate::rag::Rag::open(&[
        crate::rag::RagConfig { name: "kb".into(), index, description: "справка".into() },
        crate::rag::RagConfig { name: "gone".into(), index: dir.path().join("none.bin"), description: String::new() },
    ]));
    let run = app.store.run_create("reviewer", "g/s", "5", "abc");
    for (rag, results) in [("kb", 2), ("kb", 0), ("stray", 1)] {
        app.store.rag_log(&crate::store::RagCall { rag, source: "", run: Some(run), query: "widget", results, chars: 10, ms: 4 });
    }
    app.store.run_finish(run, "done", Some(&json!({"verdict": "needs_human"})));
    let models = super::state::models(&app).unwrap();
    let rag = &models["rag"];
    let kb = &rag["indexes"][0];
    assert_eq!((kb["name"].as_str(), kb["docs"].as_i64(), kb["sources"][0].as_str()), (Some("kb"), Some(1), Some("system")));
    assert_eq!((kb["usage"]["day"]["calls"].as_i64(), kb["usage"]["day"]["empty"].as_i64(), kb["usage"]["month"]["results"].as_i64()), (Some(2), Some(1), Some(2)));
    assert!(rag["indexes"][1]["error"].is_string(), "недоступный индекс виден с причиной");
    assert_eq!(rag["others"][0]["name"], "stray");
    assert_eq!(rag["recent"].as_array().unwrap().len(), 3);
    let text = models.to_string();
    assert!(!text.contains(&dir.path().to_string_lossy().to_string()), "полные пути наружу не отдаются");
    let history = super::state::history(&app, "").unwrap();
    assert_eq!(history["rows"][0]["rag_calls"], 3);
}

#[tokio::test]
async fn pages_finished_runs_newest_first_and_filters_them() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let run = |project: &str, iid: &str, sha: &str, state: &str| {
        let id = app.store.run_create("reviewer", project, iid, sha);
        app.store.run_finish(id, state, Some(&json!({"verdict": "needs_human"})));
        id
    };
    for iid in 1..=22 {
        run("g/s", &iid.to_string(), "sha", "done");
    }
    let reply = run("other/lib", "5", "", "model_down");
    app.store.run_create("reviewer", "g/s", "99", "sha");
    app.store.log(crate::store::LogEntry {
        kind: "reaction_started",
        role: "reviewer",
        run: Some(reply),
        data: json!({"note": "100"}),
    });
    let (base, client) = serve(app.clone()).await;
    let get = |query: &'static str| {
        let request = client.get(format!("{base}/api/history{query}"));
        async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
    };

    let first = get("").await;
    assert_eq!(first["total"], 23, "идущий прогон в историю не попадает");
    assert_eq!(first["rows"].as_array().unwrap().len(), 20);
    assert_eq!(first["rows"][0]["id"], reply);
    assert_eq!(first["rows"][0]["reply"], true);
    let comment = first["rows"][0]["url"].as_str().unwrap();
    assert!(comment.ends_with("/other/lib/-/merge_requests/5#note_100"), "{comment}");
    assert!(first["rows"][1]["url"].as_str().unwrap().ends_with("/merge_requests/22"));
    assert_eq!(first["rows"][1]["iid"], "22");
    assert_eq!(get("?page=2").await["rows"].as_array().unwrap().len(), 3);
    assert_eq!(get("?project=LIB").await["total"], 1);
    let one = get("?project=g%2Fs&iid=!5").await;
    assert_eq!((one["total"].as_i64(), one["rows"][0]["verdict"].as_str()), (Some(1), Some("needs_human")));
}


/// Процесс с вопросом о request changes по `g/s!5` на заданном коммите.
fn asked(dir: &Path, head_sha: &str) -> (Arc<App>, RoleConfig, crate::tools::tests::Posts, i64) {
    let (app, role) = fixture_app(dir);
    let posts = crate::tools::tests::Posts::default();
    let mut app = Arc::into_inner(app).unwrap();
    app.gitlab = crate::tools::tests::gitlab_fixture_posting(
        |path, _| path.ends_with("/merge_requests/5").then(merge_request),
        Some(posts.clone()),
    );
    let app = Arc::new(app);
    let id = crate::approval::propose(&app, &role, &reviewed(head_sha, "changes_requested"))
        .unwrap()
        .expect("вопрос задан");
    (app, role, posts, id)
}

fn reviewed<'a>(head_sha: &'a str, verdict: &'a str) -> crate::approval::Reviewed<'a> {
    crate::approval::Reviewed {
        run: 1,
        project: "7",
        iid: "5",
        path: "g/s",
        head_sha,
        verdict,
        mr_closed: false,
        note: "Нужны правки: гонка при записи.",
    }
}

/// `agr:approval-binding`: «да» в вебе публикует ровно показанный текст, и только один раз.
#[tokio::test]
async fn a_yes_in_the_web_requests_changes_once() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, posts, id) = asked(dir.path(), SHA);
    let (base, client) = serve(app.clone()).await;
    let state: Value = serde_json::from_str(&client.get(format!("{base}/api/state")).send().await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(state["approvals"][0]["note"], "Нужны правки: гонка при записи.");
    assert!(posts.lock().unwrap().is_empty(), "без ответа ничего не пишется");

    let url = format!("{base}/api/approvals/{id}/yes");
    assert_eq!(post(&client, url.clone(), json!({})).send().await.unwrap().status(), 200);
    assert_eq!(post(&client, url, json!({})).send().await.unwrap().status(), 409);
    let posts = posts.lock().unwrap();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].0.ends_with("/merge_requests/5/draft_notes/bulk_publish"));
    assert_eq!(posts[0].1, json!({"reviewer_state": "requested_changes", "note": "Нужны правки: гонка при записи."}));
    assert!(app.store.approvals_pending().unwrap().is_empty());
}

/// `agr:approval-binding`: push после вопроса отменяет его, «нет» — тоже.
#[tokio::test]
async fn a_push_or_a_no_cancels_the_question() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, posts, id) = asked(dir.path(), "0ld5ha0");
    let refused = crate::approval::decide(&app, id, true, "web").await.unwrap_err();
    assert!(refused.contains("push"), "{refused}");
    assert!(app.store.approvals_pending().unwrap().is_empty());

    let dir = tempfile::tempdir().unwrap();
    let (app, _, other, id) = asked(dir.path(), SHA);
    assert_eq!(crate::approval::decide(&app, id, false, "web").await.unwrap(), "отменено");
    assert!(crate::approval::decide(&app, id, true, "web").await.is_err());
    assert!(posts.lock().unwrap().is_empty() && other.lock().unwrap().is_empty());
}

/// Новый итог ревью снимает прежний вопрос; роль без права не спрашивает.
#[tokio::test]
async fn a_new_verdict_replaces_the_question() {
    let dir = tempfile::tempdir().unwrap();
    let (app, mut role, _, old) = asked(dir.path(), SHA);
    let new = crate::approval::propose(&app, &role, &reviewed(SHA, "changes_requested")).unwrap();
    let ids: Vec<i64> = app.store.approvals_pending().unwrap().iter().map(|a| a.id).collect();
    assert_eq!(ids, [new.unwrap()]);
    assert_ne!(new, Some(old));
    crate::approval::propose(&app, &role, &reviewed(SHA, "approve_recommended")).unwrap();
    assert!(app.store.approvals_pending().unwrap().is_empty());
    role.needs_approval.clear();
    assert_eq!(crate::approval::propose(&app, &role, &reviewed(SHA, "changes_requested")).unwrap(), None);
}

/// Статус GitLab проверяется запросом к серверу и виден в состоянии.
#[tokio::test]
async fn state_reports_the_gitlab_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _) = fixture_app(dir.path());
    let (base, client) = serve(app).await;
    for _ in 0..100 {
        let text = client.get(format!("{base}/api/state")).send().await.unwrap().text().await.unwrap();
        let state: Value = serde_json::from_str(&text).unwrap();
        if let Some(first) = state["connections"].as_array().and_then(|c| c.first()) {
            assert_eq!(first["name"], "GitLab");
            assert!(first["ok"].is_boolean() && first["detail"].is_string());
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("статус подключения не появился");
}
