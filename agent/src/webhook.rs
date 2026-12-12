//! HTTP-вход GitLab (`agr:review-attention`, `agr:event-idempotent`).
//! Только POST /gitlab/events: секрет, размер, вид события и зона проверяются
//! до транзакции. 200 означает сохранённую работу, не завершённое ревью.
//! Тело и заголовки не пишутся в журнал; сетевые чтения GitLab здесь запрещены.
use crate::{config::WebhookConfig, store::Store};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{convert::Infallible, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
};

const MAX_BODY: usize = 2 * 1024 * 1024;

pub struct Receiver {
    listener: TcpListener,
    secret: String,
    projects: crate::watch::Projects,
    store: Arc<Store>,
    wake: Arc<Notify>,
}

impl Receiver {
    pub async fn bind(
        config: &WebhookConfig,
        projects: crate::watch::Projects,
        store: Arc<Store>,
        wake: Arc<Notify>,
    ) -> Result<Self, String> {
        let secret = crate::read_secret_file(&config.secret_file, "секрет webhook")?;
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(|e| format!("webhook: bind: {e}"))?;
        Ok(Self {
            listener,
            secret,
            projects,
            store,
            wake,
        })
    }

    pub async fn serve(self) -> Result<(), String> {
        let state = Arc::new(self);
        let slots = Arc::new(Semaphore::new(32));
        loop {
            let permit = slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| e.to_string())?;
            let (stream, _) = state
                .listener
                .accept()
                .await
                .map_err(|e| format!("webhook: accept: {e}"))?;
            let state = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let service = hyper::service::service_fn(move |request| {
                    let state = state.clone();
                    async move { Ok::<_, Infallible>(state.handle(request).await) }
                });
                let mut http = hyper::server::conn::http1::Builder::new();
                http.keep_alive(false).max_buf_size(32 * 1024);
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    http.serve_connection(TokioIo::new(stream), service),
                )
                .await;
            });
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        if request.uri().path() != "/gitlab/events" {
            return reply(StatusCode::NOT_FOUND);
        }
        if request.method() != hyper::Method::POST {
            return reply(StatusCode::METHOD_NOT_ALLOWED);
        }
        let token = request
            .headers()
            .get("X-Gitlab-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !valid_token(&self.secret, token) {
            return reply(StatusCode::UNAUTHORIZED);
        }
        let kind = request
            .headers()
            .get("X-Gitlab-Event")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let event_id = request
            .headers()
            .get("webhook-id")
            .or_else(|| request.headers().get("Idempotency-Key"))
            .and_then(|v| v.to_str().ok())
            // Длинный id — не ключ: вместо него хеш тела.
            .filter(|id| !id.is_empty() && id.len() <= 512)
            .map(str::to_owned);
        let body = match Limited::new(request.into_body(), MAX_BODY).collect().await {
            Ok(body) => body.to_bytes(),
            Err(_) => return reply(StatusCode::PAYLOAD_TOO_LARGE),
        };
        let payload: Value = match serde_json::from_slice(&body) {
            Ok(payload) => payload,
            Err(_) => return reply(StatusCode::BAD_REQUEST),
        };
        if kind == "Note Hook" {
            let projects = self.projects.read().expect("projects lock");
            return match note_target(&payload, &projects) {
                Ok(Some((project, iid, note))) => {
                    match self.store.enqueue_mr_comment(&project, &iid, note) {
                        Ok(()) => reply(StatusCode::OK),
                        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE),
                    }
                }
                Ok(None) => reply(StatusCode::OK),
                Err(status) => reply(status),
            };
        }
        let job = match target(
            &kind,
            &payload,
            &self.projects.read().expect("projects lock"),
        ) {
            Ok(Some(job)) => job,
            Ok(None) => return reply(StatusCode::OK),
            Err(status) => return reply(status),
        };
        let event_id =
            event_id.unwrap_or_else(|| crate::sha256_hex(&*String::from_utf8_lossy(&body)));
        // Delivery id стабилен при resend; Event-UUID меняется и бывает общим для
        // рекурсивных событий. Старые GitLab без delivery id — хеш тела.
        // Длина итогового ключа ограничена по построению: `kind` сюда уже отфильтрован
        // `target` до «Push Hook»/«Merge Request Hook», `job.0` — путь проекта зоны,
        // а `event_id` обрезан до 512 знаков выше.
        let id = format!("{}:{kind}:{event_id}", job.0);
        match self.store.enqueue_review(&job.0, &job.1, Some(&id)) {
            Ok(_) => {
                self.wake.notify_waiters();
                reply(StatusCode::OK)
            }
            Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
}

fn reply(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("response")
}

fn valid_token(expected: &str, actual: &str) -> bool {
    let expected = Sha256::digest(expected.as_bytes());
    let actual = Sha256::digest(actual.as_bytes());
    bool::from(expected.ct_eq(&actual))
}

/// Из webhook берём только адрес. Автор, текст и тред придут из API GitLab.
fn note_target(
    payload: &Value,
    projects: &[String],
) -> Result<Option<(String, String, i64)>, StatusCode> {
    if payload["object_kind"] != "note" {
        return Err(StatusCode::BAD_REQUEST);
    }
    let note = &payload["object_attributes"];
    if note["noteable_type"] != "MergeRequest"
        || note["system"] == true
        || note["action"]
            .as_str()
            .is_some_and(|action| action != "create")
    {
        return Ok(None);
    }
    let path = payload["project"]["path_with_namespace"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let id = payload["project"]["id"]
        .as_i64()
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    if !projects
        .iter()
        .any(|allowed| allowed == path || allowed == &id)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let iid = payload["merge_request"]["iid"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let note = note["id"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    Ok(Some((path.to_owned(), iid.to_string(), note)))
}

fn target(
    kind: &str,
    payload: &Value,
    projects: &[String],
) -> Result<Option<(String, String)>, StatusCode> {
    let object = payload["object_kind"].as_str().unwrap_or("");
    if !matches!(
        (kind, object),
        ("Push Hook", "push") | ("Merge Request Hook", "merge_request")
    ) {
        return if matches!(kind, "Push Hook" | "Merge Request Hook") {
            Err(StatusCode::BAD_REQUEST)
        } else {
            Ok(None)
        };
    }
    let project = &payload["project"];
    let path = project["path_with_namespace"]
        .as_str()
        .ok_or(StatusCode::BAD_REQUEST)?;
    let id = project["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    let allowed = projects
        .iter()
        .find(|p| p.as_str() == path || **p == id)
        .ok_or(StatusCode::FORBIDDEN)?;
    let iid = if object == "merge_request" {
        payload["object_attributes"]["iid"]
            .as_i64()
            .filter(|id| *id > 0)
            .ok_or(StatusCode::BAD_REQUEST)?
            .to_string()
    } else {
        if !payload["ref"]
            .as_str()
            .is_some_and(|r| r.starts_with("refs/heads/"))
        {
            return Ok(None);
        }
        String::new()
    };
    Ok(Some((allowed.clone(), iid)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    /// `agr:review-reactions`: подписанное событие адресует только комментарий MR проекта зоны.
    #[test]
    fn queues_only_new_merge_request_comments_from_scoped_projects() {
        let mut note = json!({"object_kind":"note","project":{"id":541,"path_with_namespace":"group/project"},
            "merge_request":{"iid":5},"object_attributes":{"id":67631,"noteable_type":"MergeRequest","action":"create"}});
        assert_eq!(note_target(&note, &[]), Err(StatusCode::FORBIDDEN));
        let projects = ["541".into()];
        let (project, iid, id) = note_target(&note, &projects).unwrap().unwrap();
        let db = Store::open(std::path::Path::new(":memory:")).unwrap();
        for _ in 0..2 {
            db.enqueue_mr_comment(&project, &iid, id).unwrap();
        }
        assert_eq!(
            db.pending_mr_comments().unwrap(),
            [(String::from("group/project"), String::from("5"), 67631)]
        );
        db.finish_mr_comment(id).unwrap();
        assert!(db.pending_mr_comments().unwrap().is_empty());
        note["object_attributes"]["action"] = json!("update");
        assert_eq!(note_target(&note, &projects), Ok(None));
        note["object_attributes"]["action"] = json!("create");
        note["object_attributes"]["noteable_type"] = json!("Issue");
        assert_eq!(note_target(&note, &projects), Ok(None));
    }

    /// `agr:review-attention`: webhook не расширяет зону и не доверяет типу тела.
    #[test]
    fn rejects_outside_projects_and_mismatched_events() {
        let p = json!({"object_kind":"merge_request","project":{"id":1,"path_with_namespace":"g/p"},"object_attributes":{"iid":42}});
        assert_eq!(
            target("Merge Request Hook", &p, &["other".into()]),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            target("Push Hook", &p, &["g/p".into()]),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            target("Merge Request Hook", &p, &["g/p".into()]).unwrap(),
            Some(("g/p".into(), "42".into()))
        );
    }
    /// `agr:review-attention`: токен обязателен, push будит сверку целевых веток.
    #[test]
    fn authenticates_and_routes_pushes_without_trusting_sha() {
        assert!(valid_token("secret", "secret"));
        assert!(!valid_token("secret", ""));
        assert!(!valid_token("secret", "wrong"));
        let p = json!({"object_kind":"push","project":{"id":1,"path_with_namespace":"g/p"},"ref":"refs/heads/main","user_username":"human"});
        assert_eq!(
            target("Push Hook", &p, &["1".into()]).unwrap(),
            Some(("1".into(), "".into()))
        );
        assert!(target("Push Hook", &p, &["1".into()]).unwrap().is_some());
    }
    /// `agr:review-attention`, `agr:event-idempotent`: настоящий HTTP-вход
    /// подтверждает сохранение даже при занятом исполнителе; ошибки не ACK.
    #[tokio::test]
    async fn accepts_durable_events_while_review_is_busy_and_rejects_bad_requests() {
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("secret");
        std::fs::write(&secret_file, "test-token").unwrap();
        let store = Arc::new(Store::open(&dir.path().join("state.db")).unwrap());
        let projects = Arc::new(std::sync::RwLock::new(vec!["g/p".into()]));
        let receiver = Receiver::bind(
            &WebhookConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                secret_file,
            },
            projects.clone(),
            store.clone(),
            Arc::new(Notify::new()),
        )
        .await
        .unwrap();
        let url = format!(
            "http://{}/gitlab/events",
            receiver.listener.local_addr().unwrap()
        );
        let task = tokio::spawn(receiver.serve());
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let payload = json!({"object_kind":"merge_request","project":{"id":1,"path_with_namespace":"g/p"},"object_attributes":{"iid":42}}).to_string();
        let deliveries = std::sync::atomic::AtomicU64::new(0);
        let post = |token: &str, id: &str, body: String| {
            client
                .post(&url)
                .header("X-Gitlab-Token", token)
                .header("X-Gitlab-Event", "Merge Request Hook")
                .header("webhook-id", id)
                .header("Idempotency-Key", id)
                .header(
                    "X-Gitlab-Event-UUID",
                    deliveries
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        .to_string(),
                )
                .body(body)
        };
        assert_eq!(
            post("wrong", "1", payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(store.review_queue_len().unwrap(), 0);
        assert_eq!(
            post("test-token", "1", payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let busy = store.claim_review(false).unwrap().unwrap();
        assert_eq!(
            post("test-token", "1", payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            post("test-token", "2", payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert!(store.claim_review(false).unwrap().is_none());
        store.finish_review_job(&busy, None).unwrap();
        let newer = store.claim_review(false).unwrap().unwrap();
        assert_eq!(newer.generation, busy.generation + 1);
        store.finish_review_job(&newer, None).unwrap();
        assert_eq!(
            post("test-token", "3", "{".into())
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
        assert_eq!(
            post("test-token", "4", "x".repeat(MAX_BODY + 1))
                .send()
                .await
                .unwrap()
                .status(),
            413
        );
        // Старые GitLab без delivery id: одинаковое тело не создаёт новое поколение.
        let fallback = || {
            client
                .post(&url)
                .header("X-Gitlab-Token", "test-token")
                .header("X-Gitlab-Event", "Merge Request Hook")
                .body(payload.clone())
        };
        assert_eq!(fallback().send().await.unwrap().status(), 200);
        let fallback_job = store.claim_review(false).unwrap().unwrap();
        assert_eq!(fallback().send().await.unwrap().status(), 200);
        store.finish_review_job(&fallback_job, None).unwrap();
        assert_eq!(store.review_queue_len().unwrap(), 0);
        assert_eq!(client.get(&url).send().await.unwrap().status(), 405);
        assert_eq!(
            client
                .post(&url)
                .body(payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        // Общий снимок обновляется без пересоздания HTTP-приёмника.
        let new_payload = payload.replace("g/p", "g/new");
        assert_eq!(
            post("test-token", "new", new_payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        *projects.write().unwrap() = vec!["g/new".into()];
        assert_eq!(
            post("test-token", "new", new_payload)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            post("test-token", "removed", payload.clone())
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        *projects.write().unwrap() = vec!["g/p".into()];
        // Сбой транзакции не записывает id события: повторная доставка ещё возможна.
        store
            .connection
            .lock()
            .unwrap()
            .execute("DROP TABLE review_queue", [])
            .unwrap();
        assert_eq!(
            post("test-token", "storage-failure", payload)
                .send()
                .await
                .unwrap()
                .status(),
            503
        );
        let count: i64 = store
            .connection
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM webhook_events WHERE id LIKE '%storage-failure'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        task.abort();
    }
}
