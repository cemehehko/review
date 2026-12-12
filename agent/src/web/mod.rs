//! Веб-интерфейс управления (`agent watch`, секция `web` конфига).
//!
//! Тот же `hyper`, что у webhook, но свой сервер: SSE требует долгих
//! соединений. Вход без пароля, поэтому защита от чужих страниц в браузере
//! обязательна: `Host` только loopback (DNS rebinding), у изменяющих запросов —
//! `Content-Type: application/json`, свой заголовок и совпадающий `Origin`
//! (запрос с чужого сайта). Пути ключей и полные endpoint наружу не отдаются.
//!
//! Состояние раз в секунду собирает один producer и рассылает полным снимком:
//! отставший или переподключившийся клиент догонять события не должен.
mod control;
mod state;

use crate::host::Connection;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify, Semaphore};

use crate::watch::Projects;
use crate::App;

const PAGE: &str = include_str!("../../assets/web.html");
const MAX_BODY: usize = 4 * 1024;
const PROBE_EVERY: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_secs(1);
const KEEPALIVE: Duration = Duration::from_secs(15);

type Body = UnsyncBoxBody<Bytes, Infallible>;
/// Отказ действия: статус и текст для человека.
type Failure = (StatusCode, String);

struct Web {
    app: Arc<App>,
    projects: Projects,
    wake: Arc<Notify>,
    snapshot: watch::Sender<String>,
    connections: std::sync::Mutex<Vec<Connection>>,
    policy: String,
}

pub struct Server {
    listener: TcpListener,
    address: SocketAddr,
    web: Arc<Web>,
}

impl Server {
    pub async fn bind(
        app: Arc<App>,
        projects: Projects,
        wake: Arc<Notify>,
    ) -> Result<Self, String> {
        let listen = app.config.web.as_ref().ok_or("конфиг: нет секции web")?.listen;
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| format!("web: bind {listen}: {e}"))?;
        let address = listener.local_addr().map_err(|e| format!("web: {e}"))?;
        let snapshot = watch::Sender::new(state::snapshot(&app, &[])?);
        Ok(Self {
            listener,
            address,
            web: Arc::new(Web {
                app,
                projects,
                wake,
                snapshot,
                connections: Default::default(),
                policy: content_policy(PAGE),
            }),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Не возвращается: сбой интерфейса не должен останавливать наблюдение.
    pub async fn serve(self) -> Result<(), String> {
        tokio::join!(
            publish(&self.web),
            probe(&self.web),
            accept(&self.listener, &self.web)
        );
        Ok(())
    }
}

async fn publish(web: &Web) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        web.refresh();
    }
}

/// Проверка серверов — отдельно от снимка: медленный ответ не задерживает его.
async fn probe(web: &Web) {
    let mut tick = tokio::time::interval(PROBE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let next = connections(&web.app).await;
        *web.connections.lock().expect("connections lock") = next;
        web.refresh();
    }
}

async fn connections(app: &App) -> Vec<Connection> {
    let address = app.config.gitlab.as_ref().map(|g| g.url.as_str()).unwrap_or_default();
    let gitlab = Connection::probe("GitLab", address, async {
        let who = app.gitlab.call("whoami", &serde_json::json!({})).await?;
        match who.get("username").and_then(|v| v.as_str()) {
            Some(name) => Ok(format!("аккаунт {name}")),
            None => Err("сервер не назвал аккаунт".into()),
        }
    });
    let hosted = async {
        match &app.host {
            Some(host) => host.connections().await,
            None => Vec::new(),
        }
    };
    let (gitlab, hosted) = tokio::join!(gitlab, hosted);
    std::iter::once(gitlab).chain(hosted).collect()
}

async fn accept(listener: &TcpListener, web: &Arc<Web>) {
    let slots = Arc::new(Semaphore::new(32));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("agent: web: accept: {error}");
                tokio::time::sleep(TICK).await;
                continue;
            }
        };
        let web = web.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |request| {
                let web = web.clone();
                async move { Ok::<_, Infallible>(web.handle(request).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .max_buf_size(32 * 1024)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

impl Web {
    /// Пересобрать снимок; подписчики узнают только об изменении.
    fn refresh(&self) {
        let connections = self.connections.lock().expect("connections lock").clone();
        match state::snapshot(&self.app, &connections) {
            Ok(next) => {
                self.snapshot.send_if_modified(|current| {
                    let changed = *current != next;
                    if changed {
                        *current = next;
                    }
                    changed
                });
            }
            Err(error) => eprintln!("agent: web: снимок состояния: {error}"),
        }
    }

    async fn handle(&self, request: Request<Incoming>) -> Response<Body> {
        let mut response = match self.route(request).await {
            Ok(response) => response,
            Err((status, error)) => body(status, "application/json", json!({"error": error}).to_string()),
        };
        for (name, value) in [
            (header::CONTENT_SECURITY_POLICY, self.policy.as_str()),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ] {
            if let Ok(value) = header::HeaderValue::from_str(value) {
                response.headers_mut().insert(name, value);
            }
        }
        response
    }

    async fn route(&self, request: Request<Incoming>) -> Result<Response<Body>, Failure> {
        let host = text(&request, header::HOST.as_str()).to_owned();
        if !local_host(&host) {
            return Err((StatusCode::FORBIDDEN, "чужой Host".into()));
        }
        let path = request.uri().path().to_owned();
        if request.method() == Method::GET {
            return match path.as_str() {
                "/" | "/models" | "/history" => Ok(body(StatusCode::OK, "text/html; charset=utf-8", PAGE.into())),
                "/api/state" => Ok(json_body(self.snapshot.borrow().clone())),
                "/api/events" => Ok(self.events()),
                "/api/history" => state::history(&self.app, request.uri().query().unwrap_or(""))
                    .map(|history| json_body(history.to_string()))
                    .map_err(internal),
                "/api/models" => state::models(&self.app)
                    .map(|models| json_body(models.to_string()))
                    .map_err(internal),
                _ => Err((StatusCode::NOT_FOUND, "нет такого адреса".into())),
            };
        }
        if request.method() != Method::POST {
            return Err((StatusCode::METHOD_NOT_ALLOWED, "только GET и POST".into()));
        }
        let origin = text(&request, header::ORIGIN.as_str());
        if (!origin.is_empty() && origin != format!("http://{host}"))
            || text(&request, "x-review-action").is_empty()
            || !text(&request, header::CONTENT_TYPE.as_str()).starts_with("application/json")
        {
            return Err((StatusCode::FORBIDDEN, "запрос не со страницы интерфейса".into()));
        }
        let bytes = Limited::new(request.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "слишком большое тело".to_string()))?
            .to_bytes();
        let input: Value = serde_json::from_slice(&bytes)
            .map_err(|_| (StatusCode::BAD_REQUEST, "тело — не JSON".to_string()))?;
        control::act(self, &path, &input).await?;
        self.refresh();
        Ok(json_body("{}".into()))
    }

    fn events(&self) -> Response<Body> {
        let mut updates = self.snapshot.subscribe();
        updates.mark_changed();
        let stream = futures_util::stream::unfold(updates, |mut updates| async move {
            let chunk = match tokio::time::timeout(KEEPALIVE, updates.changed()).await {
                Ok(Ok(())) => format!("event: state\ndata: {}\n\n", *updates.borrow_and_update()),
                Ok(Err(_)) => return None,
                Err(_) => ": keepalive\n\n".to_string(),
            };
            Some((Ok(Frame::data(Bytes::from(chunk))), updates))
        });
        respond(StatusCode::OK, "text/event-stream", StreamBody::new(stream).boxed_unsync())
    }
}

fn internal(error: String) -> Failure {
    (StatusCode::INTERNAL_SERVER_ERROR, error)
}

fn text<'a>(request: &'a Request<Incoming>, name: &str) -> &'a str {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

/// Имя в `Host` — этот компьютер; порт любой, чтобы работал SSH-туннель.
fn local_host(host: &str) -> bool {
    let (name, port) = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((name, port)) => (name, port),
            None => return false,
        },
        None => match host.find(':') {
            Some(at) => host.split_at(at),
            None => (host, ""),
        },
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|port| port.parse::<u16>().is_ok());
    port_ok && matches!(name, "127.0.0.1" | "localhost" | "::1")
}

/// Разрешены только встроенные в страницу скрипт и стиль — по их хешам.
fn content_policy(page: &str) -> String {
    let hash = |tag: &str| {
        let inner = page
            .split_once(&format!("<{tag}>"))
            .and_then(|(_, rest)| rest.split_once(&format!("</{tag}>")))
            .map_or("", |(inner, _)| inner);
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(inner.as_bytes()))
    };
    format!(
        "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; connect-src 'self'; \
         img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        hash("script"),
        hash("style")
    )
}

fn respond(status: StatusCode, kind: &'static str, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static(kind));
    response
}

fn body(status: StatusCode, kind: &'static str, text: String) -> Response<Body> {
    respond(status, kind, Full::new(Bytes::from(text)).boxed_unsync())
}

fn json_body(text: String) -> Response<Body> {
    body(StatusCode::OK, "application/json", text)
}

#[cfg(test)]
pub(crate) mod tests;
