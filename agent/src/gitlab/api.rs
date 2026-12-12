//! Доступ к REST API GitLab. Ответ — статус, тело, сырой текст и ошибка: лог job и
//! артефакты приходят как текст, всё остальное — JSON. Ошибки HTTP и сети не бросаются,
//! а возвращаются вызывающему. Пути и параметры собирает код сервера, а не модель:
//! произвольного запроса к API здесь нет. Трейт нужен, чтобы тесты подставляли фикстуру
//! вместо сети.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::Value;

/// Параметры запроса; ключ может повторяться.
pub type Query = Vec<(String, String)>;

#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    /// 0 — запрос до GitLab не дошёл.
    pub status: u16,
    pub body: Option<Value>,
    /// Сырой текст ответа: лог job, артефакт; для JSON — пусто.
    pub text: Option<String>,
    /// Заголовки, которые читает пагинация: `x-next-page-token`, `x-next-page`, `x-total`.
    pub next_page_token: Option<String>,
    pub next_page: Option<String>,
    pub error: String,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Запись прошла: GitLab на `POST` отвечает 200/201/204.
    pub fn written(&self) -> bool {
        self.ok()
    }

    /// Причина отказа для ответа модели.
    pub fn reason(&self) -> String {
        let body = self.body.as_ref().map(Value::to_string).unwrap_or_default();
        let detail = match (self.error.is_empty(), body.is_empty()) {
            (false, false) => format!("{}: {body}", self.error),
            (false, true) => self.error.clone(),
            (true, _) => body,
        };
        if detail.is_empty() {
            format!("HTTP {}", self.status)
        } else {
            format!("HTTP {}: {detail}", self.status)
        }
    }
}

pub type ApiFuture<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;

pub trait GitLabApi: Send + Sync + 'static {
    fn get<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a>;
    /// Ответ как текст, без разбора JSON: лог job (`/trace`), артефакт.
    fn get_text<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a>;
    /// Тело собирает код сервера, а не модель; аргументы инструмента дальше не передаются.
    fn post<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a>;
    /// Резолв обсуждения и другие правки без создания нового содержимого.
    fn put<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a>;

    /// `DELETE`: только удаление своей заметки (`agr:review-cleanup`); фикстуры,
    /// которым оно не нужно, получают отказ.
    fn delete<'a>(&'a self, _path: &'a str) -> ApiFuture<'a> {
        Box::pin(async {
            Response {
                status: 0,
                body: None,
                text: None,
                next_page_token: None,
                next_page: None,
                error: "DELETE не поддерживается".into(),
            }
        })
    }
}

pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

pub struct HttpGitLab {
    client: reqwest::Client,
    base: String,
    token: String,
    read_only: bool,
}

impl HttpGitLab {
    pub fn new(base_url: &str, token: String, read_only: bool) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            base: base_url.trim_end_matches('/').to_string(),
            token,
            read_only,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base, path.trim_start_matches('/'))
    }

    async fn send(&self, request: reqwest::RequestBuilder, as_text: bool) -> Response {
        Self::read_response(request.header("PRIVATE-TOKEN", &self.token), as_text).await
    }

    /// Единственный путь изменяющих запросов: в режиме `read_only` запрос не уходит.
    async fn write(&self, request: reqwest::RequestBuilder) -> Response {
        if self.read_only {
            return Response {
                status: 0,
                body: None,
                text: None,
                next_page_token: None,
                next_page: None,
                error: "gitlab.read_only: изменение не отправлено".into(),
            };
        }
        self.send(request, false).await
    }

    async fn read_response(request: reqwest::RequestBuilder, as_text: bool) -> Response {
        let response = match request.send().await {
            Ok(response) => response,
            Err(error) => {
                return Response {
                    status: 0,
                    body: None,
                    text: None,
                    next_page_token: None,
                    next_page: None,
                    error: format!("request failed: {error}"),
                }
            }
        };
        let status = response.status().as_u16();
        let next_page_token = header(&response, "x-next-page-token");
        let next_page = header(&response, "x-next-page");
        let bytes = response.bytes().await.unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = if as_text || bytes.is_empty() {
            None
        } else {
            serde_json::from_slice(&bytes)
                .ok()
                .or_else(|| Some(Value::String(text.clone())))
        };
        let error = if (200..300).contains(&status) {
            String::new()
        } else {
            format!("HTTP {status}")
        };
        Response {
            status,
            body,
            text: Some(text),
            next_page_token,
            next_page,
            error,
        }
    }
}

fn header(response: &reqwest::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

impl GitLabApi for HttpGitLab {

    fn get<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a> {
        Box::pin(self.send(self.client.get(self.url(path)).query(query), false))
    }

    fn get_text<'a>(&'a self, path: &'a str, query: &'a Query) -> ApiFuture<'a> {
        let request = self
            .client
            .get(self.url(path))
            .query(query)
            .header(reqwest::header::ACCEPT, "text/plain");
        Box::pin(self.send(request, true))
    }

    fn post<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a> {
        let bytes = serde_json::to_vec(body).expect("JSON value serializes");
        let request = self
            .client
            .post(self.url(path))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes);
        Box::pin(self.write(request))
    }

    fn put<'a>(&'a self, path: &'a str, body: &'a Value) -> ApiFuture<'a> {
        let bytes = serde_json::to_vec(body).expect("JSON value serializes");
        let request = self
            .client
            .put(self.url(path))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes);
        Box::pin(self.write(request))
    }

    fn delete<'a>(&'a self, path: &'a str) -> ApiFuture<'a> {
        Box::pin(self.write(self.client.delete(self.url(path))))
    }
}

#[cfg(test)]
mod read_only_tests {
    use super::*;

    #[tokio::test]
    async fn sends_no_change_in_read_only_mode() {
        // Адрес закрыт: отправленный запрос дал бы ошибку соединения.
        let api = HttpGitLab::new("http://127.0.0.1:9", "t".into(), true).unwrap();
        let body = serde_json::json!({});
        for response in [api.post("a", &body).await, api.put("a", &body).await, api.delete("a").await] {
            assert!(response.error.starts_with("gitlab.read_only"), "{}", response.error);
        }
    }
}
