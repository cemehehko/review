//! Общий контракт модели (`agr:model-backend`, `agr:llm-history`): блоки текста,
//! вызовов и результатов не зависят от API. Непрозрачное состояние возвращается
//! только маршруту с тем же scope. HTTP-попытки ограничены (`agr:model-attempts`);
//! ключи не попадают в ошибки и не передаются через окружение. Число
//! одновременных запросов процесса можно ограничить; ожидание очереди в таймаут
//! попытки не входит. Досрочное
//! завершение генерации сохраняет причину и счётчики, без содержимого ответа.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// Общая очередь запросов всех клиентов процесса; пусто — без ограничения.
static REQUEST_SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();

/// Задаётся один раз при старте; ноль оставляет запросы без ограничения.
pub fn limit_concurrency(requests: usize) {
    if requests > 0 {
        let _ = REQUEST_SLOTS.set(tokio::sync::Semaphore::new(requests));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text {
        text: String,
    },
    ToolCall {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        call_id: String,
        content: String,
        is_error: bool,
    },
    ProviderState {
        scope: String,
        value: Value,
    },
}

#[derive(Debug, Clone)]
pub struct Message {
    pub role: &'static str,
    pub blocks: Vec<Block>,
}
impl Message {
    pub fn text(role: &'static str, text: &str) -> Self {
        Self {
            role,
            blocks: vec![Block::Text { text: text.into() }],
        }
    }
    pub fn tool_results(items: Vec<ToolResult>) -> Self {
        Self {
            role: "tool",
            blocks: items
                .into_iter()
                .map(|r| Block::ToolResult {
                    call_id: r.call_id,
                    content: r.content,
                    is_error: r.is_error,
                })
                .collect(),
        }
    }
    pub fn state(&self, scope: &str) -> Option<&Value> {
        self.blocks.iter().find_map(|b| match b {
            Block::ProviderState {
                scope: owner,
                value,
            } if owner == scope => Some(value),
            _ => None,
        })
    }
}
#[derive(Debug, Clone)]
pub struct ToolResult {
    pub call_id: String,
    pub content: String,
    pub is_error: bool,
}
#[derive(Debug, Clone)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub model: String,
    pub max_tokens: u64,
    pub system: Option<String>,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDef>,
    pub effort: Option<String>,
    /// Непрозрачная настройка адаптера; общий цикл её не интерпретирует.
    pub thinking: Option<Value>,
    pub cache: bool,
    pub cache_history: bool,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}
#[derive(Debug, Clone)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub input: Value,
}
#[derive(Debug, Clone)]
pub struct Response {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    /// Нормализованная причина: end_turn, tool_use, refusal.
    pub stop_reason: String,
    pub continuation: Vec<Block>,
    pub model: Option<String>,
    /// Идентичность фактического маршрута; выставляет оркестратор.
    pub served_by: Option<String>,
}
impl Response {
    pub fn bind_state(&mut self, scope: &str) {
        for block in &mut self.continuation {
            if let Block::ProviderState { scope: owner, .. } = block {
                *owner = scope.into();
            }
        }
    }
}
pub fn route_id(backend: &str, endpoint: &str, model: &str) -> String {
    serde_json::to_string(&(backend, endpoint, model)).expect("route identity")
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("cannot read the API key from {path}: {source}")]
    KeyFile {
        path: String,
        source: std::io::Error,
    },
    #[error("the API key file is empty")]
    EmptyKey,
    #[error("{status}: {body}")]
    Http { status: u16, body: String },
    #[error("request failed: {0}")]
    Transport(reqwest::Error),
    #[error("completion ended unexpectedly: finish_reason={finish_reason}, output_tokens={output_tokens:?}, reasoning_tokens={reasoning_tokens:?}")]
    IncompleteCompletion {
        finish_reason: String,
        /// Обычный вход оборванного ответа; чтение и запись кеша учитываются отдельно.
        input_tokens: Option<u64>,
        cache_read: u64,
        cache_write: u64,
        output_tokens: Option<u64>,
        reasoning_tokens: Option<u64>,
    },
    #[error("invalid tool arguments ({tool}): {reason}")]
    ToolArguments {
        tool: String,
        reason: String,
        usage: Usage,
    },
    #[error("malformed response: {0}")]
    Malformed(&'static str),
}
impl From<reqwest::Error> for ModelError {
    fn from(error: reqwest::Error) -> Self {
        Self::Transport(error.without_url())
    }
}

pub enum Auth {
    Anthropic,
    Bearer,
}
pub struct HttpClient {
    http: reqwest::Client,
    attempts: u32,
    timeout: Duration,
    retry_delay: Duration,
}
impl Default for HttpClient {
    fn default() -> Self {
        Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("HTTP client"),
            attempts: 2,
            timeout: Duration::from_secs(300),
            retry_delay: Duration::from_secs(30),
        }
    }
}
impl HttpClient {
    pub fn with_timings(mut self, attempts: u32, timeout: Duration, retry_delay: Duration) -> Self {
        self.attempts = attempts;
        self.timeout = timeout;
        self.retry_delay = retry_delay;
        self
    }
    pub async fn post(
        &self,
        endpoint: &str,
        key: &str,
        auth: Auth,
        body: &Value,
    ) -> Result<Value, ModelError> {
        for attempt in 1..=self.attempts {
            let request = self.http.post(endpoint).json(body).timeout(self.timeout);
            let request = match auth {
                Auth::Anthropic => request
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01"),
                Auth::Bearer => request.bearer_auth(key),
            };
            // Место занято только на время попытки: пауза перед повтором очередь не держит.
            let slot = match REQUEST_SLOTS.get() {
                Some(slots) => slots.acquire().await.ok(),
                None => None,
            };
            let result = async {
                let response = request.send().await?;
                let status = response.status().as_u16();
                let retry = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                let text = response.text().await?;
                if (200..300).contains(&status) {
                    return serde_json::from_str(&text)
                        .map_err(|_| ModelError::Malformed("response is not JSON"));
                }
                let text = text.replace(key, "[SECRET]");
                let seconds = retry.or_else(|| retry_after_seconds(&text));
                let text = if matches!(status, 402 | 429) {
                    match seconds {
                        Some(n) if n > 60 => format!("RATE_LIMIT:{n}:{text}"),
                        None if status == 402 => format!("RATE_LIMIT:1800:{text}"),
                        _ => text,
                    }
                } else {
                    text
                };
                Err(ModelError::Http { status, body: text })
            }
            .await;
            drop(slot);
            let retry = match &result {
                Err(ModelError::Http { status, body }) => {
                    !body.starts_with("RATE_LIMIT:")
                        && (*status == 429 || *status == 408 || (500..530).contains(status))
                }
                Err(ModelError::Transport(_)) => true,
                _ => false,
            };
            if retry && attempt < self.attempts {
                tokio::time::sleep(self.retry_delay).await;
            } else {
                return result;
            }
        }
        Err(ModelError::Malformed("no HTTP attempts configured"))
    }
}

pub fn required_string<'a>(value: &'a Value, name: &str) -> Result<&'a str, ModelError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|v| !v.trim().is_empty())
        .ok_or(ModelError::Malformed("missing or empty identifier"))
}
pub fn tool_call(id: &str, name: &str, input: Value) -> Result<ToolCall, ModelError> {
    if id.trim().is_empty() || name.trim().is_empty() || !input.is_object() {
        return Err(ModelError::Malformed("invalid tool call"));
    }
    Ok(ToolCall {
        id: id.into(),
        name: name.into(),
        input,
    })
}

pub fn retry_after_seconds(body: &str) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    for field in ["retry_after", "retry_after_seconds"] {
        if let Some(seconds) = value.get(field).and_then(|v| v.as_u64()) {
            return Some(seconds);
        }
        if let Some(error) = value.get("error") {
            if let Some(seconds) = error.get(field).and_then(|v| v.as_u64()) {
                return Some(seconds);
            }
        }
    }
    let reset_at = ["resets_at", "reset_at"].iter().find_map(|field| {
        value.get(field).and_then(|v| v.as_i64()).or_else(|| {
            value
                .get("error")
                .and_then(|e| e.get(field))
                .and_then(|v| v.as_i64())
        })
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    Some((reset_at - now).max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `agr:model-backend`: успешный JSON остаётся побайтно по смыслу прежним,
    /// а ответ ошибки не может раскрыть ключ, даже если сервер его повторил.
    #[tokio::test]
    async fn preserves_success_bodies_and_redacts_credentials_from_errors() {
        use std::io::{Read, Write};
        for (status, body) in [
            (200, r#"{"key":"k","tokens":12}"#),
            (400, r#"{"error":"credential k"}"#),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/api", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut buffer = [0; 4096];
                let _ = socket.read(&mut buffer).unwrap();
                write!(socket,"HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len()).unwrap();
            });
            let result = HttpClient::default()
                .post(&endpoint, "k", Auth::Bearer, &serde_json::json!({}))
                .await;
            server.join().unwrap();
            if status == 200 {
                assert_eq!(result.unwrap(), serde_json::json!({"key":"k","tokens":12}));
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("[SECRET]"));
                assert!(!error.contains("credential k"));
            }
        }
    }

    /// `agr:model-attempts`: при пределе в один запрос второй не уходит, пока
    /// не получен ответ на первый.
    #[tokio::test]
    async fn sends_one_request_at_a_time_when_limited() {
        use std::io::{Read, Write};
        limit_concurrency(1);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/api", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let reply = |mut socket: std::net::TcpStream| {
                socket.set_nonblocking(false).unwrap();
                let mut buffer = [0; 4096];
                let _ = socket.read(&mut buffer).unwrap();
                write!(socket, "HTTP/1.1 200 X\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}").unwrap();
            };
            let (first, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(300));
            listener.set_nonblocking(true).unwrap();
            let overlapped = listener.accept().is_ok();
            listener.set_nonblocking(false).unwrap();
            reply(first);
            if !overlapped {
                reply(listener.accept().unwrap().0);
            }
            overlapped
        });
        let client = HttpClient::default();
        let body = serde_json::json!({});
        let (a, b) = tokio::join!(
            client.post(&endpoint, "k", Auth::Bearer, &body),
            client.post(&endpoint, "k", Auth::Bearer, &body)
        );
        assert!(!server.join().unwrap(), "второй запрос ушёл, не дождавшись первого");
        assert!(a.is_ok() && b.is_ok());
    }
}
