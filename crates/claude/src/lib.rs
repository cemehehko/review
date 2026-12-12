//! Адаптер Anthropic Messages (`agr:model-backend`, `agr:llm-history`). Общие
//! блоки переводятся в Messages API; оригинальные thinking-блоки возвращаются
//! только исходному маршруту. Кеш-префикс строится здесь (`agr:prompt-cache-prefix`).

pub use model_api::{
    retry_after_seconds, Message, ModelError as ClaudeError, Request, Response, ToolCall, ToolDef,
    ToolResult, Usage,
};
use model_api::{Auth, Block, HttpClient};
use serde_json::{json, Value};
use std::path::Path;
#[cfg(test)]
use std::time::Duration;
pub const DEFAULT_ENDPOINT: &str = "https://api.anthropic.com/v1/messages";
pub const DEFAULT_VERSION: &str = "2023-06-01";

pub struct ClaudeClient {
    http: HttpClient,
    endpoint: String,
    api_key: String,
}
impl ClaudeClient {
    pub fn new(endpoint: &str, key: &str) -> Self {
        Self {
            http: HttpClient::default(),
            endpoint: endpoint.into(),
            api_key: key.into(),
        }
    }
    #[cfg(test)]
    fn with_timings(mut self, attempts: u32, timeout: Duration, delay: Duration) -> Self {
        self.http = self.http.with_timings(attempts, timeout, delay);
        self
    }
    pub fn from_key_file(endpoint: &str, path: &Path) -> Result<Self, ClaudeError> {
        let key = std::fs::read_to_string(path).map_err(|source| ClaudeError::KeyFile {
            path: path.display().to_string(),
            source,
        })?;
        if key.trim().is_empty() {
            return Err(ClaudeError::EmptyKey);
        }
        Ok(Self::new(endpoint, key.trim()))
    }
    fn messages(&self, request: &Request) -> Vec<Value> {
        let scope = model_api::route_id("claude", &self.endpoint, &request.model);
        request.messages.iter().map(|m| {
            let content = if let Some(raw) = m.state(&scope) { raw.clone() } else {
                Value::Array(m.blocks.iter().filter_map(|b| match b {
                    Block::Text { text } => Some(json!({"type":"text", "text":text})),
                    Block::ToolCall { id, name, input } => Some(json!({"type":"tool_use", "id":id,"name":name,"input":input})),
                    Block::ToolResult { call_id, content, is_error } => Some(json!({"type":"tool_result", "tool_use_id":call_id,"content":content,"is_error":is_error})),
                    Block::ProviderState { .. } => None,
                }).collect())
            };
            json!({"role": if m.role == "tool" { "user" } else { m.role }, "content": content})
        }).collect()
    }
    pub fn build_body(&self, request: &Request) -> Value {
        let mut body = json!({
            "model": request.model,
            "max_tokens": request.max_tokens,
            "messages": self.messages(request),
        });
        if let Some(system) = &request.system {
            let mut block = json!({ "type": "text", "text": system });
            if request.cache {
                block["cache_control"] = json!({ "type": "ephemeral" });
            }
            body["system"] = json!([block]);
        }
        if !request.tools.is_empty() {
            let mut tools: Vec<&ToolDef> = request.tools.iter().collect();
            tools.sort_by(|a, b| a.name.cmp(&b.name));
            let mut list: Vec<Value> = tools
                .iter()
                .map(|tool| {
                    json!({ "name": tool.name, "description": tool.description, "input_schema": tool.input_schema })
                })
                .collect();
            if request.cache {
                if let Some(last) = list.last_mut() {
                    last["cache_control"] = json!({ "type": "ephemeral" });
                }
            }
            body["tools"] = json!(list);
        }
        if request.cache && request.cache_history {
            body["cache_control"] = json!({ "type": "ephemeral" });
        }
        if let Some(effort) = &request.effort {
            body["effort"] = json!(effort);
        }
        if let Some(thinking) = &request.thinking {
            body["thinking"] = thinking.clone();
        }
        body
    }

    pub fn parse_response(body: &Value) -> Result<Response, ClaudeError> {
        let content = body
            .get("content")
            .and_then(Value::as_array)
            .ok_or(ClaudeError::Malformed("no content"))?;
        let mut text = String::new();
        let mut tool_calls = Vec::new();
        let mut continuation = Vec::new();
        let usage = &body["usage"];
        // Шлюзы без стандартных полей могут вернуть общий расход в tokens.
        let output = usage["output_tokens"].as_u64();
        let input = match (usage["input_tokens"].as_u64(), output) {
            (None, None) => usage["tokens"].as_u64(),
            (input, _) => input,
        };
        let cache_read = usage["cache_read_input_tokens"].as_u64().unwrap_or(0);
        let cache_write = usage["cache_creation_input_tokens"].as_u64().unwrap_or(0);
        // Обрыв по лимиту — не «битый ответ»: вызывающий слой видит причину и
        // потраченные токены и может повторить с большим лимитом (`agr:model-token-limit`).
        if body["stop_reason"] == "max_tokens" {
            return Err(ClaudeError::IncompleteCompletion {
                finish_reason: "max_tokens".into(),
                input_tokens: input,
                cache_read,
                cache_write,
                output_tokens: output,
                reasoning_tokens: None,
            });
        }
        for block in content {
            match block.get("type").and_then(Value::as_str) {
                Some("text") => {
                    text.push_str(block.get("text").and_then(Value::as_str).unwrap_or(""))
                }
                Some("tool_use") => tool_calls.push(model_api::tool_call(
                    model_api::required_string(block, "id")?,
                    model_api::required_string(block, "name")?,
                    block.get("input").cloned().unwrap_or(Value::Null),
                )?),
                _ => {}
            }
        }
        let mut ids = std::collections::HashSet::new();
        if tool_calls.iter().any(|call| !ids.insert(&call.id)) {
            return Err(ClaudeError::Malformed("duplicate tool call id"));
        }
        for block in content {
            if block["type"] == "text" {
                continuation.push(Block::Text {
                    text: block["text"].as_str().unwrap_or_default().into(),
                });
            }
            if block["type"] == "tool_use" {
                continuation.push(Block::ToolCall {
                    id: block["id"].as_str().unwrap().into(),
                    name: block["name"].as_str().unwrap().into(),
                    input: block["input"].clone(),
                });
            }
        }
        continuation.push(Block::ProviderState {
            scope: String::new(),
            value: json!(content),
        });
        Ok(Response {
            text,
            tool_calls,
            usage: Usage {
                input: input.unwrap_or(0),
                output: output.unwrap_or(0),
                cache_read,
                cache_write,
            },
            stop_reason: body
                .get("stop_reason")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            continuation,
            model: body
                .get("model")
                .and_then(Value::as_str)
                .filter(|model| !model.is_empty())
                .map(str::to_string),

            served_by: None,
        })
    }

    pub async fn call(&self, request: &Request) -> Result<Response, ClaudeError> {
        let body = self
            .http
            .post(
                &self.endpoint,
                &self.api_key,
                Auth::Anthropic,
                &self.build_body(request),
            )
            .await?;
        let mut response = Self::parse_response(&body)?;
        response.bind_state(&model_api::route_id(
            "claude",
            &self.endpoint,
            &request.model,
        ));
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `agr:prompt-cache-prefix`: инструменты отсортированы, кеш-точки — на конце
    /// system и последнего инструмента, времени и id в префиксе нет.
    #[test]
    fn builds_a_stable_cached_prefix() {
        let client = ClaudeClient::new(DEFAULT_ENDPOINT, "k");
        let request = Request {
            model: "claude-sonnet-5-5".into(),
            max_tokens: 100,
            system: Some("system".into()),
            messages: vec![Message::text("user", "hello")],
            tools: vec![
                ToolDef {
                    name: "b_tool".into(),
                    description: "b".into(),
                    input_schema: json!({"type": "object"}),
                },
                ToolDef {
                    name: "a_tool".into(),
                    description: "a".into(),
                    input_schema: json!({"type": "object"}),
                },
            ],
            effort: None,
            thinking: None,
            cache: true,
            cache_history: false,
        };
        let body = client.build_body(&request);
        let tools = body["tools"].as_array().unwrap();
        assert_eq!(tools[0]["name"], "a_tool");
        assert_eq!(tools[1]["cache_control"]["type"], "ephemeral");
        assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        // История без явного включения маршрутом не кешируется.
        assert!(body.get("cache_control").is_none());
        let history = client.build_body(&Request {
            cache_history: true,
            ..request.clone()
        });
        assert_eq!(history["cache_control"]["type"], "ephemeral");
        // `temperature` нет никогда: в свежих версиях API это 400.
        assert!(body.get("temperature").is_none());
        let again = client.build_body(&request);
        assert_eq!(body.to_string(), again.to_string());
    }

    /// `agr:model-token-limit`: обрыв по `max_tokens` — типизированная ошибка с
    /// причиной и числом выходных токенов, а не безликий «truncated response»;
    /// недописанный tool_use не исполняется.
    #[test]
    fn a_max_tokens_stop_is_a_typed_incomplete_completion() {
        let body = json!({
            "content": [{"type": "thinking", "thinking": "...", "signature": "s"},
                        {"type": "tool_use", "id": "t", "name": "read", "input": {}}],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 10, "output_tokens": 16000}
        });
        match ClaudeClient::parse_response(&body) {
            Err(ClaudeError::IncompleteCompletion { finish_reason, input_tokens, output_tokens, .. }) => {
                assert_eq!(finish_reason, "max_tokens");
                assert_eq!(input_tokens, Some(10));
                assert_eq!(output_tokens, Some(16000));
            }
            other => panic!("ожидалась IncompleteCompletion, получено {:?}", other.map(|r| r.text)),
        }
    }

    /// `agr:llm-history`: блоки ответа, включая thinking, разобраны как есть,
    /// usage считан, отказ различим по stop_reason.
    #[test]
    fn parses_blocks_and_usage_as_is() {
        let body = json!({
            "content": [
                {"type": "thinking", "thinking": "hmm", "signature": "sig"},
                {"type": "text", "text": "смотрю"},
                {"type": "tool_use", "id": "tu_1", "name": "read", "input": {"a": 1}}
            ],
            "stop_reason": "tool_use",
            "usage": {
                "input_tokens": 10, "output_tokens": 20,
                "cache_read_input_tokens": 5, "cache_creation_input_tokens": 7
            }
        });
        let response = ClaudeClient::parse_response(&body).unwrap();
        assert_eq!(response.text, "смотрю");
        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].name, "read");
        assert_eq!(response.usage.cache_read, 5);
        assert_eq!(response.usage.cache_write, 7);
        assert_eq!(response.stop_reason, "tool_use");
        assert_eq!(response.continuation.len(), 3);

        let refusal = json!({"content": [{"type": "text", "text": "нет"}], "stop_reason": "refusal", "usage": {}});
        let response = ClaudeClient::parse_response(&refusal).unwrap();
        assert_eq!(response.stop_reason, "refusal");
    }

    /// `agr:llm-history`: подпись thinking возвращается своему маршруту;
    /// другой endpoint получает только общие текст, вызов и результат.
    #[test]
    fn isolates_native_blocks_and_translates_foreign_tool_results() {
        let client = ClaudeClient::new(DEFAULT_ENDPOINT, "key");
        let mut response = ClaudeClient::parse_response(&json!({"content":[
            {"type":"thinking","thinking":"PRIVATE","signature":"signed"},
            {"type":"text","text":"checking"},
            {"type":"tool_use","id":"call","name":"read","input":{}}
        ],"stop_reason":"tool_use"}))
        .unwrap();
        response.bind_state(&model_api::route_id("claude", DEFAULT_ENDPOINT, "model"));
        let request = Request {
            model: "model".into(),
            messages: vec![
                Message {
                    role: "assistant",
                    blocks: response.continuation,
                },
                Message::tool_results(vec![ToolResult {
                    call_id: "call".into(),
                    content: "result".into(),
                    is_error: true,
                }]),
            ],
            ..Default::default()
        };
        let own = client.build_body(&request);
        assert_eq!(own["messages"][0]["content"][0]["signature"], "signed");
        let foreign = ClaudeClient::new("https://other.test/messages", "key").build_body(&request);
        assert!(!foreign.to_string().contains("PRIVATE"));
        assert_eq!(foreign["messages"][0]["content"][1]["type"], "tool_use");
        assert_eq!(foreign["messages"][1]["role"], "user");
        assert_eq!(foreign["messages"][1]["content"][0]["tool_use_id"], "call");
        assert_eq!(foreign["messages"][1]["content"][0]["is_error"], true);
    }

    /// Шлюз без стандартного usage отдаёт сумму `tokens`: она считается входом,
    /// а стандартные поля при наличии важнее суммы.
    #[test]
    fn counts_a_gateway_total_when_standard_usage_is_missing() {
        let gateway = serde_json::json!({"content": [], "usage": {"tokens": 8050}});
        let usage = ClaudeClient::parse_response(&gateway).unwrap().usage;
        assert_eq!((usage.input, usage.output, usage.cache_read), (8050, 0, 0));
        // Стандартные поля важнее суммы, если шлюз отдал и то и другое.
        let both = serde_json::json!({"content": [], "usage": {"tokens": 99, "input_tokens": 7, "output_tokens": 2}});
        let usage = ClaudeClient::parse_response(&both).unwrap().usage;
        assert_eq!((usage.input, usage.output), (7, 2));
    }

    /// `agr:model-fallback`: модель, которая ответила, берётся из ответа API;
    /// её нет — поле пустое, и учёт берёт модель маршрута.
    #[test]
    fn keeps_the_model_that_answered() {
        let body = serde_json::json!({"model": "Claude-Opus 5.5", "content": [{"type": "text", "text": "ок"}], "stop_reason": "end_turn"});
        assert_eq!(
            ClaudeClient::parse_response(&body)
                .unwrap()
                .model
                .as_deref(),
            Some("Claude-Opus 5.5")
        );
        let bare = serde_json::json!({"content": [], "model": ""});
        assert_eq!(ClaudeClient::parse_response(&bare).unwrap().model, None);
    }

    /// Лимит квоты превращается в RATE_LIMIT с секундами до восстановления.
    #[test]
    fn extracts_retry_after_from_limit_bodies() {
        assert_eq!(
            retry_after_seconds(r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#),
            Some(900)
        );
        assert_eq!(retry_after_seconds(r#"{"retry_after":120}"#), Some(120));
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 2400;
        assert_eq!(
            retry_after_seconds(&format!(r#"{{"error":{{"resets_at":{future}}}}}"#)),
            Some(2400)
        );
        assert_eq!(retry_after_seconds("обычный текст"), None);
    }

    #[test]
    fn refuses_an_empty_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "  \n").unwrap();
        assert!(matches!(
            ClaudeClient::from_key_file(DEFAULT_ENDPOINT, &path),
            Err(ClaudeError::EmptyKey)
        ));
    }

    /// `agr:model-attempts`: немой endpoint исчерпывает попытки быстро — обе
    /// TCP-сессии приняты и повисли, дедлайн попытки сработал, дальше
    /// transport-ошибка, а не вечное ожидание с растущими паузами.
    #[tokio::test]
    async fn gives_up_after_two_attempts_on_a_silent_endpoint() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1/messages", listener.local_addr().unwrap());
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&accepted);
        // Приём — своим потоком: блокирующий accept() в таске занял бы
        // единственный поток current-thread рантайма и тест завис бы навсегда.
        // Соединения принимаются и держатся открытыми: попытка должна
        // упереться в свой дедлайн, а не в обрыв соединения.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept() {
                counter.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });
        let client = ClaudeClient::new(&endpoint, "k").with_timings(
            2,
            Duration::from_millis(200),
            Duration::from_millis(50),
        );
        let started = std::time::Instant::now();
        let result = client
            .call(&Request {
                model: "m".into(),
                max_tokens: 1,
                system: None,
                messages: vec![Message::text("user", "hello")],
                tools: vec![],
                effort: None,
                thinking: None,
                cache: false,
                cache_history: false,
            })
            .await;
        assert!(
            matches!(result, Err(ClaudeError::Transport(_))),
            "{result:?}"
        );
        // Приём второй сессии может опоздать на такт задачи — даём ей всплыть.
        for _ in 0..50 {
            if accepted.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "ровно две попытки, дальше шаг отдаётся циклу"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "обе попытки укладываются в секунды"
        );
    }
}
