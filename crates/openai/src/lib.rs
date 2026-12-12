//! Адаптеры Chat Completions и Responses (`agr:model-backend`, `agr:model-routes`).
//! Общая история переносится между API, native state — только в своём scope
//! (`agr:llm-history`). Профиль DeepSeek сохраняет reasoning_content при tools.
//! Причина явного отказа сохраняется в тексте и общей истории, инструменты
//! не исполняются. Серверные инструменты не подключаются; усечённые/невалидные
//! вызовы отвергаются. Завершающие запятые исправляются после проверки по схеме. Досрочный ответ сохраняет причину API и счётчики токенов
//! в ошибке, без содержимого ответа. Сбой инструмента явно помечается внутри
//! content/output: отдельного поля error у function_call_output нет. Пустой
//! native assistant без вызовов получает строковый content при повторе, без потери
//! reasoning-состояния своего маршрута.

use model_api::{Auth, Block, HttpClient, ModelError, Request, Response, ToolCall, Usage};
use serde_json::{json, Value};

pub const CHAT_ENDPOINT: &str = "https://api.openai.com/v1/chat/completions";
pub const RESPONSES_ENDPOINT: &str = "https://api.openai.com/v1/responses";
pub const DEEPSEEK_ENDPOINT: &str = "https://api.deepseek.com/chat/completions";
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dialect {
    Chat,
    Responses,
}
impl Dialect {
    pub fn backend(self) -> &'static str {
        match self {
            Self::Chat => "openai_chat",
            Self::Responses => "openai_responses",
        }
    }
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Chat => CHAT_ENDPOINT,
            Self::Responses => RESPONSES_ENDPOINT,
        }
    }
}
pub struct OpenAiClient {
    http: HttpClient,
    endpoint: String,
    key: String,
    dialect: Dialect,
    deepseek: bool,
}
impl OpenAiClient {
    pub fn new(endpoint: &str, key: &str, dialect: Dialect, deepseek: bool) -> Self {
        Self {
            http: HttpClient::default(),
            endpoint: endpoint.into(),
            key: key.into(),
            dialect,
            deepseek,
        }
    }
    fn scope(&self, model: &str) -> String {
        model_api::route_id(self.dialect.backend(), &self.endpoint, model)
    }
    fn chat_messages(&self, request: &Request) -> Vec<Value> {
        let mut messages = Vec::new();
        if let Some(system) = &request.system {
            messages.push(json!({"role":"system", "content":system}));
        }
        for message in &request.messages {
            if let Some(native) = message.state(&self.scope(&request.model)) {
                let mut native = native.clone();
                // Без tool_calls требуется content; сохраняем reasoning-only ход
                // строкой, не выбрасывая нужное DeepSeek состояние продолжения.
                if native["role"] == "assistant"
                    && native["content"].is_null()
                    && !native["tool_calls"]
                        .as_array()
                        .is_some_and(|calls| !calls.is_empty())
                {
                    native["content"] = json!("");
                }
                messages.push(native);
                continue;
            }
            let mut text = String::new();
            let mut calls = Vec::new();
            let mut results = Vec::new();
            for block in &message.blocks {
                match block {
                    Block::Text { text: t } => text.push_str(t),
                    Block::ToolCall { id, name, input } => calls.push(json!({"id":id,"type":"function","function":{"name":name,"arguments":input.to_string()}})),
                    Block::ToolResult { call_id, content, is_error } => results.push(json!({"role":"tool","tool_call_id":call_id,"content":tool_output(content, *is_error)})),
                    Block::ProviderState { .. } => {},
                }
            }
            if !text.is_empty() || !calls.is_empty() {
                // Chat Completions разрешает content: null при tool_calls.
                // https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create
                let mut value = json!({"role":message.role,"content":if text.is_empty(){Value::Null}else{json!(text)}});
                if !calls.is_empty() {
                    value["tool_calls"] = json!(calls);
                }
                // Чужой маршрут не может получить reasoning другого поставщика.
                // DeepSeek требует поле и при восстановлении общей истории.
                if self.deepseek && message.role == "assistant" {
                    value["reasoning_content"] = json!("");
                }
                messages.push(value);
            }
            messages.extend(results);
        }
        messages
    }
    fn response_input(&self, request: &Request) -> Vec<Value> {
        let mut items = Vec::new();
        for message in &request.messages {
            if let Some(native) = message
                .state(&self.scope(&request.model))
                .and_then(Value::as_array)
            {
                items.extend(native.iter().cloned());
                continue;
            }
            for block in &message.blocks {
                match block {
                    Block::Text { text } => items.push(json!({"role":message.role,"content":text})),
                    Block::ToolCall { id, name, input } => items.push(json!({"type":"function_call","call_id":id,"name":name,"arguments":input.to_string()})),
                    Block::ToolResult { call_id, content, is_error } => items.push(json!({"type":"function_call_output","call_id":call_id,"output":tool_output(content, *is_error)})),
                    Block::ProviderState { .. } => {},
                }
            }
        }
        items
    }
    pub fn build_body(&self, request: &Request) -> Value {
        let mut tools: Vec<_> = request.tools.iter().collect();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        match self.dialect {
            Dialect::Chat => {
                let mut body =
                    json!({"model":request.model,"messages":self.chat_messages(request)});
                body[if self.deepseek {
                    "max_tokens"
                } else {
                    "max_completion_tokens"
                }] = json!(request.max_tokens);
                if !tools.is_empty() {
                    body["tools"] = json!(tools.iter().map(|t| json!({"type":"function","function":{"name":t.name,"description":t.description,"parameters":t.input_schema,"strict":false}})).collect::<Vec<_>>());
                }
                if let Some(effort) = &request.effort {
                    body["reasoning_effort"] = json!(effort);
                }
                if self.deepseek {
                    if let Some(thinking) = &request.thinking {
                        body["thinking"] = thinking.clone();
                    }
                }
                body
            }
            Dialect::Responses => {
                let mut body = json!({"model":request.model,"input":self.response_input(request),"max_output_tokens":request.max_tokens,"store":false,"include":["reasoning.encrypted_content"]});
                if let Some(system) = &request.system {
                    body["instructions"] = json!(system);
                }
                if !tools.is_empty() {
                    body["tools"] = json!(tools.iter().map(|t|json!({"type":"function","name":t.name,"description":t.description,"parameters":t.input_schema,"strict":false})).collect::<Vec<_>>());
                }
                if let Some(effort) = &request.effort {
                    body["reasoning"] = json!({"effort":effort});
                }
                body
            }
        }
    }
    pub fn parse_response(&self, body: &Value) -> Result<Response, ModelError> {
        self.parse_with_tools(body, &[])
    }
    fn parse_with_tools(&self, body: &Value, tools: &[model_api::ToolDef]) -> Result<Response, ModelError> {
        let mut text = String::new();
        let mut calls = Vec::new();
        let mut blocks = Vec::new();
        let mut refused = false;
        let native;
        let usage = &body["usage"];
        let num = |name| usage[name].as_u64().unwrap_or(0);
        let (total, cached, output) = match self.dialect {
            Dialect::Chat => (
                num("prompt_tokens"),
                usage["prompt_cache_hit_tokens"]
                    .as_u64()
                    .or_else(|| usage["prompt_tokens_details"]["cached_tokens"].as_u64())
                    .unwrap_or(0),
                num("completion_tokens"),
            ),
            Dialect::Responses => (
                num("input_tokens"),
                usage["input_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0),
                num("output_tokens"),
            ),
        };
        let usage = Usage {
            input: total.saturating_sub(cached),
            output,
            cache_read: cached,
            cache_write: 0,
        };

        match self.dialect {
            Dialect::Chat => {
                let choices = body["choices"]
                    .as_array()
                    .filter(|a| a.len() == 1)
                    .ok_or(ModelError::Malformed("expected one choice"))?;
                let choice = &choices[0];
                let finish = choice["finish_reason"]
                    .as_str()
                    .ok_or(ModelError::Malformed("no finish reason"))?;
                if !matches!(finish, "stop" | "tool_calls" | "content_filter") {
                    return Err(ModelError::IncompleteCompletion {
                        finish_reason: finish.into(),
                        input_tokens: body["usage"]["prompt_tokens"].as_u64().map(|n| n.saturating_sub(cached)),
                        cache_read: cached,
                        cache_write: 0,
                        output_tokens: body["usage"]["completion_tokens"].as_u64(),
                        reasoning_tokens: body["usage"]["completion_tokens_details"]
                            ["reasoning_tokens"]
                            .as_u64(),
                    });
                }
                let message = choice
                    .get("message")
                    .filter(|m| m.is_object())
                    .ok_or(ModelError::Malformed("no assistant message"))?;
                refused = message["refusal"].as_str().is_some_and(|s| !s.is_empty())
                    || finish == "content_filter";
                if let Some(content) = message["content"].as_str() {
                    text.push_str(content);
                }
                if let Some(reason) = message["refusal"].as_str().filter(|s| !s.is_empty()) {
                    if text != reason {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(reason);
                    }
                }
                let mut state = json!({"role":"assistant","content":message["content"]});
                for name in ["tool_calls", "refusal", "reasoning_content"] {
                    if let Some(value) = message.get(name) {
                        state[name] = value.clone();
                    }
                }
                if refused {
                    state.as_object_mut().expect("assistant state").remove("tool_calls");
                }
                if let Some(tool_calls) = state.get_mut("tool_calls").filter(|v| !v.is_null()) {
                    for call in tool_calls
                        .as_array_mut()
                        .ok_or(ModelError::Malformed("invalid tool_calls"))?
                    {
                        if call["type"] != "function" {
                            return Err(ModelError::Malformed("unsupported tool type"));
                        }
                        let id = model_api::required_string(call, "id")?.to_owned();
                        calls.push(parse_call(&id, &mut call["function"], tools, &usage)?);
                    }
                }
                if !refused && finish == "tool_calls" && calls.is_empty() {
                    return Err(ModelError::Malformed("missing tool calls"));
                }
                native = state;
            }
            Dialect::Responses => {
                // Обрыв по лимиту выходных токенов (`agr:model-token-limit`): типизированная
                // ошибка, как у Chat `length`, а не «битый ответ».
                if body["status"] == "incomplete"
                    && body["incomplete_details"]["reason"] == "max_output_tokens"
                {
                    return Err(ModelError::IncompleteCompletion {
                        finish_reason: "max_output_tokens".into(),
                        input_tokens: body["usage"]["input_tokens"].as_u64().map(|n| n.saturating_sub(cached)),
                        cache_read: cached,
                        cache_write: 0,
                        output_tokens: body["usage"]["output_tokens"].as_u64(),
                        reasoning_tokens: body["usage"]["output_tokens_details"]["reasoning_tokens"]
                            .as_u64(),
                    });
                }
                if body["status"] != "completed" || body.get("error").is_some_and(|v| !v.is_null())
                {
                    return Err(ModelError::Malformed("response did not complete"));
                }
                let output = body["output"]
                    .as_array()
                    .ok_or(ModelError::Malformed("no output"))?;
                let mut output = output.clone();
                if output.iter().any(|item| item["type"] == "message" && item["content"].as_array()
                    .is_some_and(|parts| parts.iter().any(|part| part["type"] == "refusal"))) {
                    output.retain(|item| item["type"] != "function_call");
                }
                for item in &mut output {
                    match item["type"].as_str() {
                        Some("message") => {
                            for part in item["content"]
                                .as_array()
                                .ok_or(ModelError::Malformed("no message content"))?
                            {
                                match part["type"].as_str() {
                                    Some("output_text") => {
                                        let value = part["text"]
                                            .as_str()
                                            .ok_or(ModelError::Malformed("invalid text"))?;
                                        text.push_str(value);
                                        blocks.push(Block::Text { text: value.into() });
                                    }
                                    Some("refusal") => {
                                        refused = true;
                                        let reason = part["refusal"].as_str().unwrap_or_default();
                                        text.push_str(reason);
                                        blocks.push(Block::Text {
                                            text: reason.into(),
                                        });
                                    }
                                    _ => {
                                        return Err(ModelError::Malformed(
                                            "unsupported message content",
                                        ))
                                    }
                                }
                            }
                        }
                        Some("function_call") => {
                            let id = model_api::required_string(item, "call_id")?.to_owned();
                            let call = parse_call(&id, item, tools, &usage)?;
                            blocks.push(Block::ToolCall {
                                id: call.id.clone(),
                                name: call.name.clone(),
                                input: call.input.clone(),
                            });
                            calls.push(call);
                        }
                        Some("reasoning") => {}
                        _ => return Err(ModelError::Malformed("unsupported output item")),
                    }
                }
                native = Value::Array(output);
            }
        }
        if refused {
            calls.clear();
        }
        let mut ids = std::collections::HashSet::new();
        if calls.iter().any(|call| !ids.insert(&call.id)) {
            return Err(ModelError::Malformed("duplicate tool call id"));
        }
        if self.dialect == Dialect::Chat {
            if !text.is_empty() {
                blocks.push(Block::Text { text: text.clone() });
            }
            for call in &calls {
                blocks.push(Block::ToolCall {
                    id: call.id.clone(),
                    name: call.name.clone(),
                    input: call.input.clone(),
                });
            }
        }
        if refused {
            blocks.retain(|b| !matches!(b, Block::ToolCall { .. }));
        }
        blocks.push(Block::ProviderState {
            scope: String::new(),
            value: native,
        });
        Ok(Response {
            text,
            stop_reason: if refused {
                "refusal"
            } else if calls.is_empty() {
                "end_turn"
            } else {
                "tool_use"
            }
            .into(),
            tool_calls: calls,
            continuation: blocks,
            usage,
            model: body["model"].as_str().map(str::to_owned),
            served_by: None,
        })
    }
    pub async fn call(&self, request: &Request) -> Result<Response, ModelError> {
        let body = self
            .http
            .post(
                &self.endpoint,
                &self.key,
                Auth::Bearer,
                &self.build_body(request),
            )
            .await?;
        let mut response = self.parse_with_tools(&body, &request.tools)?;
        response.bind_state(&self.scope(&request.model));
        Ok(response)
    }
}
/// Статус ошибки — часть содержимого результата: Chat Completions и Responses
/// не имеют отдельного API-поля для is_error. Успешный plain text не оборачиваем.
fn tool_output(content: &str, is_error: bool) -> String {
    if is_error {
        json!({"is_error":true,"content":content}).to_string()
    } else {
        content.to_owned()
    }
}

/// Только запятая после значения перед закрывающей скобкой. Строгий повторный
/// разбор проверяет вложенность, числа и остальной документ.
fn without_trailing_commas(raw: &str) -> Option<String> {
    let mut quoted = false;
    let mut escaped = false;
    let mut previous = None;
    let mut comma = None;
    let mut bytes = raw.as_bytes().to_vec();
    let mut changed = false;
    for (index, byte) in raw.bytes().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }
        if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
            continue;
        }
        if matches!(byte, b'}' | b']') {
            if let Some(position) = comma {
                bytes[position] = b' ';
                changed = true;
            }
        }
        comma = (byte == b',' && !matches!(previous, None | Some(b'[' | b'{' | b':' | b',')))
            .then_some(index);
        quoted = byte == b'"';
        previous = Some(byte);
    }
    changed.then(|| String::from_utf8(bytes).expect("only ASCII commas were replaced"))
}

fn parse_call(
    id: &str,
    function: &mut Value,
    tools: &[model_api::ToolDef],
    usage: &Usage,
) -> Result<ToolCall, ModelError> {
    let name = model_api::required_string(function, "name")?.to_owned();
    let raw = function["arguments"]
        .as_str()
        .ok_or(ModelError::Malformed("missing tool arguments"))?;
    let input = match serde_json::from_str(raw) {
        Ok(input) => input,
        Err(error) => {
            let tool = tools.iter().find(|tool| tool.name == name);
            let failure = |reason: String| ModelError::ToolArguments {
                tool: tool.map_or("<unknown>", |t| &t.name).to_owned(),
                reason,
                usage: usage.clone(),
            };
            let fixed = without_trailing_commas(raw).ok_or_else(|| failure(error.to_string()))?;
            let input: Value = serde_json::from_str(&fixed)
                .map_err(|error| failure(error.to_string()))?;
            let spec = tool.ok_or_else(|| failure("unknown tool after comma repair".into()))?;
            let validator = jsonschema::validator_for(&spec.input_schema)
                .map_err(|_| failure("tool schema could not be compiled locally".into()))?;
            validator.validate(&input).map_err(|error| {
                // Путь берём из объявления инструмента: текст ошибки и instance_path
                // могут содержать значения и ключи, полученные от модели.
                failure(format!("schema constraint failed at #{}", error.schema_path()))
            })?;
            function["arguments"] = Value::String(fixed);
            input
        }
    };
    model_api::tool_call(id, &name, input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model_api::{Message, ToolDef, ToolResult};
    fn client(dialect: Dialect) -> OpenAiClient {
        OpenAiClient::new(
            "https://example.test/api",
            "not-a-secret",
            dialect,
            dialect == Dialect::Chat,
        )
    }
    fn request() -> Request {
        Request {
            model: "model".into(),
            max_tokens: 200,
            system: Some("system".into()),
            messages: vec![Message::text("user", "check")],
            tools: vec![ToolDef {
                name: "read".into(),
                description: "read".into(),
                input_schema: json!({"type":"object","properties":{}}),
            }],
            effort: Some("high".into()),
            thinking: Some(json!({"type":"enabled"})),
            ..Default::default()
        }
    }
    fn chat() -> Value {
        json!({"model":"model","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"checking","reasoning_content":"private thought","tool_calls":[
            {"id":"a","type":"function","function":{"name":"read","arguments":"{\"x\":1}"}},
            {"id":"b","type":"function","function":{"name":"read","arguments":"{}"}}
        ]}}],"usage":{"prompt_tokens":100,"prompt_cache_hit_tokens":60,"completion_tokens":20}})
    }
    fn responses() -> Value {
        json!({"model":"model","status":"completed","output":[
            {"type":"reasoning","id":"r","summary":[],"encrypted_content":"private encrypted state"},
            {"type":"message","role":"assistant","content":[{"type":"output_text","text":"checking"}]},
            {"type":"function_call","id":"fc-a","call_id":"a","name":"read","arguments":"{}"},
            {"type":"function_call","id":"fc-b","call_id":"b","name":"read","arguments":"{}"}
        ],"usage":{"input_tokens":100,"input_tokens_details":{"cached_tokens":60},"output_tokens":20}})
    }
    /// `agr:model-backend`, `agr:llm-history`: исправление проходит схему и попадает
    /// в историю каждого диалекта в том же виде, что и в диспетчер.
    #[test]
    fn repairs_only_trailing_commas_and_replays_the_validated_arguments() {
        for dialect in [Dialect::Chat, Dialect::Responses] {
            let client = client(dialect);
            let mut req = request();
            req.tools[0].input_schema = json!({"type":"object","required":["rows"],
                "properties":{"rows":{"type":"array","items":{"type":"string"}}},"additionalProperties":false});
            let (mut body, arg, replay) = match dialect {
                Dialect::Chat => (
                    chat(),
                    "/choices/0/message/tool_calls/0/function/arguments",
                    "/messages/2/tool_calls/0/function/arguments",
                ),
                Dialect::Responses => (responses(), "/output/2/arguments", "/input/3/arguments"),
            };
            *body.pointer_mut(arg).unwrap() = json!(r#"{"rows":["кириллица,}", "a\",]", ], }"#);
            let mut parsed = client.parse_with_tools(&body, &req.tools).unwrap();
            let expected = json!({"rows":["кириллица,}", "a\",]"]});
            assert_eq!(parsed.tool_calls[0].input, expected);
            parsed.bind_state(&client.scope(&req.model));
            req.messages.push(Message {
                role: "assistant",
                blocks: parsed.continuation,
            });
            let next = client.build_body(&req);
            let args = next.pointer(replay).unwrap().as_str().unwrap();
            assert_eq!(serde_json::from_str::<Value>(args).unwrap(), expected);

            for bad in [
                r#"{"rows":[,]}"#,
                r#"{"rows":[1,]}"#,
                r#"{"rows":}"#,
                r#"{"rows":[],,"#,
                r#"{"unexpected":1,}"#,
            ] {
                *body.pointer_mut(arg).unwrap() = json!(bad);
                let error = client.parse_with_tools(&body, &req.tools).unwrap_err();
                assert!(
                    matches!(error, ModelError::ToolArguments { ref tool, .. } if tool == "read")
                );
                assert!(!error.to_string().contains(bad));
                if bad == r#"{"rows":[1,]}"# {
                    assert!(error.to_string().contains("#/properties/rows/items/type"), "{error}");
                    assert!(!error.to_string().contains("at line"));
                }
                if bad == r#"{"rows":}"# {
                    assert!(error.to_string().contains("line 1 column"), "{error}");
                }
            }
        }
    }

    /// `agr:model-backend`: пределы чисел, длины строки в символах и массива
    /// действуют и после исправления запятой у вызова инструмента.
    #[test]
    fn checks_tool_bounds_before_accepting_a_comma_repair() {
        let client = client(Dialect::Chat);
        let mut req = request();
        req.tools[0].input_schema = json!({"type":"object","properties":{
            "from":{"type":"integer","minimum":1,"maximum":9007199254740993_u64},
            "files":{"type":"array","minItems":1,"maxItems":2,
                     "items":{"type":"string","minLength":1,"maxLength":2}}
        },"required":["from","files"]});
        for (from, files, permitted) in [
            (1, json!(["ёж"]), true),
            (0, json!(["ёж"]), false),
            (9007199254740993_u64, json!(["а","б"]), true),
            (9007199254740994, json!(["ёж"]), false),
            (1, json!([]), false),
            (1, json!(["а","б","в"]), false),
            (1, json!([""]), false),
            (1, json!(["три"]), false),
        ] {
            let mut body = chat();
            body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] =
                json!(format!(r#"{{"from":{from},"files":{files},}}"#));
            assert_eq!(client.parse_with_tools(&body, &req.tools).is_ok(), permitted);
        }
    }

    fn continue_request(c: &OpenAiClient, body: &Value) -> Request {
        let mut request = request();
        let mut response = c.parse_response(body).unwrap();
        response.bind_state(&c.scope(&request.model));
        request.messages.push(Message {
            role: "assistant",
            blocks: response.continuation,
        });
        request.messages.push(Message::tool_results(vec![
            ToolResult {
                call_id: "a".into(),
                content: "ok".into(),
                is_error: false,
            },
            ToolResult {
                call_id: "b".into(),
                content: "denied".into(),
                is_error: true,
            },
        ]));
        request
    }
    /// `agr:llm-history`, `agr:model-routes`: несколько вызовов и результаты
    /// с id сохраняются вместе с reasoning_content, включая обычный текстовый ход.
    #[test]
    fn replays_deepseek_reasoning_and_multiple_tool_results() {
        let c = client(Dialect::Chat);
        let mut request = continue_request(&c, &chat());
        let body = c.build_body(&request);
        assert_eq!(body["messages"][2]["reasoning_content"], "private thought");
        assert_eq!(body["messages"][3]["tool_call_id"], "a");
        assert_eq!(body["messages"][4]["tool_call_id"], "b");
        assert_eq!(body["max_tokens"], 200);
        assert_eq!(body["thinking"]["type"], "enabled");
        assert!(body.get("cache_control").is_none());
        let mut plain = chat();
        plain["choices"][0]["message"]["tool_calls"] = Value::Null;
        plain["choices"][0]["finish_reason"] = json!("stop");
        let mut response = c.parse_response(&plain).unwrap();
        response.bind_state(&c.scope("model"));
        request.messages.push(Message {
            role: "assistant",
            blocks: response.continuation,
        });
        assert_eq!(
            c.build_body(&request)["messages"][5]["reasoning_content"],
            "private thought"
        );
    }
    /// `agr:llm-history`: Responses повторяет output items и результаты по call_id,
    /// без серверного хранения истории.
    #[test]
    fn replays_response_items_and_function_outputs_statelessly() {
        let c = client(Dialect::Responses);
        let request = continue_request(&c, &responses());
        let body = c.build_body(&request);
        assert_eq!(body["store"], false);
        assert_eq!(body["include"][0], "reasoning.encrypted_content");
        assert_eq!(
            body["input"][1]["encrypted_content"],
            "private encrypted state"
        );
        assert_eq!(body["input"][5]["type"], "function_call_output");
        assert_eq!(body["input"][5]["call_id"], "a");
        assert_eq!(body["input"][6]["call_id"], "b");
        assert_eq!(body["tools"][0]["name"], "read");
        assert_eq!(body["tools"][0]["strict"], false);
    }
    /// `agr:llm-history`, `agr:model-backend`: смена API, endpoint или модели
    /// сохраняет текст/вызовы, но не отправляет чужое reasoning-состояние.
    #[test]
    fn translates_foreign_history_without_leaking_provider_state() {
        let chat_client = client(Dialect::Chat);
        let request = continue_request(&chat_client, &chat());
        let body = client(Dialect::Responses).build_body(&request);
        assert!(!body.to_string().contains("private thought"));
        assert_eq!(body["input"][2]["call_id"], "a");
        for (endpoint, model) in [
            ("https://other.test/api", "model"),
            ("https://example.test/api", "other"),
        ] {
            let mut request = request.clone();
            request.model = model.into();
            let c = OpenAiClient::new(endpoint, "key", Dialect::Chat, true);
            let body = c.build_body(&request);
            assert!(!body.to_string().contains("private thought"));
            assert_eq!(body["messages"][2]["tool_calls"][0]["id"], "a");
        }
        let request = continue_request(&client(Dialect::Responses), &responses());
        let body = chat_client.build_body(&request);
        assert!(!body.to_string().contains("private encrypted state"));
        assert_eq!(body["messages"][3]["tool_call_id"], "a");
    }
    /// `agr:llm-history`: обычный OpenAI принимает assistant с content: null
    /// и tool_calls (официальный контракт ChatCompletionAssistantMessageParam).
    /// Проверяем собственный ответ и перенос чужой истории: результаты должны
    /// идти после assistant и ссылаться на те же id, без полей DeepSeek.
    #[test]
    fn preserves_textless_tool_calls_for_plain_openai_replay_and_transfer() {
        let target = OpenAiClient::new(CHAT_ENDPOINT, "key", Dialect::Chat, false);
        let mut response = chat();
        response["choices"][0]["message"]["content"] = Value::Null;
        response["choices"][0]["message"]
            .as_object_mut()
            .unwrap()
            .remove("reasoning_content");
        let expected = json!([
            {"role":"assistant","content":null,"tool_calls":[
                {"id":"a","type":"function","function":{"name":"read","arguments":"{\"x\":1}"}},
                {"id":"b","type":"function","function":{"name":"read","arguments":"{}"}}
            ]},
            {"role":"tool","tool_call_id":"a","content":"ok"},
            {"role":"tool","tool_call_id":"b","content":json!({"is_error":true,"content":"denied"}).to_string()}
        ]);
        let native = continue_request(&target, &response);
        // Другая область состояния вынуждает собрать общие блоки заново.
        let mut foreign_response = response.clone();
        foreign_response["choices"][0]["message"]["reasoning_content"] = json!("DEEPSEEK_PRIVATE");
        let transferred = continue_request(&client(Dialect::Chat), &foreign_response);
        for request in [native, transferred] {
            let body = target.build_body(&request);
            let wire: Value = serde_json::from_slice(&serde_json::to_vec(&body).unwrap()).unwrap();
            assert_eq!(
                &wire["messages"].as_array().unwrap()[2..],
                expected.as_array().unwrap()
            );
            assert!(wire["messages"][2].get("reasoning_content").is_none());
            assert!(wire.get("thinking").is_none());
            assert!(!wire.to_string().contains("DEEPSEEK_PRIVATE"));
        }
        // Текст ассистента при его наличии сохраняется вместе с вызовами.
        let request = continue_request(&target, &chat());
        assert_eq!(
            target.build_body(&request)["messages"][2]["content"],
            "checking"
        );
    }

    /// `agr:llm-history`: пустой native assistant получает строковый content
    /// после nudge, сохраняя reasoning_content; null у реальных вызовов допустим.
    #[test]
    fn normalizes_empty_native_assistant_without_losing_reasoning() {
        for deepseek in [false, true] {
            let c = OpenAiClient::new(CHAT_ENDPOINT, "key", Dialect::Chat, deepseek);
            for calls in [None, Some(Value::Null), Some(json!([]))] {
                for content in [None, Some(Value::Null), Some(json!(""))] {
                    let mut message =
                        json!({"role":"assistant","reasoning_content":"PRIVATE_THOUGHT"});
                    if let Some(content) = content {
                        message["content"] = content;
                    }
                    if let Some(calls) = &calls {
                        message["tool_calls"] = calls.clone();
                    }
                    let body = json!({"choices":[{"finish_reason":"stop","message":message}]});
                    let mut response = c.parse_response(&body).unwrap();
                    response.bind_state(&c.scope("model"));
                    let mut request = request();
                    request.messages.push(Message {
                        role: "assistant",
                        blocks: response.continuation,
                    });
                    request
                        .messages
                        .push(Message::text("user", "Сдай итог инструментом."));
                    let wire = c.build_body(&request);
                    assert_eq!(wire["messages"][2]["content"], "");
                    assert_eq!(wire["messages"][2]["reasoning_content"], "PRIVATE_THOUGHT");
                    assert_eq!(wire["messages"][3]["content"], "Сдай итог инструментом.");
                    // Исходный API-ответ не меняется при сборке запроса.
                    assert_eq!(
                        request.messages[1].state(&c.scope("model")).unwrap()["content"],
                        body["choices"][0]["message"]["content"]
                    );
                    // Другой маршрут не получает чужое reasoning-состояние.
                    let foreign = OpenAiClient::new(
                        "https://other.test/chat",
                        "key",
                        Dialect::Chat,
                        deepseek,
                    );
                    let wire = foreign.build_body(&request);
                    assert!(!wire.to_string().contains("PRIVATE_THOUGHT"));
                    assert_eq!(wire["messages"].as_array().unwrap().len(), 3);
                }
            }
            let body = chat();
            let request = continue_request(&c, &body);
            assert_eq!(
                c.build_body(&request)["messages"][2],
                body["choices"][0]["message"]
            );
            let mut body = chat();
            body["choices"][0]["message"]["content"] = Value::Null;
            let request = continue_request(&c, &body);
            assert_eq!(
                c.build_body(&request)["messages"][2],
                body["choices"][0]["message"]
            );
        }
    }

    /// `agr:model-routes`: стандартный OpenAI не получает настройки DeepSeek.
    #[test]
    fn keeps_openai_and_deepseek_options_separate() {
        let c = OpenAiClient::new(CHAT_ENDPOINT, "key", Dialect::Chat, false);
        let body = c.build_body(&request());
        assert_eq!(body["max_completion_tokens"], 200);
        assert!(body.get("max_tokens").is_none());
        assert!(body.get("thinking").is_none());
        assert_eq!(body["tools"][0]["function"]["name"], "read");
        assert_eq!(
            client(Dialect::Responses).build_body(&request())["reasoning"]["effort"],
            "high"
        );
    }
    /// `agr:model-backend`: невалидный JSON, пустые/повторные id, усечённый ответ
    /// и ошибка Responses не должны доходить до диспетчера инструментов.
    #[test]
    fn rejects_malformed_or_truncated_tool_calls() {
        let c = client(Dialect::Chat);
        for input in ["{", "null", "[]", "1"] {
            let mut body = chat();
            body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json!(input);
            assert!(c.parse_response(&body).is_err());
        }
        for field in ["id", "type"] {
            let mut body = chat();
            body["choices"][0]["message"]["tool_calls"][0][field] = json!("");
            assert!(c.parse_response(&body).is_err());
        }
        let mut body = chat();
        body["choices"][0]["message"]["tool_calls"][1]["id"] = json!("a");
        assert!(c.parse_response(&body).is_err());
        let mut body = chat();
        body["choices"][0]["finish_reason"] = json!("length");
        assert!(c.parse_response(&body).is_err());
        let c = client(Dialect::Responses);
        for status in ["incomplete", "failed", "cancelled", "in_progress"] {
            let mut body = responses();
            body["status"] = json!(status);
            assert!(c.parse_response(&body).is_err());
        }
        let mut body = responses();
        body["output"][2]["arguments"] = json!("{");
        assert!(c.parse_response(&body).is_err());
        // Обрыв по лимиту выходных токенов типизирован; другая причина незавершённости — нет.
        let mut cut = responses();
        cut["status"] = json!("incomplete");
        cut["incomplete_details"] = json!({"reason": "max_output_tokens"});
        cut["usage"] = json!({"input_tokens": 107, "input_tokens_details": {"cached_tokens": 100}, "output_tokens": 16000, "output_tokens_details": {"reasoning_tokens": 15900}});
        assert!(matches!(
            c.parse_response(&cut),
            Err(ModelError::IncompleteCompletion {
                finish_reason, input_tokens: Some(7), cache_read: 100, cache_write: 0, output_tokens: Some(16000), reasoning_tokens: Some(15900)
            }) if finish_reason == "max_output_tokens"
        ));
        cut["incomplete_details"] = json!({"reason": "content_filter"});
        assert!(matches!(c.parse_response(&cut), Err(ModelError::Malformed(_))));
    }
    /// `agr:model-backend`, `agr:model-attempts`: length, прерывание провайдера
    /// и незнакомый finish_reason различимы в журнале, без текста ответа.
    #[test]
    fn retains_interrupted_completion_reason_and_token_counts() {
        let c = client(Dialect::Chat);
        for reason in [
            "length",
            "insufficient_system_resource",
            "aborted",
            "unknown_status",
        ] {
            let mut body = chat();
            body["choices"][0]["finish_reason"] = json!(reason);
            body["choices"][0]["message"]["content"] = json!("PRIVATE_RESPONSE");
            body["usage"]["completion_tokens"] = json!(16000);
            body["usage"]["completion_tokens_details"] = json!({"reasoning_tokens":15900});
            let error = c.parse_response(&body).unwrap_err();
            assert!(matches!(&error, ModelError::IncompleteCompletion {
                finish_reason, input_tokens:Some(_), output_tokens:Some(16000), reasoning_tokens:Some(15900), ..
            } if finish_reason == reason));
            let diagnostic = error.to_string();
            assert!(diagnostic.contains(reason));
            assert!(diagnostic.contains("16000"));
            assert!(!diagnostic.contains("PRIVATE_RESPONSE"));
            assert!(!diagnostic.contains("private thought"));
        }
        let mut body = chat();
        body["choices"][0]["finish_reason"] = json!("length");
        body.as_object_mut().unwrap().remove("usage");
        assert!(matches!(
            c.parse_response(&body),
            Err(ModelError::IncompleteCompletion {
                input_tokens: None,
                output_tokens: None,
                reasoning_tokens: None,
                ..
            })
        ));
    }

    /// `agr:llm-history`, `agr:model-backend`: is_error не теряется на обоих
    /// OpenAI-диалектах; успешная строка не меняется, сбой явно помечен внутри
    /// output/content, с точным исходным текстом и прежним call_id.
    #[test]
    fn distinguishes_failed_tool_results_from_success_with_identical_text() {
        for dialect in [Dialect::Chat, Dialect::Responses] {
            let c = OpenAiClient::new(dialect.endpoint(), "key", dialect, false);
            for content in [
                "ok",
                "",
                "ошибка: \"нет доступа\"\nстрока 2",
                r#"{"error":"failed"}"#,
            ] {
                let mut request = request();
                request.messages.push(Message::tool_results(vec![
                    ToolResult {
                        call_id: "a".into(),
                        content: content.into(),
                        is_error: false,
                    },
                    ToolResult {
                        call_id: "b".into(),
                        content: content.into(),
                        is_error: true,
                    },
                ]));
                let body = c.build_body(&request);
                let (items, field, offset) = if dialect == Dialect::Chat {
                    (body["messages"].as_array().unwrap(), "content", 2)
                } else {
                    (body["input"].as_array().unwrap(), "output", 1)
                };
                assert_eq!(items[offset][field], content);
                let failed: Value =
                    serde_json::from_str(items[offset + 1][field].as_str().unwrap()).unwrap();
                assert_eq!(failed, json!({"is_error":true,"content":content}));
                assert!(items[offset + 1].get("error").is_none());
                assert!(items[offset + 1].get("status").is_none());
                let id_field = if dialect == Dialect::Chat {
                    "tool_call_id"
                } else {
                    "call_id"
                };
                assert_eq!(items[offset][id_field], "a");
                assert_eq!(items[offset + 1][id_field], "b");
            }
        }
    }

    /// `agr:model-backend`: отказ нормализуется, кеш не считается второй раз
    /// обычным входом ни у Chat Completions, ни у Responses.
    #[test]
    fn normalizes_refusals_and_cached_usage() {
        for (c, body) in [
            (client(Dialect::Chat), chat()),
            (client(Dialect::Responses), responses()),
        ] {
            let usage = c.parse_response(&body).unwrap().usage;
            assert_eq!((usage.input, usage.cache_read, usage.output), (40, 60, 20));
        }
        let c = client(Dialect::Chat);
        let mut body = chat();
        body["choices"][0]["message"]["refusal"] = json!("no");
        assert_eq!(c.parse_response(&body).unwrap().stop_reason, "refusal");
        let c = client(Dialect::Responses);
        let mut body = responses();
        body["output"] = json!([{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"no"}]}]);
        assert_eq!(c.parse_response(&body).unwrap().stop_reason, "refusal");
    }
    /// `agr:model-backend`, `agr:llm-history`: текст refusal не теряется при
    /// null/пустом content, сохраняется вместе с непустым content без дублей;
    /// явный отказ не содержит исполнимых вызовов инструментов.
    #[test]
    fn preserves_chat_refusal_text_and_suppresses_tool_calls() {
        for deepseek in [false, true] {
            let c = OpenAiClient::new(CHAT_ENDPOINT, "key", Dialect::Chat, deepseek);
            for (content, refusal, expected) in [
                (
                    Value::Null,
                    "Не могу выполнить запрос.",
                    "Не могу выполнить запрос.",
                ),
                (
                    json!(""),
                    "Не могу выполнить запрос.",
                    "Не могу выполнить запрос.",
                ),
                (
                    json!("Пояснение."),
                    "Причина отказа.",
                    "Пояснение.\nПричина отказа.",
                ),
                (json!("Отказ."), "Отказ.", "Отказ."),
            ] {
                let mut body = chat();
                body["choices"][0]["message"]["content"] = content;
                body["choices"][0]["message"]["refusal"] = json!(refusal);
                body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json!("{");
                let response = c.parse_response(&body).unwrap();
                assert_eq!(response.stop_reason, "refusal");
                assert_eq!(response.text, expected);
                assert!(response.tool_calls.is_empty());
                assert!(response
                    .continuation
                    .iter()
                    .any(|b| matches!(b, Block::Text { text } if text == expected)));
                assert!(!response
                    .continuation
                    .iter()
                    .any(|b| matches!(b, Block::ToolCall { .. })));
            }
            // content_filter может не сопровождаться отдельным refusal.
            let mut body = chat();
            body["choices"][0]["finish_reason"] = json!("content_filter");
            body["choices"][0]["message"]["content"] = json!("Ответ заблокирован.");
            let response = c.parse_response(&body).unwrap();
            assert_eq!(response.stop_reason, "refusal");
            assert_eq!(response.text, "Ответ заблокирован.");
            assert!(response.tool_calls.is_empty());
        }
    }

    /// `agr:model-backend`, `agr:llm-history`: refusal-part Responses остаётся
    /// и в тексте результата, и в переносимой общей истории.
    #[test]
    fn preserves_response_refusal_in_common_history() {
        let c = client(Dialect::Responses);
        let mut body = responses();
        body["output"] = json!([{"type":"function_call","arguments":"{"},{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"Нельзя выполнить запрос."}]}]);
        let response = c.parse_response(&body).unwrap();
        assert_eq!(response.stop_reason, "refusal");
        assert_eq!(response.text, "Нельзя выполнить запрос.");
        assert!(response
            .continuation
            .iter()
            .any(|b| matches!(b, Block::Text { text } if text == "Нельзя выполнить запрос.")));
    }

    /// `agr:llm-history`: перенос Responses сохраняет порядок текста и вызовов.
    #[test]
    fn preserves_output_order_when_translating_response_history() {
        let mut body = responses();
        body["output"].as_array_mut().unwrap().swap(1, 2);
        let source = client(Dialect::Responses);
        let request = continue_request(&source, &body);
        let other = OpenAiClient::new(
            "https://other.test/responses",
            "key",
            Dialect::Responses,
            false,
        );
        let input = other.build_body(&request)["input"].clone();
        assert_eq!(input[1]["type"], "function_call");
        assert_eq!(input[2]["content"], "checking");
    }
}
