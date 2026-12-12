//! Явная проверка API без доступа к системам бота (`agr:model-routes`).
//! Один локальный echo-вызов и продолжение с его результатом; ключ только файлом.
//! --error проверяет передачу ошибки инструмента через разрешённое content/output.
use model_api::{Message, Request, ToolDef, ToolResult};
use openai::{Dialect, OpenAiClient};
use serde_json::json;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("model probe: {error}");
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !(args.len() == 4 || (args.len() == 5 && args[4] == "--error")) {
        return Err("usage: probe chat|responses ENDPOINT MODEL KEY_FILE [--error]".into());
    }
    let error_probe = args.get(4).is_some();
    let dialect = match args[0].as_str() {
        "chat" => Dialect::Chat,
        "responses" => Dialect::Responses,
        _ => return Err("unknown dialect".into()),
    };
    let key = std::fs::read_to_string(&args[3])?;
    let key = key.trim();
    if key.is_empty() {
        return Err("empty key".into());
    }
    let deepseek = args[1].starts_with("https://api.deepseek.com/") && dialect == Dialect::Chat;
    let client = OpenAiClient::new(&args[1], key, dialect, deepseek);
    let mut request=Request { model:args[2].clone(),max_tokens:4096,
        system:Some("You are testing the model client. Call test_echo exactly once with value=ping. After receiving its result, reply with the single word tool_failed if the result contains is_error=true, otherwise reply pong. Do not call any tool again.".into()),
        messages:vec![Message::text("user","Run the echo test.")],tools:vec![ToolDef{name:"test_echo".into(),description:"Local echo; returns the value supplied, without external actions.".into(),input_schema:json!({"type":"object","properties":{"value":{"type":"string"}},"required":["value"],"additionalProperties":false})}],
        effort:Some("high".into()),thinking:if deepseek {Some(json!({"type":"enabled"}))}else{None},..Default::default() };
    let first = client.call(&request).await?;
    if first.stop_reason == "refusal"
        || first.tool_calls.len() != 1
        || first.tool_calls[0].name != "test_echo"
        || first.tool_calls[0].input != json!({"value":"ping"})
    {
        return Err("expected one valid test_echo call".into());
    }
    let call_id = first.tool_calls[0].id.clone();
    let first_usage = first.usage.clone();
    request.messages.push(Message {
        role: "assistant",
        blocks: first.continuation,
    });
    request
        .messages
        .push(Message::tool_results(vec![ToolResult {
            call_id,
            content: if error_probe {
                "simulated tool failure"
            } else {
                "ping"
            }
            .into(),
            is_error: error_probe,
        }]));
    let last = client.call(&request).await?;
    let expected = if error_probe { "tool_failed" } else { "pong" };
    if last.text.trim() != expected || !last.tool_calls.is_empty() || last.stop_reason != "end_turn"
    {
        return Err("model did not complete echo round trip".into());
    }
    println!(
        "{}",
        json!({"model":last.model,"dialect":args[0],"tool_round_trip":"ok","is_error":error_probe,"requests":2,"usage":[first_usage,last.usage]})
    );
    Ok(())
}
