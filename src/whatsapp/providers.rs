//! Fixed-provider API adapters. Credentials are used only in headers, never in
//! a URL or a returned error. Neither discovery nor a provider reply grants tools.

use std::collections::HashSet;

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{
    db::{normalize_anthropic_model, normalize_assistant_provider, normalize_deepseek_model},
    vault::Secret,
};

const ANTHROPIC_VERSION: &str = "2026-10-21";
const ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models";
pub(super) const ANTHROPIC_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const DEEPSEEK_MODELS_URL: &str = "https://api.deepseek.com/models";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_MODEL_PAGES: usize = 10;
const MAX_MODELS: usize = 1_000;
const MAX_TOOL_CALLS_PER_ROUND: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssistantProvider {
    DeepSeek,
    Anthropic,
}

impl AssistantProvider {
    pub const ALL: [Self; 2] = [Self::DeepSeek, Self::Anthropic];

    pub fn parse(raw: &str) -> Result<Self, String> {
        match normalize_assistant_provider(raw)?.as_str() {
            "deepseek" => Ok(Self::DeepSeek),
            "anthropic" => Ok(Self::Anthropic),
            _ => unreachable!("the normalizer accepts only the two fixed providers"),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::Anthropic => "anthropic",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::DeepSeek => "DeepSeek",
            Self::Anthropic => "Anthropic (Claude)",
        }
    }

    pub fn normalize_model(self, model: &str) -> Result<String, String> {
        let model = match self {
            Self::DeepSeek => normalize_deepseek_model(model)?,
            Self::Anthropic => normalize_anthropic_model(model)?,
        };
        if model.is_empty() {
            return Err("choose a model returned by the selected provider".into());
        }
        Ok(model)
    }

    fn authorize(self, request: reqwest::RequestBuilder, key: &Secret) -> reqwest::RequestBuilder {
        let request = request.bearer_auth(key.expose());
        match self {
            Self::DeepSeek => request,
            Self::Anthropic => request.header("anthropic-version", ANTHROPIC_VERSION),
        }
    }
}

pub fn validate_api_key(raw: &str) -> Result<&str, String> {
    let key = raw.trim();
    if !(8..=8_192).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the API key must be a single value of 8 to 8192 characters without whitespace".into());
    }
    Ok(key)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AssistantModel {
    pub id: String,
    pub name: String,
}

fn provider_error(provider: AssistantProvider, status: reqwest::StatusCode) -> String {
    let reason = match status.as_u16() {
        401 => "API key was rejected; check the selected provider and key",
        403 if provider == AssistantProvider::Anthropic => {
            "access was denied; use an API key for the intended Anthropic workspace"
        }
        403 => "this API key is not permitted to make this request",
        402 => "the provider reports a billing or credit restriction",
        429 => "the provider rate or spending limit was reached; try again later",
        500..=599 => "the provider is temporarily unavailable; try again later",
        _ => "the provider rejected this request",
    };
    format!("{} HTTP {}: {reason}", provider.name(), status.as_u16())
}

async fn response_json(
    provider: AssistantProvider,
    mut response: reqwest::Response,
) -> Result<Value, String> {
    if !response.status().is_success() {
        // Provider error bodies may echo submitted content or credentials.
        return Err(provider_error(provider, response.status()));
    }
    if response.content_length().is_some_and(|n| n > MAX_RESPONSE_BYTES as u64) {
        return Err(format!("{} returned an oversized response", provider.name()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| format!("{} response could not be read", provider.name()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(format!("{} returned an oversized response", provider.name()));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| format!("{} returned invalid JSON", provider.name()))
}

fn models_page(provider: AssistantProvider, payload: &Value) -> Result<Vec<AssistantModel>, String> {
    let data = payload
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{} returned an invalid model list", provider.name()))?;
    let mut models = Vec::new();
    for entry in data {
        if entry.get("lifecycle").and_then(Value::as_str) == Some("retired")
            || entry.pointer("/lifecycle/status").and_then(Value::as_str) == Some("retired")
        {
            continue;
        }
        let id = entry.get("id").and_then(Value::as_str).ok_or_else(|| {
            format!("{} returned a model without an identifier", provider.name())
        })?;
        if id.is_empty() || id.len() > 80 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return Err(format!("{} returned an invalid model identifier", provider.name()));
        }
        let name = entry
            .get(if provider == AssistantProvider::Anthropic { "display_name" } else { "name" })
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(id);
        models.push(AssistantModel {
            id: id.to_string(),
            name: name.chars().filter(|c| !c.is_control()).take(160).collect(),
        });
    }
    Ok(models)
}

fn next_models_cursor(payload: &Value, seen: &mut HashSet<String>) -> Result<Option<String>, String> {
    match payload.get("has_more").and_then(Value::as_bool) {
        Some(false) => Ok(None),
        Some(true) => {
            let cursor = payload
                .get("last_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && id.len() <= 200)
                .ok_or("Anthropic returned incomplete model pagination")?;
            if !seen.insert(cursor.to_string()) {
                return Err("Anthropic repeated a model pagination cursor".into());
            }
            Ok(Some(cursor.to_string()))
        }
        None => Err("Anthropic returned invalid model pagination".into()),
    }
}

pub async fn discover_models(
    client: &reqwest::Client,
    provider: AssistantProvider,
    api_key: &Secret,
) -> Result<Vec<AssistantModel>, String> {
    let url = match provider {
        AssistantProvider::DeepSeek => DEEPSEEK_MODELS_URL,
        AssistantProvider::Anthropic => ANTHROPIC_MODELS_URL,
    };
    discover_models_at(client, provider, api_key, url).await
}

// Production callers select only the fixed provider origins above. The
// WhatsApp integration fixture uses the same adapter against loopback.
pub(super) async fn discover_models_at(
    client: &reqwest::Client,
    provider: AssistantProvider,
    api_key: &Secret,
    url: &str,
) -> Result<Vec<AssistantModel>, String> {
    validate_api_key(api_key.expose())?;
    let mut models = Vec::new();
    let mut model_ids = HashSet::new();
    let mut cursors = HashSet::new();
    let mut cursor = None;
    for _ in 0..MAX_MODEL_PAGES {
        let mut request = client
            .get(url)
            .timeout(std::time::Duration::from_secs(18));
        if provider == AssistantProvider::Anthropic {
            request = request.query(&[("limit", "100")]);
            if let Some(ref after_id) = cursor {
                request = request.query(&[("after_id", after_id)]);
            }
        }
        let response = provider.authorize(request, api_key).send().await
            .map_err(|_| format!("{} models could not be reached; try again later", provider.name()))?;
        let payload = response_json(provider, response).await?;
        for model in models_page(provider, &payload)? {
            if model_ids.insert(model.id.clone()) {
                models.push(model);
            }
        }
        if models.len() > MAX_MODELS {
            return Err("the provider model list exceeds the supported limit".into());
        }
        cursor = if provider == AssistantProvider::Anthropic {
            next_models_cursor(&payload, &mut cursors)?
        } else {
            None
        };
        if cursor.is_none() {
            models.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
            return Ok(models);
        }
    }
    Err("the provider model list could not be completely read; try again later".into())
}

pub(super) fn message_body(
    provider: AssistantProvider,
    model: &str,
    system: &str,
    messages: &[Value],
    tools: &[Value],
    last: bool,
) -> Value {
    match provider {
        AssistantProvider::DeepSeek => {
            let mut full_messages = vec![json!({"role":"system", "content":system})];
            full_messages.extend_from_slice(messages);
            let mut body = json!({"model":model, "messages":full_messages});
            if !tools.is_empty() {
                body["tools"] = json!(tools);
                if last { body["tool_choice"] = json!("none"); }
            }
            if model.contains("flash") { body["thinking"] = json!({"type":"disabled"}); }
            body
        }
        AssistantProvider::Anthropic => {
            let native_tools: Vec<Value> = tools.iter().filter_map(|tool| {
                let function = tool.get("function")?;
                Some(json!({
                    "name":function.get("name")?,
                    "description":function.get("description").cloned().unwrap_or(json!("")),
                    "input_schema":function.get("parameters").cloned().unwrap_or(json!({"type":"object","properties":{}})),
                }))
            }).collect();
            let mut body = json!({"model":model, "max_tokens":4096, "system":system, "messages":messages});
            if !native_tools.is_empty() {
                body["tools"] = json!(native_tools);
                if last { body["tool_choice"] = json!({"type":"none"}); }
            }
            body
        }
    }
}

pub(super) struct AssistantToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Map<String, Value>,
}

pub(super) struct AssistantReply {
    pub message: Value,
    pub text: String,
    pub calls: Vec<AssistantToolCall>,
}

pub(super) fn parse_reply(provider: AssistantProvider, payload: &Value) -> Result<AssistantReply, String> {
    let (message, text, raw_calls) = match provider {
        AssistantProvider::DeepSeek => {
            let message = payload.pointer("/choices/0/message")
                .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
                .ok_or("DeepSeek returned no assistant message")?;
            let calls = match message.get("tool_calls") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(calls)) => calls.clone(),
                _ => return Err("DeepSeek returned invalid tool calls".into()),
            };
            if !calls.is_empty() && payload.pointer("/choices/0/finish_reason").and_then(Value::as_str) == Some("length") {
                return Err("DeepSeek truncated a tool request; please try a shorter request".into());
            }
            (message.clone(), message.get("content").and_then(Value::as_str).unwrap_or("").to_string(), calls)
        }
        AssistantProvider::Anthropic => {
            let content = payload.get("content").and_then(Value::as_array)
                .ok_or("Anthropic returned no content blocks")?;
            let stop = payload.get("stop_reason").and_then(Value::as_str).unwrap_or("");
            if matches!(stop, "max_tokens" | "model_context_window_exceeded") {
                return Err("Anthropic reached its response or context limit; please try a shorter request".into());
            }
            if stop == "pause_turn" {
                return Err("Anthropic paused before finishing; please try again".into());
            }
            let calls: Vec<Value> = content.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use")).cloned().collect();
            if (!calls.is_empty() && stop != "tool_use") || (calls.is_empty() && stop == "tool_use") {
                return Err("Anthropic returned inconsistent tool-use content".into());
            }
            let text = content.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n");
            // Keep every block, including any signed thinking block, unchanged.
            (json!({"role":"assistant","content":content}), text, calls)
        }
    };
    if raw_calls.len() > MAX_TOOL_CALLS_PER_ROUND {
        return Err("the assistant requested too many tools in one step".into());
    }
    let mut ids = HashSet::new();
    let mut calls = Vec::new();
    for call in raw_calls {
        let id = call.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or("the assistant returned a tool without an id")?;
        if !ids.insert(id.to_string()) { return Err("the assistant repeated a tool id".into()); }
        let (name, arguments) = match provider {
            AssistantProvider::DeepSeek => {
                let name = call.pointer("/function/name").and_then(Value::as_str);
                let args = call.pointer("/function/arguments").and_then(Value::as_str).ok_or("the assistant returned invalid tool arguments")?;
                let args: Map<String, Value> = serde_json::from_str(args).map_err(|_| "the assistant returned invalid tool arguments")?;
                (name, args)
            }
            AssistantProvider::Anthropic => (call.get("name").and_then(Value::as_str), call.get("input").and_then(Value::as_object).cloned().ok_or("the assistant returned invalid tool arguments")?),
        };
        let name = name.filter(|s| !s.is_empty()).ok_or("the assistant returned a tool without a name")?;
        calls.push(AssistantToolCall { id:id.to_string(), name:name.to_string(), arguments });
    }
    Ok(AssistantReply { message, text, calls })
}

pub(super) async fn request_message(
    client: &reqwest::Client,
    provider: AssistantProvider,
    deepseek_api_base: &str,
    key: &Secret,
    body: &Value,
) -> Result<AssistantReply, String> {
    let url = match provider {
        // Preserve the existing operator-controlled DeepSeek base override.
        AssistantProvider::DeepSeek => format!("{}/chat/completions", deepseek_api_base.trim_end_matches('/')),
        AssistantProvider::Anthropic => ANTHROPIC_MESSAGES_URL.to_string(),
    };
    let response = provider.authorize(client.post(url).json(body), key).send().await
        .map_err(|_| format!("{} request failed; try again later", provider.name()))?;
    let payload = response_json(provider, response).await?;
    parse_reply(provider, &payload)
}

pub(super) fn append_tool_results(provider: AssistantProvider, messages: &mut Vec<Value>, results: Vec<(String, String, bool)>) {
    match provider {
        AssistantProvider::DeepSeek => messages.extend(results.into_iter().map(|(id, content, _)| json!({"role":"tool","tool_call_id":id,"content":content}))),
        AssistantProvider::Anthropic => {
            let content: Vec<Value> = results.into_iter().map(|(id, content, is_error)| json!({"type":"tool_result","tool_use_id":id,"content":content,"is_error":is_error})).collect();
            messages.push(json!({"role":"user","content":content}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn models_use_provider_names_and_require_complete_pagination() {
        assert_eq!(models_page(AssistantProvider::Anthropic, &json!({"data":[{"id":"claude-example","display_name":"Claude Example"}]})).unwrap()[0].name, "Claude Example");
        assert_eq!(models_page(AssistantProvider::DeepSeek, &json!({"data":[{"id":"deepseek-example"}]})).unwrap()[0].name, "deepseek-example");
        let mut seen = HashSet::new();
        assert!(next_models_cursor(&json!({"has_more":true}), &mut seen).is_err());
        let page = json!({"has_more":true,"last_id":"claude-example"});
        assert!(next_models_cursor(&page, &mut seen).unwrap().is_some());
        assert!(next_models_cursor(&page, &mut seen).is_err());
    }

    #[test]
    fn anthropic_preserves_blocks_and_groups_tool_results() {
        let content = json!([
            {"type":"thinking","thinking":"example","signature":"opaque-signature"},
            {"type":"tool_use","id":"tool-one","name":"recall","input":{"query":"example"}},
            {"type":"tool_use","id":"tool-two","name":"recent","input":{}}
        ]);
        let reply = parse_reply(AssistantProvider::Anthropic, &json!({"content":content,"stop_reason":"tool_use"})).unwrap();
        assert_eq!(reply.message["content"], content);
        assert_eq!(reply.calls.len(), 2);
        let mut messages = vec![reply.message];
        append_tool_results(AssistantProvider::Anthropic, &mut messages, vec![("tool-one".into(), "ok".into(), false), ("tool-two".into(), "locked".into(), true)]);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1]["role"], "user");
        assert_eq!(messages[1]["content"].as_array().unwrap().len(), 2);
        assert_eq!(messages[1]["content"][1]["is_error"], true);
    }

    #[test]
    fn malformed_tool_arguments_and_truncated_tool_requests_fail_closed() {
        assert!(parse_reply(AssistantProvider::Anthropic, &json!({"content":[{"type":"tool_use","id":"one","name":"log","input":[]}],"stop_reason":"tool_use"})).is_err());
        assert!(parse_reply(AssistantProvider::Anthropic, &json!({"content":[{"type":"tool_use","id":"one","name":"log","input":{}}],"stop_reason":"max_tokens"})).is_err());
        assert!(parse_reply(AssistantProvider::DeepSeek, &json!({"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"one","function":{"name":"log","arguments":"[]"}}]}}]})).is_err());
    }

    #[test]
    fn provider_requests_keep_protocols_separate_and_disable_final_tools() {
        let tools = vec![json!({"type":"function","function":{"name":"recall","description":"Find notes","parameters":{"type":"object"}}})];
        let messages = vec![json!({"role":"user","content":"hello"})];
        let claude = message_body(AssistantProvider::Anthropic, "claude-example", "system", &messages, &tools, true);
        assert_eq!(claude["system"], "system");
        assert_eq!(claude["tools"][0]["name"], "recall");
        assert_eq!(claude["tool_choice"]["type"], "none");
        assert!(claude.get("thinking").is_none());
        let deepseek = message_body(AssistantProvider::DeepSeek, "deepseek-flash", "system", &messages, &tools, true);
        assert_eq!(deepseek["messages"][0]["role"], "system");
        assert_eq!(deepseek["tool_choice"], "none");
        assert_eq!(deepseek["thinking"]["type"], "disabled");
    }
}
