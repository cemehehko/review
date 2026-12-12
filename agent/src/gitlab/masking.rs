//! Маскирование результатов до отправки модели (`agr:redaction`, первый слой).
//!
//! Встроенные правила закрывают токены GitLab (`glpat-…`) и JSON-поля с учётными данными
//! (`reg_token`, `token`, `password`…; шаблон `redact::JSON_SECRET`, общий с агентом); поверх —
//! правила из файла `GITLAB_MASKING_RULES_FILE`:
//! `{"rules": [{"id","type":"keyword","match","replacement","case_sensitive"?},
//! {"id","type":"regex","pattern","flags"?,"replacement"}]}`.
//! Оба типа компилируются в один регэксп: keyword — экранированный литерал, без
//! `case_sensitive` — с `(?i)`; регистронезависимый поиск идёт по самому тексту,
//! а не по lowercased-копии с другими байтовыми смещениями.
//! Правила применяются по порядку к каждой строке в ответе GitLab: ключи JSON остаются,
//! значения маскируются. Кривое правило — исключение при загрузке: лучше не стартовать,
//! чем молча не маскировать. Полный слой — `redact/` агента, от него сервер не зависит.

use serde_json::Value;

#[derive(Debug, Clone)]
struct Rule {
    replacement: String,
    expression: regex::Regex,
}

#[derive(Debug, Clone)]
pub struct Masker {
    rules: Vec<Rule>,
}

/// Сколько правил нельзя превышать и сколько символов не режем: маскирование не должно
/// стать скрытой обрезкой ответа.
pub const MAX_TEXT_LEN_IN_ERROR: usize = 400;

impl Masker {
    /// Только встроенные правила.
    pub fn builtin() -> Self {
        Self {
            rules: vec![
                Rule {
                    replacement: "[GLLAB-TOKEN]".into(),
                    // Порог общий с полным слоем `agent/src/redact.rs` — менять только вместе.
                    expression: regex::Regex::new(r"glpat-[A-Za-z0-9_\-]{8,}")
                        .expect("valid regex"),
                },
                Rule {
                    replacement: "${1}[MASKED]${3}".into(),
                    expression: regex::Regex::new(crate::redact::JSON_SECRET)
                        .expect("valid JSON secret regex"),
                },
            ],
        }
    }

    /// Встроенные плюс правила из файла; кривое правило или файл — ошибка.
    pub fn load(path: Option<&std::path::Path>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::builtin());
        };
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read masking rules {}: {e}", path.display()))?;
        let data: Value = serde_json::from_str(&text).map_err(|e| format!("masking rules: {e}"))?;
        let mut masker = Self::builtin();
        let empty: Vec<Value> = Vec::new();
        for rule in data
            .get("rules")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
        {
            let replacement = rule
                .get("replacement")
                .and_then(Value::as_str)
                .unwrap_or("[MASKED]")
                .to_string();
            match rule.get("type").and_then(Value::as_str) {
                Some("keyword") => {
                    let needle = rule.get("match").and_then(Value::as_str).ok_or_else(|| {
                        format!("masking rule {}: keyword needs \"match\"", path.display())
                    })?;
                    if needle.is_empty() {
                        return Err(format!(
                            "masking rule {}: keyword \"match\" is empty",
                            path.display()
                        ));
                    }
                    // Keyword — это экранированный литерал; без `case_sensitive` —
                    // регистронезависимый. Регэксп матчит по самому тексту: у
                    // lowercased-копии другие байтовые смещения, когда to_lowercase
                    // меняет длину символа (K U+212A → k, ẞ → ß).
                    let pattern =
                        if rule.get("case_sensitive").and_then(Value::as_bool) == Some(true) {
                            regex::escape(needle)
                        } else {
                            format!("(?i){}", regex::escape(needle))
                        };
                    let expression = regex::Regex::new(&pattern)
                        .map_err(|e| format!("masking rule {}: {e}", path.display()))?;
                    // Замена keyword-правила — литерал: `$` не раскрывается как группа.
                    masker.rules.push(Rule {
                        replacement: replacement.replace('$', "$$"),
                        expression,
                    });
                }
                Some("regex") => {
                    let pattern = rule.get("pattern").and_then(Value::as_str).ok_or_else(|| {
                        format!("masking rule {}: regex needs \"pattern\"", path.display())
                    })?;
                    let pattern = match rule.get("flags").and_then(Value::as_str) {
                        Some("i") => format!("(?i){pattern}"),
                        Some("") | None => pattern.to_string(),
                        Some(other) => {
                            return Err(format!(
                                "masking rule {}: unsupported flags {other:?} (only \"i\")",
                                path.display()
                            ))
                        }
                    };
                    let expression = regex::Regex::new(&pattern)
                        .map_err(|e| format!("masking rule {}: {e}", path.display()))?;
                    masker.rules.push(Rule {
                        replacement,
                        expression,
                    });
                }
                other => {
                    return Err(format!(
                        "masking rule {}: unknown type {other:?}",
                        path.display()
                    ))
                }
            }
        }
        Ok(masker)
    }

    pub fn apply_str(&self, text: &str) -> String {
        let mut result = text.to_string();
        for rule in &self.rules {
            result = rule
                .expression
                .replace_all(&result, rule.replacement.as_str())
                .into_owned();
        }
        result
    }

    /// Проходит по JSON и маскирует каждую строку; ключи остаются, значения маскируются.
    pub fn apply(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.apply_str(text),
            Value::Array(items) => items.iter_mut().for_each(|item| self.apply(item)),
            Value::Object(map) => map.values_mut().for_each(|item| self.apply(item)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `agr:redaction`: artifact JSON with generated credentials is masked before
    /// its string is embedded in another JSON response to the model.
    #[test]
    fn masks_json_registration_and_access_credentials_in_artifact_text() {
        let mut value = serde_json::json!({"text":r#"reg {"status":0,"reg_token":"qaGenerated12345"}; auth {"token":"ownAccess12345","password":"generatedPassword"}"#});
        let masker = Masker::builtin();
        masker.apply(&mut value);
        let text = value["text"].as_str().unwrap();
        assert!(!text.contains("qaGenerated12345"));
        assert!(!text.contains("ownAccess12345"));
        assert!(!text.contains("generatedPassword"));
        assert!(text.contains("status"));
    }
    #[test]
    fn masks_gitlab_tokens_by_default() {
        let masker = Masker::builtin();
        assert_eq!(
            masker.apply_str("clone https://x:glpat-Abc_-123Abc_-123ab@gitlab.example.org"),
            "clone https://x:[GLLAB-TOKEN]@gitlab.example.org"
        );
        assert_eq!(masker.apply_str("glpat-short"), "glpat-short");
    }

    #[test]
    fn applies_keyword_and_regex_rules_to_every_string_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(
            &path,
            r#"{"rules":[
                {"id":"host","type":"keyword","match":"secret-host","replacement":"[HOST]"},
                {"id":"jwt","type":"regex","pattern":"eyJ[A-Za-z0-9_-]{10,}","flags":"i","replacement":"[JWT]"}
            ]}"#,
        )
        .unwrap();
        let masker = Masker::load(Some(&path)).unwrap();
        let mut value = json!({
            "log": "connect to SECRET-HOST with eyJhbGciOiJIUzI1",
            "nested": {"trace": ["token eyJxyzabcxyzabc12345"], "keep": "plain"},
            "n": 42
        });
        masker.apply(&mut value);
        assert_eq!(value["log"], "connect to [HOST] with [JWT]");
        assert_eq!(value["nested"]["trace"][0], "token [JWT]");
        assert_eq!(value["nested"]["keep"], "plain");
        assert_eq!(value["n"], 42);
    }

    #[test]
    fn refuses_broken_rules_instead_of_silently_skipping() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        std::fs::write(&path, r#"{"rules":[{"id":"x","type":"lookahead"}]}"#).unwrap();
        assert!(Masker::load(Some(&path))
            .unwrap_err()
            .contains("unknown type"));
        std::fs::write(
            &path,
            r#"{"rules":[{"id":"x","type":"regex","pattern":"("}]}"#,
        )
        .unwrap();
        assert!(Masker::load(Some(&path)).is_err());
        std::fs::write(
            &path,
            r#"{"rules":[{"id":"x","type":"keyword","match":""}]}"#,
        )
        .unwrap();
        assert!(Masker::load(Some(&path)).unwrap_err().contains("is empty"));
        assert!(Masker::load(None).is_ok());
    }

    /// Байтовая длина символа меняется при to_lowercase (K U+212A → k, ẞ → ß):
    /// смещения находки в lowercased-копии неприменимы к исходнику — раньше это
    /// паниковало на срезе или портило замену.
    #[test]
    fn matches_keywords_when_case_folding_changes_byte_lengths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(
            &path,
            r#"{"rules":[{"id":"host","type":"keyword","match":"secret-host","replacement":"[HOST]"}]}"#,
        )
        .unwrap();
        let masker = Masker::load(Some(&path)).unwrap();
        assert_eq!(
            masker.apply_str("\u{212A} SECRET-HOST tail"),
            "\u{212A} [HOST] tail"
        );
        assert_eq!(masker.apply_str("ẞ Secret-Host"), "ẞ [HOST]");
    }

    #[test]
    fn matches_non_ascii_keywords_case_insensitively() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(
            &path,
            r#"{"rules":[{"id":"sec","type":"keyword","match":"секрет-хост","replacement":"[SEC]"}]}"#,
        )
        .unwrap();
        let masker = Masker::load(Some(&path)).unwrap();
        assert_eq!(masker.apply_str("тут СЕКРЕТ-ХОСТ лежит"), "тут [SEC] лежит");
    }

    /// Раньше флага не было у применения: ascii-правило с `case_sensitive` не
    /// находило ничего (needle с заглавными не бывает в lowercased-тексте),
    /// не-ascii — сравнивало без учёта регистра.
    #[test]
    fn case_sensitive_keyword_matches_exact_case_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(
            &path,
            r#"{"rules":[{"id":"exact","type":"keyword","match":"OnlyThisCase","case_sensitive":true,"replacement":"[EXACT]"}]}"#,
        )
        .unwrap();
        let masker = Masker::load(Some(&path)).unwrap();
        assert_eq!(masker.apply_str("x OnlyThisCase y"), "x [EXACT] y");
        assert_eq!(masker.apply_str("ONLYTHISCASE"), "ONLYTHISCASE");
    }
}
