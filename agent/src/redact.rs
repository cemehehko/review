//! Маскирование до отправки (`agr:redaction`, `req:secrets`). Первый слой —
//! `masking/` в клиенте GitLab; этот не зависит от него и покрывает всё
//! остальное, включая результаты внешнего адаптера документации.
//! Известные значения секретов из секрет-хранилища вырезаются дословно.

use regex::Regex;

pub struct Redactor {
    secrets: Vec<String>,
    patterns: Vec<Regex>,
    key_value: Regex,
    json_secret: Regex,
}

const BUILTIN: &[&str] = &[
    // Порог общий с первым слоем `gitlab/masking.rs` — менять только вместе.
    r"glpat-[A-Za-z0-9_\-]{8,}",
    r"sk-[A-Za-z0-9_\-]{16,}",
    r"AKIA[0-9A-Z]{16}",
    r"xox[baprs]-[A-Za-z0-9\-]{10,}",
];

/// Поле JSON с учётными данными: `"token":"…"`, `"api_key":"…"`. Тот же шаблон в нативном
/// слое маскирования GitLab (`gitlab::masking`), до встраивания строки в JSON-ответ.
pub(crate) const JSON_SECRET: &str = r#"(?i)("(?:reg_token|access_token|refresh_token|token|password|secret|client_secret|api[_-]?key|bearer)"\s*:\s*")([^"\\\r\n]{8,})(")"#;

/// Пара «ключ = значение»: типовая запись секрета в чужом выводе. Отдельно от
/// `BUILTIN`: у замены своя логика. Голое `\S{8,}` и безграничный ключ калечили
/// код для модели — `page_token: Option<String>,`, `token:
/// self.token.clone()`, `clientSecret: z.string()`:
/// ключ ограничен слева (`clientSecret` не матчится как `secret`), а значение
/// замещается, только если в нём есть цифра, дефис или подчёркивание — типовой
/// секрет их почти всегда содержит, кодовые выражения из букв и точек — нет.
const KEY_VALUE: &str = r#"(?i)(^|[^A-Za-z0-9_])(api[_-]?key|token|password|secret|bearer)\s*[=:]\s*["']?([A-Za-z0-9_\-./+=]{8,})(\()?"#;

#[derive(Debug, PartialEq, Eq)]
pub struct Masked {
    pub text: String,
    pub replacements: usize,
}

impl Masked {
    pub fn unchanged(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            replacements: 0,
        }
    }
}

impl Redactor {
    pub fn new(secrets: Vec<String>) -> Self {
        let patterns = BUILTIN
            .iter()
            .map(|source| Regex::new(source).expect("redaction regex"))
            .collect();
        let key_value = Regex::new(KEY_VALUE).expect("redaction regex");
        Self {
            secrets,
            patterns,
            key_value,
            json_secret: Regex::new(JSON_SECRET).expect("redaction JSON regex"),
        }
    }

    pub fn mask(&self, text: &str) -> Masked {
        let mut masked = text.to_string();
        let mut replacements = 0usize;
        for secret in &self.secrets {
            if secret.len() >= 8 && masked.contains(secret.as_str()) {
                replacements += masked.matches(secret.as_str()).count();
                masked = masked.replace(secret.as_str(), "[СЕКРЕТ]");
            }
        }
        for pattern in &self.patterns {
            masked = pattern
                .replace_all(&masked, |captures: &regex::Captures| {
                    replacements += 1;
                    let whole = captures.get(0).map(|m| m.as_str()).unwrap_or_default();
                    if let Some(position) = whole.find([':', '=']) {
                        format!("{}=[СЕКРЕТ]", &whole[..position])
                    } else {
                        "[СЕКРЕТ]".to_string()
                    }
                })
                .into_owned();
        }
        masked = self
            .json_secret
            .replace_all(&masked, |captures: &regex::Captures| {
                replacements += 1;
                format!("{}[СЕКРЕТ]{}", &captures[1], &captures[3])
            })
            .into_owned();
        masked = self
            .key_value
            .replace_all(&masked, |captures: &regex::Captures| {
                let value = captures.get(3).map(|m| m.as_str()).unwrap_or_default();
                // Вызов функции (`secret = subprocess.check_output([`) — код, не
                // секрет: разметка, ложный major.
                if captures.get(4).is_some() {
                    return captures
                        .get(0)
                        .map(|m| m.as_str())
                        .unwrap_or_default()
                        .to_string();
                }
                // Значение без цифры, дефиса и подчёркивания — код, не секрет:
                // `self.token.clone()`, `z.string()`. Возвращаем как есть.
                let secret_like =
                    value.chars().any(|c| c.is_ascii_digit()) || value.contains(['-', '_']);
                if !secret_like {
                    return captures
                        .get(0)
                        .map(|m| m.as_str())
                        .unwrap_or_default()
                        .to_string();
                }
                replacements += 1;
                let prefix = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
                let key = captures.get(2).map(|m| m.as_str()).unwrap_or_default();
                // Имя ключа оставляем: так читабельнее в журнале.
                format!("{prefix}{key}=[СЕКРЕТ]")
            })
            .into_owned();
        Masked {
            text: masked,
            replacements,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `agr:redaction`: JSON credentials in tool output are masked while the
    /// document remains valid; a schema property with this name is ordinary code.
    #[test]
    fn masks_json_credentials_and_preserves_schema_objects() {
        let raw = r#"{"reg_token":"registeredPerson123","token":"runtimeAccess123","password":"randomPassword","schema":{"reg_token":{"type":"string"}}}"#;
        let masked = Redactor::new(vec![]).mask(raw);
        assert_eq!(masked.replacements, 3);
        let value: serde_json::Value = serde_json::from_str(&masked.text).unwrap();
        assert_eq!(value["reg_token"], "[СЕКРЕТ]");
        assert_eq!(value["schema"]["reg_token"]["type"], "string");
        // Те же ключи, что у пары «ключ=значение»: api_key и bearer в JSON-форме.
        let raw = r#"{"api_key":"abcdefgh123","apiKey":"short","Bearer":"abcdefgh123","apikey":"abcdefgh123"}"#;
        let masked = Redactor::new(vec![]).mask(raw);
        let value: serde_json::Value = serde_json::from_str(&masked.text).unwrap();
        assert_eq!(
            (
                value["api_key"].as_str(),
                value["Bearer"].as_str(),
                value["apikey"].as_str()
            ),
            (Some("[СЕКРЕТ]"), Some("[СЕКРЕТ]"), Some("[СЕКРЕТ]"))
        );
        assert_eq!(value["apiKey"], "short", "короче восьми знаков — не секрет");
    }
    /// `req:secrets`: токены не уходят ни в модель, ни в чат; замены считаются.
    #[test]
    fn masks_known_secrets_and_token_patterns() {
        let redactor = Redactor::new(vec!["qYSEOt-SUPER-SECRET-TOKEN".into()]);
        let masked = redactor.mask("токен qYSEOt-SUPER-SECRET-TOKEN и glpat-abcd1234abcd1234abcd");
        assert!(!masked.text.contains("SUPER"));
        assert!(!masked.text.contains("glpat-abcd"));
        assert!(masked.text.contains("[СЕКРЕТ]"));
        assert_eq!(masked.replacements, 2);
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let redactor = Redactor::new(vec![]);
        let masked = redactor.mask("src/x.rs:120 — запись без проверки владельца");
        assert_eq!(masked.replacements, 0);
    }

    /// `req:secrets`: присваивание результата вызова — код, не секрет.
    #[test]
    fn leaves_a_call_expression_assigned_to_a_secret_name() {
        let redactor = Redactor::new(vec![]);
        for line in [
            "secret = subprocess.check_output([",
            "token: self.fetch_token_value(a)",
        ] {
            assert_eq!(redactor.mask(line).replacements, 0, "{line}");
        }
        assert_eq!(redactor.mask("secret = abcd-1234-efgh").replacements, 1);
    }

    /// `req:secrets`: маскируется и значение за «token:» в чужом выводе.
    #[test]
    fn masks_key_value_pairs() {
        let redactor = Redactor::new(vec![]);
        let masked = redactor.mask("token: abcdefgh12345678");
        assert_eq!(masked.text, "token=[СЕКРЕТ]");
    }

    /// `req:secrets`: ложное срабатывание слоя — его же баг: шаблон не задевает
    /// поля и типы обычного кода, иначе слой калечит код для модели.
    #[test]
    fn leaves_struct_fields_named_like_secrets_alone() {
        let redactor = Redactor::new(vec![]);
        let code = "pub page_token: Option<String>,\n    secret: Vec<SecretEntry>,";
        let masked = redactor.mask(code);
        assert_eq!(masked.replacements, 0);
        assert_eq!(masked.text, code);
    }

    /// `req:secrets`: закавыченное значение — тоже секрет.
    #[test]
    fn masks_quoted_values() {
        let redactor = Redactor::new(vec![]);
        let masked = redactor.mask("password = \"hunter2longpass\"");
        assert!(masked.text.contains("[СЕКРЕТ]"));
        assert!(!masked.text.contains("hunter"));
    }

    /// `req:secrets`: код не калечится:
    /// суффиксные имена (`clientSecret`) не матчатся как ключ, значение без
    /// цифры, дефиса и подчёркивания (`self.token.clone()`, `z.string()`) —
    /// кодовое выражение, не секрет; типовая запись секрета с цифрой —
    /// маскируется, и после скобки/начала строки ключ тоже находится.
    #[test]
    fn leaves_code_expressions_and_suffix_names_alone() {
        let redactor = Redactor::new(vec![]);
        let code =
            "token: self.token.clone(),\nclientSecret: z.string().describe(\"Client secret\"),";
        let masked = redactor.mask(code);
        assert_eq!(masked.replacements, 0);
        assert_eq!(masked.text, code);

        let hit = redactor.mask("token: a1b2c3d4e5f6");
        assert_eq!(hit.text, "token=[СЕКРЕТ]");
        assert_eq!(hit.replacements, 1);
        // Ключ после скобки и в начале строки — граница работает.
        let bracketed = redactor.mask("(secret: deadbeef1234)");
        assert_eq!(bracketed.text, "(secret=[СЕКРЕТ])");
    }
}
