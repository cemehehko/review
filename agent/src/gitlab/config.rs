//! Конфиг нативного клиента GitLab — из секции `gitlab` YAML агента (до
//! раньше это были переменные окружения MCP-сервера). Секреты — только
//! путями к файлам секрет-хранилища.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub url: String,
    pub token_file: std::path::PathBuf,
    /// Зона: id проектов или `group/project`; пусто — зону задаёт членство аккаунта в GitLab.
    #[serde(default)]
    pub projects: Vec<String>,
    /// Правила маскирования поверх встроенных (`agr:redaction`, первый слой).
    #[serde(default)]
    pub masking_rules_file: Option<std::path::PathBuf>,
    /// Прогон без следов: клиент не отправляет ни одного изменяющего запроса.
    #[serde(default)]
    pub read_only: bool,
}

impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err(format!(
                "конфиг: gitlab.url — это http(s)://…, а не {}",
                self.url
            ));
        }
        Ok(())
    }

    pub fn api_base(&self) -> String {
        format!("{}/api/v4", self.url.trim_end_matches('/'))
    }
}
