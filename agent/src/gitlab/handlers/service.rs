//! Служебные инструменты: живость GitLab и кто мы в нём.

use serde_json::{json, Value};

use super::Bot;
use crate::gitlab::api::Query;

impl Bot {
    /// GitLab отвечает — сервер жив; отказ токена не скрывается.
    pub async fn health_check(&self) -> Result<Value, String> {
        let response = self.api.get("user", &Query::new()).await;
        if !response.ok() {
            return Err(format!(
                "GitLab is not reachable or refused the token: {}",
                response.reason()
            ));
        }
        Ok(json!({
            "status": "ok",
            "authenticated": true,
            "gitlab_url": self.config.url,
            "client": self.client_label,
        }))
    }

    /// Текущий пользователь GitLab; его аккаунт определяет зону сборки ревьювера.
    pub async fn whoami(&self) -> Result<Value, String> {
        self.get_json("user", &Vec::new()).await
    }
}
