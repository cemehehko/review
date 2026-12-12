//! Точки расширения для процесса, в который встроен ревьювер (`boot`): куда
//! сообщать итоги и вопросы и какие инструменты чтения добавить модели. Своего
//! канала связи и чужих систем ревьювер не знает.

use serde_json::Value;

use crate::approval::Approval;
use crate::llm::BoxedFuture;
use crate::tools::ToolSpec;

/// Итог проверки подключения к внешнему серверу для веб-интерфейса.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Connection {
    pub name: String,
    pub address: String,
    pub ok: bool,
    /// Под каким аккаунтом вошли либо чем ответил сервер.
    pub detail: String,
    /// Время проверки, секунды Unix.
    pub checked: i64,
}

impl Connection {
    /// Проверка с потолком времени: зависший сервер — такой же отказ.
    pub async fn probe(
        name: &str,
        address: &str,
        check: impl std::future::Future<Output = Result<String, String>>,
    ) -> Self {
        let result = tokio::time::timeout(std::time::Duration::from_secs(20), check)
            .await
            .unwrap_or_else(|_| Err("нет ответа за 20 секунд".into()));
        let ok = result.is_ok();
        let detail = result.unwrap_or_else(|error| error);
        Connection {
            name: name.into(),
            address: address.into(),
            ok,
            detail: detail.chars().take(300).collect(),
            checked: crate::store::now(),
        }
    }
}

pub trait Host: Send + Sync {
    /// Серверы, подключённые встраивающим процессом: проверить и вернуть статусы.
    fn connections(&self) -> BoxedFuture<'_, Vec<Connection>> {
        Box::pin(async { Vec::new() })
    }

    /// Веха или итог ревью для людей.
    fn notice<'a>(&'a self, text: &'a str) -> BoxedFuture<'a, ()>;

    /// Задан вопрос о request changes; ответ — [`crate::approval::decide`].
    fn approval_asked<'a>(&'a self, approval: &'a Approval) -> BoxedFuture<'a, ()>;

    /// Инструменты хозяина. Модель видит те, что названы в секции `auto` роли.
    fn tools(&self) -> Vec<ToolSpec>;

    /// Вызов инструмента хозяина. `Err` — отказ для модели.
    fn call<'a>(&'a self, call: HostCall<'a>) -> BoxedFuture<'a, Result<String, String>>;
}

/// Вызов инструмента и прогон, в котором он идёт.
pub struct HostCall<'a> {
    pub name: &'a str,
    pub args: &'a Value,
    pub run: i64,
    pub project: &'a str,
    pub iid: &'a str,
    pub head_sha: &'a str,
}
