//! Агент: один процесс, роль `reviewer` (`agr:roles`): webhook GitLab и сверка MR;
//! цикл инструментов через нативный клиент GitLab (`gitlab/`), итог
//! `report_review` с валидатором и публикация заметок кодом.
//!
//! Токен GitLab лежит в модуле процесса; зону и набор инструментов держит код
//! (`agr:gateway`). Модель — за швом [`llm::ModelBackend`] (`agr:model-backend`),
//! маршрут задаёт конфиг.

pub mod activity;
pub mod approval;
pub mod boot;
pub mod host;
pub mod config;
pub mod contracts;
pub mod evidence;
pub mod fact_grounding;
pub mod gitlab;
pub mod llm;
pub mod publish;
pub mod rag;
pub mod reactions;
pub mod redact;
pub mod review;
pub mod review_queue;
pub mod review_sample;
pub mod review_stats;
pub mod reviewbench;
pub mod run;
pub mod store;
pub mod style;
pub mod temporal;
pub mod tools;
pub mod watch;
pub mod web;
pub mod webhook;

use std::sync::Arc;

/// Окружение процесса: конфиг, хранилище и клиент GitLab.
pub struct App {
    pub config: config::AgentConfig,
    pub store: Arc<store::Store>,
    pub gitlab: Arc<gitlab::Gitlab>,
    /// Логин аккаунта ревьювера в GitLab: свои обсуждения узнаём по нему.
    pub gitlab_login: String,
    /// MR в активном ревью (`agr:mr-single-run`): один прогон на MR.
    pub busy: run::BusyMrs,
    /// LTLf-монитор трейса ревьювера (`agr:temporal`): свойства — данные роли,
    /// решение «пустить или остановить» — только по формулам.
    pub monitor: std::sync::Mutex<temporal::Monitor>,
    /// Идущие задачи: что бот делает сейчас и как это прервать.
    pub activity: activity::Activity,
    /// Подключённые индексы знаний (`agr:rag`).
    pub rag: Arc<rag::Rag>,
    /// Процесс, в который встроен ревьювер; у самостоятельного — пусто.
    pub host: Option<Arc<dyn host::Host>>,
}

impl App {
    /// Пауза из веб-интерфейса. Без секции `web` отметка в БД не действует:
    /// снять её было бы нечем.
    pub fn web_paused(&self) -> bool {
        self.config.web.is_some() && self.store.web_paused()
    }

    /// Онлайн-проверка префикса трейса до побочного эффекта
    /// (`agr:temporal`): нарушения — стоп шага.
    pub fn temporal_guard(&self, event: &temporal::TraceEvent) -> Vec<temporal::Violation> {
        self.monitor.lock().expect("temporal mutex").guard(event)
    }

    /// Событие свершилось: прогрессия и финальная оценка закрывшихся
    /// прогонов; нарушения по факту — стоп текущего шага.
    pub fn temporal_commit(&self, event: &temporal::TraceEvent) -> Vec<temporal::Violation> {
        self.monitor.lock().expect("temporal mutex").commit(event)
    }
}

/// Держит `Result` наружу, а не паникует: секреты в сообщения не попадают.
pub fn read_secret_file(path: &std::path::Path, what: &str) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("не могу прочитать {what}: {}: {e}", path.display()))?;
    let text = text.trim().to_string();
    if text.is_empty() {
        return Err(format!("{what}: файл пуст: {}", path.display()));
    }
    Ok(text)
}

/// SHA-256 строки в шестнадцатеричном виде.
pub fn sha256_hex(text: impl AsRef<[u8]>) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_ref()).iter().map(|byte| format!("{byte:02x}")).collect()
}
