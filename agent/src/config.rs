//! Конфиг агента и ролей: YAML без секретов (`agr:roles`, `agr:action-map`,
//! `agr:model-routes`). Секреты — путями к файлам секрет-хранилища, значения не
//! заходят ни в конфиг, ни в журнал.
//!
//! Несоответствие конфига инструментам — отказ при старте, не при вызове
//! (`agr:action-map`): [`RoleConfig::check_against`] сверяет whitelist роли с
//! тем, что реально отдают серверы.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// SQLite-файл состояния: журнал, память ревью, курсоры, подтверждения.
    pub store: PathBuf,
    /// Нативный клиент GitLab; обязателен роли reviewer.
    #[serde(default)]
    pub gitlab: Option<crate::gitlab::config::Config>,
    /// Папка ролей (`roles/`).
    pub roles_dir: PathBuf,
    pub models: BTreeMap<String, RouteConfig>,
    #[serde(default)]
    pub attention: Attention,
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
    /// Веб-интерфейс управления; без секции сервер не поднимается.
    #[serde(default)]
    pub web: Option<WebConfig>,
    /// Откуда брать общие схемы сообщений для поиска контрагентов.
    #[serde(default)]
    pub contracts: Option<ContractsConfig>,
    #[serde(default)]
    pub reactions: ReactionsConfig,
    #[serde(default)]
    pub limits: Limits,
    /// Индексы знаний для инструмента `lookup` (`agr:rag`); пусто — инструмента нет.
    #[serde(default)]
    pub rag: Vec<crate::rag::RagConfig>,
}

/// Общие схемы сообщений (`agr:contract-peers`). Контрагенты ищутся среди
/// проектов `attention.watch`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractsConfig {
    pub schemes: Vec<SchemeSource>,
    /// Манифест зависимостей пакетов в корне проекта.
    #[serde(default = "default_manifest")]
    pub manifest: String,
}

/// YAML-схема и пакет, под которым от неё зависят.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemeSource {
    pub package: String,
    pub project: String,
    /// Файлы одной схемы: структуры из одного раскрываются в сообщениях другого.
    pub files: Vec<String>,
    #[serde(default)]
    pub reference: Option<String>,
}

fn default_manifest() -> String {
    "debian/control".into()
}

/// HTTP-вход GitLab; TLS завершает доверенный reverse proxy. Секрет только в файле.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub listen: std::net::SocketAddr,
    pub secret_file: PathBuf,
}

/// Веб-интерфейс (`agent watch`). Входа по паролю нет, поэтому адрес — только
/// loopback; с другой машины ходят через SSH-туннель.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub listen: std::net::SocketAddr,
}

/// Маршрут модели — данные (`agr:model-routes`): диалект и профиль проверяются
/// при сборке; effort/thinking интерпретирует адаптер поставщика.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub backend: String,
    /// Профиль совместимого поставщика: deepseek для Chat Completions.
    #[serde(default)]
    pub profile: Option<String>,
    /// Полный endpoint метода; по умолчанию штатный адрес диалекта.
    #[serde(default)]
    pub endpoint: Option<String>,
    pub model: String,
    #[serde(default)]
    pub api_key_file: PathBuf,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u64,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub thinking: Option<serde_json::Value>,
    /// Цены за миллион токенов; пусто — стоимость не считается.
    #[serde(default)]
    pub prices: Option<Prices>,
    /// Кеш растущей истории (`agr:prompt-cache-prefix`): шлюзу без своего кеша
    /// истории; поле верхнего уровня знает не всякий совместимый шлюз.
    #[serde(default)]
    pub cache_history: bool,
    /// Запасной маршрут той же формы при отказе провайдера (`agr:model-fallback`).
    #[serde(default)]
    pub fallback: Option<Box<RouteConfig>>,
}

impl RouteConfig {
    pub fn endpoint(&self) -> &str {
        self.endpoint
            .as_deref()
            .unwrap_or(match self.backend.as_str() {
                "openai_chat" if self.profile.as_deref() == Some("deepseek") => {
                    openai::DEEPSEEK_ENDPOINT
                }
                "openai_chat" => openai::CHAT_ENDPOINT,
                "openai_responses" => openai::RESPONSES_ENDPOINT,
                _ => claude::DEFAULT_ENDPOINT,
            })
    }
    pub fn identity(&self) -> String {
        model_api::route_id(&self.backend, self.endpoint(), &self.model)
    }
    /// Локальный openai_chat с числовым loopback-адресом может принимать запросы без секрета.
    pub fn keyless_loopback(&self) -> bool {
        if !self.api_key_file.as_os_str().is_empty() || self.backend != "openai_chat" {
            return false;
        }
        reqwest::Url::parse(self.endpoint()).ok().is_some_and(|url| {
            url.host_str()
                .and_then(|host| host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback())
        })
    }
    pub fn read_api_key(&self, read: impl FnOnce(&std::path::Path) -> Result<String, String>) -> Result<String, String> {
        if self.keyless_loopback() { Ok("local".into()) } else { read(&self.api_key_file) }
    }
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.backend.as_str(),
            "claude" | "openai_chat" | "openai_responses"
        ) {
            return Err(format!("неизвестный backend: {}", self.backend));
        }
        if let Some(profile) = &self.profile {
            if profile != "deepseek" || self.backend != "openai_chat" {
                return Err("profile deepseek поддерживается только openai_chat".into());
            }
        }
        if self.model.trim().is_empty() || self.max_tokens == 0 {
            return Err("нужны model и max_tokens > 0".into());
        }
        let url = reqwest::Url::parse(self.endpoint()).map_err(|_| "неверный endpoint модели")?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("endpoint модели: нужен HTTP(S) URL без credentials".into());
        }
        if self.api_key_file.as_os_str().is_empty() && !self.keyless_loopback() {
            return Err("нужен api_key_file; без ключа openai_chat принимает только числовой loopback-адрес, например 127.0.0.1 или [::1]".into());
        }
        if self.backend != "claude"
            && (self.cache_history
                || (self.thinking.is_some() && self.profile.as_deref() != Some("deepseek")))
        {
            return Err("cache_history/thinking не поддерживаются выбранным API".into());
        }
        if self.profile.as_deref() == Some("deepseek") {
            if let Some(thinking) = &self.thinking {
                if !matches!(thinking["type"].as_str(), Some("enabled" | "disabled"))
                    || thinking.as_object().is_none_or(|v| v.len() != 1)
                {
                    return Err("DeepSeek thinking: ожидается {type: enabled|disabled}".into());
                }
            }
        }
        Ok(())
    }
}

fn default_max_tokens() -> u64 {
    16_000
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prices {
    pub input: f64,
    pub output: f64,
    #[serde(default)]
    pub cache_read: f64,
    #[serde(default)]
    pub cache_write: f64,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Одновременных запросов к моделям на весь процесс; 0 — без ограничения
    /// (`agr:model-attempts`).
    #[serde(default)]
    pub model_requests: usize,
    /// Пределы предзагрузки малой поправки в повторном ревью.
    pub repeat_context_files: Option<usize>,
    pub repeat_context_bytes: Option<usize>,
    /// Шагов цикла ответа в обсуждении MR (`agr:review-reactions`).
    #[serde(default = "default_steps")]
    pub llm_steps: u32,
    /// Заметок на одно ревью (`agr:review-publish`).
    #[serde(default = "default_notes_per_review")]
    pub notes_per_review: usize,
    /// Заметок в час.
    #[serde(default = "default_notes_per_hour")]
    pub notes_per_hour: usize,
    /// Публиковать ли `nit` заметками в MR (`agr:review-publish`). По умолчанию
    /// нет: nit остаётся в отчёте, памяти ревью и журнале, в сводке — счётчик.
    #[serde(default)]
    pub publish_nits: bool,
    /// Публиковать ли минорные предположения (kind `assumption`, severity `minor`)
    /// заметками в MR (`agr:review-publish`). По умолчанию нет: «а вдруг» без
    /// доказательства автору нечем проверить, он отвечает на вопрос модели.
    /// Отчёт, память ревью и журнал держат всё;
    /// security-замечания не удерживаются.
    #[serde(default)]
    pub publish_minor_assumptions: bool,
    /// Допустимая доля непрочитанных файлов MR, при которой ревью получает шаги на
    /// дочитывание (`agr:review-coverage`): `None` — 0,10, `Some(0.0)` — выключено.
    #[serde(default)]
    pub coverage_topup_ratio: Option<f64>,
    /// Прежняя настройка шагов: ноль отключает дочитывание, положительное значение включает.
    #[serde(default)]
    pub coverage_topup_steps: Option<u32>,
    /// Сколько секунд вопрос человеку ждёт ответа; 0 — час.
    #[serde(default)]
    pub approval_ttl_seconds: u64,
}

fn default_steps() -> u32 {
    40
}
fn default_notes_per_review() -> usize {
    20
}
fn default_notes_per_hour() -> usize {
    30
}
impl Limits {
    /// Доля непрочитанных файлов, до которой ревью получает шаги дочитать (0,10).
    pub fn approval_ttl(&self) -> u64 {
        match self.approval_ttl_seconds {
            0 => 3600,
            seconds => seconds,
        }
    }

    pub fn topup_ratio(&self) -> f64 {
        self.coverage_topup_ratio.filter(|r| r.is_finite() && *r >= 0.0).unwrap_or(0.10).min(1.0)
    }
    /// Прежнее значение настройки дочитывания (0 — отключено).
    pub fn topup_steps(&self) -> u32 {
        self.coverage_topup_steps.unwrap_or(10)
    }
    pub fn repeat_files(&self) -> usize {
        self.repeat_context_files.unwrap_or(8)
    }
    pub fn repeat_bytes(&self) -> usize {
        self.repeat_context_bytes.unwrap_or(24_000)
    }

    pub fn or_defaults(self) -> Self {
        let defaults = Limits::default();
        Self {
            model_requests: self.model_requests,
            repeat_context_files: self.repeat_context_files,
            repeat_context_bytes: self.repeat_context_bytes,
            approval_ttl_seconds: self.approval_ttl_seconds,
            llm_steps: if self.llm_steps == 0 {
                defaults.llm_steps
            } else {
                self.llm_steps
            },
            notes_per_review: if self.notes_per_review == 0 {
                defaults.notes_per_review
            } else {
                self.notes_per_review
            },
            notes_per_hour: if self.notes_per_hour == 0 {
                defaults.notes_per_hour
            } else {
                self.notes_per_hour
            },
            publish_nits: self.publish_nits,
            publish_minor_assumptions: self.publish_minor_assumptions,
            coverage_topup_ratio: self.coverage_topup_ratio,
            coverage_topup_steps: self.coverage_topup_steps,
        }
    }
}

/// Поручения в обсуждениях MR (`req:review-reactions`, `agr:review-reactions`).
/// Цикл читает очередь комментариев от webhook и опрашивает MR из недавних ревью.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReactionsConfig {
    /// Цикл опроса тредов: минуты, не цикл наблюдения.
    #[serde(default = "default_reactions_interval")]
    pub interval_seconds: u64,
    /// MR из памяти ревью не старше (дни).
    #[serde(default = "default_reactions_recent_days")]
    pub recent_days: u64,
    /// Ответов за один цикл скана.
    #[serde(default = "default_reactions_max_replies")]
    pub max_replies_per_cycle: usize,
}

impl Default for ReactionsConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_reactions_interval(),
            recent_days: default_reactions_recent_days(),
            max_replies_per_cycle: default_reactions_max_replies(),
        }
    }
}

impl ReactionsConfig {
    pub fn or_defaults(self) -> Self {
        let defaults = ReactionsConfig::default();
        Self {
            interval_seconds: if self.interval_seconds == 0 {
                defaults.interval_seconds
            } else {
                self.interval_seconds
            },
            recent_days: if self.recent_days == 0 {
                defaults.recent_days
            } else {
                self.recent_days
            },
            max_replies_per_cycle: if self.max_replies_per_cycle == 0 {
                defaults.max_replies_per_cycle
            } else {
                self.max_replies_per_cycle
            },
        }
    }
}

fn default_reactions_interval() -> u64 {
    60
}
fn default_reactions_recent_days() -> u64 {
    7
}
fn default_reactions_max_replies() -> usize {
    2
}

/// Поле внимания ревьювера (`req:review-attention`, `agr:review-attention`):
/// люди роли и параметры наблюдения.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attention {
    #[serde(default)]
    pub people: Vec<AttentionPerson>,
    #[serde(default)]
    pub watch: Option<WatchConfig>,
}

/// Человек роли: логин GitLab и имя как в коммитах (фамилия — последнее слово).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttentionPerson {
    pub username: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchConfig {
    /// Начальный снимок для старых конфигов; дальше обновляется по API членства.
    #[serde(default)]
    pub projects: Vec<String>,
    /// MR старше по `updated_at` не берутся (решение пользователя: 7 дней).
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u64,
    #[serde(default = "default_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_max_per_cycle")]
    #[serde(rename = "max_concurrent_reviews", alias = "max_reviews_per_cycle")]
    pub max_reviews_per_cycle: usize,
    /// Файлов на MR проверяется blame: первые по списку изменённых.
    #[serde(default = "default_blame_files")]
    pub blame_files: usize,
    /// Попыток ревью на тот же head SHA, после — MR ждёт человека (`agr:review-retry`).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    /// Пауза после первой неудачи, дальше растёт вдвое (`agr:review-retry`).
    #[serde(default = "default_retry_backoff")]
    pub retry_backoff_seconds: u64,
}

fn default_max_age_days() -> u64 {
    7
}
fn default_interval() -> u64 {
    600
}
fn default_max_per_cycle() -> usize {
    2
}
fn default_blame_files() -> usize {
    8
}
fn default_max_attempts() -> usize {
    3
}
fn default_retry_backoff() -> u64 {
    1800
}

impl WatchConfig {
    pub fn or_defaults(self) -> Self {
        let defaults = WatchConfig {
            projects: self.projects.clone(),
            max_age_days: default_max_age_days(),
            interval_seconds: default_interval(),
            max_reviews_per_cycle: default_max_per_cycle(),
            blame_files: default_blame_files(),
            max_attempts: default_max_attempts(),
            retry_backoff_seconds: default_retry_backoff(),
        };
        Self {
            projects: self.projects,
            max_age_days: if self.max_age_days == 0 {
                defaults.max_age_days
            } else {
                self.max_age_days
            },
            interval_seconds: if self.interval_seconds == 0 {
                defaults.interval_seconds
            } else {
                self.interval_seconds
            },
            max_reviews_per_cycle: if self.max_reviews_per_cycle == 0 {
                defaults.max_reviews_per_cycle
            } else {
                self.max_reviews_per_cycle
            },
            blame_files: if self.blame_files == 0 {
                defaults.blame_files
            } else {
                self.blame_files
            },
            max_attempts: if self.max_attempts == 0 {
                defaults.max_attempts
            } else {
                self.max_attempts
            },
            retry_backoff_seconds: if self.retry_backoff_seconds == 0 {
                defaults.retry_backoff_seconds
            } else {
                self.retry_backoff_seconds
            },
        }
    }
}

/// Навигация к известному обработчику. Ревизия — исходная точка
/// проверки. Применимость к проверяемому релизу устанавливается отдельно.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractHandler {
    pub project: String,
    pub terms: Vec<String>,
    pub file: String,
    pub reference: String,
    pub line: u64,
}

impl ContractHandler {
    pub fn applies(&self, current: &str, ticket: &str) -> bool {
        self.project != current && !self.terms.is_empty()
            && self.terms.iter().all(|term| !term.is_empty() && ticket.contains(&term.to_lowercase()))
    }
}

/// Роль — конфиг, движок общий (`agr:roles`): промпт, действия и whitelist,
/// триггеры, соглашения. `forbidden` — только документация: инструментов с этими
/// именами у роли просто нет, и в списке модели они не появляются.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub role: String,
    /// Версия роли входит в ключ ревью-памяти (`agr:review-memory`).
    pub version: u32,
    pub system_prompt: String,
    #[serde(default)]
    pub contract_handlers: Vec<ContractHandler>,

    /// Инструменты, которые модель видит и зовёт сама.
    #[serde(default)]
    pub auto: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub forbidden: Vec<String>,
    /// Действия, которые код выполняет только после «да» человека
    /// (`agr:approval-binding`); модель их не видит.
    #[serde(default)]
    pub needs_approval: BTreeMap<String, Vec<String>>,
    /// Инструменты издателя заметок (`agr:review-publish`): код зовёт их после
    /// валидатора, модель их не видит.
    #[serde(default)]
    pub publisher: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub conventions: Conventions,
    /// Темпоральные инварианты трейса (`agr:temporal`, `req:invariants`):
    /// формулы LTLf — данные роли, каждое свойство с привязкой к
    /// договорённости; определения атомов — код `temporal/`.
    #[serde(default)]
    pub temporal: TemporalConfig,
}

/// Темпоральные свойства роли: список формул с привязками.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalConfig {
    #[serde(default)]
    pub properties: Vec<TemporalProperty>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalProperty {
    pub id: String,
    /// Формула LTLf: `X`, `F`, `G`, `U`, `!`, `&`, `|`, `->` над атомами,
    /// определёнными в `temporal/`; незнакомый атом — отказ при старте.
    pub formula: String,
    /// `run` — экземпляр формулы на каждый прогон (ключ — id прогона),
    /// `global` — один экземпляр на трейс процесса.
    pub scope: TemporalScope,
    /// Договорённость, которую держит свойство (`agr:…`).
    pub binding: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemporalScope {
    Run,
    Global,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conventions {
    /// Запасные пути соглашений: `CONTRIBUTING.md`, `docs/`… (`agr:review-conventions`).
    #[serde(default)]
    pub fallback: Vec<String>,
    /// Проект → пути; перекрывает запасные.
    #[serde(default)]
    pub projects: BTreeMap<String, Vec<String>>,
}

impl RoleConfig {

    pub fn load(dir: &Path, role: &str) -> Result<Self, String> {
        Self::load_variant(dir, role, role)
    }

    /// Вариант промпта/whitelist той же роли; ожидаемая роль проверяется кодом.
    pub fn load_variant(dir: &Path, file: &str, role: &str) -> Result<Self, String> {
        let path = dir.join(format!("{file}.yaml"));
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("роль {role}: не могу прочитать {}: {e}", path.display()))?;
        let config: RoleConfig = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("роль {role}: {} не разбирается: {e}", path.display()))?;
        if config.role != role {
            return Err(format!("роль {role}: внутри файла названа {}", config.role));
        }
        Ok(config)
    }

    /// Инструменты роли: пересечение whitelist и того, что собрано в процессе
    /// (`agr:action-map`): инструменты профиля GitLab плюс нативные. Чего нет —
    /// отказ при старте, не при вызове. Нативные имена (Jira, Confluence,
    /// память, знание) заданы кодом и перечисляются вызывающим вместе со
    /// спеками GitLab; не настроенный клиент убирает инструмент из набора
    /// модели, но не из whitelist роли.
    pub fn check_against(
        &self,
        available: &std::collections::BTreeSet<String>,
    ) -> Result<(), String> {
        let mut missing = Vec::new();
        for section in [&self.auto, &self.publisher] {
            for tools in section.values() {
                for tool in tools {
                    if !available.contains(tool) {
                        missing.push(tool.clone());
                    }
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "роль {}: инструменты недоступны в процессе: {}",
                self.role,
                missing.join(", ")
            ))
        }
    }

    /// Виден ли модели: только инструменты секции `auto`.
    pub fn model_visible(&self, tool: &str) -> bool {
        self.auto
            .values()
            .any(|tools| tools.iter().any(|name| name == tool))
    }

    pub fn conventions_for(&self, project: &str) -> &[String] {
        self.conventions
            .projects
            .get(project)
            .map(Vec::as_slice)
            .unwrap_or(&self.conventions.fallback)
    }
}

impl AgentConfig {
    /// Нулевые значения пределов заменяются умолчаниями; повтор ничего не меняет.
    pub fn normalized(mut self) -> Self {
        self.limits = std::mem::take(&mut self.limits).or_defaults();
        self.reactions = std::mem::take(&mut self.reactions).or_defaults();
        self
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("конфиг: не могу прочитать {}: {e}", path.display()))?;
        let mut config: AgentConfig = serde_yaml_ng::from_str(&text)
            .map_err(|e| format!("конфиг {} не разбирается: {e}", path.display()))?;
        config = config.normalized();
        if let Some(gitlab) = &config.gitlab {
            gitlab.validate()?;
        }
        if config.webhook.is_some() && config.attention.watch.is_none() {
            return Err("конфиг: webhook требует attention.watch с проектами зоны".into());
        }
        if let Some(web) = &config.web {
            if !web.listen.ip().is_loopback() {
                return Err(format!(
                    "конфиг: web.listen — только loopback-адрес (127.0.0.1 или [::1]), а не {}",
                    web.listen
                ));
            }
            if config.webhook.as_ref().is_some_and(|hook| hook.listen == web.listen) {
                return Err("конфиг: web.listen и webhook.listen должны различаться".into());
            }
        }
        if !config.models.contains_key("review") {
            return Err("конфиг: нужен маршрут models.review".into());
        }
        Ok(config)
    }

    /// `agr:model-pool`: отсутствующий маршрут использует `review` целиком.
    pub fn route(&self, name: &str) -> Option<RouteConfig> {
        let review = self.models.get("review");
        self.models.get(name).or(review).cloned()
    }
}

#[cfg(test)]
mod tests {
    /// `agr:review-coverage`: без настройки на дочитывание остатка даётся 10% файлов и
    /// значение 10 старой настройки; 0 выключает, доля не больше 1, отрицательная и нечисловая — по умолчанию.
    #[test]
    fn coverage_topup_defaults_to_ten_percent_and_ten_steps() {
        let limits = |yaml: &str| serde_yaml_ng::from_str::<Limits>(yaml).unwrap();
        let default = limits("{}");
        assert_eq!((default.topup_ratio(), default.topup_steps()), (0.10, 10));
        let off = limits("coverage_topup_ratio: 0\ncoverage_topup_steps: 3");
        assert_eq!((off.topup_ratio(), off.topup_steps()), (0.0, 3));
        assert_eq!(limits("coverage_topup_ratio: 5").topup_ratio(), 1.0);
        assert_eq!(limits("coverage_topup_ratio: -1").topup_ratio(), 0.10);
        assert_eq!(limits("coverage_topup_ratio: 0.2").or_defaults().topup_ratio(), 0.2);
    }

    use super::*;

    const AGENT_YAML: &str = r#"
store: /tmp/agent.sqlite3
roles_dir: roles
gitlab:
  url: http://gitlab.example.org
  token_file: /tmp/gl.token
attention:
  people:
    - {username: sigismund, name: "Вазов Сигизмунд"}
    - {username: apollon, name: "Березкин Аполлон"}
  watch:
    projects: [group/service]
    interval_seconds: 120
models:
  review:
    backend: claude
    model: claude-sonnet-5-5
    api_key_file: /tmp/key
limits:
  llm_steps: 30
"#;

    const ROLE_YAML: &str = r#"
role: reviewer
version: 1
system_prompt: ты ревьювер
auto:
  read_mr_diff: [get_merge_request]
forbidden: [merge_mr]
publisher:
  post_mr_comment: [create_merge_request_thread]
conventions:
  fallback: [CONTRIBUTING.md]
"#;


    #[test]
    fn reads_the_agent_config_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        std::fs::write(&path, AGENT_YAML).unwrap();
        let config = AgentConfig::load(&path).unwrap();
        assert_eq!(config.limits.llm_steps, 30);
        assert!(config.models.contains_key("review"));
        assert_eq!(config.attention.people.len(), 2);
        assert_eq!(
            config.attention.watch.as_ref().unwrap().projects,
            ["group/service"]
        );
        assert_eq!(
            config
                .attention
                .watch
                .as_ref()
                .unwrap()
                .max_reviews_per_cycle,
            2
        );
        // Реакции в тредах: секции нет — значения по умолчанию (`agr:review-reactions`).
        assert_eq!(config.reactions.interval_seconds, 60);
        assert_eq!(config.reactions.recent_days, 7);
        assert_eq!(config.reactions.max_replies_per_cycle, 2);
    }


    /// `agr:model-routes`: только loopback может принимать запросы без файла ключа.
    #[test]
    fn only_a_loopback_chat_endpoint_can_omit_its_key() {
        let local: RouteConfig = serde_yaml_ng::from_str(
            "backend: openai_chat\nendpoint: http://127.0.0.1:11434/v1/chat/completions\nmodel: local",
        ).unwrap();
        assert!(local.validate().is_ok());
        assert_eq!(local.read_api_key(|_| panic!("loopback must not read a key file")).unwrap(), "local");
        let ipv6 = RouteConfig { endpoint: Some("http://[::1]:11434/v1/chat/completions".into()), ..local.clone() };
        assert!(ipv6.validate().is_ok());
        let hostname = RouteConfig { endpoint: Some("http://localhost:11434/v1/chat/completions".into()), ..local.clone() };
        assert!(hostname.validate().unwrap_err().contains("числовой loopback"));
        let remote = RouteConfig { endpoint: Some("https://example.org/v1/chat/completions".into()), ..local };
        assert!(remote.validate().is_err());
    }

    #[test]
    fn refuses_a_config_without_the_review_route() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.yaml");
        let text = AGENT_YAML.replace("models:", "models_disabled:");
        std::fs::write(&path, text).unwrap();
        assert!(AgentConfig::load(&path).is_err());
    }



    /// `agr:action-map`: несоответствие конфига инструментам — отказ при старте.
    #[test]
    fn refuses_a_role_whose_tools_are_missing_on_servers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("reviewer.yaml"), ROLE_YAML).unwrap();
        let role = RoleConfig::load(dir.path(), "reviewer").unwrap();
        let available: std::collections::BTreeSet<String> =
            ["get_merge_request", "post_note"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        assert!(
            role.check_against(&available).is_err(),
            "create_merge_request_thread отсутствует у серверов"
        );

        let full: std::collections::BTreeSet<String> = [
            "get_merge_request",
            "post_note",
            "create_merge_request_thread",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(role.check_against(&full).is_ok());
    }

    /// `agr:roles`: модель видит только пересечение whitelist (auto) с серверами;
    /// инструменты издателя ей не видны.
    #[test]
    fn model_sees_only_auto_tools() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("reviewer.yaml"), ROLE_YAML).unwrap();
        let role = RoleConfig::load(dir.path(), "reviewer").unwrap();
        assert!(role.model_visible("get_merge_request"));
        assert!(!role.model_visible("create_merge_request_thread"));
    }

    /// Правило о том, что такое `fact`, живёт в данных роли, схеме отчёта и
    /// директиве второго прохода; версия роли поднята, иначе старая память
    /// ревью осталась бы в силе.
    #[test]
    fn the_fact_rule_is_stated_in_role_schema_and_directive() {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../roles"));
        let role = RoleConfig::load(path, "reviewer").expect("roles/reviewer.yaml читается");
        assert!(role.version >= 40);
        assert!(role.system_prompt.contains("fact — то, что подтверждено прочитанной строкой"));
        assert!(role.system_prompt.contains("side: base"));
        assert!(crate::run::run_directive_text().contains("станет предположением"));
    }

    /// `req:model-surface`: в whitelist роли нет пересекающихся способов одного
    /// и того же чтения — лишний выбор повышает ошибку выбора модели. Читает
    /// настоящую `roles/reviewer.yaml`, не фикстуру: правило живёт в данных
    /// роли, тест — его сторож. `get_merge_request_version` к тому же ловушка:
    /// реестр доказательств считает его метаданными MR, строки его diff в
    /// evidence не попадают.
    #[test]
    fn the_real_reviewer_whitelist_has_no_overlapping_readers() {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../roles"));
        let role = RoleConfig::load(path, "reviewer").expect("roles/reviewer.yaml читается");
        let available = crate::gitlab::policy::all_tool_names()
            .map(str::to_string)
            .chain(crate::tools::native_specs().into_keys())
            .collect();
        role.check_against(&available)
            .expect("все инструменты роли есть в процессе");
        let all: Vec<String> = role
            .auto
            .values()
            .chain(role.publisher.values())
            .flatten()
            .cloned()
            .collect();
        let groups: [&[&str]; 3] = [
            &[
                "list_merge_request_diffs",
                "get_merge_request_file_diff",
                "get_merge_request_version",
            ],
            &["list_pipelines", "list_merge_request_pipelines"],
            &["list_pipeline_jobs", "get_pipeline_job"],
        ];
        for group in groups {
            let present = group
                .iter()
                .filter(|tool| all.contains(&(*tool).to_string()))
                .count();
            assert!(
                present <= 1,
                "в reviewer.yaml несколько способов одного чтения: {group:?}"
            );
        }
    }
    /// `agr:review-attention`: старые конфиги продолжают запускаться; лимит теперь параллельный.
    #[test]
    fn accepts_concurrency_limit_and_legacy_alias_but_not_both() {
        for name in ["max_concurrent_reviews", "max_reviews_per_cycle"] {
            let config: WatchConfig =
                serde_yaml_ng::from_str(&format!("projects: [g/p]\n{name}: 3")).unwrap();
            assert_eq!(config.or_defaults().max_reviews_per_cycle, 3);
        }
        assert!(serde_yaml_ng::from_str::<WatchConfig>(
            "projects: [g/p]\nmax_concurrent_reviews: 2\nmax_reviews_per_cycle: 3"
        )
        .is_err());
    }

    #[test]
    fn serves_the_web_interface_only_on_loopback_and_only_when_asked() {
        let example = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("config/agent.example.yaml");
        let text = std::fs::read_to_string(example).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let load = |extra: &str| {
            let path = dir.path().join("agent.yaml");
            std::fs::write(&path, format!("{text}\n{extra}\n")).unwrap();
            AgentConfig::load(&path)
        };
        assert!(load("").unwrap().web.is_none());
        assert!(load("web: {listen: '127.0.0.1:8935'}").unwrap().web.is_some());
        assert!(load("web: {listen: '[::1]:8935'}").unwrap().web.is_some());
        for open in ["0.0.0.0:8935", "192.168.1.10:8935"] {
            let error = load(&format!("web: {{listen: '{open}'}}")).unwrap_err();
            assert!(error.contains("loopback"), "{error}");
        }
    }
}
