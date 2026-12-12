//! Цикл инструментов (`llm/`) и шов модели (`agr:model-backend`): вызов только
//! через `ModelBackend::call`, маршрут задаёт конфиг (`agr:model-routes`),
//! стоимость пишется на каждый запрос (`agr:usefulness-metrics`). Прогон без
//! `report_review` — ошибка кода (`agr:loop-needs-verdict`): напоминание, затем
//! провал. Отказ модели — отдельный конец прогона, а не тихое падение
//! (`agr:llm-history`).

//! План и основной проход MR делят бюджет свежих токенов (`agr:review-token-budget`).
//! Проверенные новые сообщения собеседника диспетчер добавляет между шагами;
//! содержимое инструментов пользовательскими инструкциями не становится.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;

use crate::review::ReviewReport;
use crate::store::Store;

pub type BoxedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `ModelBackend::call(system, messages, tools, route)` — единственный способ
/// цикла получить ответ модели.
pub trait ModelBackend: Send + Sync {
    fn call<'a>(
        &'a self,
        messages: &'a [model_api::Message],
        tools: &'a [model_api::ToolDef],
    ) -> BoxedFuture<'a, Result<model_api::Response, String>>;

    /// Передаёт бюджет внутренним повторам провайдера. Успешный ответ учитывает цикл.
    fn call_with_budget<'a>(
        &'a self,
        messages: &'a [model_api::Message],
        tools: &'a [model_api::ToolDef],
        _budget: Option<&'a mut ReviewBudget>,
    ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
        self.call(messages, tools)
    }

    /// Верхняя оценка первого входа (до usage) и резерв выхода маршрута.
    fn request_limits(&self, _messages: &[model_api::Message], _tools: &[model_api::ToolDef]) -> (u64, u64) {
        (0, 16_000)
    }

    /// Модель, на которую пойдёт следующий вызов (`agr:model-fallback`): при
    /// действующем окне залипания — запасная. `None` — бэкенд не знает.
    fn current_model(&self) -> Option<String> {
        None
    }
}

pub use model_api::Usage;

/// Маршрут с собранным бэкендом: имя — ключ из конфига.
pub struct Route {
    pub identity: String,
    pub name: String,
    pub backend: String,
    pub model: String,
    pub prices: Option<crate::config::Prices>,
    /// Цены запасных уровней по идентичности маршрута из конфига (`agr:model-fallback`):
    /// ответ запасного маршрута считается по его ценам, а не по ценам основного.
    /// `None` у уровня — цен для него в конфиге нет: стоимость «неизвестна», а не 0.
    pub fallback_prices: Vec<(String, Option<crate::config::Prices>)>,
    pub backend_impl: Box<dyn ModelBackend>,
}

impl Route {
    /// Модель, на которой пойдёт ближайший вызов: ответ бэкенда, иначе модель маршрута.
    pub fn planned_model(&self) -> String {
        self.backend_impl
            .current_model()
            .unwrap_or_else(|| self.model.clone())
    }

    pub fn response_backend(&self, response: &model_api::Response) -> String {
        response
            .served_by
            .as_deref()
            .and_then(|id| serde_json::from_str::<(String, String, String)>(id).ok())
            .map(|(backend, _, _)| backend)
            .unwrap_or_else(|| self.backend.clone())
    }
    pub fn response_model(&self, response: &model_api::Response) -> String {
        response
            .model
            .clone()
            .or_else(|| {
                response
                    .served_by
                    .as_deref()
                    .and_then(|id| serde_json::from_str::<(String, String, String)>(id).ok())
                    .map(|(_, _, model)| model)
            })
            .unwrap_or_else(|| self.model.clone())
    }

    /// Цена по ценам основного маршрута.
    pub fn usage_cost(&self, usage: &Usage) -> Option<f64> {
        self.prices
            .as_ref()
            .map(|prices| Self::priced(prices, usage))
    }

    /// Цена ответа уровня `served_by` (backend + endpoint + model): у запасного
    /// уровня — его цены; уровень без цен в конфиге — `None` («цена неизвестна»),
    /// а не 0 и не цена основного (`agr:model-fallback`, решение).
    pub fn served_cost(&self, served_by: Option<&str>, usage: &Usage) -> Option<f64> {
        match served_by {
            Some(model) if model != self.identity => self
                .fallback_prices
                .iter()
                .find(|(name, _)| name == model)
                .and_then(|(_, prices)| prices.as_ref())
                .map(|prices| Self::priced(prices, usage)),
            _ => self.usage_cost(usage),
        }
    }

    fn priced(prices: &crate::config::Prices, usage: &Usage) -> f64 {
        let per_million = |tokens: u64, price: f64| tokens as f64 / 1_000_000.0 * price;
        per_million(usage.input, prices.input)
            + per_million(usage.output, prices.output)
            + per_million(usage.cache_read, prices.cache_read)
            + per_million(usage.cache_write, prices.cache_write)
    }
}

/// Сколько бэкенд после перехода сразу идёт в запасной маршрут (`agr:model-fallback`).
pub const FALLBACK_STICKY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Сколько запасных уровней может быть описано в конфиге (`agr:model-fallback`):
/// защита от опечатки вроде зацикленной вложенности, не бизнес-правило. Считаются
/// все описанные уровни, включая пропущенные без ключа: лимит — про конфиг, а не
/// про то, сколько уровней поднялось.
pub const MAX_FALLBACKS: usize = 4;

/// Общий адаптер маршрута; fallback не зависит от диалекта API (`agr:model-routes`).
/// Запасной маршрут — свой бэкенд со своим endpoint и ключом (`agr:model-fallback`).
enum ModelClient {
    Claude(claude::ClaudeClient),
    OpenAi(openai::OpenAiClient),
}

pub struct RoutedBackend {
    client: ModelClient,
    system: String,
    route: crate::config::RouteConfig,
    fallback: Option<Box<RoutedBackend>>,
    sticky_until: std::sync::Mutex<Option<std::time::Instant>>,
    /// Окно залипания в хранилище (`agr:model-fallback`): общее для маршрутов
    /// одной модели и переживает перезапуск процесса.
    persist: Option<std::sync::Arc<crate::store::Store>>,
    /// Имя маршрута для строк `cost_log` по оборванным вызовам (`agr:model-token-limit`).
    cost_route: Option<String>,
}

/// `agr:model-fallback`: провайдер отказал до обработки — лимит, перегрузка,
/// недоступность. Обрыв, таймаут и прочие ответы на запасной маршрут не ведут.
pub fn fails_over(error: &model_api::ModelError) -> bool {
    matches!(error, model_api::ModelError::Http { status, .. } if matches!(status, 402 | 429 | 500 | 502 | 503 | 529))
}

/// `agr:model-token-limit`: потолок, до которого шаг, оборванный по лимиту
/// выходных токенов, один раз повторяется с удвоенным `max_tokens`.
pub const MAX_TOKENS_RETRY_CAP: u64 = 64_000;

/// Ответ оборван по лимиту выходных токенов (Anthropic `max_tokens`, OpenAI Chat `length`,
/// OpenAI Responses `max_output_tokens`).
pub fn hit_token_limit(error: &model_api::ModelError) -> bool {
    matches!(error, model_api::ModelError::IncompleteCompletion { finish_reason, .. }
        if matches!(finish_reason.as_str(), "max_tokens" | "length" | "max_output_tokens"))
}

/// Дата из часов узла на момент запроса, включая смену суток в процессе watch.
fn dated_system_prompt(prompt: &str, today: chrono::NaiveDate) -> String {
    prompt.replace("{{review_date_utc}}", &today.to_string())
}

impl RoutedBackend {
    fn build(system: &str, route: &crate::config::RouteConfig, key: &str) -> Self {
        let client = match route.backend.as_str() {
            "claude" => ModelClient::Claude(claude::ClaudeClient::new(route.endpoint(), key)),
            "openai_chat" => ModelClient::OpenAi(openai::OpenAiClient::new(
                route.endpoint(),
                key,
                openai::Dialect::Chat,
                route.profile.as_deref() == Some("deepseek"),
            )),
            "openai_responses" => ModelClient::OpenAi(openai::OpenAiClient::new(
                route.endpoint(),
                key,
                openai::Dialect::Responses,
                false,
            )),
            _ => unreachable!("validated route"),
        };
        Self {
            client,
            system: system.to_string(),
            route: route.clone(),
            fallback: None,
            sticky_until: std::sync::Mutex::new(None),
            persist: None,
            cost_route: None,
        }
    }

    /// Писать в `cost_log` вызовы, оборванные по лимиту токенов: провайдер их
    /// тарифицирует, хотя ответа нет. Нужно после `persist_sticky` (`agr:model-token-limit`).
    pub fn log_incomplete_calls(&mut self, route_name: &str) {
        self.cost_route = Some(route_name.to_string());
        if let Some(fallback) = self.fallback.as_mut() {
            fallback.log_incomplete_calls(route_name);
        }
    }

    fn log_incomplete(&self, error: &model_api::ModelError, budget: Option<&mut ReviewBudget>) {
        let model_api::ModelError::IncompleteCompletion {
            input_tokens, output_tokens, cache_read, cache_write, ..
        } = error else { return };
        let usage = Usage {
            input: input_tokens.unwrap_or(0),
            output: output_tokens.unwrap_or(0),
            cache_read: *cache_read,
            cache_write: *cache_write,
        };
        let (run, phase) = budget.map(|b| (Some(b.run), b.charge(&usage))).unwrap_or_default();
        if let (Some(store), Some(route)) = (&self.persist, &self.cost_route) {
            let cost = self.route.prices.as_ref().map(|prices| Route::priced(prices, &usage));
            store.cost_log_phase(phase, Some(&self.route.identity()), &self.route.backend, &self.route.model, route, run, &usage, cost);
        }
    }

    /// `agr:model-backend`: неудачная генерация расходует токены до вызова инструмента.
    fn log_argument_error(&self, error: &model_api::ModelError, budget: Option<&mut ReviewBudget>) {
        let model_api::ModelError::ToolArguments { usage, .. } = error else {
            return;
        };
        let (run, phase) = budget.map(|b| (Some(b.run), b.charge(usage))).unwrap_or_default();
        eprintln!("agent: {}: {error}", self.route.model);
        if let (Some(store), Some(route)) = (&self.persist, &self.cost_route) {
            let cost = self
                .route
                .prices
                .as_ref()
                .map(|prices| Route::priced(prices, usage));
            store.cost_log_phase(
                phase,
                Some(&self.route.identity()),
                &self.route.backend,
                &self.route.model,
                route,
                run,
                usage,
                cost,
            );
        }
    }

    /// Хранить окно залипания в SQLite: ключ включает API, endpoint и модель,
    /// поэтому независимые поставщики не разделяют отказ; рестарт его не забывает.
    pub fn persist_sticky(&mut self, store: std::sync::Arc<crate::store::Store>) {
        self.persist = Some(store.clone());
        if let Some(fallback) = self.fallback.as_mut() {
            fallback.persist_sticky(store);
        }
    }

    fn sticky_key(&self) -> String {
        format!("model_sticky:{}", self.route.identity())
    }

    fn arm_sticky(&self) {
        *self.sticky_until.lock().expect("fallback mutex") =
            Some(std::time::Instant::now() + FALLBACK_STICKY);
        if let Some(store) = &self.persist {
            let until = crate::store::now() + FALLBACK_STICKY.as_secs() as i64;
            store.meta_set(&self.sticky_key(), &until.to_string());
        }
    }

    /// Цепочка запасных маршрутов (`agr:model-fallback`): каждый `fallback` может
    /// иметь свой, порядок — порядок вложенности. Уровень без ключа пропускается
    /// с записью в `skipped`, его запасной встаёт на его место. Ключ читает
    /// `read_key` — тест подменяет файлы секретов.
    pub fn chain(
        system: &str,
        route: &crate::config::RouteConfig,
        key: &str,
        read_key: &dyn Fn(&std::path::Path) -> Result<String, String>,
        skipped: &mut Vec<String>,
    ) -> Result<Self, String> {
        route.validate()?;
        let mut levels = Vec::new();
        let mut next = route.fallback.as_deref();
        while let Some(level) = next {
            level.validate()?;
            if levels.len() + skipped.len() >= MAX_FALLBACKS {
                return Err(format!("запасных маршрутов больше {MAX_FALLBACKS}"));
            }
            let key = level.read_api_key(read_key);
            match key {
                Ok(level_key) => levels.push(Self::build(system, level, &level_key)),
                Err(error) => skipped.push(error),
            }
            next = level.fallback.as_deref();
        }
        let tail = levels
            .into_iter()
            .rev()
            .fold(None, |after: Option<Self>, level| {
                Some(match after {
                    Some(after) => level.with_fallback(after),
                    None => level,
                })
            });
        let head = Self::build(system, route, key);
        Ok(match tail {
            Some(after) => head.with_fallback(after),
            None => head,
        })
    }

    pub fn with_fallback(mut self, fallback: RoutedBackend) -> Self {
        self.fallback = Some(Box::new(fallback));
        self
    }

    /// `agr:model-token-limit`, `agr:model-backend`: один повтор шага после ошибки
    /// аргументов или обрыва по лимиту. Лимит увеличивается только после обрыва.
    /// Расход отклонённых генераций пишется в `cost_log`.
    async fn call_route(
        &self,
        messages: &[model_api::Message],
        tools: &[model_api::ToolDef],
        mut budget: Option<&mut ReviewBudget>,
    ) -> Result<model_api::Response, model_api::ModelError> {
        let max_tokens = budget.as_ref().map_or(self.route.max_tokens, |budget| {
            self.route.max_tokens.min(budget.remaining.saturating_sub(budget.cold_input))
        });
        let first = self.call_with(messages, tools, max_tokens).await;
        let Err(error) = &first else { return first };
        if matches!(error, model_api::ModelError::ToolArguments { .. }) {
            self.log_argument_error(error, budget.as_deref_mut());
            let mut retry = messages.to_vec();
            retry.push(model_api::Message::text("user", &format!(
                "Предыдущий вызов отклонён до исполнения ({error}). Сформируй вызов заново по схеме инструмента."
            )));
            if budget.as_ref().is_some_and(|b| b.stop_reason().is_some()) { return first; }
            let limit = budget.as_ref().map_or(max_tokens, |b| max_tokens.min(b.remaining.saturating_sub(b.cold_input)));
            if let Some(b) = budget.as_deref_mut().filter(|b| b.cold_input > 0) {
                let added = serde_json::to_vec(&retry.last().expect("retry instruction").blocks).expect("message blocks").len();
                let next = RequestBudget { remaining:b.remaining, cold_input:b.cold_input, output_reserve:self.route.max_tokens };
                if !next.fits(added) { b.retry_unaffordable = true; return first; }
            }
            let second = self.call_with(&retry, tools, limit).await;
            if let Err(error) = &second {
                self.log_argument_error(error, budget.as_deref_mut());
                self.log_incomplete(error, budget);
            }
            return second;
        }
        if budget.is_some() || hit_token_limit(error) {
            self.log_incomplete(error, budget.as_deref_mut());
        }
        if !hit_token_limit(error) {
            return first;
        }
        let raised = max_tokens.saturating_mul(2).min(MAX_TOKENS_RETRY_CAP);
        let raised = budget.as_ref().map_or(raised, |b| raised.min(b.remaining.saturating_sub(b.cold_input)));
        if let Some(b) = budget.as_deref_mut().filter(|b| b.cold_input > 0 && raised <= max_tokens) {
            b.retry_unaffordable = b.remaining < b.cold_input.saturating_add(max_tokens.saturating_add(1));
        }
        if raised <= max_tokens || budget.as_ref().is_some_and(|b| b.stop_reason().is_some()) {
            return first;
        }
        eprintln!(
            "agent: модель {} оборвала ответ по лимиту {}; повтор с {raised}",
            self.route.model, max_tokens
        );
        let second = self.call_with(messages, tools, raised).await;
        if let Err(error) = &second {
            self.log_argument_error(error, budget.as_deref_mut());
            if budget.is_some() || hit_token_limit(error) {
                self.log_incomplete(error, budget);
            }
        }
        second
    }

    fn request(&self, messages: &[model_api::Message], tools: &[model_api::ToolDef], max_tokens: u64) -> model_api::Request {
        model_api::Request {
            model: self.route.model.clone(),
            max_tokens,
            system: Some(dated_system_prompt(&self.system, chrono::Utc::now().date_naive())),
            messages: messages.to_vec(),
            tools: tools.to_vec(),
            effort: self.route.effort.clone(),
            thinking: self.route.thinking.clone(),
            cache: true,
            cache_history: self.route.cache_history,
        }
    }

    async fn call_with(
        &self,
        messages: &[model_api::Message],
        tools: &[model_api::ToolDef],
        max_tokens: u64,
    ) -> Result<model_api::Response, model_api::ModelError> {
        let request = self.request(messages, tools, max_tokens);
        let mut response = match &self.client {
            ModelClient::Claude(client) => client.call(&request).await?,
            ModelClient::OpenAi(client) => client.call(&request).await?,
        };
        response.served_by = Some(self.route.identity());
        Ok(response)
    }

    fn sticky(&self) -> bool {
        if let Some(store) = &self.persist {
            let until = store
                .meta_get(&self.sticky_key())
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            if until > crate::store::now() {
                return true;
            }
        }
        let mut until = self.sticky_until.lock().expect("fallback mutex");
        match *until {
            Some(at) if at > std::time::Instant::now() => true,
            Some(_) => {
                *until = None;
                false
            }
            None => false,
        }
    }
}

impl ModelBackend for RoutedBackend {
    fn request_limits(&self, messages: &[model_api::Message], tools: &[model_api::ToolDef]) -> (u64, u64) {
        let request = self.request(messages, tools, self.route.max_tokens);
        let body = match &self.client {
            ModelClient::Claude(client) => client.build_body(&request),
            ModelClient::OpenAi(client) => client.build_body(&request),
        };
        (body.to_string().len() as u64 + 256, self.route.max_tokens)
    }

    fn current_model(&self) -> Option<String> {
        match &self.fallback {
            Some(fallback) if self.sticky() => fallback.current_model(),
            _ => Some(self.route.model.clone()),
        }
    }

    fn call<'a>(
        &'a self,
        messages: &'a [model_api::Message],
        tools: &'a [model_api::ToolDef],
    ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
        self.call_with_budget(messages, tools, None)
    }

    fn call_with_budget<'a>(
        &'a self,
        messages: &'a [model_api::Message],
        tools: &'a [model_api::ToolDef],
        mut budget: Option<&'a mut ReviewBudget>,
    ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
        Box::pin(async move {
            if let Some(fallback) = &self.fallback {
                if self.sticky() {
                    return fallback.call_with_budget(messages, tools, budget).await;
                }
            }
            match self.call_route(messages, tools, budget.as_deref_mut()).await {
                Err(error) if self.fallback.is_some() && fails_over(&error) => {
                    let fallback = self.fallback.as_ref().expect("checked");
                    let status = match &error {
                        model_api::ModelError::Http { status, .. } => *status,
                        _ => 0,
                    };
                    eprintln!(
                        "agent: модель {} недоступна ({status}); запасной маршрут {} на {} мин",
                        self.route.model,
                        fallback.route.model,
                        FALLBACK_STICKY.as_secs() / 60
                    );
                    let answer = fallback.call_with_budget(messages, tools, budget).await;
                    // Окно залипания — только после успеха запасного: сломанный
                    // запасной не должен закрывать здоровый основной.
                    if answer.is_ok() {
                        if let Some(store) = &self.persist {
                            store.log(crate::store::LogEntry { kind: "model_fallback", role: "reviewer", run: None,
                                data: serde_json::json!({"from":self.route.identity(),"to":answer.as_ref().ok().and_then(|r|r.served_by.as_ref()),"status":status}) });
                        }
                        self.arm_sticky();
                    }
                    answer
                }
                result => result.map_err(|error| {
                    let prefix = match &error {
                        model_api::ModelError::Http { body, .. }
                            if body.starts_with("RATE_LIMIT:") =>
                        {
                            let seconds = body.split(':').nth(1).unwrap_or("1800");
                            format!("RATE_LIMIT:{seconds}:")
                        }
                        model_api::ModelError::Http { status: 429, .. } => "429: ".into(),
                        _ => String::new(),
                    };
                    format!("{prefix}модель {}: {error}", self.route.model)
                }),
            }
        })
    }
}

/// Ответ диспетчера на один вызов инструмента.
pub struct ToolAnswer {
    pub content: String,
    pub is_error: bool,
    /// Причины засчитанного отказа валидатора без пояснений модели.
    pub rejection_reasons: Vec<String>,
    pub end: Option<LoopEnd>,
}

impl ToolAnswer {
    pub fn ok(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            is_error: false,
            rejection_reasons: vec![],
            end: None,
        }
    }

    pub fn error(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            is_error: true,
            rejection_reasons: vec![],
            end: None,
        }
    }
}

/// Диспетчер, которым цикл зовёт инструменты. Реализация — `tools/`.
pub trait ToolSink: Send + Sync {
    fn batch_review(&self) -> bool { false }
    fn next_diff_batch<'a>(&'a self, _budget: RequestBudget) -> BoxedFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
    fn finish_coverage(&self, _report: &mut ReviewReport, _reason: Option<&str>) {}
    /// Возврат управления агенту; ожидание снаружи не даёт ложного heartbeat.
    fn activity(&self) {}
    /// Модель ответила на сообщение с предыдущей партией результатов инструментов.
    fn results_delivered(&self) {}
    /// Verified new user messages, scoped by the dispatcher; tool data stays data.
    fn pending_messages(&self) -> Vec<model_api::Message> { vec![] }
    fn dispatch<'a>(&'a self, name: &'a str, args: &'a Value) -> BoxedFuture<'a, ToolAnswer>;
}

/// Чем закончился прогон.
#[derive(Debug, Clone)]
pub enum LoopEnd {
    /// Валидатор принял `report_review`.
    Reported(Box<ReviewReport>),
    /// Валидатор принял `report_review_plan` — первый проход двухпроходного
    /// ревью (`agr:review-plan`): план файлов и рубрик, по которому пойдёт
    /// второй проход.
    Planned(Box<crate::review::ReviewPlan>),
    /// Ответ в тред MR отправлен или не нужен (`agr:review-reactions`)
    /// или ответом в тред MR (`agr:review-reactions`).
    Answered(String),
    /// Нужен человек: задан вопрос или запрошено подтверждение.
    NeedsHuman(String),
    /// Отказ модели: прогон уходит в inconclusive с причиной.
    Refused(String),
    /// Прогон провалился: исчерпаны попытки исправления, лимит шагов, отсутствие вердикта.
    Failed(String),
    /// Модель недоступна: транспорт или лимит. Попыткой ревью не считается
    /// (`agr:review-retry`); при лимите уже поставлена пауза.
    ModelDown(String),
}

/// Чем цикл обязан закончиться: ревью — `report_review`, план ревью —
/// `report_review_plan`, ответ в тред — `create_merge_request_discussion_note`,
/// ответ на реплику в треде MR — `reply_in_mr_thread` (`agr:review-reactions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopMode {
    Review,
    Plan,
    ThreadReply,
}

/// Для будущего запроса весь предыдущий вход считается холодным. Новые результаты
/// оцениваются сверху их размером в байтах; output_reserve задаёт маршрут модели.
#[derive(Clone, Copy, Debug)]
pub struct RequestBudget {
    pub remaining: u64,
    pub cold_input: u64,
    pub output_reserve: u64,
}

impl RequestBudget {
    pub fn fits(self, extra_bytes: usize) -> bool {
        self.remaining >= self.cold_input.saturating_add(extra_bytes as u64).saturating_add(self.output_reserve)
    }
}

/// `agr:review-token-budget`: один счётчик на весь прогон, включая запросы плана.
pub struct ReviewBudget {
    run: i64,
    remaining: u64,
    missing_usage: bool,
    cold_input: u64,
    retry_unaffordable: bool,
    phase: Option<LoopMode>,
    first_call: bool,
}

impl ReviewBudget {
    pub fn new(run: i64) -> Self {
        Self { run, remaining: 500_000, missing_usage: false, cold_input: 0, retry_unaffordable:false, phase: None, first_call: true }
    }

    fn charge(&mut self, usage: &Usage) -> Option<&'static str> {
        let fresh = usage.input.saturating_add(usage.cache_write).saturating_add(usage.output);
        self.remaining = self.remaining.saturating_sub(fresh);
        self.missing_usage |= fresh == 0 && usage.cache_read == 0;
        match (self.phase, std::mem::take(&mut self.first_call)) {
            (Some(LoopMode::Plan), true) => Some("plan_first"),
            (Some(LoopMode::Plan), false) => Some("plan_next"),
            (Some(LoopMode::Review), true) => Some("review_first"),
            (Some(LoopMode::Review), false) => Some("review_next"),
            _ => None,
        }
    }

    fn stop_reason(&self) -> Option<&'static str> {
        if self.missing_usage {
            Some("провайдер не сообщил расход токенов ревью")
        } else if self.retry_unaffordable {
            Some("бюджета недостаточно для повторного запроса и итогового ответа")
        } else if self.remaining == 0 {
            Some("исчерпан бюджет ревью в 500 000 свежих токенов")
        } else {
            None
        }
    }
}

pub enum LoopLimit<'a> {
    Steps(u32),
    Plan { steps: u32, budget: &'a mut ReviewBudget },
    Review(&'a mut ReviewBudget),
}

pub struct LoopOptions<'a> {
    pub route: &'a Route,
    pub store: &'a Store,
    pub sink: &'a dyn ToolSink,
    pub run: i64,
    pub opening: model_api::Message,
    pub tools: Vec<model_api::ToolDef>,
    pub limit: LoopLimit<'a>,
    pub mode: LoopMode,
}

pub async fn run_loop(options: LoopOptions<'_>) -> LoopEnd {
    let LoopOptions {
        route,
        store,
        sink,
        run,
        opening,
        tools,
        limit,
        mode,
    } = options;
    let (nudge, unfinished) = match mode {
        LoopMode::Review => (
            "Прогон заканчивается только вызовом report_review. Собери итог и вызови его.",
            "цикл завершился без report_review",
        ),
        LoopMode::Plan => (
            "Прогон плана заканчивается только вызовом report_review_plan. Составь план файлов и рубрик и вызови его.",
            "цикл плана завершился без report_review_plan",
        ),
        LoopMode::ThreadReply => (
            "Заверши ответ отправкой через create_merge_request_discussion_note в исходный тред.",
            "цикл завершился без ответа в тред",
        ),
    };
    let mut messages = vec![opening];
    let mut nudged = false;
    let mut rejections = 0;
    let mut first_reasons = Vec::new();
    // `agr:model-fallback`: какой уровень цепочки отвечает в этом прогоне.
    let mut served_model = route.identity.clone();
    let (step_limit, mut budget) = match limit {
        LoopLimit::Steps(steps) => (Some(steps), None),
        LoopLimit::Plan { steps, budget } => (Some(steps), Some(budget)),
        LoopLimit::Review(budget) => (None, Some(budget)),
    };
    if let Some(budget) = budget.as_deref_mut() {
        budget.phase = Some(mode);
        budget.first_call = true;
    }
    let mut steps = 0u32;
    let batches = mode == LoopMode::Review && sink.batch_review() && budget.is_some();
    let (mut cold_input, reserve) = if batches { route.backend_impl.request_limits(&messages, &tools) } else { (0, 0) };
    let mut checkpoint: Option<Box<ReviewReport>> = None;
    let partial = |saved: Option<Box<ReviewReport>>, why: &str| {
        let mut report = saved.unwrap_or_else(|| Box::new(serde_json::from_value(serde_json::json!({
            "verdict":"inconclusive","checklist":[{"area":"correctness","status":"not_checked","note":why}]
        })).expect("partial review")));
        report.ensure_exploratory();
        sink.finish_coverage(&mut report, Some(why));
        LoopEnd::Reported(report)
    };
    let mut warned = false;
    loop {
        if let Some(budget) = budget.as_deref_mut() {
            if batches {
                budget.cold_input = cold_input;
                if budget.missing_usage || !(RequestBudget { remaining:budget.remaining, cold_input, output_reserve:reserve }).fits(0) {
                    return partial(checkpoint, budget.stop_reason().unwrap_or("бюджета недостаточно для следующего входа и итогового ответа"));
                }
            }
            if let Some(reason) = budget.stop_reason() {
                return LoopEnd::Failed(reason.into());
            }
            if !batches && mode == LoopMode::Review && !warned && budget.remaining <= 32_000 {
                messages.push(model_api::Message::text("user", &format!(
                    "Осталось {} свежих токенов. Сдай report_review по проверенному, перечисли пробелы и оставь место на исправление отчёта.",
                    budget.remaining
                )));
                warned = true;
            }
        }
        if let Some(limit) = step_limit {
            if steps == limit {
                return LoopEnd::Failed(format!("лимит {limit} шагов цикла исчерпан"));
            }
            steps += 1;
        }
        sink.activity();
        messages.extend(sink.pending_messages());
        let response = match route.backend_impl.call_with_budget(&messages, &tools, budget.as_deref_mut()).await {
            Ok(response) => response,
            Err(error) => {
                if let Some(reason) = budget.as_deref().and_then(ReviewBudget::stop_reason) {
                    if batches { return partial(checkpoint, reason); }
                    return LoopEnd::Failed(reason.into());
                }
                return model_unavailable(store, error);
            }
        };
        let phase = budget.as_deref_mut().and_then(|b| b.charge(&response.usage));
        if batches {
            cold_input = response.usage.input.saturating_add(response.usage.cache_read)
                .saturating_add(response.usage.cache_write).saturating_add(response.usage.output).saturating_add(256);
        }
        sink.results_delivered();
        sink.activity();
        if let Some(served) = &response.served_by {
            if *served != served_model {
                store.log(crate::store::LogEntry {
                    kind: "model_switch",
                    role: "reviewer",
                    run: Some(run),
                    data: serde_json::json!({
                        "route": route.name,
                        "from": served_model,
                        "to": served,
                        "mode": format!("{mode:?}").to_ascii_lowercase(),
                    }),
                });
                served_model = served.clone();
            }
        }
        store.cost_log_phase(
            phase,
            response.served_by.as_deref().or(Some(route.identity.as_str())),
            &route.response_backend(&response),
            // Модель, которая ответила: при запасном маршруте не модель маршрута.
            &route.response_model(&response),
            &route.name,
            Some(run),
            &Usage {
                input: response.usage.input,
                output: response.usage.output,
                cache_read: response.usage.cache_read,
                cache_write: response.usage.cache_write,
            },
            route.served_cost(
                response.served_by.as_deref(),
                &Usage {
                    input: response.usage.input,
                    output: response.usage.output,
                    cache_read: response.usage.cache_read,
                    cache_write: response.usage.cache_write,
                },
            ),
        );
        // Блоки ответа, включая thinking, хранятся как есть (`agr:llm-history`).
        messages.push(model_api::Message {
            role: "assistant",
            blocks: response.continuation.clone(),
        });
        if response.stop_reason == "refusal" {
            return LoopEnd::Refused(response.text);
        }
        if response.tool_calls.is_empty() {
            // `agr:loop-needs-verdict` / `agr:direct-answer`: прогон не
            // заканчивается сам — только финальным инструментом.
            if nudged {
                if checkpoint.is_some() { return partial(checkpoint, unfinished); }
                return LoopEnd::Failed(unfinished.into());
            }
            nudged = true;
            cold_input = cold_input.saturating_add(nudge.len() as u64 + 32);
            messages.push(model_api::Message::text("user", nudge));
            continue;
        }
        let mut results = Vec::new();
        let mut end: Option<LoopEnd> = None;
        for call in &response.tool_calls {
            sink.activity();
            let mut answer = sink.dispatch(&call.name, &call.input).await;
            if batches {
                if let Some(LoopEnd::Reported(mut report)) = answer.end.take_if(|end| matches!(end, LoopEnd::Reported(_))) {
                    let b = budget.as_deref().expect("review budget");
                    let next = RequestBudget { remaining: b.remaining, cold_input, output_reserve: reserve };
                    if let Some(batch) = sink.next_diff_batch(next).await {
                        checkpoint = Some(report);
                        answer = ToolAnswer::ok(batch);
                        rejections = 0;
                        first_reasons.clear();
                    } else {
                        sink.finish_coverage(&mut report, None);
                        answer.end = Some(LoopEnd::Reported(report));
                    }
                }
                cold_input = cold_input.saturating_add(answer.content.len() as u64 + call.id.len() as u64 + 32);
            }
            if !answer.rejection_reasons.is_empty() {
                rejections += 1;
                let repeated = answer
                    .rejection_reasons
                    .iter()
                    .any(|reason| first_reasons.contains(reason));
                if rejections == 3 || (rejections == 2 && (mode != LoopMode::Review || repeated)) {
                    let count = if rejections == 2 {
                        "дважды"
                    } else {
                        "трижды"
                    };
                    if let Some(saved) = checkpoint.as_mut() {
                        let b = budget.as_deref().expect("coverage checkpoint requires budget");
                        let next = RequestBudget { remaining:b.remaining, cold_input, output_reserve:reserve };
                        if let Some(batch) = sink.next_diff_batch(next).await {
                            cold_input = cold_input.saturating_add(batch.len() as u64 + 64);
                            results.push(model_api::ToolResult { call_id:call.id.clone(),
                                content:format!("{}\n{batch}", answer.content), is_error:true });
                            rejections = 0;
                            first_reasons.clear();
                            continue;
                        }
                        saved.not_checked.push(crate::review::NotChecked { area:"последнее уточнение отчёта".into(),
                            reason:"валидатор отклонил уточнение; сохранён последний проверенный отчёт".into() });
                        sink.finish_coverage(saved, None);
                        return LoopEnd::Reported(checkpoint.take().unwrap());
                    }
                    return LoopEnd::Failed(format!(
                        "валидатор {count} отклонял итог: {}",
                        answer.content
                    ));
                }
                if rejections == 1 {
                    first_reasons = answer.rejection_reasons;
                }
            }
            if let Some(ended) = answer.end {
                if mode == LoopMode::ThreadReply {
                    return ended;
                }
                end = Some(ended);
            }
            results.push(model_api::ToolResult {
                call_id: call.id.clone(),
                content: answer.content.clone(),
                is_error: answer.is_error,
            });
        }
        messages.push(model_api::Message::tool_results(results));
        if let Some(ended) = end {
            return ended;
        }
        nudged = false;
    }
}

/// Ошибка лимита модели ставит паузу: ретраи до открытия окна бессмысленны,
/// наблюдение в это время прогоны не берёт. Формат ошибки — `RATE_LIMIT:секунды:текст`
/// из клиента модели; 429 без времени — пауза по умолчанию. Недоступность модели —
/// `ModelDown`, попыткой ревью не считается (`agr:review-retry`).
pub(crate) fn model_unavailable(store: &Store, error: String) -> LoopEnd {
    let pause_seconds: u64 = error
        .strip_prefix("RATE_LIMIT:")
        .and_then(|rest| rest.split(':').next())
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or(0);
    let pause_seconds = if pause_seconds == 0 && error.starts_with("429:") {
        // Display ошибки клиента — `{status}: {body}` (crates/claude), без
        // префикса «HTTP »: 429 без времени восстановления из ответа всё равно
        // ставит дефолтную паузу.
        1800
    } else {
        pause_seconds
    };
    if pause_seconds > 0 {
        let until = crate::store::now() + pause_seconds as i64;
        store.meta_set("model_paused_until", &until.to_string());
        store.log(crate::store::LogEntry {
            kind: "model_paused",
            role: "reviewer",
            run: None,
            data: serde_json::json!({"until": until, "seconds": pause_seconds}),
        });
        return LoopEnd::ModelDown(format!("лимит модели: ревью встали на паузу до восстановления (через {pause_seconds} с); {error}"));
    }
    LoopEnd::ModelDown(error)
}

/// Пауза модели ещё действует?
pub fn model_paused(store: &Store) -> bool {
    store
        .meta_get("model_paused_until")
        .and_then(|value| value.parse::<i64>().ok())
        .is_some_and(|until| crate::store::now() < until)
}

/// Сценарный бэкенд для тестов без сети (`agr:model-backend`): отвечает по
/// записанному сценарию; выход за сценарий — ошибка.
#[derive(Default)]
pub struct ScenarioBackend {
    pub script: std::sync::Mutex<Vec<ScriptedStep>>,
    pub system: std::sync::Mutex<String>,
    pub calls: std::sync::Mutex<Vec<model_api::Request>>,
    /// Модель маршрута, которой помечаются ответы: тест перехода на запасной.
    pub served_by: std::sync::Mutex<Option<String>>,
}

pub enum ScriptedStep {
    Text(String),
    ToolCall {
        id: String,
        name: String,
        input: Value,
    },
}

impl ScenarioBackend {
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn push_text(self: &Arc<Self>, text: &str) -> Arc<Self> {
        self.script
            .lock()
            .unwrap()
            .push(ScriptedStep::Text(text.into()));
        self.clone()
    }

    pub fn push_tool(self: &Arc<Self>, id: &str, name: &str, input: Value) -> Arc<Self> {
        self.script.lock().unwrap().push(ScriptedStep::ToolCall {
            id: id.into(),
            name: name.into(),
            input,
        });
        self.clone()
    }

    pub fn requests(&self) -> Vec<model_api::Request> {
        self.calls.lock().unwrap().clone()
    }
}

impl ModelBackend for ScenarioBackend {
    fn call<'a>(
        &'a self,
        messages: &'a [model_api::Message],
        tools: &'a [model_api::ToolDef],
    ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
        Box::pin(async move {
            let step = self
                .script
                .lock()
                .unwrap()
                .pop()
                .ok_or("сценарий исчерпан")?;
            // Сценарий видит то же, что и модель: сообщения и инструменты.
            let _ = (messages, tools);
            let served_by = self.served_by.lock().unwrap().clone();
            match step {
                ScriptedStep::Text(text) => Ok(model_api::Response {
                    continuation: vec![serde_json::from_value(serde_json::json!({"type": "text", "text": text})).unwrap()],
                    text,
                    tool_calls: vec![],
                    usage: model_api::Usage {
                        input: 10,
                        output: 5,
                        ..Default::default()
                    },
                    stop_reason: "end_turn".into(),
                    model: None,
                    served_by: served_by.clone(),
                }),
                ScriptedStep::ToolCall { id, name, input } => Ok(model_api::Response {
                    continuation: vec![
                        serde_json::from_value(serde_json::json!({"type": "tool_call", "id": id, "name": name, "input": input})).unwrap(),
                    ],
                    text: String::new(),
                    tool_calls: vec![model_api::ToolCall { id, name, input }],
                    usage: model_api::Usage {
                        input: 10,
                        output: 5,
                        ..Default::default()
                    },
                    stop_reason: "tool_use".into(),
                    model: None,
                    served_by: served_by.clone(),
                }),
            }
        })
    }
}

/// Инструмент сервера в своём формате → формат бэкенда (`agr:model-backend`).
pub fn tool_defs(specs: &[crate::tools::ToolSpec]) -> Vec<model_api::ToolDef> {
    specs
        .iter()
        .map(|spec| model_api::ToolDef {
            name: spec.name.clone(),
            description: spec.description.clone(),
            input_schema: spec.input_schema.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    /// `agr:contract-review`: запущенный до полуночи наблюдатель видит новую дату.
    #[test]
    fn refreshes_the_system_date_across_midnight() {
        let prompt = "Сегодня {{review_date_utc}} (UTC).";
        for date in ["2026-12-31", "2027-01-01"] {
            assert_eq!(super::dated_system_prompt(prompt, date.parse().unwrap()), format!("Сегодня {date} (UTC)."));
        }
    }

    use super::*;
    use crate::store::Store;
    use serde_json::json;
    use std::sync::Arc;

    /// Сервер модели на один ответ за соединение; считает запросы.
    async fn model_server(
        status: u16,
        extra: &'static str,
        body: &'static str,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buffer = vec![0u8; 65536];
                let mut read = 0;
                // Заголовки и тело запроса: читаем до Content-Length.
                loop {
                    let n = socket.read(&mut buffer[read..]).await.unwrap();
                    read += n;
                    let text = String::from_utf8_lossy(&buffer[..read]).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if read >= end + 4 + length || n == 0 {
                            break;
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (format!("http://{address}/v1/messages"), hits)
    }

    /// `agr:model-backend`, `agr:llm-history`, `agr:model-fallback`: реальная
    /// HTTP-цепочка Anthropic → Chat Completions → Responses переносит историю
    /// и результаты, но не reasoning другого endpoint; следующий шаг залипает.
    #[tokio::test]
    async fn switches_between_three_api_dialects_without_leaking_native_state() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn server(
            script: Vec<(u16, Value)>,
        ) -> (String, Arc<std::sync::Mutex<Vec<(String, Value)>>>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/api", listener.local_addr().unwrap());
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let captured = requests.clone();
            tokio::spawn(async move {
                for (status, body) in script {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut bytes = Vec::new();
                    let mut chunk = [0; 4096];
                    let (headers, value) = loop {
                        let n = socket.read(&mut chunk).await.unwrap();
                        assert!(n > 0);
                        bytes.extend_from_slice(&chunk[..n]);
                        if let Some(end) = bytes.windows(4).position(|s| s == b"\r\n\r\n") {
                            let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
                            let len = headers
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap();
                            if bytes.len() >= end + 4 + len {
                                break (
                                    headers,
                                    serde_json::from_slice::<Value>(&bytes[end + 4..end + 4 + len])
                                        .unwrap(),
                                );
                            }
                        }
                    };
                    captured.lock().unwrap().push((headers, value));
                    let body = body.to_string();
                    socket.write_all(format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                }
            });
            (endpoint, requests)
        }
        let limit = json!({"retry_after":900});
        let (anthropic,ar)=server(vec![(200,json!({"content":[{"type":"thinking","thinking":"ANTHROPIC_PRIVATE","signature":"sig"},{"type":"tool_use","id":"a","name":"read","input":{}}],"stop_reason":"tool_use"})),(429,limit.clone())]).await;
        let (chat,cr)=server(vec![(200,json!({"choices":[{"finish_reason":"tool_calls","message":{"content":null,"reasoning_content":"DEEPSEEK_PRIVATE","tool_calls":[{"type":"function","id":"b","function":{"name":"read","arguments":"{}"}}]}}]})),(429,limit)]).await;
        let response = json!({"status":"completed","output":[{"type":"reasoning","id":"r","summary":[],"encrypted_content":"RESPONSES_PRIVATE"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}]});
        let (responses, rr) = server(vec![(200, response.clone()), (200, response)]).await;
        let config: crate::config::RouteConfig=serde_json::from_value(json!({"backend":"claude","endpoint":anthropic,"model":"same-name","api_key_file":"/a",
            "fallback":{"backend":"openai_chat","profile":"deepseek","endpoint":chat,"model":"same-name","api_key_file":"/b",
            "fallback":{"backend":"openai_responses","endpoint":responses,"model":"same-name","api_key_file":"/c"}}})).unwrap();
        let mut backend = RoutedBackend::chain(
            "system",
            &config,
            "dummy-key",
            &|_| Ok("dummy-key".into()),
            &mut vec![],
        )
        .unwrap();
        backend.persist_sticky(Arc::new(store()));
        let mut messages = vec![model_api::Message::text("user", "read")];
        for call_id in ["a", "b"] {
            let response = backend.call(&messages, &[]).await.unwrap();
            assert_eq!(response.tool_calls[0].id, call_id);
            messages.push(model_api::Message {
                role: "assistant",
                blocks: response.continuation,
            });
            messages.push(model_api::Message::tool_results(vec![
                model_api::ToolResult {
                    call_id: call_id.into(),
                    content: "result".into(),
                    is_error: false,
                },
            ]));
        }
        let response = backend.call(&messages, &[]).await.unwrap();
        assert_eq!(
            response.served_by,
            Some(
                config
                    .fallback
                    .as_ref()
                    .unwrap()
                    .fallback
                    .as_ref()
                    .unwrap()
                    .identity()
            )
        );
        messages.push(model_api::Message {
            role: "assistant",
            blocks: response.continuation,
        });
        messages.push(model_api::Message::text("user", "continue"));
        assert_eq!(backend.call(&messages, &[]).await.unwrap().text, "ok");
        assert_eq!(ar.lock().unwrap().len(), 2);
        let chat = cr.lock().unwrap();
        assert_eq!(chat.len(), 2);
        assert!(chat[0]
            .0
            .to_lowercase()
            .contains("authorization: bearer dummy-key"));
        assert!(!chat[0].0.to_lowercase().contains("x-api-key"));
        assert!(!chat[0].1.to_string().contains("ANTHROPIC_PRIVATE"));
        assert_eq!(chat[0].1["messages"][3]["tool_call_id"], "a");
        let responses = rr.lock().unwrap();
        assert_eq!(responses.len(), 2);
        assert!(!responses[0].1.to_string().contains("ANTHROPIC_PRIVATE"));
        assert!(!responses[0].1.to_string().contains("DEEPSEEK_PRIVATE"));
        assert!(responses[1].1.to_string().contains("RESPONSES_PRIVATE"));
        assert_eq!(responses[0].1["input"][2]["call_id"], "a");
        assert_eq!(responses[0].1["input"][4]["call_id"], "b");
    }

    /// `agr:model-routes`: неподдержанный профиль/диалект отсекается до ключей
    /// и запросов, включая запасной уровень без доступного ключа.
    #[test]
    fn validates_every_route_before_skipping_missing_keys() {
        let mut config = route("http://localhost/api", "model");
        config.fallback = Some(Box::new(route("http://localhost/api", "other")));
        config.fallback.as_mut().unwrap().backend = "unknown".into();
        assert!(
            RoutedBackend::chain("s", &config, "key", &|_| Err("missing".into()), &mut vec![])
                .is_err()
        );
        config.fallback = None;
        config.backend = "openai_responses".into();
        config.profile = Some("deepseek".into());
        assert!(config.validate().is_err());
    }

    fn route(endpoint: &str, model: &str) -> crate::config::RouteConfig {
        serde_json::from_value(json!({
            "backend": "claude", "endpoint": endpoint, "model": model, "api_key_file": "/unused",
        }))
        .unwrap()
    }

    const OK: &str = r#"{"type":"message","role":"assistant","model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"ок"}],"usage":{"input_tokens":3,"output_tokens":1}}"#;

    /// `agr:model-fallback`: лимит основного маршрута переводит шаг и следующие
    /// шаги на запасной, основной до истечения окна не тревожится.
    #[tokio::test]
    async fn a_rate_limited_route_moves_the_step_and_later_steps_to_the_fallback() {
        let (primary_url, primary) = model_server(
            429,
            "",
            r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#,
        )
        .await;
        let (fallback_url, fallback) = model_server(200, "", OK).await;
        let backend =
            RoutedBackend::build("s", &route(&primary_url, "glm-4.7"), "k1").with_fallback(
                RoutedBackend::build("s", &route(&fallback_url, "claude-opus-5-5"), "k2"),
            );
        let messages = vec![model_api::Message::text("user", "привет")];
        let first = backend.call(&messages, &[]).await.unwrap();
        assert_eq!(first.text, "ок");
        // Учёт расхода видит модель запасного маршрута, а не основного.
        assert_eq!(first.model.as_deref(), Some("claude-opus-5-5"));
        let second = backend.call(&messages, &[]).await.unwrap();
        assert_eq!(second.text, "ок");
        assert_eq!(primary.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(fallback.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// `agr:model-fallback`: сломанный запасной маршрут не закрывает основной —
    /// окно залипания включается только после успешного ответа запасного.
    #[tokio::test]
    async fn a_failing_fallback_does_not_stick_and_the_primary_is_retried() {
        let limit = r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#;
        let (primary_url, primary) = model_server(429, "", limit).await;
        let (fallback_url, fallback) =
            model_server(401, "", r#"{"error":{"type":"authentication_error"}}"#).await;
        let backend =
            RoutedBackend::build("s", &route(&primary_url, "glm-4.7"), "k1").with_fallback(
                RoutedBackend::build("s", &route(&fallback_url, "claude-opus-5-5"), "k2"),
            );
        let messages = vec![model_api::Message::text("user", "привет")];
        assert!(backend.call(&messages, &[]).await.is_err());
        assert!(backend.call(&messages, &[]).await.is_err());
        let count = |hits: &Arc<std::sync::atomic::AtomicUsize>| {
            hits.load(std::sync::atomic::Ordering::SeqCst)
        };
        assert_eq!((count(&primary), count(&fallback)), (2, 2));
    }

    /// `agr:model-fallback`: ближайший вызов планируется на основную модель, а в
    /// окне залипания — на запасную; сломанный запасной окна не открывает.
    #[tokio::test]
    async fn the_planned_model_follows_the_fallback_window() {
        let limit = r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#;
        let (primary_url, _) = model_server(429, "", limit).await;
        let (fallback_url, _) = model_server(200, "", OK).await;
        let backend =
            RoutedBackend::build("s", &route(&primary_url, "glm-4.7"), "k1").with_fallback(
                RoutedBackend::build("s", &route(&fallback_url, "claude-opus-5-5"), "k2"),
            );
        assert_eq!(backend.current_model().as_deref(), Some("glm-4.7"));
        backend
            .call(&[model_api::Message::text("user", "x")], &[])
            .await
            .unwrap();
        assert_eq!(backend.current_model().as_deref(), Some("claude-opus-5-5"));
    }

    /// `agr:model-fallback`: окно залипания в хранилище переживает рестарт и общее
    /// для всех маршрутов одной модели — новая сборка бэкенда сразу планирует
    /// запасную модель и не стучится в основную.
    #[tokio::test]
    async fn the_fallback_window_survives_a_restart_and_is_shared() {
        let limit = r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#;
        let (primary_url, primary) = model_server(429, "", limit).await;
        let (fallback_url, _) = model_server(200, "", OK).await;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(crate::store::Store::open(&dir.path().join("s.db")).unwrap());
        let build = || {
            let mut backend =
                RoutedBackend::build("s", &route(&primary_url, "glm-4.7"), "k1").with_fallback(
                    RoutedBackend::build("s", &route(&fallback_url, "claude-opus-5-5"), "k2"),
                );
            backend.persist_sticky(store.clone());
            backend
        };
        let first = build();
        assert_eq!(first.current_model().as_deref(), Some("glm-4.7"));
        first
            .call(&[model_api::Message::text("user", "x")], &[])
            .await
            .unwrap();
        let restarted = build();
        assert_eq!(
            restarted.current_model().as_deref(),
            Some("claude-opus-5-5")
        );
        restarted
            .call(&[model_api::Message::text("user", "x")], &[])
            .await
            .unwrap();
        assert_eq!(primary.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// `agr:model-fallback`: ответ запасного уровня стоит по ценам запасного, а
    /// не основного; у уровня без цен в конфиге — ноль.
    #[test]
    fn a_fallback_answer_is_priced_by_its_own_level() {
        let prices = |input: f64| crate::config::Prices {
            input,
            output: 0.0,
            cache_read: 0.0,
            cache_write: 0.0,
        };
        let route = Route {
            identity: "glm-4.7".into(),
            name: "review".into(),
            backend: "claude".into(),
            model: "glm-4.7".into(),
            prices: Some(prices(1.0)),
            fallback_prices: vec![("claude-opus-5-5".into(), Some(prices(10.0)))],
            backend_impl: Box::new(LimitedBackendStub),
        };
        let usage = Usage {
            input: 1_000_000,
            output: 0,
            cache_read: 0,
            cache_write: 0,
        };
        assert_eq!(route.served_cost(Some("glm-4.7"), &usage), Some(1.0));
        assert_eq!(route.served_cost(None, &usage), Some(1.0));
        assert_eq!(
            route.served_cost(Some("claude-opus-5-5"), &usage),
            Some(10.0)
        );
        // Уровень без цен в конфиге — «цена неизвестна», не 0.
        assert_eq!(route.served_cost(Some("unknown"), &usage), None);
    }

    struct LimitedBackendStub;

    impl ModelBackend for LimitedBackendStub {
        fn call<'a>(
            &'a self,
            _: &'a [model_api::Message],
            _: &'a [model_api::ToolDef],
        ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
            Box::pin(async { Err("не вызывается".into()) })
        }
    }

    fn chained(levels: &[(&str, &str, &str)]) -> crate::config::RouteConfig {
        let mut route: Option<crate::config::RouteConfig> = None;
        for (endpoint, model, key_file) in levels.iter().rev() {
            let mut level = route_with_key(endpoint, model, key_file);
            level.fallback = route.map(Box::new);
            route = Some(level);
        }
        route.unwrap()
    }

    fn route_with_key(endpoint: &str, model: &str, key_file: &str) -> crate::config::RouteConfig {
        serde_json::from_value(json!({
            "backend": "claude", "endpoint": endpoint, "model": model, "api_key_file": key_file,
        }))
        .unwrap()
    }

    /// `agr:model-fallback`: цепочка из трёх — лимит первого и второго ведёт на
    /// третий, следующий шаг идёт сразу на третий.
    #[tokio::test]
    async fn a_chain_of_three_falls_through_to_the_last_route() {
        let limit = r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#;
        let (z_url, z) = model_server(429, "", limit).await;
        let (router_url, router) = model_server(429, "", limit).await;
        let (aero_url, aero) = model_server(200, "", OK).await;
        let route = chained(&[
            (&z_url, "glm-4.7", "/z"),
            (&router_url, "claude-opus-5-5", "/r"),
            (&aero_url, "Claude-Opus 5.5", "/a"),
        ]);
        let mut skipped = Vec::new();
        let backend =
            RoutedBackend::chain("s", &route, "k", &|_| Ok("k".into()), &mut skipped).unwrap();
        let messages = vec![model_api::Message::text("user", "привет")];
        let first = backend.call(&messages, &[]).await.unwrap();
        assert_eq!(first.text, "ок");
        // Ответ помечен моделью уровня из конфига, а не именем от шлюза.
        assert_eq!(
            first.served_by,
            Some(model_api::route_id("claude", &aero_url, "Claude-Opus 5.5"))
        );
        assert_eq!(backend.call(&messages, &[]).await.unwrap().text, "ок");
        let count = |hits: &Arc<std::sync::atomic::AtomicUsize>| {
            hits.load(std::sync::atomic::Ordering::SeqCst)
        };
        assert_eq!((count(&z), count(&router), count(&aero)), (1, 1, 2));
        assert!(skipped.is_empty());
    }

    /// `agr:model-fallback`: переход на другой уровень цепочки пишется в журнал
    /// SQLite один раз, а не на каждом шаге.
    #[tokio::test]
    async fn a_switch_to_a_fallback_is_logged_once_per_run() {
        let backend = ScenarioBackend::shared()
            .push_text("итог без report_review")
            .push_tool("t1", "read", json!({"a": 1}))
            .push_tool("t0", "read", json!({"a": 0}));
        *backend.served_by.lock().unwrap() = Some("claude-opus-5-5".into());
        let sink = SinkWith(std::sync::Mutex::new(vec![
            ToolAnswer::ok("результат чтения"),
            ToolAnswer::ok("результат чтения"),
        ]));
        let store = store();
        run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store,
            sink: &sink,
            run: 7,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(3),
            mode: LoopMode::Review,
        })
        .await;
        let switches: Vec<Value> = store
            .recent_log(50)
            .into_iter()
            .filter(|(kind, _)| kind == "model_switch")
            .map(|(_, data)| data)
            .collect();
        assert_eq!(switches.len(), 1, "{switches:?}");
        assert_eq!(switches[0]["from"], "test");
        assert_eq!(switches[0]["to"], "claude-opus-5-5");
        assert_eq!(switches[0]["route"], "review");
        assert_eq!(switches[0]["mode"], "review");
    }

    /// `agr:model-fallback`: уровень без ключа пропускается, его место занимает
    /// следующий; пропуск виден вызывающему.
    #[tokio::test]
    async fn a_level_without_a_key_is_skipped_in_the_chain() {
        let limit = r#"{"error":{"type":"rate_limit_error","retry_after":900}}"#;
        let (z_url, _) = model_server(429, "", limit).await;
        let (router_url, router) = model_server(200, "", OK).await;
        let (aero_url, aero) = model_server(200, "", OK).await;
        let route = chained(&[
            (&z_url, "glm-4.7", "/z"),
            (&router_url, "claude-opus-5-5", "/missing"),
            (&aero_url, "Claude-Opus 5.5", "/a"),
        ]);
        let mut skipped = Vec::new();
        let read = |path: &std::path::Path| {
            if path.ends_with("missing") {
                Err("нет файла /missing".to_string())
            } else {
                Ok("k".to_string())
            }
        };
        let backend = RoutedBackend::chain("s", &route, "k", &read, &mut skipped).unwrap();
        backend
            .call(&[model_api::Message::text("user", "x")], &[])
            .await
            .unwrap();
        assert_eq!(skipped, vec!["нет файла /missing".to_string()]);
        assert_eq!(router.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(aero.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// `agr:model-fallback`: отказ по содержанию запроса (400) — не повод для
    /// перехода; ошибка остаётся ошибкой основного маршрута.
    #[tokio::test]
    async fn a_rejected_request_does_not_fall_back() {
        let (primary_url, _) =
            model_server(400, "", r#"{"error":{"type":"invalid_request_error"}}"#).await;
        let (fallback_url, fallback) = model_server(200, "", OK).await;
        let backend =
            RoutedBackend::build("s", &route(&primary_url, "glm-4.7"), "k1").with_fallback(
                RoutedBackend::build("s", &route(&fallback_url, "claude-opus-5-5"), "k2"),
            );
        let error = backend
            .call(&[model_api::Message::text("user", "x")], &[])
            .await
            .unwrap_err();
        assert!(
            error.contains("glm-4.7") && error.contains("400"),
            "{error}"
        );
        assert_eq!(fallback.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// `agr:model-fallback`: на запасной ведут только отказы до обработки.
    #[test]
    fn only_refusals_before_processing_fail_over() {
        let http = |status| model_api::ModelError::Http {
            status,
            body: String::new(),
        };
        for status in [402, 429, 500, 502, 503, 529] {
            assert!(fails_over(&http(status)), "{status}");
        }
        for status in [400, 401, 403, 404, 408, 413] {
            assert!(!fails_over(&http(status)), "{status}");
        }
        assert!(!fails_over(&model_api::ModelError::Malformed("x")));
        assert!(!fails_over(&model_api::ModelError::IncompleteCompletion {
            finish_reason: "length".into(),
            cache_read: 0,
            cache_write: 0,
            input_tokens: None,
            output_tokens: Some(16000),
            reasoning_tokens: None,
        }));
    }

    /// Сервер с заготовленными ответами по порядку; запоминает тела запросов.
    async fn scripted_server(
        script: Vec<&'static str>,
    ) -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api", listener.local_addr().unwrap());
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = bodies.clone();
        tokio::spawn(async move {
            for body in script {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 8192];
                let request = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    buffer.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buffer).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if buffer.len() >= end + 4 + length || n == 0 {
                            break serde_json::from_str(&text[end + 4..]).unwrap();
                        }
                    }
                };
                seen.lock().unwrap().push(request);
                let reply = format!(
                    "HTTP/1.1 200 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        (url, bodies)
    }

    /// `agr:model-backend`, `agr:model-token-limit`: ответ с ошибкой целиком отклоняется до диспетчера;
    /// один повтор сохраняет историю, повторная ошибка завершает шаг.
    #[tokio::test]
    async fn retries_invalid_arguments_once_without_replaying_tools() {
        const BAD: &str = r#"{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"a","type":"function","function":{"name":"read","arguments":"{}"}},{"id":"b","type":"function","function":{"name":"read","arguments":"{SECRET"}}]}}],"usage":{"prompt_tokens":12,"completion_tokens":3}}"#;
        const GOOD: &str = r#"{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"c","type":"function","function":{"name":"read","arguments":"{}"}}]}}]}"#;
        const LENGTH: &str = r#"{"choices":[{"finish_reason":"length"}],"usage":{"completion_tokens":12}}"#;
        for last in [GOOD, BAD, LENGTH] {
            let (url, bodies) = scripted_server(vec![BAD, last]).await;
            let mut config = route(&url, "test-model");
            config.backend = "openai_chat".into();
            let store = Arc::new(store());
            let mut backend = RoutedBackend::build("s", &config, "k");
            backend.persist_sticky(store.clone());
            backend.log_incomplete_calls("review");
            let tools = [model_api::ToolDef {
                name: "read".into(),
                description: String::new(),
                input_schema: json!({"type":"object"}),
            }];
            let result = backend
                .call(&[model_api::Message::text("user", "original")], &tools)
                .await;
            if last == GOOD {
                let response = result.unwrap();
                assert_eq!(response.tool_calls.len(), 1);
                assert_eq!(response.tool_calls[0].id, "c");
            } else {
                let error = result.unwrap_err();
                let expected = if last == LENGTH { "finish_reason=length" } else { "line 1 column 2" };
                assert!(error.contains(expected), "{error}");
                assert!(!error.contains("SECRET"));
            }
            let billed: u32 = store.connection.lock().unwrap().query_row(
                "SELECT count(*) FROM cost_log WHERE route='review' AND input=12 AND output=3",
                [], |row| row.get(0),
            ).unwrap();
            assert_eq!(billed, if last == BAD { 2 } else { 1 });
            let sent = bodies.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert_eq!(sent[1]["messages"][1], sent[0]["messages"][1]);
            assert_eq!(sent[1]["tools"], sent[0]["tools"]);
            assert!(!sent[1].to_string().contains("SECRET"));
        }
    }


    const CUT: &str = r#"{"type":"message","role":"assistant","model":"glm-5.3","stop_reason":"max_tokens","content":[{"type":"thinking","thinking":"...","signature":"s"}],"usage":{"input_tokens":3,"output_tokens":16000}}"#;

    /// `agr:model-token-limit`: ответ, оборванный по лимиту, не превращается в
    /// «модель недоступна»: шаг повторяется один раз с удвоенным `max_tokens`,
    /// а оборванный вызов остаётся в `cost_log`.
    #[tokio::test]
    async fn a_response_cut_by_the_token_limit_is_retried_once_with_a_doubled_limit() {
        let (url, bodies) = scripted_server(vec![CUT, OK]).await;
        let mut config = route(&url, "glm-5.3");
        config.max_tokens = 16000;
        let store = Arc::new(store());
        let mut backend = RoutedBackend::build("s", &config, "k");
        backend.persist_sticky(store.clone());
        backend.log_incomplete_calls("answer");
        let answer = backend
            .call(&[model_api::Message::text("user", "привет")], &[])
            .await
            .unwrap();
        assert_eq!(answer.text, "ок");
        let sent = bodies.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["max_tokens"], 16000);
        assert_eq!(sent[1]["max_tokens"], 32000);
        let (route_name, input, output): (String, i64, i64) = store
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT route, input, output FROM cost_log", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!((route_name.as_str(), input, output), ("answer", 3, 16000));
    }

    /// `agr:review-token-budget`: расход оборванного вызова привязан к прогону;
    /// провайдер не получает второй запрос после исчерпания остатка.
    #[tokio::test]
    async fn a_truncated_review_charges_its_run_before_retrying() {
        let (url, bodies) = scripted_server(vec![CUT]).await;
        let mut config = route(&url, "glm-5.3");
        config.max_tokens = 16_000;
        let store = Arc::new(store());
        let mut backend = RoutedBackend::build("s", &config, "k");
        backend.persist_sticky(store.clone());
        backend.log_incomplete_calls("review");
        let mut budget = ReviewBudget::new(73);
        budget.phase = Some(LoopMode::Review);
        budget.remaining = 16_003;

        let result = backend.call_with_budget(&[], &[], Some(&mut budget)).await;
        assert!(result.is_err());
        assert_eq!(budget.remaining, 0);
        assert_eq!(bodies.lock().unwrap().len(), 1);
        let spent: i64 = store.connection.lock().unwrap().query_row(
            "SELECT input + cache_write + output FROM cost_log WHERE run=73 AND route='review' AND phase='review_first'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(spent, 16_003);
    }

    /// `agr:model-token-limit`: повтор один и не выше потолка; повторный обрыв —
    /// ошибка с причиной и числом токенов, оба вызова учтены.
    #[tokio::test]
    async fn a_second_cut_or_the_cap_ends_in_a_typed_error_with_both_calls_logged() {
        let (url, bodies) = scripted_server(vec![CUT, CUT]).await;
        let mut config = route(&url, "glm-5.3");
        config.max_tokens = 16000;
        let store = Arc::new(store());
        let mut backend = RoutedBackend::build("s", &config, "k");
        backend.persist_sticky(store.clone());
        backend.log_incomplete_calls("answer");
        let error = backend
            .call(&[model_api::Message::text("user", "привет")], &[])
            .await
            .err()
            .expect("обрыв остаётся ошибкой");
        assert!(error.contains("finish_reason=max_tokens"), "{error}");
        assert_eq!(bodies.lock().unwrap().len(), 2);
        let rows: i64 = store
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM cost_log WHERE route='answer'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2);

        // Уже на потолке: повтора нет.
        let (url, bodies) = scripted_server(vec![CUT]).await;
        let mut config = route(&url, "glm-5.3");
        config.max_tokens = MAX_TOKENS_RETRY_CAP;
        let backend = RoutedBackend::build("s", &config, "k");
        assert!(backend.call(&[model_api::Message::text("user", "x")], &[]).await.is_err());
        assert_eq!(bodies.lock().unwrap().len(), 1);
    }

    /// `agr:model-fallback`: запасной маршрут задаётся в YAML той же формой.
    #[test]
    fn a_route_reads_a_nested_fallback() {
        let route: crate::config::RouteConfig = serde_yaml_ng::from_str(
            "backend: claude\nmodel: glm-4.7\napi_key_file: /k\nfallback:\n  backend: claude\n  endpoint: https://other.example/v1/messages\n  model: claude-opus-5-5\n  api_key_file: /k2\n",
        )
        .unwrap();
        assert_eq!(route.fallback.unwrap().model, "claude-opus-5-5");
    }

    struct SinkWith(std::sync::Mutex<Vec<ToolAnswer>>);

    impl ToolSink for SinkWith {
        fn dispatch<'a>(&'a self, _name: &'a str, _args: &'a Value) -> BoxedFuture<'a, ToolAnswer> {
            let answer = self
                .0
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| ToolAnswer::ok("ок"));
            Box::pin(async move { answer })
        }
    }

    fn route_with(backend: Arc<ScenarioBackend>) -> Route {
        Route {
            identity: "test".into(),
            name: "review".into(),
            backend: "scenario".into(),
            model: "test".into(),
            prices: None,
            fallback_prices: vec![],
            backend_impl: Box::new(SharedBackend(backend)),
        }
    }

    struct SharedBackend(Arc<ScenarioBackend>);

    impl ModelBackend for SharedBackend {
        fn call<'a>(
            &'a self,
            messages: &'a [model_api::Message],
            tools: &'a [model_api::ToolDef],
        ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
            self.0.call(messages, tools)
        }
    }

    /// Хранилище теста в памяти SQLite. Временный каталог здесь удалялся сразу
    /// по выходе из помощника, и запись в журнал молча не проходила: проверка
    /// журнала через такой помощник ничего не проверяла.
    fn store() -> Store {
        Store::open(std::path::Path::new(":memory:")).unwrap()
    }

    /// `agr:ops-room`: служебное поле не меняет итог и число запросов,
    /// в диспетчер уходит только основной отчёт; плохое поле игнорируется.
    /// `agr:loop-needs-verdict`: цикл без report_review получает напоминание и
    /// заканчивается провалом.
    #[tokio::test]
    async fn fails_a_loop_that_never_reports() {
        let backend = ScenarioBackend::shared()
            .push_text("думаю")
            .push_text("всё ещё думаю");
        let sink = SinkWith(std::sync::Mutex::new(vec![]));
        let end = run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store(),
            sink: &sink,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(10),
            mode: LoopMode::Review,
        })
        .await;
        assert!(matches!(end, LoopEnd::Failed(message) if message.contains("report_review")));
    }

    /// `agr:review-reactions`: ответный цикл без отправки в тред — напоминание, затем
    /// провал с собственной причиной, не «без report_review».
    #[tokio::test]
    async fn fails_an_answer_loop_without_a_chat_reply() {
        let backend = ScenarioBackend::shared()
            .push_text("думаю")
            .push_text("всё ещё думаю");
        let sink = SinkWith(std::sync::Mutex::new(vec![]));
        let end = run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store(),
            sink: &sink,
            run: 1,
            opening: model_api::Message::text("user", "что ты делаешь?"),
            tools: vec![],
            limit: LoopLimit::Steps(10),
            mode: LoopMode::ThreadReply,
        })
        .await;
        assert!(
            matches!(end, LoopEnd::Failed(message) if message.contains("без ответа") && !message.contains("report_review"))
        );
    }

    /// `agr:model-backend`: цикл с вердиктом проходит на сценарном бэкенде без сети.
    #[tokio::test]
    async fn completes_on_the_scenario_backend_without_network() {
        let backend = ScenarioBackend::shared()
            .push_tool("t2", "report_review", json!({"review": {}}))
            .push_tool("t1", "read", json!({"a": 1}))
            .push_tool("t0", "read", json!({"a": 0}));
        let report = crate::review::ReviewReport {
            mr: None,
            verdict: "approve_recommended".into(),
            comments: vec![],
            previous_comments: vec![],
            assumptions: vec![],
            not_checked: vec![crate::review::NotChecked {
                area: "exploratory".into(),
                reason: "ревьювер систему не запускает".into(),
            }],
            questions_for_humans: vec![],
            checklist: vec![crate::review::ChecklistResult {
                area: "correctness".into(),
                status: "clean".into(),
                note: "смотрела".into(),
            }],
            coverage: None,
            confirmations: vec![],
        };
        let sink = SinkWith(std::sync::Mutex::new(vec![
            ToolAnswer {
                content: "отчёт принят".into(),
                is_error: false,
                rejection_reasons: vec![],
                end: Some(LoopEnd::Reported(Box::new(report))),
            },
            ToolAnswer::ok("результат чтения"),
            ToolAnswer::ok("результат чтения"),
        ]));
        let end = run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store(),
            sink: &sink,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(10),
            mode: LoopMode::Review,
        })
        .await;
        assert!(matches!(end, LoopEnd::Reported(_)));
    }

    /// 429 без времени из ответа — дефолтная пауза 1800с: Display ошибки
    /// клиента — `429: body`, без префикса «HTTP » (ветка была
    /// недостижима). Транспортная ошибка паузы не ставит.
    #[test]
    fn a_bare_429_sets_the_default_pause() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.sqlite3")).unwrap();
        let end = model_unavailable(&store, "429: too many requests".into());
        assert!(matches!(end, LoopEnd::ModelDown(_)));
        let until: i64 = store
            .meta_get("model_paused_until")
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            until > crate::store::now() + 1700,
            "дефолтная пауза 1800с: {until}"
        );
        let other = Store::open(&dir.path().join("u.sqlite3")).unwrap();
        model_unavailable(&other, "connection refused".into());
        assert!(other.meta_get("model_paused_until").is_none());
    }

    /// Лимит модели: прогон заканчивается `ModelDown`, но пауза записана —
    /// наблюдение не будет долбить закрытое окно каждые 10 минут (`agr:review-retry`:
    /// недоступность модели попыткой ревью не считается).
    #[tokio::test]
    async fn a_rate_limit_pauses_the_model_until_reset() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.sqlite3")).unwrap();
        struct RateLimited;
        impl ToolSink for RateLimited {
            fn dispatch<'a>(
                &'a self,
                _name: &'a str,
                _args: &'a Value,
            ) -> BoxedFuture<'a, ToolAnswer> {
                unreachable!("цикл падает на первом запросе модели")
            }
        }
        // Бэкенд, чей единственный ответ — ошибка лимита.
        struct LimitedBackend;
        impl ModelBackend for LimitedBackend {
            fn call<'a>(
                &'a self,
                _messages: &'a [model_api::Message],
                _tools: &'a [model_api::ToolDef],
            ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
                Box::pin(async { Err("RATE_LIMIT:900:окно закрыто".into()) })
            }
        }
        let route = Route {
            identity: "test".into(),
            name: "review".into(),
            backend: "limited".into(),
            model: "m".into(),
            prices: None,
            fallback_prices: vec![],
            backend_impl: Box::new(LimitedBackend),
        };
        let end = run_loop(LoopOptions {
            route: &route,
            store: &store,
            sink: &RateLimited,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(5),
            mode: LoopMode::Review,
        })
        .await;
        assert!(matches!(end, LoopEnd::ModelDown(message) if message.contains("паузу")));
        assert!(model_paused(&store));
        // Пауза истекла — снова можно.
        store.meta_set("model_paused_until", "1");
        assert!(!model_paused(&store));
    }

    /// `agr:review-validator`: повтор одной причины завершает прогон на второй попытке.
    #[tokio::test]
    async fn fails_a_run_after_two_validator_rejections() {
        let backend = ScenarioBackend::shared()
            .push_tool("t2", "report_review", json!({}))
            .push_tool("t1", "report_review", json!({}));
        let rejected = || ToolAnswer {
            content: "валидатор отклонил отчёт: исправь".into(),
            is_error: true,
            rejection_reasons: vec!["invalid".into()],
            end: None,
        };
        // Стек LIFO: первым обслужится последний элемент.
        let answers = std::sync::Mutex::new(vec![rejected(), rejected()]);
        let sink = SinkWith(answers);
        let end = run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store(),
            sink: &sink,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(10),
            mode: LoopMode::Review,
        })
        .await;
        assert!(
            matches!(end, LoopEnd::Failed(message) if message.contains("валидатор дважды отклонял итог"))
        );
        // Оба ответа ушли модели, сценарий пуст — до третьего вызова дело не дошло.
        assert!(sink.0.lock().unwrap().is_empty());
    }

    /// `agr:review-validator`: новая причина даёт последнюю попытку исправить отчёт.
    #[tokio::test]
    async fn allows_one_final_attempt_when_the_rejection_reason_changes() {
        for third_valid in [true, false] {
            let reject = |key: &str| ToolAnswer {
                content: format!("ошибка {key}"),
                is_error: true,
                rejection_reasons: vec![key.into()],
                end: None,
            };
            let third = if third_valid {
                ToolAnswer {
                    end: Some(LoopEnd::Reported(Box::new(
                        serde_json::from_value(json!({"verdict":"approve_recommended"})).unwrap(),
                    ))),
                    ..ToolAnswer::ok("принят")
                }
            } else {
                reject("another_reason")
            };
            let sink = SinkWith(std::sync::Mutex::new(vec![
                third,
                reject("changes_without_fact"),
                reject("schema"),
            ]));
            let backend = ScenarioBackend::shared();
            for id in ["t3", "t2", "t1"] {
                backend.push_tool(id, "report_review", json!({}));
            }
            let end = run_loop(LoopOptions {
                route: &route_with(backend.clone()),
                store: &store(),
                sink: &sink,
                run: 1,
                opening: model_api::Message::text("user", "ревью"),
                tools: vec![],
                limit: LoopLimit::Steps(10),
                mode: LoopMode::Review,
            })
            .await;
            assert!(sink.0.lock().unwrap().is_empty());
            if third_valid {
                assert!(matches!(end, LoopEnd::Reported(_)));
            } else {
                assert!(matches!(end, LoopEnd::Failed(message) if message.contains("трижды")));
            }
        }
    }

    /// `agr:review-validator`: вне ревью (план, ответ, ответ в треде) новая причина
    /// второй попытки не даёт: второй отказ завершает прогон сразу.
    #[tokio::test]
    async fn a_second_rejection_outside_review_mode_ends_the_run_even_with_a_new_reason() {
        for mode in [LoopMode::Plan, LoopMode::ThreadReply] {
            let reject = |key: &str| ToolAnswer {
                content: format!("ошибка {key}"),
                is_error: true,
                rejection_reasons: vec![key.into()],
                end: None,
            };
            let sink = SinkWith(std::sync::Mutex::new(vec![reject("second"), reject("first")]));
            let backend = ScenarioBackend::shared();
            for id in ["t3", "t2", "t1"] {
                backend.push_tool(id, "report_review_plan", json!({}));
            }
            let end = run_loop(LoopOptions {
                route: &route_with(backend),
                store: &store(),
                sink: &sink,
                run: 1,
                opening: model_api::Message::text("user", "план"),
                tools: vec![],
                limit: LoopLimit::Steps(10),
                mode,
            })
            .await;
            assert!(
                matches!(&end, LoopEnd::Failed(message) if message.contains("дважды")),
                "{mode:?}: {end:?}"
            );
            assert!(sink.0.lock().unwrap().is_empty(), "{mode:?}: третьего вызова быть не должно");
        }
    }

    /// `agr:review-token-budget`: при 32 000 токенов модель получает одно предупреждение,
    /// а после ответа без usage следующий запрос уже не отправляется.
    #[tokio::test]
    async fn warns_once_at_the_budget_threshold_and_stops_without_usage() {
        const READ: &str = r#"{"content":[{"type":"tool_use","id":"a","name":"read","input":{}}],"stop_reason":"tool_use","usage":{"input_tokens":3,"output_tokens":1}}"#;
        const NO_USAGE: &str = r#"{"content":[{"type":"text","text":"ок"}],"stop_reason":"end_turn"}"#;
        let (url, requests) = scripted_server(vec![READ, READ, NO_USAGE]).await;
        let config = route(&url, "test");
        let mut route = route_with(ScenarioBackend::shared());
        route.backend_impl = Box::new(RoutedBackend::build("s", &config, "k"));
        let mut budget = ReviewBudget::new(1);
        budget.remaining = 32_004;
        let end = run_loop(LoopOptions {
            route: &route,
            store: &store(),
            sink: &SinkWith(Default::default()),
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Review(&mut budget),
            mode: LoopMode::Review,
        }).await;

        assert!(matches!(end, LoopEnd::Failed(ref reason) if reason == "провайдер не сообщил расход токенов ревью"), "{end:?}");
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        for (request, count) in requests.iter().zip([0, 1, 1]) {
            let history = request["messages"].to_string();
            assert_eq!(history.matches("свежих токенов").count(), count);
        }
    }

    /// `agr:contract-review`, `agr:review-token-budget`: настоящий диспетчер и цикл,
    /// малый остаток, открытый вопрос. Даже пустой следующий service_checks сохраняет вопрос.
    #[tokio::test]
    async fn continues_a_contract_review_until_full_or_the_cold_request_will_not_fit() {
        for (files, remaining, expected_read) in [(76, 463_771, 76), (76, 16_300, 5), (5, 463_771, 5)] {
            let store = Arc::new(store());
            let sink = crate::tools::tests::contract_batch_fixture(store.clone(), files);
            let backend = ScenarioBackend::shared();
            let report = serde_json::json!({"verdict":"needs_human","checklist":[{"area":"correctness","note":"изучено","status":"clean"}]});
            // Стек сценария: сначала уточнение источников, затем промежуточный
            // отчёт и ровно один ответ на каждую доставленную порцию из пяти.
            let expected_batches = (expected_read - 5usize).div_ceil(5);
            for _ in 0..=expected_batches {
                backend.push_tool("report","report_review",serde_json::json!({"review":report,"comment_scopes":[]}));
            }
            let reminder = sink.dispatch("report_review",&serde_json::json!({"review":report,"comment_scopes":[],
                "service_checks":[{"peer":"group/links","question":"Где обработчик AppEvent?"}]})).await;
            assert!(reminder.is_error && reminder.end.is_none());
            let mut budget = ReviewBudget::new(1);
            budget.remaining = remaining;
            let end = run_loop(LoopOptions { route:&route_with(backend), store:&store, sink:&sink, run:1,
                opening:model_api::Message::text("user","Проверь MR"), tools:tool_defs(sink.specs()),
                limit:LoopLimit::Review(&mut budget), mode:LoopMode::Review }).await;
            let LoopEnd::Reported(result) = end else { panic!("review failed: {end:?}") };
            assert_eq!(result.questions_for_humans.len(),1);
            assert_eq!(result.questions_for_humans[0].question,"Где обработчик AppEvent?");
            assert!(!result.questions_for_humans[0].blocking);
            let events = store.recent_log(2000);
            let finish = &events.iter().find(|(k,_)| k=="coverage_finished").unwrap().1;
            assert_eq!(finish["read"],expected_read);
            let batches:Vec<_> = events.iter().rev().filter(|(k,_)| k=="coverage_batch").collect();
            assert_eq!(batches.len(),expected_batches);
            assert_eq!(finish["open"]["group/links"], "Где обработчик AppEvent?");
            if let Some(first) = batches.first() {
                let opened = events.iter().find(|(k,_)| k == "contract_question_open").unwrap();
                assert_eq!(first.1["read"],5);
                assert_eq!(first.1["paths"][0],"f5.cc");
                assert_eq!(batches[1].1["read"],10);
                eprintln!("contract_question_open {}\ncoverage_batch {}\ncoverage_batch {}",
                    opened.1, first.1, batches[1].1);
            }
            eprintln!("coverage_finished {finish}");
            if files == expected_read {
                assert_eq!(finish["reason"], "проверен весь доступный diff");
            }
            if files > expected_read {
                assert_eq!(finish["missing"].as_array().unwrap().len(),71);
                assert!(result.not_checked.iter().filter(|n| n.reason.contains("бюджет")).count() >= 71);
            }
        }
        let cold = RequestBudget { remaining:60_000, cold_input:44_000, output_reserve:16_000 };
        assert!(cold.fits(0));
        assert!(!cold.fits(1));
    }

    /// `agr:review-token-budget`: прошлое попадание в кеш уменьшает charge,
    /// но весь вход снова понадобится при следующей отправке без попадания.
    #[tokio::test]
    async fn cached_responses_input_is_counted_again_for_the_next_batch_estimate() {
        struct CacheHit(Arc<ScenarioBackend>);
        impl ModelBackend for CacheHit {
            fn call<'a>(&'a self, messages: &'a [model_api::Message], tools: &'a [model_api::ToolDef])
                -> BoxedFuture<'a, Result<model_api::Response,String>> {
                Box::pin(async move {
                    let mut r = self.0.call(messages, tools).await?;
                    r.usage = Usage {input:100,cache_read:62_000,output:100,cache_write:0};
                    Ok(r)
                })
            }
        }
        let store = Arc::new(store());
        let sink = crate::tools::tests::contract_batch_fixture(store.clone(),76);
        let args = serde_json::json!({"review":{"verdict":"needs_human","checklist":[
            {"area":"correctness","note":"изучено","status":"clean"}]}, "comment_scopes":[],
            "service_checks":[{"peer":"group/links","question":"Где обработчик AppEvent?"}]});
        assert!(sink.dispatch("report_review",&args).await.is_error);
        let script = ScenarioBackend::shared().push_tool("only","report_review",args);
        let mut route = route_with(script.clone());
        route.backend_impl = Box::new(CacheHit(script));
        let mut budget = ReviewBudget::new(1);
        budget.remaining = 65_000;
        let result = run_loop(LoopOptions {route:&route,store:&store,sink:&sink,run:1,
            opening:model_api::Message::text("user","Проверь MR"),tools:tool_defs(sink.specs()),
            limit:LoopLimit::Review(&mut budget),mode:LoopMode::Review}).await;
        let LoopEnd::Reported(report) = result else { panic!("{result:?}") };
        assert_eq!(budget.remaining,64_800);
        assert_eq!(report.questions_for_humans.len(),1);
        assert_eq!(report.not_checked.iter().filter(|n| n.reason.contains("бюджет")).count(),71);
        assert!(!store.recent_log(100).iter().any(|(kind,_)| kind=="coverage_read"));
    }

    /// `agr:review-token-budget`: план и основной проход расходуют один бюджет;
    /// попадания в кеш позволяют пройти больше сорока вызовов.
    #[tokio::test]
    async fn review_spends_one_fresh_token_budget_across_phases() {
        let mut budget = ReviewBudget::new(1);
        budget.charge(&Usage { input: 495_000, cache_write: 4_355, cache_read: 1_000_000, output: 0 });
        let backend = ScenarioBackend::shared();
        for _ in 0..43 {
            backend.push_tool("id", "read", json!({}));
        }
        let route = route_with(backend);
        let store = store();
        let sink = SinkWith(std::sync::Mutex::new((0..43).map(|_| ToolAnswer::ok("ok")).collect()));
        for mode in [LoopMode::Plan, LoopMode::Review] {
            let limit = if mode == LoopMode::Plan {
                LoopLimit::Plan { steps: 1, budget: &mut budget }
            } else {
                LoopLimit::Review(&mut budget)
            };
            let end = run_loop(LoopOptions {
                route: &route, store: &store, sink: &sink, run: 1,
                opening: model_api::Message::text("user", "ревью"), tools: vec![], limit, mode,
            }).await;
            assert!(matches!(end, LoopEnd::Failed(ref reason) if reason.contains(
                if mode == LoopMode::Plan { "лимит 1 шагов" } else { "500 000" }
            )), "{end:?}");
        }
        assert!(sink.0.lock().unwrap().is_empty());
        assert_eq!(budget.remaining, 0);
        let usage = crate::review_stats::stage_usage(&store, 0, i64::MAX).unwrap();
        for (phase,calls) in [("plan_first",1),("plan_next",0),("review_first",1),("review_next",41)] {
            assert!(usage.contains(&format!("scenario | test | {phase} | {calls} |")), "{usage}");
        }
    }

    /// `agr:review-token-budget`: обрыв, новая модель и старые строки входят в итоги один раз.
    #[test]
    fn different_models_and_unattributed_usage_reconcile_to_the_cost_log() {
        let store = store();
        let usage = Usage {input:4, output:80, cache_write:6, cache_read:21};
        let mut budget = ReviewBudget::new(1);
        budget.phase = Some(LoopMode::Review);
        for model in ["a", "b"] {
            store.cost_log_phase(budget.charge(&usage), None, "api", model, "review", Some(1), &usage, None);
        }
        store.cost_log("api", "a", "review", None, &usage, None);
        store.cost_log("api", "a", "answer", None, &usage, None);
        let report = crate::review_stats::stage_usage(&store, 0, i64::MAX).unwrap();
        for row in ["a | review_first", "b | review_next", "a | unknown"] {
            assert!(report.contains(&format!("{row} | 1 | 10 | 21")), "{report}");
        }
        let totals: (i64,i64,i64) = store.connection.lock().unwrap().query_row(
            "SELECT count(*),sum(input+cache_write),sum(cache_read) FROM cost_log WHERE route='review'",
            [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let mut measured = (0,0,0);
        for line in report.lines().skip(2) {
            let n:Vec<i64> = line.split(" | ").skip(3).map(|s| s.parse().unwrap()).collect();
            measured.0 += n[0]; measured.1 += n[1]; measured.2 += n[2];
        }
        assert_eq!(measured, totals);
    }

    /// verified feedback reaches the next model turn,
    /// without converting an artifact/tool response into a user instruction.
    #[tokio::test]
    async fn adds_pending_user_feedback_before_the_next_model_call(){
        struct Notes(std::sync::Mutex<Option<model_api::Message>>);
        impl ToolSink for Notes{
            fn pending_messages(&self)->Vec<model_api::Message>{self.0.lock().unwrap().take().into_iter().collect()}
            fn dispatch<'a>(&'a self,_:&'a str,_:&'a Value)->BoxedFuture<'a,ToolAnswer>{Box::pin(async{ToolAnswer{end:Some(LoopEnd::Answered("done".into())),..ToolAnswer::ok("done")}})}
        }
        let backend=ScenarioBackend::shared();backend.push_tool("answer","create_merge_request_discussion_note",json!({"text":"done"}));
        struct Observing(Arc<ScenarioBackend>,Arc<std::sync::Mutex<Vec<model_api::Message>>>);
        impl ModelBackend for Observing{
            fn call<'a>(&'a self,messages:&'a [model_api::Message],tools:&'a [model_api::ToolDef])->BoxedFuture<'a,Result<model_api::Response,String>>{Box::pin(async move{*self.1.lock().unwrap()=messages.to_vec();self.0.call(messages,tools).await})}
        }
        let seen=Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut route=route_with(backend.clone());route.backend_impl=Box::new(Observing(backend.clone(),seen.clone()));
        let sink=Notes(std::sync::Mutex::new(Some(model_api::Message::text("user","Уточнение от того же собеседника"))));
        let end=run_loop(LoopOptions{route:&route,store:&store(),sink:&sink,run:1,opening:model_api::Message::text("user","исходное поручение"),tools:vec![],limit: LoopLimit::Steps(3),mode:LoopMode::ThreadReply}).await;
        assert!(matches!(end,LoopEnd::Answered(_)));
        let messages=seen.lock().unwrap();assert!(messages.iter().any(|m|m.role=="user" && m.blocks.iter().any(|b|matches!(b,model_api::Block::Text{text} if text.contains("Уточнение от того же собеседника")))));
        assert!(sink.pending_messages().is_empty());
    }

    /// `agr:model-backend`, `agr:llm-history`: реальный парсер Chat Completions
    /// отдаёт причину отказа циклу; сопутствующие вызовы не доходят до шлюза.
    #[tokio::test]
    async fn propagates_chat_refusal_reason_without_dispatching_tools() {
        struct RefusingApi;
        impl ModelBackend for RefusingApi {
            fn call<'a>(
                &'a self,
                _: &'a [model_api::Message],
                _: &'a [model_api::ToolDef],
            ) -> BoxedFuture<'a, Result<model_api::Response, String>> {
                Box::pin(async {
                    openai::OpenAiClient::new(openai::CHAT_ENDPOINT, "key", openai::Dialect::Chat, false)
                        .parse_response(&json!({"choices":[{"finish_reason":"tool_calls","message":{
                            "role":"assistant","content":null,"refusal":"Не могу выполнить запрос.",
                            "tool_calls":[{"type":"function","id":"a","function":{"name":"read","arguments":"{}"}}]
                        }}]})).map_err(|e| e.to_string())
                })
            }
        }
        struct NoDispatch;
        impl ToolSink for NoDispatch {
            fn dispatch<'a>(&'a self, _: &'a str, _: &'a Value) -> BoxedFuture<'a, ToolAnswer> {
                panic!("refused response must not dispatch tools")
            }
        }
        let mut route = route_with(ScenarioBackend::shared());
        route.backend_impl = Box::new(RefusingApi);
        let end = run_loop(LoopOptions {
            route: &route,
            store: &store(),
            sink: &NoDispatch,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(2),
            mode: LoopMode::Review,
        })
        .await;
        assert!(matches!(end, LoopEnd::Refused(reason) if reason == "Не могу выполнить запрос."));
    }

    #[tokio::test]
    async fn a_refusal_ends_the_run_as_inconclusive() {
        let backend = ScenarioBackend::shared().push_tool("t0", "read", json!({}));
        let sink = SinkWith(std::sync::Mutex::new(vec![ToolAnswer {
            content: String::new(),
            is_error: false,
            rejection_reasons: vec![],
            end: Some(LoopEnd::Refused("не могу".into())),
        }]));
        let end = run_loop(LoopOptions {
            route: &route_with(backend),
            store: &store(),
            sink: &sink,
            run: 1,
            opening: model_api::Message::text("user", "ревью"),
            tools: vec![],
            limit: LoopLimit::Steps(10),
            mode: LoopMode::Review,
        })
        .await;
        assert!(matches!(end, LoopEnd::Refused(_)));
    }
}
