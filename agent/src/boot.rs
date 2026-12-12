//! Сборка процесса ревьювера из конфига: клиент GitLab, роль, маршруты моделей,
//! хранилище и монитор. Ею пользуются бинарник и процесс, встраивающий ревьювер.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use serde_json::json;

use crate::config::{AgentConfig, RoleConfig};
use crate::host::Host;
use crate::llm::{Route, RoutedBackend};
use crate::{read_secret_file, App};

/// Собранный ревьювер: окружение, роль, маршрут ревью и маршрут ответов в тредах.
pub type Parts = (Arc<App>, RoleConfig, Arc<Route>, Arc<Route>);

pub async fn boot(config_path: &Path, recover_interrupted: bool) -> Result<Parts, String> {
    assemble(AgentConfig::load(config_path)?, None, |_| {}, recover_interrupted).await
}

/// Сборка из готового конфига: `host` — точки расширения, `tune` дополняет роль
/// (свои инструменты хозяина, добавка к промпту) до проверки и сборки маршрутов.
pub async fn assemble(
    config: AgentConfig,
    host: Option<Arc<dyn Host>>,
    tune: impl FnOnce(&mut RoleConfig),
    recover_interrupted: bool,
) -> Result<Parts, String> {
    let config = config.normalized();
    model_api::limit_concurrency(config.limits.model_requests);
    let gitlab_config = config
        .gitlab
        .as_ref()
        .ok_or("конфиг: секция gitlab обязательна роли reviewer")?;
    let store = Arc::new(crate::store::Store::open(&config.store)?);
    let gitlab = crate::gitlab::Gitlab::connect(gitlab_config)?;

    let mut role = RoleConfig::load(&config.roles_dir, "reviewer")?;
    tune(&mut role);
    let mut available: BTreeSet<String> = gitlab
        .specs()
        .iter()
        .map(|spec| spec.name.clone())
        .collect();
    available.extend(crate::tools::native_specs().into_keys());
    if let Some(host) = &host {
        available.extend(host.tools().into_iter().map(|spec| spec.name));
    }
    role.check_against(&available)?;

    let who = gitlab.call("whoami", &json!({})).await?;
    let gitlab_login = who
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let review = Arc::new(build_route(
        &config,
        "review",
        &role.system_prompt,
        Some(&store),
    )?);
    // Ответы в треды MR (`agr:review-reactions`): параметры — из review, промпт свой.
    let thread = Arc::new(build_route(
        &config,
        "thread",
        crate::reactions::THREAD_SYSTEM_PROMPT,
        Some(&store),
    )?);
    // LTLf-монитор трейса (`agr:temporal`): свойства — данные роли, пороги
    // атомов повтора — из конфига наблюдения; ошибка формулы — отказ при
    // старте, не молчание на живом трейсе.
    let watch = config
        .attention
        .watch
        .clone()
        .map(|watch| watch.or_defaults());
    let params = match watch {
        Some(watch) => crate::temporal::Params {
            max_attempts: watch.max_attempts,
            retry_backoff_seconds: watch.retry_backoff_seconds,
        },
        None => crate::temporal::Params::default(),
    };
    if recover_interrupted {
        store.recover_interrupted_reviews()?;
    }
    let monitor = crate::temporal::Monitor::new(params, &role.temporal.properties)?
        // Посев счётчика неудач из журнала (`agr:temporal`): после рестарта
        // атомы повтора не слабее `retry_gate`, который читает те же строки.
        .with_failures(store.failure_counts().into_iter().map(
            |(project, mr_iid, sha, count, last)| {
                ((format!("{project}!{mr_iid}"), sha), (count, last))
            },
        ));
    if config.models.contains_key("review_plan") {
        eprintln!("agent: models.review_plan снят после проверки качества; оба прохода используют models.review");
    }
    let rag = Arc::new(crate::rag::Rag::open(&config.rag));
    let app = Arc::new(App {
        config,
        store,
        gitlab,
        gitlab_login,
        busy: crate::run::BusyMrs::default(),
        activity: Default::default(),
        rag,
        host,
        monitor: std::sync::Mutex::new(monitor),
    });
    Ok((app, role, review, thread))
}

/// Цены запасных уровней по модели из конфига (`agr:model-fallback`).
fn fallback_prices(
    route: &crate::config::RouteConfig,
) -> Vec<(String, Option<crate::config::Prices>)> {
    let mut prices = Vec::new();
    let mut next = route.fallback.as_deref();
    while let Some(level) = next {
        prices.push((level.identity(), level.prices.clone()));
        next = level.fallback.as_deref();
    }
    prices
}

/// Маршрут модели по имени из конфига вместе с запасными уровнями.
pub fn build_route(
    config: &AgentConfig,
    name: &str,
    system_prompt: &str,
    store: Option<&Arc<crate::store::Store>>,
) -> Result<Route, String> {
    let route_config = &config.route(name).ok_or("конфиг: нужен маршрут models.review")?;
    route_config.validate()?;
    match route_config.backend.as_str() {
        "claude" | "openai_chat" | "openai_responses" => {
            let key = route_config.read_api_key(|path| read_secret_file(path, &format!("ключ модели (маршрут {name})")))?;
            // `agr:model-fallback`: запасные маршруты необязательны; уровень без
            // ключа пропускается, причина — в журнал.
            let mut skipped = Vec::new();
            let mut backend = RoutedBackend::chain(
                system_prompt,
                route_config,
                &key,
                &|path| read_secret_file(path, "ключ модели (запасной маршрут)"),
                &mut skipped,
            )
            .map_err(|error| format!("маршрут {name}: {error}"))?;
            for error in skipped {
                eprintln!("agent: маршрут {name}: запасной уровень пропущен: {error}");
            }
            if let Some(store) = store {
                backend.persist_sticky(store.clone());
                backend.log_incomplete_calls(name);
            }
            Ok(Route {
                identity: route_config.identity(),
                name: name.into(),
                backend: route_config.backend.clone(),
                model: route_config.model.clone(),
                prices: route_config.prices.clone(),
                fallback_prices: fallback_prices(route_config),
                backend_impl: Box::new(backend),
            })
        }
        other => Err(format!(
            "маршрут {name}: бэкенд {other:?} не собран; доступны claude, openai_chat, openai_responses"
        )),
    }
}
