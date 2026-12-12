//! Запуск агента: конфиг → GitLab → роль → маршруты моделей → режим. Ошибка
//! конфига, секрета или несоответствие роли инструментам — выход до работы
//! (`agr:action-map`). Режимы: `watch` (наблюдение MR и ответы в тредах),
//! `review <MR>` (разовый прогон), `check` (стартовые проверки).

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;

use review::config::{AgentConfig, RoleConfig};
use review::boot::{boot, build_route};
use review::run;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().is_some_and(|s| s == "contracts") {
        return match contracts_cli(&arguments[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("agent: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if arguments.first().is_some_and(|s| s == "review-stats") {
        return match review_stats_cli(&arguments[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("agent: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if arguments.first().is_some_and(|s| s == "review-cleanup") {
        return match review_cleanup_cli(&arguments[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("agent: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let mut config_path = PathBuf::from("agent.yaml");
    let mut mode = String::new();
    let mut target = String::new();
    let mut prefetch_files = false;
    let mut bench_runs = 1usize;
    let mut arguments = arguments.into_iter().peekable();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--config" => config_path = arguments.next().map(PathBuf::from).unwrap_or(config_path),
            "--prefetch-files" => prefetch_files = true,
            "--runs" => match arguments.next().and_then(|v| v.parse::<usize>().ok()) {
                Some(n) if n >= 1 => bench_runs = n,
                _ => {
                    eprintln!("agent: --runs — положительное число");
                    return std::process::ExitCode::FAILURE;
                }
            },
            "review" | "check" | "watch" | "reviewbench" => {
                mode = argument.clone();
                // reviewbench: имя кейса опционально — флаг не считаем кейсом.
                let is_bench_flag =
                    mode == "reviewbench" && arguments.peek().is_some_and(|a| a.starts_with("--"));
                if matches!(mode.as_str(), "review" | "check")
                    || (mode == "reviewbench" && !is_bench_flag)
                {
                    target = arguments.next().unwrap_or_default();
                }
            }
            _ => {}
        }
    }
    if prefetch_files && mode != "reviewbench" {
        eprintln!("agent: --prefetch-files доступен только в reviewbench");
        return std::process::ExitCode::FAILURE;
    }
    let result = match mode.as_str() {
        "watch" => watch(config_path).await,
        "review" if !target.is_empty() => review(config_path, target).await,
        "review" => Err("укажи MR: agent review <ссылка | group/project!iid>".into()),
        "check" => check(config_path, target).await,
        "reviewbench" => {
            let filter = (!target.is_empty()).then_some(target);
            reviewbench(config_path, filter, bench_runs, prefetch_files).await
        }
        _ => Err("режим: watch | review <MR> | check | reviewbench [<кейс>] [--runs N] [--prefetch-files] | review-stats | review-cleanup; --config <путь>".into()),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("agent: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// `agent contracts <project!iid>... [--config F]`: поля общих сообщений,
/// задетые MR, и проекты, которые читают или пишут их же. Только чтение GitLab;
/// модель и база бота не нужны.
async fn contracts_cli(arguments: &[String]) -> Result<(), String> {
    let mut config_path = PathBuf::from("config/agent.yaml");
    let mut targets = Vec::new();
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--config" => config_path = PathBuf::from(iterator.next().ok_or("--config: нужно значение")?),
            target => targets.push(target),
        }
    }
    let config = AgentConfig::load(&config_path)?;
    let contracts = config.contracts.as_ref().ok_or("конфиг: нужна секция contracts")?;
    let watch = config.attention.watch.as_ref().ok_or("конфиг: нужен attention.watch")?;
    let gitlab = review::gitlab::Gitlab::connect(
        config.gitlab.as_ref().ok_or("конфиг: нужна секция gitlab")?,
    )?;
    for target in targets {
        // Путь проекта берётся целиком, вместе с вложенными группами.
        let (project, iid) = target.rsplit_once('!').ok_or("укажи MR как group/project!iid")?;
        let started = std::time::Instant::now();
        let report = review::contracts::detect(&gitlab, contracts, &watch.projects, project, iid).await;
        let line = match report {
            Ok(report) => serde_json::json!({"mr": target, "seconds": started.elapsed().as_secs(), "report": report}),
            Err(error) => serde_json::json!({"mr": target, "error": error}),
        };
        println!("{line}");
    }
    Ok(())
}

/// `agent review-cleanup --language [--apply] [--mr group/project!iid]... [--config F]`
/// (`agr:review-cleanup`): заметки ревьювера с украинским или CJK. Без `--apply`
/// только список. MR берутся из сохранённых отчётов, где проверка языка
/// срабатывает, плюс явные `--mr`. Каждое удаление пишется в журнал.
async fn review_cleanup_cli(arguments: &[String]) -> Result<(), String> {
    let mut config_path = PathBuf::from("config/agent.yaml");
    let (mut apply, mut language) = (false, false);
    let mut targets: Vec<(String, String)> = Vec::new();
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--apply" => apply = true,
            "--language" => language = true,
            "--config" => {
                config_path = PathBuf::from(iterator.next().ok_or("--config: нужно значение")?)
            }
            "--mr" => {
                let value = iterator.next().ok_or("--mr: нужно group/project!iid")?;
                let (project, iid) = value
                    .split_once('!')
                    .ok_or("--mr: формат group/project!iid")?;
                targets.push((project.to_string(), iid.to_string()));
            }
            other => return Err(format!("review-cleanup: неизвестный аргумент {other:?}")),
        }
    }
    if !language {
        return Err("review-cleanup: нужен --language (единственный режим)".into());
    }
    let config = AgentConfig::load(&config_path)?;
    let store = review::store::Store::open(&config.store)?;
    for (project, iid) in store.mrs_with_language_violations()? {
        if !targets.contains(&(project.clone(), iid.clone())) {
            targets.push((project, iid));
        }
    }
    let gitlab_config = config
        .gitlab
        .as_ref()
        .ok_or("конфиг: секция gitlab обязательна")?;
    let gitlab = review::gitlab::Gitlab::connect(gitlab_config)?;
    let mut total = 0;
    for (project, iid) in &targets {
        let notes = match gitlab.delete_language_notes(project, iid, apply).await {
            Ok(notes) => notes,
            Err(error) => {
                eprintln!("{project}!{iid}: {error}");
                continue;
            }
        };
        for (id, head, deleted) in notes {
            total += 1;
            println!(
                "{project}!{iid} note {id} {}: {}",
                if deleted {
                    "удалена"
                } else {
                    "к удалению"
                },
                head.replace('\n', " ")
            );
            if deleted {
                store.log(review::store::LogEntry {
                    kind: "note_deleted",
                    role: "reviewer",
                    run: None,
                    data: json!({"project": project, "mr": iid, "note": id, "why": "запрещённый язык (украинский или CJK)"}),
                });
            }
        }
    }
    println!(
        "review-cleanup: MR проверено {}, заметок {total}{}",
        targets.len(),
        if apply {
            ""
        } else {
            " (список, без --apply ничего не удалено)"
        }
    );
    Ok(())
}

/// `agent review-stats collect | report | sample | analyze` (`agr:review-stats`):
/// без модели; collect читает
/// GitLab аккаунтом ревьювера и пишет в SQLite агента. Флаги: `--config`,
/// `--since-days N`, `--max-mrs N`; sample: `--authors a,b --out DIR [--n N] [--seed S]`;
/// analyze: `--sample FILE --labels FILE [--calibrate]` (сохраняет калибровку исходов).
async fn review_stats_cli(arguments: &[String]) -> Result<(), String> {
    let mut action = String::new();
    let mut calibrate = false;
    let (mut from, mut until) = (None, None);
    let mut config_path = PathBuf::from("config/agent.yaml");
    let (mut since_days, mut max_mrs, mut sample_size) = (30i64, 300usize, 100usize);
    let (mut authors, mut seed) = (Vec::<String>::new(), "review-stats".to_string());
    let (mut out_dir, mut sample_file, mut labels_file) =
        (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--from" | "--until" => {
                let ts = iterator.next().and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                    .ok_or(format!("{argument}: требуется дата RFC3339 с часовым поясом"))?.timestamp();
                if argument == "--from" { from = Some(ts); } else { until = Some(ts); }
            }
            "--config" | "--out" | "--sample" | "--labels" | "--authors" | "--seed" => {
                let value = iterator
                    .next()
                    .ok_or(format!("{argument}: нужно значение"))?;
                match argument.as_str() {
                    "--config" => config_path = PathBuf::from(value),
                    "--out" => out_dir = Some(PathBuf::from(value)),
                    "--sample" => sample_file = Some(PathBuf::from(value)),
                    "--labels" => labels_file = Some(PathBuf::from(value)),
                    "--authors" => {
                        authors = value.split(',').map(|a| a.trim().to_string()).collect()
                    }
                    _ => seed = value.clone(),
                }
            }
            "--since-days" | "--max-mrs" | "--n" => {
                let value = iterator
                    .next()
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                    .ok_or(format!("{argument}: нужно положительное число"))?;
                match argument.as_str() {
                    "--since-days" => since_days = value,
                    "--max-mrs" => max_mrs = value as usize,
                    _ => sample_size = value as usize,
                }
            }
            "--calibrate" => calibrate = true,
            "collect" | "report" | "sample" | "analyze" if action.is_empty() => {
                action = argument.clone()
            }
            other => return Err(format!("review-stats: неизвестный аргумент {other:?}")),
        }
    }
    if action != "report" && (from.is_some() || until.is_some()) { return Err("--from и --until доступны для report".into()); }
    if action == "analyze" {
        let read = |path: &Option<PathBuf>, flag: &str| -> Result<String, String> {
            let path = path.as_ref().ok_or(format!("analyze: нужен {flag}"))?;
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let sample: review::review_sample::Sample =
            serde_json::from_str(&read(&sample_file, "--sample")?)
                .map_err(|e| format!("sample.json: {e}"))?;
        let labels: review::review_sample::LabelFile =
            serde_json::from_str(&read(&labels_file, "--labels")?)
                .map_err(|e| format!("labels.json: {e}"))?;
        print!("{}", review::review_sample::analyze(&sample, &labels)?);
        if calibrate {
            // Калибровка живёт в БД агента: `report` по ней оценивает полезность.
            let config = AgentConfig::load(&config_path)?;
            let store = review::store::Store::open(&config.store)?;
            let calibration = review::review_sample::calibration(&sample, &labels);
            store.meta_set(
                review::review_sample::CALIBRATION_KEY,
                &serde_json::to_string(&calibration).map_err(|e| e.to_string())?,
            );
            println!("Калибровка сохранена ({} замечаний).", calibration.labelled);
        }
        return Ok(());
    }
    let config = AgentConfig::load(&config_path)?;
    let store = review::store::Store::open(&config.store)?;
    match action.as_str() {
        "collect" => {
            let gitlab_config = config
                .gitlab
                .as_ref()
                .ok_or("конфиг: секция gitlab обязательна")?;
            let gitlab = review::gitlab::Gitlab::connect(gitlab_config)?;
            let who = gitlab.call("whoami", &json!({})).await?;
            let login = who
                .get("username")
                .and_then(|v| v.as_str())
                .ok_or("GitLab: whoami без username")?
                .to_string();
            let summary =
                review::review_stats::collect(&gitlab, &store, &login, since_days, max_mrs).await?;
            println!(
                "review-stats: MR {} (не прочитано {}), тредов бота {}, сравнений версий не удалось {}",
                summary.mrs, summary.mrs_failed, summary.threads, summary.compares_failed
            );
            Ok(())
        }
        "report" => {
            let end = until.unwrap_or_else(|| review::store::now() + 1);
            let start = from.unwrap_or_else(|| end.saturating_sub(since_days.saturating_mul(86400)));
            if start >= end { return Err("Начало должно предшествовать концу интервала".into()); }
            print!("{}", review::review_stats::stage_usage(&store, start, end).map_err(|e| e.to_string())?);
            if from.is_some() || until.is_some() { return Ok(()); }
            let people: Vec<String> = config
                .attention
                .people
                .iter()
                .map(|p| p.username.clone())
                .collect();
            print!(
                "{}",
                review::review_stats::report(&store, since_days, &people)
            );
            Ok(())
        }
        "sample" => {
            if authors.is_empty() {
                return Err("sample: нужен --authors логин[,логин]".into());
            }
            let out_dir = out_dir.ok_or("sample: нужен --out <каталог>")?;
            let base_url = config
                .gitlab
                .as_ref()
                .map(|g| g.url.clone())
                .ok_or("конфиг: секция gitlab обязательна")?;
            let rows = store.feedback_rows(&authors, review::store::now() - since_days * 86_400);
            let sample =
                review::review_sample::build_sample(&rows, sample_size, &seed, &base_url, &authors);
            std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
            std::fs::write(
                out_dir.join("sample.json"),
                serde_json::to_string_pretty(&sample).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(
                out_dir.join("label.html"),
                review::review_sample::render_html(&sample),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "review-stats: выборка {} — {} тредов из {} (авторы {}); {}/label.html, {}/sample.json",
                sample.sample_id,
                sample.items.len(),
                rows.len(),
                authors.join(","),
                out_dir.display(),
                out_dir.display()
            );
            Ok(())
        }
        _ => Err("review-stats: collect | report | sample | analyze".into()),
    }
}

/// Длительная работа: опрос MR проектов зоны и ревью по вниманию
/// (`req:review-attention`); ответы в тредах MR — фоновой задачей того же процесса.
async fn watch(config_path: PathBuf) -> Result<std::process::ExitCode, String> {
    let (app, role, route, thread) = boot(&config_path, true).await?;
    tokio::spawn(review::reactions::reactions(
        Arc::clone(&app),
        role.clone(),
        thread,
        route.clone(),
    ));
    review::watch::watch(app, role, route).await?;
    Ok(std::process::ExitCode::SUCCESS)
}

async fn review(config_path: PathBuf, target: String) -> Result<std::process::ExitCode, String> {
    let target = parse_mr_target(&target)?;
    let (app, role, route, _thread) = boot(&config_path, false).await?;
    let result = run::run_review(
        &app,
        &role,
        &route,
        run::ReviewRequest {
            project: target.project,
            mr_iid: target.iid,
            requested_by: None,
            comment: None,
            force: true,
        },
    )
    .await;
    println!("agent: прогон {} — {}", result.state, result.summary);
    if result.state == "done" {
        Ok(std::process::ExitCode::SUCCESS)
    } else {
        Ok(std::process::ExitCode::FAILURE)
    }
}

/// Ревью-бенчмарк (`agr:review-benchmark`): golden-кейсы прогоняются реальной
/// моделью на фикстурном GitLab, счёт — recall/precision/severity. Только явной
/// командой, не в CI и не в наблюдение: прогон реальной модели стоит токенов.
/// Каждый кейс прогоняется `runs` раз; состояние — свежий временный SQLite на
/// прогон, реальный журнал агента не трогается.
async fn reviewbench(
    config_path: PathBuf,
    case_filter: Option<String>,
    runs: usize,
    prefetch_files: bool,
) -> Result<std::process::ExitCode, String> {
    let config = AgentConfig::load(&config_path)?;
    let role = RoleConfig::load(&config.roles_dir, "reviewer")?;
    let bench = review::reviewbench::run(
        &config,
        &role,
        |store| build_route(&config, "review", &role.system_prompt, Some(store)),
        prefetch_files,
        case_filter.as_deref(),
        runs,
    ).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&bench).map_err(|e| e.to_string())?
    );
    Ok(if bench.quality_passed { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE })
}

/// Стартовые проверки: живые серверы, инвентарь, роль, модель. Только чтение.
async fn check(config_path: PathBuf, target: String) -> Result<std::process::ExitCode, String> {
    let (app, role, _route, _thread) = boot(&config_path, false).await?;
    println!(
        "роль: {} v{}, инструментов профиля gitlab: {}",
        role.role,
        role.version,
        app.gitlab.specs().len()
    );
    println!("gitlab-аккаунт ревьювера: {}", app.gitlab_login);

    if !target.is_empty() {
        let target = parse_mr_target(&target)?;
        let mr = app
            .gitlab
            .call(
                "get_merge_request",
                &json!({"project_id": target.project, "merge_request_iid": target.iid}),
            )
            .await
            .map_err(|error| format!("gitlab MR: {error}"))?;
        println!(
            "MR !{} «{}» sha={} target={}",
            mr.get("iid").and_then(|v| v.as_i64()).unwrap_or_default(),
            mr.get("title").and_then(|v| v.as_str()).unwrap_or(""),
            mr.get("sha").and_then(|v| v.as_str()).unwrap_or(""),
            mr.get("target_branch")
                .and_then(|v| v.as_str())
                .unwrap_or("")
        );
    }

    println!("модель: маршрут review собран");
    println!("agent: проверки пройдены");
    Ok(std::process::ExitCode::SUCCESS)
}

#[derive(Debug, Clone, PartialEq)]
struct MrTarget {
    project: String,
    iid: String,
}

/// Разбор цели MR: URL GitLab, `group/project!42` или `!42` без проекта.
fn parse_mr_target(text: &str) -> Result<MrTarget, String> {
    let text = text.trim();
    if let Some(position) = text.find("/-/merge_requests/") {
        let rest = &text[..position];
        let project = rest
            .rsplit("/")
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("/");
        let project = project
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        // `host/group/project` → `group/project`: два последних сегмента.
        let segments: Vec<&str> = project.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() >= 3 {
            let project = segments[segments.len() - 2..].join("/");
            let iid = text[position + "/-/merge_requests/".len()..]
                .split(['?', '#', '/'])
                .next()
                .unwrap_or_default()
                .to_string();
            if !iid.is_empty() {
                return Ok(MrTarget { project, iid });
            }
        }
        return Err("не разобрать ссылку на MR".into());
    }
    if let Some(position) = text.rfind('!') {
        let project = text[..position].trim().trim_end_matches('/').to_string();
        let iid = text[position + 1..].trim().to_string();
        if !iid.is_empty() && iid.chars().all(|c| c.is_ascii_digit()) {
            if project.is_empty() {
                return Err("нужен проект: group/project!42 или ссылка".into());
            }
            return Ok(MrTarget { project, iid });
        }
    }
    Err("не нашёл MR: дай ссылку или group/project!42".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_merge_request_from_a_link_or_a_short_reference() {
        for text in [
            "https://gitlab.example.com/group/project/-/merge_requests/42",
            "group/project!42",
        ] {
            let target = parse_mr_target(text).unwrap();
            assert_eq!((target.project.as_str(), target.iid.as_str()), ("group/project", "42"));
        }
        assert!(parse_mr_target("!42").is_err());
    }
}
