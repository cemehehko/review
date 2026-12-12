//! Действия человека: пауза, очередь, прерывание. Каждое пишется в журнал.
use hyper::StatusCode;
use serde_json::{json, Value};

use super::{internal, Failure, Web};
use crate::activity::Refused;

pub(super) async fn act(web: &Web, path: &str, input: &Value) -> Result<(), Failure> {
    match path {
        "/api/pause" => pause(web, true)?,
        "/api/resume" => pause(web, false)?,
        "/api/queue" => enqueue(web, field(input, "link")?).await?,
        "/api/queue/front" => front(web, field(input, "project")?, field(input, "iid")?)?,
        "/api/queue/remove" => remove(web, field(input, "project")?, field(input, "iid")?).await?,
        _ if path.starts_with("/api/approvals/") => approval(web, path).await?,
        _ => match path
            .strip_prefix("/api/tasks/")
            .and_then(|rest| rest.strip_suffix("/abort"))
            .and_then(|id| id.parse().ok())
        {
            Some(id) => abort(web, id)?,
            None => return Err((StatusCode::NOT_FOUND, "нет такого действия".into())),
        },
    }
    web.app.store.log(crate::store::LogEntry {
        kind: "web_control",
        role: "reviewer",
        run: None,
        data: json!({"action": path, "input": input}),
    });
    Ok(())
}

/// `/api/approvals/{id}/yes|no` — ответ на вопрос о request changes.
async fn approval(web: &Web, path: &str) -> Result<(), Failure> {
    let unknown = || (StatusCode::NOT_FOUND, "нет такого действия".to_string());
    let (id, answer) = path
        .strip_prefix("/api/approvals/")
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(unknown)?;
    let yes = match answer {
        "yes" => true,
        "no" => false,
        _ => return Err(unknown()),
    };
    let id = id.parse().map_err(|_| unknown())?;
    // Отдельной задачей: закрытая вкладка не должна оборвать действие на середине.
    let app = web.app.clone();
    tokio::spawn(async move { crate::approval::decide(&app, id, yes, "web").await })
        .await
        .map_err(|error| internal(error.to_string()))?
        .map_err(|reason| (StatusCode::CONFLICT, reason))?;
    Ok(())
}

fn field<'a>(input: &'a Value, name: &str) -> Result<&'a str, Failure> {
    input[name]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("нет поля {name}")))
}

fn pause(web: &Web, paused: bool) -> Result<(), Failure> {
    web.app.store.set_web_paused(paused).map_err(internal)?;
    web.wake.notify_waiters();
    Ok(())
}

/// Ссылка на MR этого GitLab → путь проекта (с вложенными группами) и номер.
pub(super) fn parse_link(gitlab: &str, link: &str) -> Option<(String, String)> {
    let rest = link
        .trim()
        .strip_prefix(gitlab.trim_end_matches('/'))?
        .strip_prefix('/')?;
    let (project, tail) = rest.split_once("/-/merge_requests/")?;
    let end = tail
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(tail.len());
    let (iid, suffix) = tail.split_at(end);
    let plain = suffix.is_empty() || suffix.starts_with(['/', '?', '#']);
    let path = project.contains('/')
        && !project.contains(['?', '#', '%'])
        && project.split('/').all(|part| !matches!(part, "" | "." | ".."));
    (plain && path && iid.parse::<u64>().is_ok_and(|n| n > 0))
        .then(|| (project.to_string(), iid.to_string()))
}

async fn merge_request(web: &Web, project: &str, iid: &str) -> Result<Value, Failure> {
    web.app
        .gitlab
        .call(
            "get_merge_request",
            &json!({"project_id": project, "merge_request_iid": iid}),
        )
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, format!("GitLab: {error}")))
}

/// Канонический путь MR: им названы прогоны и отметки пропуска.
fn path_of(mr: &Value, fallback: &str) -> String {
    mr["references"]["full"]
        .as_str()
        .and_then(|full| full.split('!').next())
        .unwrap_or(fallback)
        .to_string()
}

async fn enqueue(web: &Web, link: &str) -> Result<(), Failure> {
    let (project, iid) = parse_link(web.app.gitlab.url(), link).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("нужна ссылка вида {}/группа/проект/-/merge_requests/1", web.app.gitlab.url()),
        )
    })?;
    let outside = || {
        (
            StatusCode::FORBIDDEN,
            format!("проект {project} вне зоны наблюдения"),
        )
    };
    let mr = merge_request(web, &project, &iid).await?;
    let path = path_of(&mr, &project);
    // Зона может называть проекты номерами: задание ставим под именем из зоны.
    let id = mr["project_id"].as_i64().map(|id| id.to_string());
    let name = web
        .projects
        .read()
        .expect("projects lock")
        .iter()
        .find(|name| name.eq_ignore_ascii_case(&path) || Some(name.as_str()) == id.as_deref())
        .cloned()
        .ok_or_else(outside)?;
    if mr["state"].as_str() != Some("opened") {
        return Err((StatusCode::CONFLICT, "MR не открыт".into()));
    }
    web.app
        .store
        .enqueue_manual(&name, &iid, &path)
        .map_err(internal)?;
    if let Some(at) = mr["updated_at"].as_str() {
        web.app.store.set_queue_updated(&name, &iid, at).map_err(internal)?;
    }
    web.wake.notify_waiters();
    Ok(())
}

fn front(web: &Web, project: &str, iid: &str) -> Result<(), Failure> {
    if !web.app.store.queue_front(project, iid).map_err(internal)? {
        return Err((StatusCode::NOT_FOUND, "такого MR в очереди нет".into()));
    }
    web.wake.notify_waiters();
    Ok(())
}

async fn remove(web: &Web, project: &str, iid: &str) -> Result<(), Failure> {
    let busy = || {
        (
            StatusCode::CONFLICT,
            "задание уже взято или исчезло из очереди; идущее ревью прерывают".to_string(),
        )
    };
    let queued = web.app.store.queued_reviews().map_err(internal)?;
    if !queued
        .iter()
        .any(|row| row.project == project && row.iid == iid && !row.active)
    {
        return Err(busy());
    }
    let mr = merge_request(web, project, iid).await?;
    let sha = mr["sha"].as_str().unwrap_or_default();
    if !web
        .app
        .store
        .queue_remove(project, iid, &path_of(&mr, project), sha)
        .map_err(internal)?
    {
        return Err(busy());
    }
    Ok(())
}

fn abort(web: &Web, id: u64) -> Result<(), Failure> {
    let task = web
        .app
        .activity
        .get(id)
        .ok_or((StatusCode::NOT_FOUND, "задача уже закончилась".to_string()))?;
    let store = &web.app.store;
    task.abort(|runs| {
        for (project, iid, sha) in store.run_targets(runs)? {
            store.skip_review(&project, &iid, &sha)?;
        }
        Ok(())
    })
    .map_err(|refused| match refused {
        Refused::Publishing => (
            StatusCode::CONFLICT,
            "итог уже публикуется, прерывать поздно".into(),
        ),
        Refused::NothingToAbort => (StatusCode::CONFLICT, "прерывать нечего".into()),
        Refused::Failed(error) => internal(error),
    })
}
