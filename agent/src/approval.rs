//! Request changes по «да» человека (`agr:approval-binding`). После ревью с
//! вердиктом `changes_requested` код сохраняет вопрос: что будет опубликовано и
//! для какого head SHA. Исполняет только [`decide`] — по ответу человека, пока
//! вопрос не просрочен, MR открыт и в нём не было push.
//!
//! Модель отметку поставить не может: вызова request changes среди её
//! инструментов нет. Где спрашивать человека, решает интерфейс: здесь это веб
//! (`web/`), другой канал зовёт те же [`propose`] и [`decide`].

use serde::Serialize;
use serde_json::json;

use crate::config::RoleConfig;
use crate::store::{now, LogEntry};
use crate::temporal::TraceEvent;
use crate::App;

/// Раздел `needs_approval` роли и имя действия в трейсе.
const RIGHT: &str = "request_changes";
const ACTION: &str = "bulk_publish_draft_notes";

/// Вопрос, ждущий ответа.
#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: i64,
    /// Проект так, как его понимает API GitLab.
    pub project: String,
    pub iid: String,
    /// Путь проекта для показа и ссылки.
    pub path: String,
    pub head_sha: String,
    /// Ровно этот текст будет опубликован.
    pub note: String,
    pub expires: i64,
}

/// Итог ревью, по которому решается, спрашивать ли.
pub struct Reviewed<'a> {
    pub run: i64,
    pub project: &'a str,
    pub iid: &'a str,
    pub path: &'a str,
    pub head_sha: &'a str,
    pub verdict: &'a str,
    pub mr_closed: bool,
    pub note: &'a str,
}

/// Новый итог ревью отменяет прежний вопрос по этому MR; `changes_requested` по
/// открытому MR задаёт новый, если роль это разрешает.
pub fn propose(app: &App, role: &RoleConfig, reviewed: &Reviewed<'_>) -> Result<Option<i64>, String> {
    app.store.approvals_expire(reviewed.project, reviewed.iid)?;
    if reviewed.mr_closed
        || reviewed.verdict != "changes_requested"
        || !role.needs_approval.contains_key(RIGHT)
    {
        return Ok(None);
    }
    let id = app.store.approval_add(
        reviewed,
        now() + app.config.limits.approval_ttl() as i64,
    )?;
    app.store.log(LogEntry {
        kind: "approval_asked",
        role: "reviewer",
        run: Some(reviewed.run),
        data: json!({"id": id, "action": ACTION}),
    });
    Ok(Some(id))
}

/// Ответ человека. `by` — кто ответил, для журнала: право отвечать проверяет
/// канал, принявший ответ. Возвращает, что сделано; `Err` — почему не сделано.
pub async fn decide(app: &App, id: i64, yes: bool, by: &str) -> Result<String, String> {
    // Взятие вопроса атомарно: второй ответ на него ничего не запускает.
    let approval = app
        .store
        .approval_take(id)?
        .ok_or("вопрос уже решён, отменён или просрочен")?;
    let close = |state: &str, kind: &'static str, reason: &str| {
        app.store.approval_set_state(id, state)?;
        app.store.log(LogEntry {
            kind,
            role: "reviewer",
            run: None,
            data: json!({"id": id, "by": by, "reason": reason}),
        });
        Ok::<_, String>(())
    };
    if !yes {
        close("cancelled", "approval_cancelled", "нет")?;
        return Ok("отменено".into());
    }
    let mr = match app
        .gitlab
        .call(
            "get_merge_request",
            &json!({"project_id": approval.project, "merge_request_iid": approval.iid}),
        )
        .await
    {
        Ok(mr) => mr,
        Err(error) => {
            // Сбой чтения не тратит вопрос: ответить можно ещё раз.
            app.store.approval_set_state(id, "pending")?;
            return Err(format!("не смог проверить MR перед действием: {error}"));
        }
    };
    let refusal = if mr["state"].as_str() != Some("opened") {
        Some("MR уже не открыт")
    } else if mr["sha"].as_str() != Some(approval.head_sha.as_str()) {
        Some("в MR был push после вопроса: подтверждение не действует")
    } else {
        None
    };
    if let Some(reason) = refusal {
        close("expired", "approval_refused", reason)?;
        return Err(reason.into());
    }
    let intent = TraceEvent::request_changes(ACTION, &approval.head_sha, now());
    let mut violations =
        app.temporal_commit(&TraceEvent::approval_yes(ACTION, &approval.head_sha, now()));
    violations.extend(app.temporal_guard(&intent));
    if !violations.is_empty() {
        crate::temporal::report(app, None, &violations).await;
        close("cancelled", "approval_refused", "инвариант трейса")?;
        return Err("инвариант трейса нарушен — не исполняю".into());
    }
    if let Err(error) = app
        .gitlab
        .request_changes(&approval.project, &approval.iid, &approval.note)
        .await
    {
        app.store.approval_set_state(id, "pending")?;
        return Err(format!("GitLab не принял request changes: {error}"));
    }
    let violations = app.temporal_commit(&intent);
    if !violations.is_empty() {
        crate::temporal::report(app, None, &violations).await;
    }
    close("used", "approval_executed", "да")?;
    Ok("request changes поставлен".into())
}
