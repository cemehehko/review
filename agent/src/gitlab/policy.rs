//! Политика клиента GitLab: что этот клиент вообще умеет делать.
//!
//! Набор инструментов задан здесь, в коде, а не конфигурацией: её легко сбросить.
//! Чтение MR, кода и CI плюс заметки, треды и статус коммита. Запуска job, деплоя,
//! мержа и изменения кода здесь нет.
//!
//! Расширение набора — только решением пользователя.


/// Записи ревьювера (`agr:review-publish`, `agr:review-reactions`).
/// Публикация замечаний и закрытие решённых обсуждений — auto (решение пользователя);
/// ответ в свой тред — auto (решение пользователя);
/// request changes — по подтверждению; commit status «просмотрено полностью» —
/// auto, только `success` (решение пользователя, `agr:review-coverage`).
pub const REVIEW_TOOLS: &[&str] = &[
    "create_commit_status",
    "create_merge_request_thread",
    "create_merge_request_discussion_note",
    "resolve_merge_request_thread",
];

/// Чтение MR, кода, CI и служебные, плюс заметка в MR.
pub const SHARED_TOOLS: &[&str] = &[
    // MR
    "get_merge_request",
    "list_merge_requests",
    "list_merge_request_changed_files",
    "get_merge_request_file_diff",
    "list_merge_request_diffs",
    "list_merge_request_versions",
    "get_merge_request_version",
    "get_merge_request_conflicts",
    "list_merge_request_pipelines",
    "get_merge_request_approval_state",
    "get_merge_request_discussion",
    "mr_discussions",
    "get_merge_request_notes",
    "create_merge_request_note",
    // Код
    "get_file_contents",
    "get_repository_tree",
    "get_project",
    "list_projects",
    "get_branch",
    "list_branches",
    "get_branch_diffs",
    "list_commits",
    "get_commit",
    "get_commit_diff",
    "get_file_blame",
    "search_project_code",
    // CI, чтение
    "list_pipelines",
    "get_pipeline",
    "get_pipeline_test_report",
    "get_pipeline_test_report_summary",
    "list_pipeline_jobs",
    "list_pipeline_trigger_jobs",
    "get_pipeline_job",
    "get_pipeline_job_output",
    "list_job_artifacts",
    "get_job_artifact_file",
    // Служебные
    "health_check",
    "whoami",
];

pub fn all_tool_names() -> impl Iterator<Item = &'static str> {
    SHARED_TOOLS.iter().chain(REVIEW_TOOLS).copied()
}

pub fn is_known_tool(name: &str) -> bool {
    all_tool_names().any(|known| known == name)
}

/// Текст отказа для инструмента вне набора или `None`, если инструмент есть.
pub fn tool_gate_error(tool_name: &str) -> Option<String> {
    (!is_known_tool(tool_name)).then(|| format!("Tool {tool_name} is not available."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_unknown_tools() {
        for name in ["merge_merge_request", "gitlab_api_request", "play_pipeline_job"] {
            assert!(tool_gate_error(name).is_some(), "{name}");
        }
        for name in ["health_check", "create_merge_request_thread", "create_commit_status"] {
            assert!(tool_gate_error(name).is_none(), "{name}");
        }
        assert_eq!(all_tool_names().count(), 42);
    }
}
