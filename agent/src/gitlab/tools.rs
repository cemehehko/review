//! Инструменты нативного клиента GitLab: аргументы, описания и роутер
//! [`call`]. Набор задан в [`super::policy`] — чего нет в списке, того не

use std::sync::Arc;

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

use super::handlers::Bot;
use crate::tools::ToolSpec;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectIidArgs {
    /// Id проекта или путь "group/project" (запись — только внутри зоны бота).
    pub project_id: String,
    /// Внутренний номер (iid) MR.
    pub merge_request_iid: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetMergeRequestArgs {
    pub project_id: String,
    pub merge_request_iid: String,
}

#[derive(Debug, Deserialize, JsonSchema, serde::Serialize)]
pub struct ListMergeRequestsArgs {
    pub project_id: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub order_by: Option<String>,
    pub sort: Option<String>,
    pub target_branch: Option<String>,
    pub source_branch: Option<String>,
    pub milestone: Option<String>,
    pub author_id: Option<i64>,
    pub author_username: Option<String>,
    pub assignee_id: Option<i64>,
    pub assignee_username: Option<Vec<String>>,
    pub reviewer_id: Option<i64>,
    pub reviewer_username: Option<String>,
    pub search: Option<String>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub updated_after: Option<String>,
    pub updated_before: Option<String>,
    pub wip: Option<bool>,
    pub with_labels_details: Option<bool>,
    pub labels: Option<Vec<String>>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChangedFilesArgs {
    /// В диалоге ревью: следующая страница компактной карты (по 30 путей, с 1).
    pub page: Option<usize>,
    pub project_id: String,
    pub merge_request_iid: String,
    /// Регулярные выражения; файлы под любое из них из ответа выбрасываются.
    pub excluded_file_patterns: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListDiffsArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    /// Диффы в формате unified diff.
    pub unidiff: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileDiffArgs {
    /// Повторно показать патч, включая уже просмотренные файлы.
    #[serde(default)]
    pub show_content: bool,
    pub project_id: String,
    pub merge_request_iid: String,
    /// Пути файлов для диффов (из list_merge_request_changed_files).
    pub file_paths: Vec<String>,
    pub unidiff: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VersionArgs {
    pub project_id: String,
    pub merge_request_iid: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetVersionArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    /// Id из list_merge_request_versions.
    pub version_id: String,
    pub unidiff: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PipelinesPageArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NotesArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    pub sort: Option<String>,
    pub order_by: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DiscussionArgs {
    /// Продолжить длинный тред с указанного в ответе смещения в символах.
    pub offset: Option<usize>,
    pub project_id: String,
    pub merge_request_iid: String,
    pub discussion_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NoteArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    /// Текст комментария (markdown).
    pub body: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommitStatusArgs {
    pub project_id: String,
    /// SHA коммита, который просмотрен.
    pub sha: String,
    /// Короткое описание (до 255 символов).
    pub description: String,
    /// Ссылка на MR или сводку (необязательно).
    pub target_url: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ThreadArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    /// Текст комментария (markdown).
    pub body: String,
    /// Позиция в diff для заметки к строке: base_sha, head_sha, start_sha, new_path, new_line/old_line,
    /// position_type: "text". Берётся из diff текущего MR.
    pub position: Option<Value>,
    pub created_at: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DiscussionNoteArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    /// Id обсуждения из mr_discussions: ответ попадает в тот тред.
    pub discussion_id: String,
    /// Текст ответа (markdown).
    pub body: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ResolveThreadArgs {
    pub project_id: String,
    pub merge_request_iid: String,
    /// Id обсуждения из mr_discussions.
    pub discussion_id: String,
    /// true — закрыть, false — открыть.
    pub resolved: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileContentsArgs {
    /// Показать текст заново даже при совпадении с прежним чтением. Без диапазона — весь файл.
    #[serde(default)]
    pub show_content: bool,
    pub project_id: String,
    /// Полный путь файла в репозитории.
    pub file_path: String,
    /// Явный ref выбирает одну версию. В ревью своего MR без ref сравниваются база и head.
    #[serde(rename = "ref", default)]
    pub ref_: Option<String>,
    #[serde(flatten)]
    pub window: FileWindow,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FileWindow {
    /// Включительный диапазон строк с 1. Задайте оба края.
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    /// Вместо диапазона: строка в центре окна.
    pub around_line: Option<usize>,
    /// Число строк сверху и снизу от around_line (по умолчанию 5).
    pub radius: Option<usize>,
    /// Сторона координат в сравнении MR (по умолчанию head).
    pub side: Option<FileSide>,
}

#[derive(Debug, Copy, Clone, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileSide {
    Base,
    Head,
}

impl FileWindow {
    pub fn bounds(&self, lines: usize) -> Result<std::ops::Range<usize>, String> {
        let (start, end) = match (
            self.start_line,
            self.end_line,
            self.around_line,
            self.radius,
        ) {
            (None, None, None, None) => return Ok(0..lines),
            (Some(start), Some(end), None, None) if start > 0 && start <= end => (start, end),
            (None, None, Some(line), radius) if line > 0 && line <= lines => {
                let radius = radius.unwrap_or(5);
                (
                    line.saturating_sub(radius).max(1),
                    line.saturating_add(radius),
                )
            }
            _ => return Err(
                "нужен диапазон start_line..end_line с 1 либо around_line с необязательным radius"
                    .into(),
            ),
        };
        if start > lines {
            return Err(format!("в файле {lines} строк"));
        }
        Ok(start - 1..end.min(lines))
    }

    pub fn slice(&self, mut file: Value) -> Result<Value, String> {
        if self.side.is_some() {
            return Err("side применим только к сравнению MR без ref".into());
        }
        if let Ok(text) = text_content(&file) {
            file["total_lines"] = json!(text.lines().count());
        }
        if self.start_line.is_none()
            && self.end_line.is_none()
            && self.around_line.is_none()
            && self.radius.is_none()
        {
            return Ok(file);
        }
        let text = text_content(&file)?;
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        let range = self.bounds(lines.len())?;
        let excerpt = lines[range.clone()].concat();
        file["whole_file"] = json!(range == (0..lines.len()));
        file["start_line"] = json!(range.start + 1);
        file["end_line"] = json!(range.end);
        file["content"] = json!(excerpt);
        Ok(file)
    }
}

pub(crate) fn text_content(file: &Value) -> Result<&str, String> {
    file["content"]
        .as_str()
        .filter(|_| file["encoding"] == "utf8")
        .ok_or_else(|| "для диапазона нужен текстовый файл".into())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TreeArgs {
    pub project_id: String,
    /// Подкаталог для списка.
    pub path: Option<String>,
    /// Ветка, тег или коммит.
    #[serde(rename = "ref", default)]
    pub ref_: Option<String>,
    pub recursive: Option<bool>,
    pub per_page: Option<i64>,
    /// Токен продолжения из next_page_token прошлого ответа.
    pub page_token: Option<String>,
    /// "keyset" для больших деревьев.
    pub pagination: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectArgs {
    pub project_id: String,
}

/// Поиск проектов по имени (`list_projects`).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProjectSearchArgs {
    /// Часть имени или пути проекта, например "service"; не короче двух знаков.
    pub search: String,
    /// Сколько проектов вернуть, до 20 (по умолчанию 10).
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BranchArgs {
    pub project_id: String,
    pub branch_name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListBranchesArgs {
    pub project_id: String,
    pub search: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareArgs {
    pub project_id: String,
    /// Откуда: ветка, тег или SHA.
    pub from: String,
    /// Куда: ветка, тег или SHA.
    pub to: String,
    /// Сравнение в прямом режиме, без merge base.
    pub straight: Option<bool>,
    pub excluded_file_patterns: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct ListCommitsArgs {
    pub project_id: String,
    /// Ветка, тег или SHA; без значения — ветка по умолчанию.
    pub ref_name: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    /// Только коммиты, тронувшие этот путь.
    pub path: Option<String>,
    pub author: Option<String>,
    pub all: Option<bool>,
    pub with_stats: Option<bool>,
    pub first_parent: Option<bool>,
    pub order: Option<String>,
    pub trailers: Option<bool>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommitArgs {
    pub project_id: String,
    pub sha: String,
    /// Со статистикой коммита.
    pub stats: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CommitDiffArgs {
    pub project_id: String,
    pub sha: String,
    /// Забрать все страницы диффа коммита.
    pub full_diff: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BlameArgs {
    pub project_id: String,
    pub file_path: String,
    /// Ветка, тег или коммит.
    #[serde(rename = "ref")]
    pub ref_: String,
    /// Включительный диапазон строк с 1; оба края задаются вместе.
    pub range_start: Option<i64>,
    pub range_end: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchCodeArgs {
    pub project_id: String,
    /// Что искать; требуется GitLab.
    pub search: String,
    /// Ветка, тег или коммит.
    #[serde(rename = "ref", default)]
    pub ref_: Option<String>,
    pub filename: Option<String>,
    /// Только в этом каталоге.
    pub path: Option<String>,
    pub extension: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct ListPipelinesArgs {
    pub project_id: String,
    pub scope: Option<String>,
    pub status: Option<String>,
    /// Ветка, тег или коммит.
    #[serde(rename = "ref", default)]
    pub ref_: Option<String>,
    pub sha: Option<String>,
    pub yaml_errors: Option<bool>,
    pub username: Option<String>,
    pub updated_after: Option<String>,
    pub updated_before: Option<String>,
    pub order_by: Option<String>,
    pub sort: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PipelineArgs {
    pub project_id: String,
    pub pipeline_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestReportArgs {
    pub project_id: String,
    pub pipeline_id: String,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PipelineJobsArgs {
    pub project_id: String,
    pub pipeline_id: String,
    /// Статус: "pending", "running", "success", "failed", "canceled", "skipped".
    pub scope: Option<String>,
    /// Включить перезапущенные job.
    pub include_retried: Option<bool>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TriggerJobsArgs {
    pub project_id: String,
    pub pipeline_id: String,
    pub scope: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct JobArgs {
    pub project_id: String,
    pub job_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct JobOutputArgs {
    pub project_id: String,
    pub job_id: String,
    /// Строки с конца лога (до 1000, по умолчанию).
    pub limit: Option<usize>,
    /// Пропустить столько строк с конца.
    pub offset: Option<usize>,
    /// Вместо хвоста — поиск по логу; возвращаются совпадения с контекстом.
    pub pattern: Option<String>,
    /// Считать pattern регулярным выражением.
    pub regex: Option<bool>,
    /// Учитывать регистр (по умолчанию — нет).
    pub case_sensitive: Option<bool>,
    /// Строк контекста вокруг совпадения (по умолчанию 2).
    pub context_lines: Option<usize>,
    /// Остановиться после стольких совпадений (по умолчанию 5).
    pub max_matches: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArtifactsArgs {
    pub project_id: String,
    pub job_id: String,
    /// Только в этом подкаталоге.
    pub path: Option<String>,
    pub recursive: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ArtifactFileArgs {
    pub project_id: String,
    pub job_id: String,
    /// Путь файла внутри архива артефактов (из list_job_artifacts).
    pub artifact_path: String,
}

// --- Описания и схемы.

/// Описание инструмента — язык системного промпта роли (`req:model-surface`).
pub fn description(name: &str) -> &'static str {
    match name {
        "get_merge_request" => "Один MR: заголовок, состояние, head SHA, ветки источника и цели.",
        "list_merge_requests" => "MR проекта с типизированными фильтрами.",
        "list_merge_request_changed_files" => "Файлы, изменённые MR: пути и виды изменений, без диффов. Шаг 1 чтения MR; дальше — диффы по файлам.",
        "list_merge_request_diffs" => "Диффы MR постранично; большие MR читаются по файлам через get_merge_request_file_diff.",
        "get_merge_request_file_diff" => "Диффы заданных файлов MR. Шаг 2: пути файлов из list_merge_request_changed_files.",
        "list_merge_request_versions" => "Версии MR: base/head SHA каждой версии.",
        "get_merge_request_version" => "Одна версия MR с её диффами.",
        "get_merge_request_conflicts" => "Конфликты слияния MR, если есть.",
        "list_merge_request_pipelines" => "Пайплайны MR.",
        "get_merge_request_approval_state" => "Состояние одобрения MR: правила, кто одобрил, sha.",
        "get_merge_request_discussion" => "Одно обсуждение MR с его заметками.",
        "mr_discussions" => "Страница обсуждений MR. В ревью — обзор, полная переписка по ID через get_merge_request_discussion.",
        "get_merge_request_notes" => "Заметки (комментарии) MR.",
        "create_merge_request_note" => "Комментарий на MR. Публикация замечаний ревью не требует одобрения человека: заметки — исход ревью. Пиши по делу: они публичны.",
        "create_commit_status" => "Статус коммита «Bot review: просмотрено полностью» (только success). Ставит код издателя после ревью, когда прочитан весь diff и нет blocker/major; в модель не отдаётся.",
        "create_merge_request_thread" => "Тред обсуждения на MR; с position — заметка к строке diff. Публикация замечаний ревью не требует одобрения человека: заметки — исход ревью.",
        "create_merge_request_discussion_note" => "Ответ в существующий тред обсуждения MR: так отвечают на возражение на своё замечание. Коротко и по делу: ответ публичен.",
        "resolve_merge_request_thread" => "Закрыть или открыть обсуждение MR. При повторном ревью закрывай свои замечания, исправленные в новом head; чужие вопросы без их ответа не закрывай.",
        "get_file_contents" => "Файл на ref, диапазон строк или окно. В своём ревью MR без ref — база и изменения на head; в остальных контекстах — ветка по умолчанию.",
        "get_repository_tree" => "Страница дерева репозитория; продолжение — по next_page_token.",
        "get_project" => "Детали проекта: ветка по умолчанию, видимость, описание.",
        "list_projects" => "Поиск проектов GitLab по имени среди доступных аккаунту: id, полный путь, ветка по умолчанию, время активности. Когда не знаешь точный project_id или получил 404 на угаданный путь. Сервис может быть каталогом монорепозитория (group/service), а не отдельным проектом.",
        "get_branch" => "Одна ветка: head SHA, влита ли, защищена ли.",
        "list_branches" => "Ветки проекта.",
        "get_branch_diffs" => "Сравнение двух ref: коммиты и диффы между ними.",
        "list_commits" => "Коммиты репозитория: кто, когда и к какой задаче; с path — история файла.",
        "get_commit" => "Один коммит: автор, сообщение, родитель, тронутые файлы.",
        "get_commit_diff" => "Диффы коммита.",
        "get_file_blame" => "Blame файла на ref: кто последним менял каждую строку, можно в диапазоне строк. Контекст истории, а не доказательство верности старого кода.",
        "search_project_code" => "Поиск по коду проекта (scope blobs). В проекте проверяемого MR без ref — по голове MR (там есть новый код); в остальных проектах и контекстах — по ветке по умолчанию. Для прежнего кода укажи ref = base_sha из diff_refs. Пустой ответ называет ref и не значит, что символа нет.",
        "list_pipelines" => "Пайплайны проекта с типизированными фильтрами.",
        "get_pipeline" => "Один пайплайн: статус, SHA, ref, длительности.",
        "get_pipeline_test_report" => "Результаты тестов пайплайна (JUnit): случаи со статусами.",
        "get_pipeline_test_report_summary" => "Сводка результатов тестов пайплайна: счётчики по наборам.",
        "list_pipeline_jobs" => "Job пайплайна: имя, стадия, статус, длительность.",
        "list_pipeline_trigger_jobs" => "Триггерные (bridge) job пайплайна: дочерние пайплайны, которые он запустил.",
        "get_pipeline_job" => "Один job: имя, стадия, SHA пайплайна, раннер, число артефактов.",
        "get_pipeline_job_output" => "Лог job: последние строки (limit/offset) или поиск с контекстом (pattern). Чувствительные значения могут быть замаскированы.",
        "list_job_artifacts" => "Файлы, созданные job: пути и размеры.",
        "get_job_artifact_file" => "Один файл артефактов как текст, например отчёт JUnit.",
        "health_check" => "Живость и достижимость GitLab токеном клиента.",
        "whoami" => "Кто этот клиент в GitLab: пользователь, роли, права токена.",
        other => panic!("описание не задано для {other}"),
    }
}

fn schema(name: &str) -> Value {
    let schema = match name {
        "get_merge_request" => schemars::schema_for!(GetMergeRequestArgs),
        "list_merge_requests" => schemars::schema_for!(ListMergeRequestsArgs),
        "list_merge_request_changed_files" => schemars::schema_for!(ChangedFilesArgs),
        "list_merge_request_diffs" => schemars::schema_for!(ListDiffsArgs),
        "get_merge_request_file_diff" => schemars::schema_for!(FileDiffArgs),
        "list_merge_request_versions" => schemars::schema_for!(VersionArgs),
        "get_merge_request_version" => schemars::schema_for!(GetVersionArgs),
        "get_merge_request_conflicts" => schemars::schema_for!(ProjectIidArgs),
        "list_merge_request_pipelines" => schemars::schema_for!(PipelinesPageArgs),
        "get_merge_request_approval_state" => schemars::schema_for!(ProjectIidArgs),
        "get_merge_request_discussion" => schemars::schema_for!(DiscussionArgs),
        "mr_discussions" => schemars::schema_for!(PipelinesPageArgs),
        "get_merge_request_notes" => schemars::schema_for!(NotesArgs),
        "create_merge_request_note" => schemars::schema_for!(NoteArgs),
        "create_commit_status" => schemars::schema_for!(CommitStatusArgs),
        "create_merge_request_thread" => schemars::schema_for!(ThreadArgs),
        "create_merge_request_discussion_note" => schemars::schema_for!(DiscussionNoteArgs),
        "resolve_merge_request_thread" => schemars::schema_for!(ResolveThreadArgs),
        "get_file_contents" => schemars::schema_for!(FileContentsArgs),
        "get_repository_tree" => schemars::schema_for!(TreeArgs),
        "get_project" => schemars::schema_for!(ProjectArgs),
        "list_projects" => schemars::schema_for!(ProjectSearchArgs),
        "get_branch" => schemars::schema_for!(BranchArgs),
        "list_branches" => schemars::schema_for!(ListBranchesArgs),
        "get_branch_diffs" => schemars::schema_for!(CompareArgs),
        "list_commits" => schemars::schema_for!(ListCommitsArgs),
        "get_commit" => schemars::schema_for!(CommitArgs),
        "get_commit_diff" => schemars::schema_for!(CommitDiffArgs),
        "get_file_blame" => schemars::schema_for!(BlameArgs),
        "search_project_code" => schemars::schema_for!(SearchCodeArgs),
        "list_pipelines" => schemars::schema_for!(ListPipelinesArgs),
        "get_pipeline" => schemars::schema_for!(PipelineArgs),
        "get_pipeline_test_report" | "get_pipeline_test_report_summary" => {
            schemars::schema_for!(TestReportArgs)
        }
        "list_pipeline_jobs" => schemars::schema_for!(PipelineJobsArgs),
        "list_pipeline_trigger_jobs" => schemars::schema_for!(TriggerJobsArgs),
        "get_pipeline_job" => schemars::schema_for!(JobArgs),
        "get_pipeline_job_output" => schemars::schema_for!(JobOutputArgs),
        "list_job_artifacts" => schemars::schema_for!(ArtifactsArgs),
        "get_job_artifact_file" => schemars::schema_for!(ArtifactFileArgs),
        "health_check" | "whoami" => {
            schemars::schema_for!(std::collections::HashMap<String, String>)
        }
        other => panic!("схема не задана для {other}"),
    };
    serde_json::to_value(schema).unwrap_or(Value::Null)
}

/// Спецификации инструментов: имя, описание, схема аргументов.
pub fn specs() -> Vec<ToolSpec> {
    super::policy::all_tool_names()
        .map(|name| ToolSpec {
            name: name.to_string(),
            description: description(name).to_string(),
            input_schema: schema(name),
        })
        .collect()
}

// --- Роутер вызова.

/// Вызов инструмента: аргументы разбираются по своей схеме. Отказ — причина для модели.
pub async fn call(bot: &Arc<Bot>, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "get_merge_request" => {
            let a = parse_args::<GetMergeRequestArgs>(name, args)?;
            out(bot
                .get_merge_request(&a.project_id, &a.merge_request_iid)
                .await)
        }
        "list_merge_requests" => {
            let a = parse_args::<ListMergeRequestsArgs>(name, args)?;
            let filters = serde_json::to_value(&a).expect("args serialize");
            out_array(bot.list_merge_requests(&a.project_id, &filters).await)
        }
        "list_merge_request_changed_files" => {
            let a = parse_args::<ChangedFilesArgs>(name, args)?;
            out_array(
                bot.list_merge_request_changed_files(
                    &a.project_id,
                    &a.merge_request_iid,
                    a.excluded_file_patterns,
                )
                .await,
            )
        }
        "list_merge_request_diffs" => {
            let a = parse_args::<ListDiffsArgs>(name, args)?;
            out_array(
                bot.list_merge_request_diffs(
                    &a.project_id,
                    &a.merge_request_iid,
                    a.page,
                    a.per_page,
                    a.unidiff.unwrap_or(false),
                )
                .await,
            )
        }
        "get_merge_request_file_diff" => {
            let a = parse_args::<FileDiffArgs>(name, args)?;
            out_array(
                bot.get_merge_request_file_diff(
                    &a.project_id,
                    &a.merge_request_iid,
                    &a.file_paths,
                    a.unidiff.unwrap_or(false),
                )
                .await,
            )
        }
        "list_merge_request_versions" => {
            let a = parse_args::<VersionArgs>(name, args)?;
            out_array(
                bot.list_merge_request_versions(&a.project_id, &a.merge_request_iid)
                    .await,
            )
        }
        "get_merge_request_version" => {
            let a = parse_args::<GetVersionArgs>(name, args)?;
            out(bot
                .get_merge_request_version(
                    &a.project_id,
                    &a.merge_request_iid,
                    &a.version_id,
                    a.unidiff.unwrap_or(false),
                )
                .await)
        }
        "get_merge_request_conflicts" => {
            let a = parse_args::<ProjectIidArgs>(name, args)?;
            out(bot
                .get_merge_request_conflicts(&a.project_id, &a.merge_request_iid)
                .await)
        }
        "list_merge_request_pipelines" => {
            let a = parse_args::<PipelinesPageArgs>(name, args)?;
            out_array(
                bot.list_merge_request_pipelines(
                    &a.project_id,
                    &a.merge_request_iid,
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "get_merge_request_approval_state" => {
            let a = parse_args::<ProjectIidArgs>(name, args)?;
            out(bot
                .get_merge_request_approval_state(&a.project_id, &a.merge_request_iid)
                .await)
        }
        "get_merge_request_discussion" => {
            let a = parse_args::<DiscussionArgs>(name, args)?;
            out(bot
                .get_merge_request_discussion(&a.project_id, &a.merge_request_iid, &a.discussion_id)
                .await)
        }
        "mr_discussions" => {
            let a = parse_args::<PipelinesPageArgs>(name, args)?;
            out(bot
                .mr_discussions(&a.project_id, &a.merge_request_iid, a.page, a.per_page)
                .await)
        }
        "get_merge_request_notes" => {
            let a = parse_args::<NotesArgs>(name, args)?;
            out_array(
                bot.get_merge_request_notes(
                    &a.project_id,
                    &a.merge_request_iid,
                    a.sort.as_deref(),
                    a.order_by.as_deref(),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "create_merge_request_note" => {
            let a = parse_args::<NoteArgs>(name, args)?;
            out(bot
                .create_merge_request_note(&a.project_id, &a.merge_request_iid, &a.body)
                .await)
        }
        "create_commit_status" => {
            let a = parse_args::<CommitStatusArgs>(name, args)?;
            out(bot
                .create_commit_status(&a.project_id, &a.sha, &a.description, a.target_url.as_deref())
                .await)
        }
        "create_merge_request_thread" => {
            let a = parse_args::<ThreadArgs>(name, args)?;
            out(bot
                .create_merge_request_thread(
                    &a.project_id,
                    &a.merge_request_iid,
                    &a.body,
                    a.position.as_ref(),
                    a.created_at.as_deref(),
                )
                .await)
        }
        "create_merge_request_discussion_note" => {
            let a = parse_args::<DiscussionNoteArgs>(name, args)?;
            out(bot
                .create_merge_request_discussion_note(
                    &a.project_id,
                    &a.merge_request_iid,
                    &a.discussion_id,
                    &a.body,
                )
                .await)
        }
        "resolve_merge_request_thread" => {
            let a = parse_args::<ResolveThreadArgs>(name, args)?;
            out(bot
                .resolve_merge_request_thread(
                    &a.project_id,
                    &a.merge_request_iid,
                    &a.discussion_id,
                    a.resolved.unwrap_or(true),
                )
                .await)
        }
        "get_file_contents" => {
            let a = parse_args::<FileContentsArgs>(name, args)?;
            let file = out(bot.get_file_contents(&a.project_id, &a.file_path, a.ref_.as_deref()).await)?;
            a.window.slice(file)
        }
        "get_repository_tree" => {
            let a = parse_args::<TreeArgs>(name, args)?;
            out(bot
                .get_repository_tree(
                    &a.project_id,
                    a.path.as_deref(),
                    a.ref_.as_deref(),
                    a.recursive.unwrap_or(false),
                    a.per_page,
                    a.page_token.as_deref(),
                    a.pagination.as_deref(),
                )
                .await)
        }
        "get_project" => {
            let a = parse_args::<ProjectArgs>(name, args)?;
            out(bot.get_project(&a.project_id).await)
        }
        "list_projects" => {
            let a = parse_args::<ProjectSearchArgs>(name, args)?;
            out(bot.search_projects(&a.search, a.limit).await)
        }
        "get_branch" => {
            let a = parse_args::<BranchArgs>(name, args)?;
            out(bot.get_branch(&a.project_id, &a.branch_name).await)
        }
        "list_branches" => {
            let a = parse_args::<ListBranchesArgs>(name, args)?;
            out_array(
                bot.list_branches(&a.project_id, a.search.as_deref(), a.page, a.per_page)
                    .await,
            )
        }
        "get_branch_diffs" => {
            let a = parse_args::<CompareArgs>(name, args)?;
            out(bot
                .get_branch_diffs(
                    &a.project_id,
                    &a.from,
                    &a.to,
                    a.straight.unwrap_or(false),
                    a.excluded_file_patterns,
                )
                .await)
        }
        "list_commits" => {
            let a = parse_args::<ListCommitsArgs>(name, args)?;
            out_array(
                bot.list_commits(
                    &a.project_id,
                    a.ref_name.as_deref(),
                    a.since.as_deref(),
                    a.until.as_deref(),
                    a.path.as_deref(),
                    a.author.as_deref(),
                    a.all.unwrap_or(false),
                    a.with_stats.unwrap_or(false),
                    a.first_parent.unwrap_or(false),
                    a.order.as_deref(),
                    a.trailers.unwrap_or(false),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "get_commit" => {
            let a = parse_args::<CommitArgs>(name, args)?;
            out(bot
                .get_commit(&a.project_id, &a.sha, a.stats.unwrap_or(false))
                .await)
        }
        "get_commit_diff" => {
            let a = parse_args::<CommitDiffArgs>(name, args)?;
            out_array(
                bot.get_commit_diff(&a.project_id, &a.sha, a.full_diff.unwrap_or(false))
                    .await,
            )
        }
        "get_file_blame" => {
            let a = parse_args::<BlameArgs>(name, args)?;
            out_array(
                bot.get_file_blame(
                    &a.project_id,
                    &a.file_path,
                    &a.ref_,
                    a.range_start,
                    a.range_end,
                )
                .await,
            )
        }
        "search_project_code" => {
            let a = parse_args::<SearchCodeArgs>(name, args)?;
            out_array(
                bot.search_project_code(
                    &a.project_id,
                    &a.search,
                    a.ref_.as_deref(),
                    a.filename.as_deref(),
                    a.path.as_deref(),
                    a.extension.as_deref(),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "list_pipelines" => {
            let a = parse_args::<ListPipelinesArgs>(name, args)?;
            out_array(
                bot.list_pipelines(
                    &a.project_id,
                    a.scope.as_deref(),
                    a.status.as_deref(),
                    a.ref_.as_deref(),
                    a.sha.as_deref(),
                    a.yaml_errors.unwrap_or(false),
                    a.username.as_deref(),
                    a.updated_after.as_deref(),
                    a.updated_before.as_deref(),
                    a.order_by.as_deref(),
                    a.sort.as_deref(),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "get_pipeline" => {
            let a = parse_args::<PipelineArgs>(name, args)?;
            out(bot.get_pipeline(&a.project_id, &a.pipeline_id).await)
        }
        "get_pipeline_test_report" => {
            let a = parse_args::<TestReportArgs>(name, args)?;
            out(bot
                .get_pipeline_test_report(&a.project_id, &a.pipeline_id, false, a.page, a.per_page)
                .await)
        }
        "get_pipeline_test_report_summary" => {
            let a = parse_args::<TestReportArgs>(name, args)?;
            out(bot
                .get_pipeline_test_report(&a.project_id, &a.pipeline_id, true, a.page, a.per_page)
                .await)
        }
        "list_pipeline_jobs" => {
            let a = parse_args::<PipelineJobsArgs>(name, args)?;
            out_array(
                bot.list_pipeline_jobs(
                    &a.project_id,
                    &a.pipeline_id,
                    a.scope.as_deref(),
                    a.include_retried.unwrap_or(false),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "list_pipeline_trigger_jobs" => {
            let a = parse_args::<TriggerJobsArgs>(name, args)?;
            out_array(
                bot.list_pipeline_trigger_jobs(
                    &a.project_id,
                    &a.pipeline_id,
                    a.scope.as_deref(),
                    a.page,
                    a.per_page,
                )
                .await,
            )
        }
        "get_pipeline_job" => {
            let a = parse_args::<JobArgs>(name, args)?;
            out(bot.get_pipeline_job(&a.project_id, &a.job_id).await)
        }
        "get_pipeline_job_output" => {
            let a = parse_args::<JobOutputArgs>(name, args)?;
            let text = bot
                .get_pipeline_job_output(
                    &a.project_id,
                    &a.job_id,
                    a.limit,
                    a.offset,
                    a.pattern.as_deref(),
                    a.regex.unwrap_or(false),
                    a.case_sensitive.unwrap_or(false),
                    a.context_lines,
                    a.max_matches,
                )
                .await;
            text.map(|text| Value::String(bot.masker.apply_str(&text)))
                .map_err(|reason| bot.masker.apply_str(&reason))
        }
        "list_job_artifacts" => {
            let a = parse_args::<ArtifactsArgs>(name, args)?;
            out_array(
                bot.list_job_artifacts(
                    &a.project_id,
                    &a.job_id,
                    a.path.as_deref(),
                    a.recursive.unwrap_or(false),
                )
                .await,
            )
        }
        "get_job_artifact_file" => {
            let a = parse_args::<ArtifactFileArgs>(name, args)?;
            bot.get_job_artifact_file(&a.project_id, &a.job_id, &a.artifact_path)
                .await
                .map(|text| Value::String(bot.masker.apply_str(&text)))
                .map_err(|reason| bot.masker.apply_str(&reason))
        }
        "health_check" => out(bot.health_check().await),
        "whoami" => out(bot.whoami().await),
        other => Err(format!(
            "Tool {other} is not available."
        )),
    }
}

fn out(result: Result<Value, String>) -> Result<Value, String> {
    result.map_err(with_not_found_hint)
}

/// 404 от GitLab на неверный путь выглядит как отсутствие доступа; модели подсказываем, что делать
/// (`agr:gitlab-access`): иначе она делает вывод «нет доступа» и бросает задачу.
pub fn with_not_found_hint(error: String) -> String {
    if error.contains("404") && !error.contains("list_projects") {
        format!(
            "{error}\nПодсказка: 404 — не найден проект, путь или MR: неверный project_id выглядит так же, как отсутствие прав. \
            Не делай вывод «нет доступа». Найди проект через list_projects или проверь каталог через get_repository_tree; \
            сервис может быть каталогом монорепозитория group/service."
        )
    } else {
        error
    }
}

/// Для обработчиков, которые возвращают массив.
fn out_array(result: Result<Vec<Value>, String>) -> Result<Value, String> {
    out(result.map(Value::Array))
}

fn parse_args<T: serde::de::DeserializeOwned>(name: &str, args: &Value) -> Result<T, String> {
    serde_json::from_value(args.clone())
        .map_err(|error| format!("{name}: аргументы не разбираются: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `agr:gitlab-access`: 404 на неверный путь не должен читаться моделью как «нет доступа».
    #[test]
    fn a_not_found_answer_carries_a_hint_against_guessing_paths() {
        let hinted = with_not_found_hint("HTTP 404: 404 Project Not Found".into());
        assert!(hinted.contains("list_projects") && hinted.contains("Не делай вывод «нет доступа»"), "{hinted}");
        assert_eq!(with_not_found_hint("HTTP 500".into()), "HTTP 500");
        assert_eq!(with_not_found_hint(hinted.clone()), hinted, "подсказка не удваивается");
        assert!(out(Err("HTTP 404".into())).unwrap_err().contains("list_projects"));
    }

    /// `req:model-surface`: описания инструментов профиля — на языке
    /// системного промпта роли (русский), пустых нет; схем без описания нет.
    #[test]
    fn tool_descriptions_are_russian_and_nonempty() {
        {
            for spec in specs() {
                assert!(!spec.description.is_empty(), "{}: без описания", spec.name);
                assert!(
                    spec.description
                        .chars()
                        .any(|c| matches!(c, 'а'..='я' | 'А'..='Я' | 'ё' | 'Ё')),
                    "{}: в описании нет русского текста",
                    spec.name
                );
                assert!(spec.input_schema.is_object(), "{}: без схемы", spec.name);
            }
        }
    }
}
