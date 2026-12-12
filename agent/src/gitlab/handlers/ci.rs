//! CI: пайплайны, job, логи, артефакты; запуск и повтор разрешённых job. Запуск —

use serde_json::Value;

use super::repo::encode_segment;
use super::{query, search_trace, tail_lines, with_page, Bot};
use crate::gitlab::api::Query;

impl Bot {
    #[allow(clippy::too_many_arguments)]
    pub async fn list_pipelines(
        &self,
        project: &str,
        scope: Option<&str>,
        status: Option<&str>,
        reference: Option<&str>,
        sha: Option<&str>,
        yaml_errors: bool,
        username: Option<&str>,
        updated_after: Option<&str>,
        updated_before: Option<&str>,
        order_by: Option<&str>,
        sort: Option<&str>,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[
            ("scope", scope),
            ("status", status),
            ("ref", reference),
            ("sha", sha),
            ("username", username),
            ("updated_after", updated_after),
            ("updated_before", updated_before),
            ("order_by", order_by),
            ("sort", sort),
        ]);
        if yaml_errors {
            query.push(("yaml_errors".into(), "true".into()));
        }
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!("projects/{}/pipelines", encode_segment(project)),
            &query,
        )
        .await
    }

    pub async fn get_pipeline(&self, project: &str, pipeline_id: &str) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(
            &format!(
                "projects/{}/pipelines/{pipeline_id}",
                encode_segment(project)
            ),
            &Vec::new(),
        )
        .await
    }

    /// `summary` — сводка вместо полного списка тестов (`test_report_summary`).
    pub async fn get_pipeline_test_report(
        &self,
        project: &str,
        pipeline_id: &str,
        summary: bool,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let suffix = if summary {
            "/test_report_summary"
        } else {
            "/test_report"
        };
        let mut query: Query = Vec::new();
        with_page(&mut query, page, per_page);
        self.get_json(
            &format!(
                "projects/{}/pipelines/{pipeline_id}{suffix}",
                encode_segment(project)
            ),
            &query,
        )
        .await
    }

    pub async fn list_pipeline_jobs(
        &self,
        project: &str,
        pipeline_id: &str,
        scope: Option<&str>,
        include_retried: bool,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[("scope", scope)]);
        if include_retried {
            query.push(("include_retried".into(), "true".into()));
        }
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!(
                "projects/{}/pipelines/{pipeline_id}/jobs",
                encode_segment(project)
            ),
            &query,
        )
        .await
    }

    /// Bridge-job: пайплайн, который текущий запустил дочерним (`agr:mr-integration`).
    pub async fn list_pipeline_trigger_jobs(
        &self,
        project: &str,
        pipeline_id: &str,
        scope: Option<&str>,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[("scope", scope)]);
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!(
                "projects/{}/pipelines/{pipeline_id}/bridges",
                encode_segment(project)
            ),
            &query,
        )
        .await
    }

    pub async fn get_pipeline_job(&self, project: &str, job_id: &str) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(
            &format!("projects/{}/jobs/{job_id}", encode_segment(project)),
            &Vec::new(),
        )
        .await
    }

    /// Лог job: хвост с `limit`/`offset` или поиск по `pattern` с контекстом.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_pipeline_job_output(
        &self,
        project: &str,
        job_id: &str,
        limit: Option<usize>,
        offset: Option<usize>,
        pattern: Option<&str>,
        regex: bool,
        case_sensitive: bool,
        context_lines: Option<usize>,
        max_matches: Option<usize>,
    ) -> Result<String, String> {
        self.check_project_read(project)?;
        let trace = self
            .get_text(
                &format!("projects/{}/jobs/{job_id}/trace", encode_segment(project)),
                &Vec::new(),
            )
            .await?;
        let notice = "[Log from GitLab CI job; the newest lines are at the end]";
        if let Some(pattern) = pattern.filter(|p| !p.is_empty()) {
            let found = search_trace(
                &trace,
                pattern,
                regex,
                case_sensitive,
                context_lines.unwrap_or(2),
                max_matches.unwrap_or(5).max(1),
            )?;
            return Ok(format!("{notice}\n\n{found}"));
        }
        let (lines, truncated) = tail_lines(&trace, offset.unwrap_or(0), limit);
        match truncated {
            Some(notice) => Ok(format!("{notice}\n\n{lines}")),
            None => Ok(format!("{notice}\n\n{lines}")),
        }
    }

    pub async fn list_job_artifacts(
        &self,
        project: &str,
        job_id: &str,
        path: Option<&str>,
        recursive: bool,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[("path", path)]);
        if recursive {
            query.push(("recursive".into(), "true".into()));
        }
        self.get_array(
            &format!(
                "projects/{}/jobs/{job_id}/artifacts/tree",
                encode_segment(project)
            ),
            &query,
        )
        .await
    }

    pub async fn get_job_artifact_file(
        &self,
        project: &str,
        job_id: &str,
        artifact_path: &str,
    ) -> Result<String, String> {
        self.check_project_read(project)?;
        if artifact_path.is_empty() || artifact_path.contains("..") {
            return Err(format!("{artifact_path:?} is not an artifact path."));
        }
        self.get_text(
            &format!(
                "projects/{}/jobs/{job_id}/artifacts/{}",
                encode_segment(project),
                encode_segment(artifact_path)
            ),
            &Vec::new(),
        )
        .await
    }
}
