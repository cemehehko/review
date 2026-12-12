//! Репозиторий: файлы (с раскрытием base64), дерево, ветки, сравнение, коммиты, blame,
//! поиск по коду.

use serde_json::{json, Value};

use base64::Engine as _;

use super::{filter_by_patterns, query, with_page, Bot};
use crate::gitlab::api::Query;

/// Длиннее — имя файла считается кривым: путь собирает сервер, не модель.
fn check_path(file_path: &str) -> Result<(), String> {
    if file_path.is_empty() || file_path.contains("..") || file_path.contains('\0') {
        return Err(format!("{file_path:?} is not a repository file path."));
    }
    Ok(())
}

/// Сегмент пути URL: `/` и прочее кодируются, как требует API файлов GitLab.
pub fn encode_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

impl Bot {
    /// `ref` не задан — берётся ветка по умолчанию проекта, как в TypeScript-версии.
    pub async fn get_file_contents(
        &self,
        project: &str,
        file_path: &str,
        reference: Option<&str>,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        check_path(file_path)?;
        let reference = match reference {
            Some(reference) => reference.to_string(),
            None => {
                let project_info = self.get_project(project).await?;
                project_info
                    .get("default_branch")
                    .and_then(Value::as_str)
                    .ok_or("GitLab did not report the default branch; pass ref explicitly.")?
                    .to_string()
            }
        };
        let query: Query = vec![("ref".into(), reference)];
        let path = format!(
            "projects/{}/repository/files/{}",
            encode_segment(project),
            encode_segment(file_path)
        );
        let mut content = self.get_json(&path, &query).await?;
        // Base64 → UTF-8, если содержимое — текст (бинарники остаются как есть).
        if let Some(encoded) = content.get("content").and_then(Value::as_str) {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                if let Ok(text) = String::from_utf8(bytes.clone()) {
                    if text.as_bytes() == bytes.as_slice() {
                        content["content"] = json!(text);
                        content["encoding"] = json!("utf8");
                    }
                }
            }
        }
        if content["encoding"] == "utf8"
            && !content["blob_id"].is_string()
            && !content["content_sha256"].is_string()
        {
            if let Some(text) = content["content"].as_str() {
                content["content_sha256"] = json!(crate::sha256_hex(text));
            }
        }
        Ok(content)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_repository_tree(
        &self,
        project: &str,
        path: Option<&str>,
        reference: Option<&str>,
        recursive: bool,
        per_page: Option<i64>,
        page_token: Option<&str>,
        pagination: Option<&str>,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[
            ("path", path),
            ("ref", reference),
            ("page_token", page_token),
            ("pagination", pagination),
        ]);
        if recursive {
            query.push(("recursive".into(), "true".into()));
        }
        if let Some(per_page) = per_page.filter(|p| *p > 0) {
            query.push(("per_page".into(), per_page.to_string()));
        }
        let path = format!("projects/{}/repository/tree", encode_segment(project));
        let (items, response) = self.get_array_page(&path, &query).await?;
        let next_page_token = response
            .next_page_token
            .clone()
            .or(response.next_page.clone());
        Ok(json!({ "items": items, "next_page_token": next_page_token }))
    }

    pub async fn get_project(&self, project: &str) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(
            &format!("projects/{}", encode_segment(project)),
            &Vec::new(),
        )
        .await
    }

    /// Поиск проектов по имени среди доступных аккаунту (`list_projects`, чтение): модель находит
    /// точный `project_id`, а не угадывает его. Только нужные поля; больше 20 не отдаём.
    pub async fn search_projects(&self, search: &str, limit: Option<i64>) -> Result<Value, String> {
        let search = search.trim();
        if search.chars().count() < 2 {
            return Err("search: нужно не меньше двух знаков".into());
        }
        let per_page = limit.unwrap_or(10).clamp(1, 20);
        let query: Query = vec![
            ("search".into(), search.to_string()),
            ("membership".into(), "true".into()),
            ("simple".into(), "true".into()),
            ("order_by".into(), "last_activity_at".into()),
            ("per_page".into(), per_page.to_string()),
        ];
        let projects = self.get_array("projects", &query).await?;
        let shaped: Vec<Value> = projects
            .iter()
            .map(|p| {
                json!({
                    "id": p.get("id"),
                    "path_with_namespace": p.get("path_with_namespace"),
                    "default_branch": p.get("default_branch"),
                    "last_activity_at": p.get("last_activity_at"),
                })
            })
            .collect();
        Ok(json!({ "count": shaped.len(), "projects": shaped }))
    }

    pub async fn get_branch(&self, project: &str, branch_name: &str) -> Result<Value, String> {
        self.check_project_read(project)?;
        self.get_json(
            &format!(
                "projects/{}/repository/branches/{}",
                encode_segment(project), encode_segment(branch_name)
            ),
            &Vec::new(),
        )
        .await
    }

    pub async fn list_branches(
        &self,
        project: &str,
        search: Option<&str>,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[("search", search)]);
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!("projects/{}/repository/branches", encode_segment(project)),
            &query,
        )
        .await
    }

    pub async fn get_branch_diffs(
        &self,
        project: &str,
        from: &str,
        to: &str,
        straight: bool,
        excluded_file_patterns: Option<Vec<String>>,
    ) -> Result<Value, String> {
        self.check_project_read(project)?;
        let mut query: Query = vec![("from".into(), from.into()), ("to".into(), to.into())];
        if straight {
            query.push(("straight".into(), "true".into()));
        }
        let mut compare = self
            .get_json(
                &format!("projects/{}/repository/compare", encode_segment(project)),
                &query,
            )
            .await?;
        if let Some(diffs) = compare.get_mut("diffs").and_then(Value::as_array_mut) {
            let filtered =
                filter_by_patterns(std::mem::take(diffs), excluded_file_patterns.as_deref());
            *diffs = filtered;
        }
        Ok(compare)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_commits(
        &self,
        project: &str,
        ref_name: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
        path: Option<&str>,
        author: Option<&str>,
        all: bool,
        with_stats: bool,
        first_parent: bool,
        order: Option<&str>,
        trailers: bool,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[
            ("ref_name", ref_name),
            ("since", since),
            ("until", until),
            ("path", path),
            ("author", author),
            ("order", order),
        ]);
        for flag in [
            ("all", all),
            ("with_stats", with_stats),
            ("first_parent", first_parent),
            ("trailers", trailers),
        ] {
            if flag.1 {
                query.push((flag.0.into(), "true".into()));
            }
        }
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!("projects/{}/repository/commits", encode_segment(project)),
            &query,
        )
        .await
    }

    pub async fn get_commit(&self, project: &str, sha: &str, stats: bool) -> Result<Value, String> {
        self.check_project_read(project)?;
        let mut query: Query = Vec::new();
        if stats {
            query.push(("stats".into(), "true".into()));
        }
        self.get_json(
            &format!(
                "projects/{}/repository/commits/{sha}",
                encode_segment(project)
            ),
            &query,
        )
        .await
    }

    /// Diff коммита; `full_diff` листает страницы по [`super::handlers::DIFF_PAGE_SIZE`]
    /// неявно — GitLab отдаёт diff коммита постранично только с явным `page`.
    /// Diff коммита; GitLab отдаёт его постранично, `full_diff` листает до конца.
    pub async fn get_commit_diff(
        &self,
        project: &str,
        sha: &str,
        full_diff: bool,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let path = format!(
            "projects/{}/repository/commits/{sha}/diff",
            encode_segment(project)
        );
        let mut all = self.get_array(&path, &Vec::new()).await?;
        if full_diff {
            let mut page = 2;
            loop {
                let query: Query = vec![("page".into(), page.to_string())];
                let diffs = self.get_array(&path, &query).await?;
                let done = diffs.len() < 20;
                all.extend(diffs);
                if done {
                    break;
                }
                page += 1;
            }
        }
        Ok(all)
    }

    pub async fn get_file_blame(
        &self,
        project: &str,
        file_path: &str,
        reference: &str,
        range_start: Option<i64>,
        range_end: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        check_path(file_path)?;
        let mut query: Query = vec![("ref".into(), reference.into())];
        if let (Some(start), Some(end)) = (range_start, range_end) {
            query.push(("range[start]".into(), start.to_string()));
            query.push(("range[end]".into(), end.to_string()));
        }
        self.get_array(
            &format!(
                "projects/{}/repository/files/{}/blame",
                encode_segment(project),
                encode_segment(file_path)
            ),
            &query,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn search_project_code(
        &self,
        project: &str,
        search: &str,
        reference: Option<&str>,
        filename: Option<&str>,
        path: Option<&str>,
        extension: Option<&str>,
        page: Option<i64>,
        per_page: Option<i64>,
    ) -> Result<Vec<Value>, String> {
        self.check_project_read(project)?;
        let mut query: Query = query(&[
            ("scope", Some("blobs")),
            ("search", Some(search)),
            ("ref", reference),
            ("filename", filename),
            ("path", path),
            ("extension", extension),
        ]);
        with_page(&mut query, page, per_page);
        self.get_array(
            &format!("projects/{}/search", encode_segment(project)),
            &query,
        )
        .await
    }
}

/// Непрерывная группа удалений/вставок. Координаты — полуоткрытые, от нуля.
/// Соседние неизменённые строки связываются сдвигом между группами.
#[derive(Debug)]
pub(crate) struct Edit {
    pub old: std::ops::Range<usize>,
    pub new: std::ops::Range<usize>,
}

pub(crate) fn edits(patch: &str) -> Result<Vec<Edit>, String> {
    let mut edits = Vec::new();
    let mut cursor = None;
    let mut expected_end = None;
    let mut group: Option<Edit> = None;
    for row in patch.lines() {
        let marker = row.as_bytes().first().copied();
        if marker == Some(b'\\') {
            continue;
        }
        if !matches!(marker, Some(b'+' | b'-')) {
            if let Some(edit) = group.take() {
                edits.push(edit);
            }
        }
        if let Some(header) = row.strip_prefix("@@ ") {
            let mut fields = header.split_whitespace();
            let mut coordinate = |sign| {
                let field = fields.next()?.strip_prefix(sign)?;
                let (start, count) = field.split_once(',').unwrap_or((field, "1"));
                let start = start.parse::<usize>().ok()?;
                let count = count.parse::<usize>().ok()?;
                let start = if count == 0 {
                    start
                } else {
                    start.checked_sub(1)?
                };
                Some(start..start.checked_add(count)?)
            };
            let old = coordinate('-').ok_or("некорректный диапазон базы")?;
            let new = coordinate('+').ok_or("некорректный диапазон head")?;
            let (last_old, last_new) = cursor.unwrap_or((0, 0));
            if fields.next() != Some("@@")
                || cursor != expected_end
                || old.start < last_old
                || new.start < last_new
                || old.start - last_old != new.start - last_new
            {
                return Err("некорректные границы участков патча".into());
            }
            cursor = Some((old.start, new.start));
            expected_end = Some((old.end, new.end));
            continue;
        }
        let (old, new) = cursor.as_mut().ok_or("нет заголовка hunk")?;
        match marker {
            Some(b'-' | b'+') => {
                let edit = group.get_or_insert_with(|| Edit {
                    old: *old..*old,
                    new: *new..*new,
                });
                if marker == Some(b'-') {
                    *old = old.checked_add(1).ok_or("old overflow")?;
                } else {
                    *new = new.checked_add(1).ok_or("new overflow")?;
                }
                edit.old.end = *old;
                edit.new.end = *new;
            }
            Some(b' ') => {
                *old = old.checked_add(1).ok_or("old overflow")?;
                *new = new.checked_add(1).ok_or("new overflow")?;
            }
            _ => return Err("неизвестная строка патча".into()),
        }
    }
    if let Some(edit) = group {
        edits.push(edit);
    }
    if cursor != expected_end {
        return Err("неполный участок патча".into());
    }
    Ok(edits)
}

/// Позиция строки прошлого head после поправки. Удалённая строка не становится
/// строкой следующей функции; для замены показываем начало нового блока.
pub(crate) fn updated_line(edits: &[Edit], line: usize) -> Option<usize> {
    let index = line.checked_sub(1)?;
    let (mut old, mut new) = (0, 0usize);
    for edit in edits {
        if index < edit.old.start {
            break;
        }
        if edit.old.contains(&index) {
            return (!edit.new.is_empty()).then_some(edit.new.start + 1);
        }
        (old, new) = (edit.old.end, edit.new.end);
    }
    new.checked_add(index.checked_sub(old)?)?.checked_add(1)
}

/// `agr:review-file-context`. Один блок с колонками old/new: контекст пишется
/// один раз. Для цитат сохраняется показанный участок каждой стороны.
pub(crate) fn file_comparison(
    window: &crate::gitlab::tools::FileWindow,
    base: Option<&Value>,
    head: Option<&Value>,
    diff: &Value,
    base_sha: &str,
    head_sha: &str,
) -> Result<Value, String> {
    use crate::gitlab::tools::{text_content, FileSide};
    let old: Vec<_> = base
        .map(text_content)
        .transpose()?
        .unwrap_or("")
        .split_inclusive('\n')
        .collect();
    let new: Vec<_> = head
        .map(text_content)
        .transpose()?
        .unwrap_or("")
        .split_inclusive('\n')
        .collect();
    let on_base = window.side == Some(FileSide::Base) || (window.side.is_none() && head.is_none());
    if (on_base && base.is_none()) || (!on_base && head.is_none()) {
        return Err("у файла нет запрошенной стороны".into());
    }
    let count = if on_base { old.len() } else { new.len() };
    let wanted = window.bounds(count)?;
    let mut edits = match (base, head) {
        (None, _) | (_, None) => vec![Edit {
            old: 0..old.len(),
            new: 0..new.len(),
        }],
        _ => edits(diff["diff"].as_str().ok_or("нет текста патча")?)?,
    };
    edits.push(Edit {
        old: old.len()..old.len(),
        new: new.len()..new.len(),
    });
    let mut rows = String::new();
    let mut current_text = String::new();
    let mut first_head = None;
    let mut last_head = None;
    let mut base_text = String::new();
    let mut first_base = None;
    let mut last_base = None;
    let mut show = |before: Option<usize>, after: Option<usize>, mark: char, text: &str| {
        use std::fmt::Write;
        let number = |n: Option<usize>| n.map(|i| (i + 1).to_string()).unwrap_or_default();
        let _ = writeln!(
            rows,
            "{}\t{}\t{mark}{}",
            number(before),
            number(after),
            text.trim_end_matches('\n')
        );
        if let Some(i) = after {
            first_head.get_or_insert(i + 1);
            last_head = Some(i + 1);
            current_text.push_str(text);
        }
        if let Some(i) = before {
            first_base.get_or_insert(i + 1);
            last_base = Some(i + 1);
            base_text.push_str(text);
        }
    };
    let (mut prev_old, mut prev_new) = (0, 0);
    for edit in edits {
        let unchanged = old.get(prev_old..edit.old.start).ok_or("патч вне базы")?;
        if new.get(prev_new..edit.new.start) != Some(unchanged)
            || edit.old.end > old.len()
            || edit.new.end > new.len()
        {
            return Err("патч и содержимое ревизий расходятся".into());
        }
        let offset = if on_base { prev_old } else { prev_new };
        for (i, line) in unchanged.iter().enumerate() {
            if wanted.contains(&(offset + i)) {
                show(Some(prev_old + i), Some(prev_new + i), ' ', line);
            }
        }
        let selected = if on_base { &edit.old } else { &edit.new };
        let overlaps = if selected.is_empty() {
            wanted.contains(&selected.start) || (wanted.end == count && selected.start == count)
        } else {
            selected.start < wanted.end && wanted.start < selected.end
        };
        if overlaps {
            for i in edit.old.clone() {
                if !on_base || wanted.contains(&i) {
                    show(Some(i), None, '-', old[i]);
                }
            }
            for i in edit.new.clone() {
                if on_base || wanted.contains(&i) {
                    show(None, Some(i), '+', new[i]);
                }
            }
        }
        (prev_old, prev_new) = (edit.old.end, edit.new.end);
    }
    Ok(json!({
        "file_path": diff["new_path"], "old_path": diff["old_path"], "base_sha": base_sha,
        "content_sha256":head.and_then(|f| f.get("content_sha256")), "blob_id": head.and_then(|f| f.get("blob_id")), "commit_id": head_sha, "base_exists": base.is_some(), "head_exists": head.is_some(),
        "start_line": first_head.unwrap_or(1), "end_line": last_head.unwrap_or(0),
        "total_lines": new.len(), "whole_file": current_text.lines().count() == new.len(), "encoding": "utf8", "content": current_text,
        "base_excerpt": {"content_sha256":base.and_then(|f| f.get("content_sha256")), "blob_id":base.and_then(|f| f.get("blob_id")), "file_path":diff["old_path"], "commit_id":base_sha, "encoding":"utf8",
            "start_line":first_base.unwrap_or(1), "end_line":last_base.unwrap_or(0),
            "total_lines":old.len(), "comparison_base":true, "whole_file":base_text.lines().count() == old.len(), "review_head_file":false, "content":base_text},
        "comparison": rows
    }))
}

#[cfg(test)]
mod review_file_tests {
    use super::*;
    use crate::gitlab::tools::{FileSide, FileWindow};

    /// `agr:review-file-context`: номер окна принадлежит выбранной ревизии.
    #[test]
    fn aligns_windows_across_replacements_insertions_and_renames() {
        let base = json!({"encoding":"utf8","content":"one\ntwo\nthree\nfour\n"});
        let head = json!({"encoding":"utf8","content":"zero\none\nchanged\nthree\nfour\n"});
        let patch = json!({"old_path":"old","new_path":"new","diff":"@@ -0,0 +1 @@\n+zero\n@@ -2 +3 @@\n-two\n+changed\n"});
        let window = FileWindow {
            around_line: Some(3),
            radius: Some(0),
            ..Default::default()
        };
        let view = file_comparison(
            &window,
            Some(&base),
            Some(&head),
            &patch,
            "oldSHA",
            "newSHA",
        )
        .unwrap();
        assert_eq!(view["comparison"], "2\t\t-two\n\t3\t+changed\n");
        assert_eq!(view["base_excerpt"]["start_line"], 2);
        assert_eq!(view["start_line"], 3);
        assert_eq!(view["whole_file"], false);
        assert_eq!(
            updated_line(&edits(patch["diff"].as_str().unwrap()).unwrap(), 4),
            Some(5)
        );
        let base_window = FileWindow {
            start_line: Some(3),
            end_line: Some(3),
            side: Some(FileSide::Base),
            ..Default::default()
        };
        let view =
            file_comparison(&base_window, Some(&base), Some(&head), &patch, "a", "b").unwrap();
        assert_eq!(view["comparison"], "3\t4\t three\n");
    }

    /// `agr:review-file-context`: у создания и удаления существует одна сторона.
    #[test]
    fn reads_only_existing_sides_and_rejects_invalid_ranges() {
        let file = json!({"encoding":"utf8","content":"a\nb\n"});
        let patch = json!({"new_path":"p","old_path":"p"});
        let window = FileWindow {
            start_line: Some(2),
            end_line: Some(2),
            ..Default::default()
        };
        let added = file_comparison(&window, None, Some(&file), &patch, "a", "b").unwrap();
        assert_eq!(added["comparison"], "\t2\t+b\n");
        let removed = file_comparison(&window, Some(&file), None, &patch, "a", "b").unwrap();
        assert_eq!(removed["comparison"], "2\t\t-b\n");
        assert_eq!(window.slice(file.clone()).unwrap()["content"], "b\n");
        for bad in [
            FileWindow {
                start_line: Some(1),
                ..Default::default()
            },
            FileWindow {
                around_line: Some(3),
                ..Default::default()
            },
            FileWindow {
                start_line: Some(0),
                end_line: Some(1),
                ..Default::default()
            },
        ] {
            assert!(bad.slice(file.clone()).is_err());
        }
    }
}
