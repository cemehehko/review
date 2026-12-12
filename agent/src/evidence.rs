//! Реестр артефактов прогона (`agr:evidence-seen`): каждый результат инструмента
//! регистрируется и получает id `evN`; evidence в отчёте ссылается только на
//! реальные id, а `файл:строка` проверяется по полученному diff или файлу.
//! Правдоподобный, но не виденный job или строка — отказ валидатора.
//! Охват окна файла определяется полными строками в ответе и длиной исходного blob.
//! Для модели даты источников дополняются явным временем МСК; payload остаётся исходным.

use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub id: String,
    pub tool: String,
    /// Аргументы вызова: по ним код перечитывает источник (`agr:ticket-intake`).
    pub args: Value,
    pub kind: Kind,
    pub payload: Value,
    /// Текст для модели обрезан по лимиту: прочитанным этот результат не считается.
    pub clipped: bool,
    shown_prefix: Option<std::sync::Arc<str>>,
    /// Проект и номер MR из аргументов вызова (`project_id`, `merge_request_iid`): по ним
    /// diff привязывается к ревьюимому MR (`agr:review-coverage`).
    pub mr: Option<(String, String)>,
}

/// MR прогона: только его diff даёт охват.
#[derive(Debug, Clone, Copy)]
pub struct MrScope<'a> {
    pub project: &'a str,
    pub project_id: &'a str,
    pub iid: &'a str,
}

impl MrScope<'_> {
    /// `project_id` вызова называет проект прогона (путь, в том числе с `%2F`, или числовой id)
    /// и тот же MR.
    fn matches(&self, project: &str, iid: &str) -> bool {
        let project = project.trim().replace("%2F", "/").replace("%2f", "/");
        (project.eq_ignore_ascii_case(self.project) || project == self.project_id) && iid.trim() == self.iid
    }
}

fn arg_text(args: &Value, key: &str) -> Option<String> {
    match args.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `get_merge_request` и версии diff: знает diff_refs и строки diff.
    MrMeta,
    /// Diff одного или нескольких файлов: строки diff с номерами.
    Diff,
    /// Патч между головами MR. Только новая сторона относится к проверяемому файлу.
    PushDiff,
    /// Содержимое файла по пути и ref: строки файла.
    FileContent {
        path: String,
        reference: String,
    },
    /// Коммиты: список SHA.
    Commits,
    /// Обсуждения MR: id обсуждений и авторов.
    Discussions,
    /// Страницы и задачи внешних систем.
    Wiki,
    Other,
}

impl Artifact {
    /// `agr:review-reactions`: в перепроверке считаются прочитанные строки актуальной
    /// версии или результат чтения CI. Наличие одного имени файла в карте diff недостаточно.
    pub(crate) fn supports_inspection(&self, head: &str) -> bool {
        match &self.kind {
            Kind::FileContent { .. } => self.payload["review_head_file"] == true
                && file_lines(&self.payload).is_some_and(|lines| lines > 0),
            Kind::Diff => {
                let on_head = match self.tool.as_str() {
                    "get_commit_diff" => self.args["sha"].as_str().is_some_and(|pin| crate::run::matches_head(pin, head)),
                    "get_branch_diffs" => self.payload["commit"]["id"].as_str()
                        .or(self.args["to"].as_str()).is_some_and(|pin| crate::run::matches_head(pin, head)),
                    // MR и проект в вызовах чтения проверяет диспетчер треда.
                    _ => true,
                };
                on_head && diffs_of(&self.payload).iter().any(|row|
                    row["diff"].as_str().is_some_and(|patch| !patch.is_empty()))
            }
            _ => match self.tool.as_str() {
                "get_job_artifact_file" | "get_pipeline_job_output" =>
                    self.payload.as_str().is_some_and(|text| !text.trim().is_empty()),
                "get_pipeline_test_report" | "get_pipeline_test_report_summary" =>
                    self.payload.is_object() && self.payload.get("error").is_none(),
                "list_pipeline_jobs" => self.payload.as_array().is_some_and(|jobs|
                    jobs.iter().any(|job| job["status"].is_string()
                        && job["commit"]["id"].as_str().or(job["pipeline"]["sha"].as_str()) == Some(head))),
                _ => false,
            },
        }
    }

    pub fn first_line(&self) -> u64 {
        self.payload["start_line"].as_u64().unwrap_or(1)
    }

    fn whole_file(&self) -> bool {
        !self.clipped
            && self.payload["encoding"] != "base64"
            && self.payload["encoding"] != "binary"
            && self.payload["whole_file"] != false
            && self.payload["review_head_file"] != false
    }

    fn shown_file(&self, head: &str, base: &str) -> Option<ReadSpan> {
        if !matches!(self.kind, Kind::FileContent { .. }) { return None; }
        let mut span = ReadSpan::file(&self.payload, head, base)?;
        if self.clipped {
            let prefix = self.shown_prefix.as_deref()?;
            let shown = if self.payload["comparison"].is_string() || self.payload["comparison_base"] == true {
                let (_, rows) = prefix.split_once("old\tnew\tизменение\n")?;
                let column = usize::from(span.side == "head");
                rows.lines().filter(|row| row.split('\t').nth(column)
                    .is_some_and(|field| field.parse::<u64>().is_ok())).count()
            } else {
                let marker = format!("───── content {} ─────\n", span.path);
                prefix.split_once(&marker)?.1.lines().count()
            };
            if shown == 0 { return None; }
            span.end = span.end.min(span.start.checked_add(shown as u64 - 1)?);
            span.whole = false;
            span.clipped = true;
        }
        Some(span)
    }

    pub fn file_location(&self, path: &str, line: u64) -> LineSeen {
        if self.clipped || line == 0 || self.payload["review_project_file"] == false {
            return LineSeen::NotSeen;
        }
        if matches!(&self.kind, Kind::FileContent { path: p, .. } if p == path)
            && line >= self.first_line()
            && file_lines(&self.payload).is_some_and(|count| line - self.first_line() < count)
        {
            return LineSeen::InFile;
        }
        LineSeen::NotSeen
    }

    /// Короткое описание источника для читателя тикета: инструмент и ключевые аргументы.
    pub fn describe(&self) -> String {
        const KEYS: &[&str] = &[
            "project_id", "project", "path", "file_path", "ref", "merge_request_iid", "iid",
            "issue_id", "pipeline_id", "job_id", "title", "branch_name", "sha",
        ];
        let mut parts = vec![self.tool.clone()];
        for key in KEYS {
            match self.args.get(*key) {
                Some(Value::String(v)) if !v.is_empty() => parts.push(format!("{key}={v}")),
                Some(Value::Number(v)) => parts.push(format!("{key}={v}")),
                _ => {}
            }
        }
        // Разные чтения одного MR или проекта различаются файлами и поисковым запросом.
        if let Some(Value::String(query)) = self.args.get("search") {
            parts.push(format!("search={query}"));
        }
        if let Some(Value::Array(paths)) = self.args.get("file_paths") {
            let names: Vec<&str> = paths.iter().filter_map(Value::as_str).take(4).collect();
            if !names.is_empty() {
                let more = paths.len().saturating_sub(names.len());
                parts.push(format!("file_paths={}{}", names.join(","), if more > 0 { format!(" +{more}") } else { String::new() }));
            }
        }
        parts.join(" ")
    }

    /// Поля источника, изменение которых за время прогона делает прочитанное устаревшим.
    /// Только то, что код способен перечитать тем же вызовом: MR и пайплайн.
    pub fn volatile_fields(&self) -> &'static [&'static str] {
        match self.tool.as_str() {
            "get_merge_request" => &["sha", "state", "has_conflicts", "detailed_merge_status"],
            "get_pipeline" => &["status", "sha"],
            _ => &[],
        }
    }
}

/// Сравнение прочитанного и текущего: пусто — совпало, иначе строки «поле: было → стало».
pub fn drift(old: &Value, new: &Value, fields: &[&str]) -> Vec<String> {
    fields
        .iter()
        .filter_map(|field| {
            let (a, b) = (old.get(*field)?, new.get(*field)?);
            (a != b).then(|| format!("{field}: {} → {}", plain(a), plain(b)))
        })
        .collect()
}

fn plain(value: &Value) -> String {
    match value {
        Value::String(s) => s.chars().take(12).collect(),
        other => other.to_string(),
    }
}

/// Сколько из изменённых файлов MR прочитано (`agr:review-coverage`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct DiffCoverage {
    /// Изменённых файлов в MR.
    pub files: usize,
    /// Прочитано целиком.
    pub read: usize,
    /// Пути из read_files, подтверждённые прежним просмотром вместо чтения в этом прогоне.
    pub previously_full: Vec<String>,
    /// Не читались и не требуются: lock-файл, сгенерированный, минифицированный или бинарный по
    /// расширению (`is_generated_path`; имена в сводке не показываются, только счётчик).
    pub skipped: Vec<String>,
    /// Не прочитаны или прочитаны не целиком.
    pub missing: Vec<String>,
    pub ranged_files: Vec<String>,
    pub line_gaps: BTreeMap<String, Vec<(u64, u64)>>,
    /// Пути прочитанных файлов (в этом прогоне и унаследованные): основа охвата следующего ревью.
    pub read_files: Vec<String>,
    /// Сколько из `read` унаследовано от прошлого ревью этого MR.
    pub inherited: usize,
}

impl DiffCoverage {
    /// Разбивка охвата для заметки GitLab и сводки в чате (`agr:review-coverage`).
    pub fn described_counts(&self) -> String {
        if self.inherited == 0 {
            return format!("{} из {} файлов", self.read, self.files);
        }
        format!(
            "в этом ревью прочитано {} из {} файлов, ещё {} — в прошлом ревью",
            self.read - self.inherited,
            self.files,
            self.inherited
        )
    }

    /// Повторное ревью MR (`agr:review-coverage`): файл, прочитанный целиком в прошлом ревью и не
    /// менявшийся с тех пор, считается прочитанным — иначе небольшой пуш после полного ревью
    /// давал бы «неполный охват», хотя MR целиком уже прочитан.
    pub fn inherit(&mut self, inherited: &std::collections::BTreeSet<String>) {
        let (carried, still): (Vec<String>, Vec<String>) =
            std::mem::take(&mut self.missing).into_iter().partition(|path| inherited.contains(path));
        for path in &carried {
            self.line_gaps.remove(path);
        }
        self.missing = still;
        self.read += carried.len();
        self.inherited += carried.len();
        self.previously_full.extend(carried.iter().cloned());
        self.read_files.extend(carried);
    }

    /// В коротком списке сначала показываем файлы с известными промежутками для дочитывания.
    pub fn missing_preview(&self, limit: usize) -> Vec<String> {
        self.missing.iter().filter(|p| self.line_gaps.contains_key(*p))
            .chain(self.missing.iter().filter(|p| !self.line_gaps.contains_key(*p)))
            .take(limit).map(|p| self.missing_label(p)).collect()
    }

    /// Путь и известные пробелы в строках.
    pub fn missing_label(&self, path: &str) -> String {
        let path_label = crate::style::code(path);
        match self.line_gaps.get(path) {
            Some(gaps) => format!("{path_label} (строки {})", gaps.iter()
                .map(|(a, b)| format!("{a}–{b}")).collect::<Vec<_>>().join(", ")),
            None => path_label,
        }
    }

    pub fn is_full(&self) -> bool {
        self.files > 0 && self.missing.is_empty()
    }
}

/// Lock-файлы, минифицированные и бинарные (индексы, картинки, архивы, документы Office, шрифты, базы):
/// читать их построчно не требуется или невозможно, охват их не требует.
pub(crate) fn is_generated_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    const NAMES: &[&str] = &[
        "Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
        "composer.lock", "Gemfile.lock", "go.sum", "uv.lock", "gradle.lockfile",
    ];
    const BINARY: &[&str] = &[
        "bin", "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "pdf", "zip", "gz", "tgz", "tar", "7z", "xz",
        "jar", "class", "wasm", "so", "dylib", "dll", "exe", "woff", "woff2", "ttf", "otf", "eot", "sqlite",
        "sqlite3", "db", "mp3", "mp4", "mov", "avi", "onnx", "pkl", "bz2", "rar", "zst", "lz4", "cab", "iso", "dmg",
        "deb", "rpm", "apk", "pyc", "pyd", "o", "a", "lib", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods",
        "svgz", "tif", "tiff", "heic", "flac", "wav", "ogg", "mkv", "webm",
    ];
    let extension = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    NAMES.contains(&name)
        || name.ends_with(".min.js")
        || name.ends_with(".min.css")
        || name.ends_with(".lock")
        || extension.is_some_and(|e| BINARY.contains(&e.as_str()))
}

/// Где строка относительно полученного diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineSeen {
    /// Строка новой версии файла в diff: заметку можно поставить к строке.
    DiffNew,
    /// Строка старой версии (удалённая): заметка к old_line.
    DiffOld,
    /// Строки нет в diff, но она есть в прочитанном файле: общий комментарий.
    InFile,
    NotSeen,
}

/// Метаданные чтения, переносимые между диалогами. Номера ev принадлежат только диалогу.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ReadSpan {
    pub review_id: String,
    pub path: String,
    pub revision: String,
    pub side: String,
    pub content_id: String,
    pub start: u64,
    pub end: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<u64>,
    pub whole: bool,
    pub clipped: bool,
    pub findings: Vec<usize>,
}

impl ReadSpan {
    pub(crate) fn file(payload: &Value, head: &str, base: &str) -> Option<Self> {
        let revision = payload["commit_id"].as_str()?;
        let side = if revision == head {
            "head"
        } else if revision == base {
            "base"
        } else {
            return None;
        };
        let text = payload["content"].as_str()?;
        if payload["encoding"] != "utf8" || payload["review_project_file"] == false {
            return None;
        }
        let start = payload["start_line"].as_u64().unwrap_or(1);
        let end = start
            .checked_add(text.lines().count() as u64)?
            .checked_sub(1)?;
        Some(Self {
            review_id: String::new(),
            path: payload["file_path"].as_str()?.into(),
            revision: revision.into(),
            side: side.into(),
            content_id: payload["blob_id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    payload["content_sha256"]
                        .as_str()
                        .map(|hash| format!("sha256:{hash}"))
                })
                .unwrap_or_else(|| format!("excerpt:{}", crate::sha256_hex(text))),
            start,
            end,
            total_lines: payload["total_lines"].as_u64(),
            whole: payload["whole_file"] != false,
            clipped: false,
            findings: Vec::new(),
        })
    }

    pub fn contains(&self, requested: &Self) -> bool {
        !self.clipped
            && self.path == requested.path
            && self.side == requested.side
            && self.content_id == requested.content_id
            && self.start <= requested.start
            && self.end >= requested.end
            && (!requested.whole || self.whole)
    }
}

/// `agr:review-coverage`: фактически показанные файловые окна по источнику.
pub(crate) fn file_windows(current: Vec<ReadSpan>, verified: &[ReadSpan], plan_id: &str) -> Value {
    let mut files = BTreeMap::new();
    for (span, index) in current.iter().map(|s| (s, 0)).chain(
        verified.iter().map(|s| (s, usize::from(s.review_id != plan_id)))
    ) {
        let key = (&span.path, &span.side, &span.revision);
        let windows = files.entry(key).or_insert_with(|| [Vec::new(), Vec::new()]);
        windows[index].push((span.start, span.end));
    }
    let mut result = Vec::new();
    for ((path, side, revision), windows) in files {
        let [current, previous] = windows.map(|mut ranges| {
            ranges.sort_unstable();
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for (start, end) in ranges {
                if let Some(last) = merged.last_mut().filter(|last| start <= last.1.saturating_add(1)) {
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            merged
        });
        result.push(serde_json::json!({"path":path,"side":side,"revision":revision,"current":current,"previous":previous}));
    }
    Value::Array(result)
}

/// Все окна уже привязаны к одному пути, стороне и неизменяемой ревизии.
fn uncovered_lines(spans: &[&ReadSpan]) -> Option<Vec<(u64, u64)>> {
    let total = spans.iter().find_map(|r| r.total_lines)?;
    let mut ranges = Vec::new();
    for span in spans {
        if span.total_lines != Some(total) || span.start == 0 || span.end > total { return None; }
        if span.end >= span.start { ranges.push((span.start, span.end)); }
    }
    ranges.sort_unstable();
    let mut gaps = Vec::new();
    let mut covered = 0;
    for (start, end) in ranges {
        if start - 1 > covered { gaps.push((covered + 1, start - 1)); }
        covered = covered.max(end);
    }
    if covered < total { gaps.push((covered + 1, total)); }
    Some(gaps)
}

#[derive(Default, Clone)]
pub struct Registry {
    pub items: Vec<Artifact>,
}

impl Registry {
    pub fn register(&mut self, tool: &str, args: &Value, payload: Value) -> String {
        let id = format!("ev{}", self.items.len() + 1);
        let kind = classify(tool, args, &payload);
        self.items.push(Artifact {
            id: id.clone(),
            tool: tool.to_string(),
            args: args.clone(),
            kind,
            payload,
            clipped: false,
            mr: arg_text(args, "project_id").zip(arg_text(args, "merge_request_iid")),
            shown_prefix: None,
        });
        id
    }

    /// Результат показан модели обрезанным (`agr:review-coverage`).
    pub fn mark_clipped(&mut self, id: &str) {
        if let Some(item) = self.items.iter_mut().find(|item| item.id == id) {
            item.clipped = true;
        }
    }

    pub fn record_clipped_prefix(&mut self, id: &str, prefix: std::sync::Arc<str>) {
        if let Some(item) = self.items.iter_mut().find(|item| item.id == id) {
            item.clipped = true;
            item.shown_prefix = Some(prefix);
        }
    }

    pub fn matching_file(&self, wanted: &ReadSpan, head: &str, base: &str) -> Option<&str> {
        self.items
            .iter()
            .find(|item| {
                if item.clipped {
                    return false;
                }
                match &item.kind {
                    Kind::FileContent { .. } => ReadSpan::file(&item.payload, head, base)
                        .is_some_and(|span| span.contains(wanted)),
                    Kind::PushDiff
                        if !wanted.whole
                            && wanted.side == "head"
                            && item.args["to"] == wanted.revision =>
                    {
                        diffs_of(&item.payload).into_iter().any(|d| {
                            d["new_path"] == wanted.path
                                && (wanted.start..=wanted.end)
                                    .all(|line| hunk_covers(d, line, Side::New))
                        })
                    }
                    _ => false,
                }
            })
            .map(|item| item.id.as_str())
    }

    pub fn file_reads(&self, head: &str, base: &str) -> Vec<ReadSpan> {
        self.items.iter().filter_map(|item| item.shown_file(head, base)).collect()
    }

    pub fn review_reads(
        &self,
        head: &str,
        base: &str,
        comments: &[crate::review::Comment],
    ) -> Vec<ReadSpan> {
        let mut reads = Vec::new();
        for item in &self.items {
            let from = reads.len();
            if matches!(item.kind, Kind::FileContent { .. }) {
                let Some(span) = item.shown_file(head, base) else { continue };
                reads.push(span);
            } else if matches!(
                item.tool.as_str(),
                "get_merge_request_file_diff"
                    | "list_merge_request_diffs"
                    | "review_push_diff"
                    | "get_branch_diffs"
            ) {
                let (old_side, old_revision) = if item.kind == Kind::PushDiff {
                    ("previous_head", item.args["from"].as_str().unwrap_or(""))
                } else {
                    ("base", base)
                };
                for diff in diffs_of(&item.payload) {
                    let Some(patch) = diff["diff"].as_str() else {
                        continue;
                    };
                    if diff["error"].is_string() {
                        continue;
                    }
                    // Хеш относится к патчу. Он никогда не сравнивается с blob_id файла.
                    let content_id = format!("patch:{}", crate::sha256_hex(patch));
                    let shown = if item.clipped {
                        let path = diff["new_path"].as_str().unwrap_or("");
                        let marker = format!("───── diff {path} ─────\n");
                        let end = format!("───── конец diff {path} ─────");
                        item.shown_prefix
                            .as_deref()
                            .and_then(|prefix| prefix.split_once(&marker))
                            .map(|(_, text)| text.split_once(&end).map_or(text, |(patch, _)| patch))
                            .unwrap_or("")
                    } else {
                        patch
                    };
                    for (n, hunk) in shown.split("\n@@ ").enumerate() {
                        let (header, rows) = hunk.split_once('\n').unwrap_or((hunk, ""));
                        let header = if n == 0 {
                            header.to_owned()
                        } else {
                            format!("@@ {header}")
                        };
                        if !header.starts_with("@@ ") {
                            continue;
                        }
                        let (old, new) = parse_hunk_header(&header);
                        for (side, revision, path, start, marker) in [
                            (old_side, old_revision, "old_path", old, b'-'),
                            ("head", head, "new_path", new, b'+'),
                        ] {
                            let count = rows
                                .lines()
                                .filter_map(|line| line.as_bytes().first())
                                .filter(|c| **c == b' ' || **c == marker)
                                .count() as u64;
                            if count == 0 {
                                continue;
                            }
                            let Some(path) = diff[path].as_str() else {
                                continue;
                            };
                            reads.push(ReadSpan {
                                review_id: String::new(),
                                path: path.into(),
                                revision: revision.into(),
                                side: side.into(),
                                content_id: content_id.clone(),
                                start,
                                end: start + count - 1,
                                total_lines: None,
                                whole: false,
                                clipped: diff["too_large"] == true || diff["collapsed"] == true,
                                findings: vec![],
                            });
                        }
                    }
                }
            }
            for span in &mut reads[from..] {
                span.clipped |= item.clipped;
                span.findings = comments
                    .iter()
                    .enumerate()
                    .filter(|(_, comment)| {
                        comment.file == span.path
                            && (span.start..=span.end).contains(&comment.line)
                            && comment.evidence.split('#').next() == Some(item.id.as_str())
                    })
                    .map(|(index, _)| index)
                    .collect();
            }
        }
        reads
    }

    /// Прочитан ли весь diff MR (`agr:review-coverage`). `changed` — пути изменённых
    /// файлов от GitLab. Файл прочитан, если прогон получил его diff целиком: без
    /// ошибки, без `too_large`/`collapsed` и без обрезки текста для модели (или прочитал
    /// файл целиком). Lock-файлы, сгенерированные и бинарные (по расширению) файлы читать не
    /// обязательно; текстовый файл с «бинарным» расширением тоже попадёт в `skipped` — известное
    /// ограничение определения по расширению. Окна истории с `plan_id` этого прогона входят
    /// в его собственное чтение. При `None` все окна истории относятся к прошлым проходам.
    pub fn diff_coverage(&self, changed: &[Value], head_sha: &str, base: &str, scope: &MrScope, history: &[ReadSpan], plan_id: Option<&str>) -> DiffCoverage {
        let current = self.file_reads(head_sha, base);
        let mut coverage = DiffCoverage { files: changed.len(), ..DiffCoverage::default() };
        for row in changed {
            let Some(path) = row["new_path"].as_str() else { continue };
            let deleted = row["deleted_file"] == true;
            let source_path = if deleted { row["old_path"].as_str().unwrap_or(path) } else { path };
            let (side, revision) = if deleted { ("base", base) } else { ("head", head_sha) };
            let mut generated = is_generated_path(path);
            let mut read = false;
            for item in &self.items {
                if item.kind != Kind::Diff {
                    let verified_file = matches!(&item.kind, Kind::FileContent { path: p, reference }
                        if !deleted && p == path && item.whole_file() && item.payload["review_project_file"] != false && is_revision(reference, head_sha));
                    let deleted_file = matches!(&item.kind, Kind::FileContent { path: p, reference } if deleted && p == source_path && !base.is_empty() && reference == base)
                        && !item.clipped && item.payload["complete_deletion"] == true;
                    if verified_file || deleted_file {
                        read = true;
                    }
                    continue;
                }
                // Только diff самого MR: diff коммита или ветки показывает не весь MR (например,
                // последний коммит, трогающий те же файлы) и охвата не даёт.
                if !matches!(item.tool.as_str(), "get_merge_request_file_diff" | "list_merge_request_diffs") {
                    continue;
                }
                // И только diff этого MR этого проекта: чужой MR серии с теми же путями охвата не даёт.
                if !item.mr.as_ref().is_some_and(|(project, iid)| scope.matches(project, iid)) {
                    continue;
                }
                for diff in diffs_of(&item.payload) {
                    if diff.get("new_path").and_then(Value::as_str) != Some(path) {
                        continue;
                    }
                    if diff.get("generated_file").and_then(Value::as_bool) == Some(true) {
                        generated = true;
                    }
                    let partial = ["too_large", "collapsed"]
                        .iter()
                        .any(|key| diff.get(*key).and_then(Value::as_bool) == Some(true));
                    if diff["diff"].is_string() && diff.get("error").is_none() && !partial && !item.clipped {
                        read = true;
                    }
                }
            }
            let mut inherited = false;
            if !read && !generated && !revision.is_empty() {
                let same_file = |r: &&ReadSpan| r.path == source_path && r.side == side && r.revision == revision;
                let mut direct: Vec<_> = current.iter().filter(same_file).collect();
                let mut previous = Vec::new();
                for span in history.iter().filter(same_file) {
                    if Some(span.review_id.as_str()) == plan_id {
                        direct.push(span);
                    } else {
                        previous.push(span);
                    }
                }
                let mut spans = direct.clone();
                spans.extend(previous);
                if let Some(gaps) = uncovered_lines(&spans) {
                    if gaps.is_empty() {
                        read = true;
                        coverage.ranged_files.push(path.to_owned());
                        inherited = !uncovered_lines(&direct).is_some_and(|g| g.is_empty());
                    } else {
                        coverage.line_gaps.insert(path.to_owned(), gaps);
                    }
                }
            }
            if read {
                if inherited {
                    coverage.inherited += 1;
                    coverage.previously_full.push(path.to_owned());
                }
                coverage.read += 1;
                coverage.read_files.push(path.to_owned());
            } else if generated {
                coverage.skipped.push(path.to_owned());
            } else {
                coverage.missing.push(path.to_owned());
            }
        }
        coverage
    }

    /// Пути изменённых файлов из последнего результата `list_merge_request_changed_files`
    /// (`agr:review-coverage`); `None` — прогон такого списка не получал.
    pub fn changed_files(&self) -> Option<Vec<String>> {
        let item = self.items.iter().rev().find(|item| item.tool == "list_merge_request_changed_files")?;
        changed_paths(&item.payload)
    }

    pub fn get(&self, id: &str) -> Option<&Artifact> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Ссылки `[evN]` в тексте итога по тикету (`agr:ticket-intake`): порядок появления,
    /// без повторов. `Err` — номера, которых в этом прогоне не было.
    pub fn cited(&self, text: &str) -> Result<Vec<String>, Vec<String>> {
        let mut ids: Vec<String> = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("[ev") {
            let tail = &rest[start + 3..];
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() && tail[digits.len()..].starts_with(']') {
                let id = format!("ev{digits}");
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            rest = &rest[start + 3..];
        }
        let unknown: Vec<String> = ids.iter().filter(|id| self.get(id).is_none()).cloned().collect();
        if unknown.is_empty() {
            Ok(ids)
        } else {
            Err(unknown)
        }
    }

    pub fn mr_meta(&self) -> Option<&Artifact> {
        self.items.iter().find(|item| item.kind == Kind::MrMeta)
    }

    /// Коммит получен в этом прогоне (`agr:review-validator`).
    pub fn commit_seen(&self, sha: &str) -> bool {
        self.items.iter().any(|item| match &item.kind {
            Kind::Commits => item.payload.as_array().is_some_and(|list| {
                list.iter()
                    .any(|commit| commit.get("id") == Some(&Value::String(sha.into())))
            }),
            Kind::Diff | Kind::MrMeta => false,
            _ => false,
        }) || sha.is_empty()
    }

    /// Соглашение прочитано (`agr:review-conventions`).
    pub fn file_seen(&self, path: &str) -> bool {
        self.items
            .iter()
            .any(|item| matches!(&item.kind, Kind::FileContent { path: p, .. } if p == path))
    }

    /// Уже показанный diff MR, в котором есть координата новой стороны.
    pub fn mr_diff_at(&self, path: &str, line: u64) -> Option<&str> {
        self.items.iter()
            .filter(|item| item.tool == "get_merge_request_file_diff" && !item.clipped)
            .find(|item| diffs_of(&item.payload).into_iter().any(|diff|
                diff["new_path"] == path && hunk_covers(diff, line, Side::New)))
            .map(|item| item.id.as_str())
    }

    /// Строка есть в полученной версии diff или файла.
    pub fn line_seen(&self, path: &str, line: u64) -> LineSeen {
        let mut best = LineSeen::NotSeen;
        for item in self.items.iter().filter(|item| !item.clipped) {
            match &item.kind {
                Kind::Diff => {
                    for diff in diffs_of(&item.payload) {
                        let new_path = diff
                            .get("new_path")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let old_path = diff
                            .get("old_path")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if new_path == path && hunk_covers(diff, line, Side::New) {
                            return LineSeen::DiffNew;
                        }
                        if old_path == path && hunk_covers(diff, line, Side::Old) {
                            best = LineSeen::DiffOld;
                        }
                    }
                }
                Kind::PushDiff
                    if best == LineSeen::NotSeen
                        && diffs_of(&item.payload)
                            .iter()
                            .any(|d| d["new_path"] == path && hunk_covers(d, line, Side::New)) =>
                {
                    best = LineSeen::InFile
                }
                Kind::FileContent { .. } => {
                    let seen = item.file_location(path, line);
                    if seen == LineSeen::DiffOld || (best == LineSeen::NotSeen && seen == LineSeen::InFile) { best = seen; }
                }
                _ => {}
            }
        }
        best
    }

    /// Свидетельство окна принадлежит конкретной версии и диапазону. Другая
    /// запись с тем же путём не расширяет показанный модели фрагмент.
    pub fn location_for_evidence(&self, evidence: &str, path: &str, line: u64) -> LineSeen {
        let id = evidence.split(['#', ' ', ':']).next().unwrap_or_default();
        if let Some(item) = self.get(id) {
            if item.clipped {
                return LineSeen::NotSeen;
            }
            if item.kind == Kind::PushDiff {
                return if diffs_of(&item.payload)
                    .iter()
                    .any(|d| d["new_path"] == path && hunk_covers(d, line, Side::New))
                {
                    LineSeen::InFile
                } else {
                    LineSeen::NotSeen
                };
            }
            if matches!(item.kind, Kind::FileContent { .. })
                && (item.payload.get("review_head_file").is_some()
                    || item.payload.get("start_line").is_some())
            {
                let seen = item.file_location(path, line);
                if seen == LineSeen::NotSeen || item.payload["review_head_file"] == false {
                    return seen;
                }
                return if self.line_seen(path, line) == LineSeen::DiffNew {
                    LineSeen::DiffNew
                } else {
                    seen
                };
            }
        }
        self.line_seen(path, line)
    }

    /// Позиция для свидетельства с базовой стороны. Расстояние сравнивается по старым
    /// номерам строк, а оба пути и номер контекстной строки берутся из того же hunk.
    pub fn nearest_base_position(&self, path: &str, target: u64) -> Option<(u64, Value)> {
        let mut best: Option<(u64, Value)> = None;
        for item in self.items.iter().filter(|a| a.kind == Kind::Diff && !a.clipped) {
            for diff in diffs_of(&item.payload) {
                if diff["old_path"] != path { continue; }
                let mut coordinates = None;
                for line in diff["diff"].as_str().unwrap_or("").lines() {
                    if line.starts_with("@@") {
                        coordinates = Some(parse_hunk_header(line));
                        continue;
                    }
                    let Some((old, new)) = coordinates else { continue; };
                    let marker = line.as_bytes().first();
                    if marker == Some(&b'+') { coordinates = Some((old, new + 1)); continue; }
                    if !matches!(marker, Some(b'-' | b' ')) { continue; }
                    let context = marker == Some(&b' ');
                    coordinates = Some((old + 1, new + u64::from(context)));
                    if best.as_ref().is_some_and(|(n, _)| n.abs_diff(target) <= old.abs_diff(target)) { continue; }
                    let mut position = serde_json::json!({"old_path":path,"new_path":diff["new_path"].as_str().unwrap_or(path),"old_line":old});
                    if context { position["new_line"] = Value::from(new); }
                    if old == target { return Some((old, position)); }
                    best = Some((old, position));
                }
            }
        }
        best
    }

    /// Номер старой стороны для контекстной строки: заметке на контекст нужны
    /// оба номера (`old_line` и `new_line`), иначе GitLab отвечает 400.
    pub fn old_line_of(&self, path: &str, new_line_target: u64) -> Option<u64> {
        for item in self.items.iter().filter(|item| !item.clipped) {
            if item.kind != Kind::Diff {
                continue;
            }
            for diff in diffs_of(&item.payload) {
                if diff.get("new_path").and_then(Value::as_str) != Some(path) {
                    continue;
                }
                let Some(text) = diff.get("diff").and_then(Value::as_str) else {
                    continue;
                };
                let mut current: Option<(u64, u64)> = None;
                for raw in text.lines() {
                    if raw.starts_with("\\") {
                        continue;
                    }
                    if raw.starts_with("@@") {
                        current = Some(parse_hunk_header(raw));
                        continue;
                    }
                    let Some((old_line, new_line)) = current else {
                        continue;
                    };
                    let marker = raw.chars().next().unwrap_or(' ');
                    if marker != '+' && marker != '-' && new_line == new_line_target {
                        return Some(old_line);
                    }
                    current = Some(match marker {
                        '+' => (old_line, new_line + 1),
                        '-' => (old_line + 1, new_line),
                        _ => (old_line + 1, new_line + 1),
                    });
                }
            }
        }
        None
    }

    /// Ближайшая к указанной строка новой стороны diff этого файла: заметку
    /// можно привязать к видимой в diff строке, когда точная строка вне hunk
    /// (`agr:review-line-position`, решение пользователя).
    pub fn nearest_diff_line(&self, path: &str, line: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        for item in self.items.iter().filter(|item| !item.clipped) {
            if item.kind != Kind::Diff {
                continue;
            }
            for diff in diffs_of(&item.payload) {
                if diff.get("new_path").and_then(Value::as_str) != Some(path) {
                    continue;
                }
                for candidate in covered_new_lines(diff) {
                    if best.is_none_or(|current| candidate.abs_diff(line) < current.abs_diff(line))
                    {
                        best = Some(candidate);
                    }
                }
            }
        }
        best
    }

    /// Путь встречался в прогоне: в diff, прочитанном файле или любом другом
    /// результате (дерево, поиск, список изменённых файлов). Сравнение по
    /// суффиксу: модель часто называет файл без каталога.
    pub fn path_seen(&self, path: &str) -> bool {
        let suffix = format!("/{path}");
        self.items.iter().any(|item| match &item.kind {
            Kind::Diff => diffs_of(&item.payload).iter().any(|diff| {
                ["new_path", "old_path"].iter().any(|key| {
                    diff.get(*key)
                        .and_then(Value::as_str)
                        .is_some_and(|p| p == path || p.ends_with(&suffix))
                })
            }),
            Kind::FileContent { path: p, .. } => p == path || p.ends_with(&suffix),
            _ => item.payload.to_string().contains(path),
        })
    }

    /// Файл целиком, если прогон его видел полностью: прочитанное содержимое
    /// либо diff нового файла (он и есть весь файл). Частичный hunk — `None`:
    /// отсутствие имени в нём ничего не доказывает.
    pub fn complete_text(&self, path: &str) -> Option<String> {
        let suffix = format!("/{path}");
        for item in self.items.iter().filter(|item| !item.clipped) {
            match &item.kind {
                Kind::FileContent { path: p, .. } if item.whole_file() && (p == path || p.ends_with(&suffix)) => {
                    if let Some(text) = item
                        .payload
                        .as_str()
                        .or_else(|| item.payload.get("content").and_then(Value::as_str))
                    {
                        return Some(text.to_string());
                    }
                }
                Kind::Diff => {
                    for diff in diffs_of(&item.payload) {
                        let new_path = diff
                            .get("new_path")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if diff.get("new_file").and_then(Value::as_bool) == Some(true)
                            && (new_path == path || new_path.ends_with(&suffix))
                        {
                            if let Some(text) = diff.get("diff").and_then(Value::as_str) {
                                return Some(text.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Тексты, которые модель реально получила (`agr:review-validator`, проверка
    /// названных имён). Сырой diff включает строки на `-`: верный факт про
    /// удалённое имя не должен стать предположением. Фрагменты поиска
    /// (`data`) засчитываются. Обрезанный артефакт даёт только `shown_prefix` —
    /// то, что ушло модели, а не полный payload из реестра.
    pub fn seen_texts(&self) -> Vec<String> {
        let mut texts = Vec::new();
        for item in &self.items {
            if item.clipped {
                if let Some(prefix) = item.shown_prefix.as_deref() {
                    texts.push(prefix.to_owned());
                }
                continue;
            }
            // Страницы внешних систем — текст целиком; у остальных только поля с кодом.
            let external = item.kind == Kind::Wiki
                || ["jira_", "confluence_", "wiki_", "lookup"].iter().any(|prefix| item.tool.starts_with(prefix));
            collect_text(&item.payload, external, &mut texts);
        }
        texts
    }

    /// Прочитанные файлы C/C++ и новая сторона их diff: из них ищутся определения
    /// типов. Строки на `-` и фрагменты поиска сюда не входят.
    pub fn definition_texts(&self, head: &str, base: &str) -> Vec<DefinitionText> {
        let mut found = Vec::new();
        for item in &self.items {
            match &item.kind {
                Kind::FileContent { path, .. } => {
                    let own = item.payload["review_project_file"] != false;
                    let revision = item.payload["commit_id"].as_str().unwrap_or_default();
                    let side = if own && !base.is_empty() && revision == base {
                        DefSide::Base
                    } else if own && !head.is_empty() && revision == head {
                        DefSide::Head
                    } else {
                        DefSide::Other
                    };
                    let text = if item.clipped {
                        let file = item.payload["file_path"].as_str().unwrap_or(path);
                        let marker = format!("───── content {file} ─────\n");
                        item.shown_prefix.as_deref()
                            .and_then(|prefix| prefix.split_once(&marker))
                            .map(|(_, rest)| rest.to_owned())
                    } else if item.payload["encoding"] == "utf8" || item.payload["encoding"].is_null() {
                        item.payload.get("content").and_then(Value::as_str)
                            .or_else(|| item.payload.as_str()).map(str::to_owned)
                    } else {
                        None
                    };
                    if let Some(text) = text {
                        found.push(DefinitionText { path: path.clone(), side, text });
                    }
                }
                Kind::Diff if !item.clipped => {
                    for diff in diffs_of(&item.payload) {
                        let (Some(path), Some(patch)) = (diff["new_path"].as_str(), diff["diff"].as_str()) else { continue };
                        let text: Vec<&str> = patch.lines()
                            .filter(|line| !line.starts_with("@@") && !line.starts_with('\\') && !line.starts_with('-'))
                            .map(|line| line.get(1..).unwrap_or(""))
                            .collect();
                        found.push(DefinitionText { path: path.to_owned(), side: DefSide::Head, text: text.join("\n") });
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// Строки новой стороны, которые прогон видел: контекстные и добавленные
    /// строки diff этого файла плюс файл целиком, если он прочитан. Нужны, чтобы
    /// проверить привязку замечания к тексту (`agr:review-anchor`).
    pub fn new_side_lines(&self, path: &str) -> Vec<(u64, String)> {
        let mut lines: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
        for item in self.items.iter().filter(|item| !item.clipped) {
            match &item.kind {
                Kind::FileContent { path: p, .. } if p == path && item.payload["review_head_file"] != false => {
                    let text = item
                        .payload
                        .as_str()
                        .or_else(|| item.payload.get("content").and_then(Value::as_str));
                    if let Some(text) = text {
                        for (index, line) in text.lines().enumerate() {
                            lines.entry(index as u64 + item.first_line()).or_insert_with(|| line.to_string());
                        }
                    }
                }
                Kind::Diff | Kind::PushDiff => {
                    for diff in diffs_of(&item.payload) {
                        if diff.get("new_path").and_then(Value::as_str) != Some(path) {
                            continue;
                        }
                        let Some(text) = diff.get("diff").and_then(Value::as_str) else {
                            continue;
                        };
                        let mut current: Option<u64> = None;
                        for raw in text.lines() {
                            if raw.starts_with('\\') {
                                continue;
                            }
                            if raw.starts_with("@@") {
                                current = Some(parse_hunk_header(raw).1);
                                continue;
                            }
                            let Some(number) = current else { continue };
                            match raw.chars().next().unwrap_or(' ') {
                                '-' => {}
                                marker => {
                                    let body = if raw.is_empty() { "" } else { &raw[marker.len_utf8()..] };
                                    lines.insert(number, body.to_string());
                                    current = Some(number + 1);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        lines.into_iter().collect()
    }

    /// Добавленные строки diff, где `is_secret` находит секрет (`req:secrets`,
    /// решение пользователя). Реестр хранит diff как пришёл, а
    /// маскирование идёт только на тексте для модели, поэтому маркера замены
    /// здесь нет и искать его нельзя: он встретился бы лишь как буквальный
    /// текст исходника (код самого маскировщика, тесты, доки). Детектор —
    /// тот же, что маскирует. Только добавленные: контекст и удаления автор MR
    /// не приносил. В Rust-файлах строки тестового кода (`mod tests`,
    /// `#[cfg(test)]`, тело функции под `#[test]`/`#[tokio::test]`) — фикстуры:
    /// по пути файла их не отличить, тесты лежат рядом с кодом
    /// (`req:secrets`). Возвращаются файл и номер строки новой стороны.
    pub fn secret_lines(&self, is_secret: &dyn Fn(&str) -> bool) -> Vec<(String, u64)> {
        let mut hits = Vec::new();
        for item in &self.items {
            if item.kind != Kind::Diff {
                continue;
            }
            for diff in diffs_of(&item.payload) {
                let Some(path) = diff.get("new_path").and_then(Value::as_str) else {
                    continue;
                };
                let Some(text) = diff.get("diff").and_then(Value::as_str) else {
                    continue;
                };
                let rust = path.ends_with(".rs");
                let mut current: Option<u64> = None;
                let mut scopes = RustTestScopes::default();
                for raw in text.lines() {
                    if raw.starts_with("\\") {
                        continue;
                    }
                    if raw.starts_with("@@") {
                        current = Some(parse_hunk_header(raw).1);
                        scopes.reset(rust, raw.rsplit("@@").next().unwrap_or(""));
                        continue;
                    }
                    let Some(new_line) = current else { continue };
                    let marker = raw.chars().next().unwrap_or(' ');
                    let body = raw.get(1..).unwrap_or("");
                    let in_tests = rust && marker != '-' && scopes.inside(body);
                    if marker == '+' && !in_tests && is_secret(body) {
                        hits.push((path.to_string(), new_line));
                    }
                    match marker {
                        '+' => current = Some(new_line + 1),
                        '-' => {}
                        _ => current = Some(new_line + 1),
                    }
                }
            }
        }
        hits
    }
}

/// Контекст заголовка hunk (`@@ … @@ mod tests {`): строка внутри модуля тестов.
fn rust_test_context(context: &str) -> bool {
    let context = context.trim();
    context.starts_with("mod tests") || context.contains("#[cfg(test)]")
}

/// Тестовый код в Rust-diff (`req:secrets`): область открывает `mod tests`, `#[cfg(test)]` или
/// `#[test]`/`#[tokio::test]`/`#[rstest]` и закрывается `}` на том же отступе (допустим
/// хвостовой комментарий); элемент без тела (`mod tests;`) или в одну строку область не
/// оставляет. Незакрытая область кончается вместе с hunk. Вложенные области складываются.
#[derive(Default)]
struct RustTestScopes {
    /// Отступ начала области и «ждём строку самого элемента» (после атрибута).
    stack: Vec<(usize, bool)>,
}

impl RustTestScopes {
    /// Новый hunk: область пуста, а заголовок `mod tests {` открывает модуль с нулевым отступом.
    fn reset(&mut self, rust: bool, header_context: &str) {
        self.stack.clear();
        if rust && rust_test_context(header_context) {
            self.stack.push((0, false));
        }
    }

    /// Строка новой стороны (контекст или добавленная) принадлежит тестовому коду?
    fn inside(&mut self, body: &str) -> bool {
        let trimmed = body.trim_start();
        let indent = body.len() - trimmed.len();
        let active = !self.stack.is_empty();
        if let Some(top) = self.stack.last_mut().filter(|top| top.1) {
            if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
                return true;
            }
            top.1 = false;
            let (opens, closes) = (trimmed.matches('{').count(), trimmed.matches('}').count());
            if (opens == 0 && trimmed.ends_with(';')) || (opens > 0 && opens == closes) {
                self.stack.pop();
            }
            return true;
        }
        if let Some(&(scope, false)) = self.stack.last() {
            let rest = trimmed.strip_prefix('}').map(str::trim_start);
            if indent == scope && rest.is_some_and(|r| r.is_empty() || r == ";" || r.starts_with("//")) {
                self.stack.pop();
                return true;
            }
        }
        if trimmed.starts_with("#[cfg(test)]")
            || trimmed.starts_with("#[test]")
            || trimmed.starts_with("#[tokio::test")
            || trimmed.starts_with("#[rstest")
        {
            // Атрибут и элемент в одной строке (`#[test] fn t() { … }`): считаем скобки этой же строки.
            let (opens, closes) = (trimmed.matches('{').count(), trimmed.matches('}').count());
            if opens == 0 {
                self.stack.push((indent, true));
            } else if opens > closes {
                self.stack.push((indent, false));
            }
            return true;
        }
        if trimmed.starts_with("mod tests") && !trimmed.ends_with(';') {
            self.stack.push((indent, false));
            return true;
        }
        active
    }
}

/// `reference` называет коммит `head_sha`: полный SHA или его префикс не короче 7 знаков.
/// Имя ветки не считается — оно может указывать на другой коммит.
fn is_revision(reference: &str, head_sha: &str) -> bool {
    let reference = reference.trim();
    !head_sha.is_empty()
        && reference.len() >= 7
        && reference.chars().all(|c| c.is_ascii_hexdigit())
        && head_sha.to_ascii_lowercase().starts_with(&reference.to_ascii_lowercase())
}

/// Пути из списка изменённых файлов GitLab: объекты с `new_path` или просто строки.
pub fn changed_paths(list: &Value) -> Option<Vec<String>> {
    let paths: Vec<String> = list
        .as_array()?
        .iter()
        .filter_map(|f| f.get("new_path").and_then(Value::as_str).or_else(|| f.as_str()))
        .map(str::to_string)
        .collect();
    Some(paths)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    New,
    Old,
}

/// Разбор заголовков hunk: `@@ -a,b +c,d @@` плюс содержимое дают реальные
/// номера строк обеих сторон.
fn hunk_covers(diff: &Value, line: u64, side: Side) -> bool {
    let Some(text) = diff.get("diff").and_then(Value::as_str) else {
        return false;
    };
    let mut current: Option<(u64, u64)> = None; // (old, new)
    for raw in text.lines() {
        if raw.starts_with("\\") {
            continue;
        }
        if raw.starts_with("@@") {
            let (old_start, new_start) = parse_hunk_header(raw);
            current = Some((old_start, new_start));
            continue;
        }
        let Some((old_line, new_line)) = current else {
            continue;
        };
        let marker = raw.chars().next().unwrap_or(' ');
        // Контекстная строка считается обеими сторонами: GitLab позволяет заметку
        // и на контекст.
        let hit = match marker {
            '+' => side == Side::New && new_line == line,
            '-' => side == Side::Old && old_line == line,
            _ => match side {
                Side::New => new_line == line,
                Side::Old => old_line == line,
            },
        };
        if hit {
            return true;
        }
        current = Some(match marker {
            '+' => (old_line, new_line + 1),
            '-' => (old_line + 1, new_line),
            _ => (old_line + 1, new_line + 1),
        });
    }
    false
}

fn parse_hunk_header(line: &str) -> (u64, u64) {
    // `@@ -a,b +c,d @@ контекст`: старт старой и новой стороны; счётчики после
    // запятой — длины, а не следующие числа (баг: байтовый разбор
    // принимал счётчик за старт, и новая сторона начиналась с 1 — заметки
    // привязывались мимо hunk).
    static HEADER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let header = HEADER.get_or_init(|| {
        regex::Regex::new(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@").expect("hunk header regex")
    });
    match header.captures(line) {
        Some(captures) => (
            captures[1].parse().unwrap_or(1).max(1),
            captures[2].parse().unwrap_or(1).max(1),
        ),
        None => (1, 1),
    }
}

/// Все строки новой стороны diff, видимые в hunks (добавленные и контекст).
fn covered_new_lines(diff: &Value) -> Vec<u64> {
    let Some(text) = diff.get("diff").and_then(Value::as_str) else {
        return Vec::new();
    };
    let mut covered = Vec::new();
    let mut current: Option<u64> = None;
    for raw in text.lines() {
        if raw.starts_with("\\") {
            continue;
        }
        if raw.starts_with("@@") {
            current = Some(parse_hunk_header(raw).1);
            continue;
        }
        let Some(new_line) = current else { continue };
        let marker = raw.chars().next().unwrap_or(' ');
        if marker != '-' {
            covered.push(new_line);
        }
        match marker {
            '+' => current = Some(new_line + 1),
            '-' => {}
            _ => current = Some(new_line + 1),
        }
    }
    covered
}

/// Сторона, с которой прочитан файл с определением типа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefSide {
    /// База проверяемого MR.
    Base,
    /// Голова проверяемого MR.
    Head,
    /// Другой проект или ревизия: о состоянии «до MR» не говорит ничего.
    Other,
}

/// Текст файла (или новой стороны diff), в котором можно искать определения типов.
#[derive(Debug, Clone)]
pub struct DefinitionText {
    pub path: String,
    pub side: DefSide,
    pub text: String,
}

/// Поля payload, в которых лежит текст кода, а не метаданные (пути, SHA, URL).
const TEXT_KEYS: &[&str] = &["content", "diff", "data", "comparison", "excerpt"];

fn collect_text(value: &Value, all: bool, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| collect_text(item, all, out)),
        Value::Object(map) => {
            for (key, item) in map {
                match item {
                    Value::String(text) if all || TEXT_KEYS.contains(&key.as_str()) => out.push(text.clone()),
                    Value::String(_) => {}
                    other => collect_text(other, all, out),
                }
            }
        }
        _ => {}
    }
}

fn diffs_of(payload: &Value) -> Vec<&Value> {
    payload
        .as_array()
        .map(|list| list.iter().collect())
        .or_else(|| {
            payload
                .as_object()
                .and_then(|object| object.get("diffs"))
                .and_then(Value::as_array)
                .map(|list| list.iter().collect())
        })
        .unwrap_or_default()
}

fn file_lines(payload: &Value) -> Option<u64> {
    if payload["encoding"] == "base64" { return None; }
    let text = payload
        .as_str()
        .or_else(|| payload.get("content").and_then(Value::as_str))?;
    Some(text.lines().count() as u64)
}

fn classify(tool: &str, args: &Value, payload: &Value) -> Kind {
    match tool {
        "get_merge_request" | "get_merge_request_version" => Kind::MrMeta,
        "review_push_diff" => Kind::PushDiff,
        "get_merge_request_file_diff"
        | "list_merge_request_diffs"
        | "get_commit_diff"
        | "get_branch_diffs" => Kind::Diff,
        "get_file_contents" => Kind::FileContent {
            path: payload.get("file_path").or_else(|| args.get("file_path"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            reference: payload.get("commit_id").or_else(|| args.get("ref"))
                .and_then(Value::as_str)
                .or_else(|| args.get("ref_").and_then(Value::as_str))
                .unwrap_or("default")
                .to_string(),
        },
        "list_commits" | "get_commit" | "get_file_blame" => Kind::Commits,
        "mr_discussions" | "get_merge_request_notes" | "get_merge_request_discussion" => {
            Kind::Discussions
        }
        "wiki_read" | "wiki_list" => Kind::Wiki,
        _ => {
            let _ = payload;
            Kind::Other
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    impl Registry {
        fn path_coverage(&self, paths: &[String], head: &str, scope: &MrScope) -> DiffCoverage {
            let rows = paths.iter().map(|p| json!({"new_path":p})).collect::<Vec<_>>();
            self.diff_coverage(&rows, head, "", scope, &[], None)
        }
    }

    /// `agr:review-reactions`: повторная проверка принимает текущий патч во всех формах GitLab и прочитанный результат CI.
    #[test]
    fn counts_current_commit_and_compare_patches_and_ci_results_for_inspection() {
        let head = "1234567890abcdef1234567890abcdef12345678";
        let rows = diff_payload();
        let cases = [
            ("list_merge_request_diffs", json!({}), rows.clone(), true),
            ("get_commit_diff", json!({"sha":head}), rows.clone(), true),
            ("get_commit_diff", json!({"sha":"12345678"}), rows.clone(), true),
            ("get_commit_diff", json!({"sha":"older"}), rows.clone(), false),
            ("get_branch_diffs", json!({"to":"feature"}), json!({"commit":{"id":head},"diffs":rows}), true),
            ("get_branch_diffs", json!({"to":"feature"}), json!({"commit":{"id":"older"},"diffs":rows}), false),
            ("get_merge_request_file_diff", json!({}), json!([{"error":"missing file"}]), false),
            ("get_job_artifact_file", json!({}), json!("lint passed"), true),
            ("list_pipeline_jobs", json!({}), json!([{"status":"success","commit":{"id":head}}]), true),
            ("list_pipeline_jobs", json!({}), json!([{"status":"success","commit":{"id":"old"}}]), false),
            ("list_job_artifacts", json!({}), json!([{"path":"lint.xml"}]), false),
        ];
        for (tool, args, data, expected) in cases {
            let mut registry = Registry::default();
            let id = registry.register(tool, &args, data);
            assert_eq!(registry.get(&id).unwrap().supports_inspection(head), expected, "{tool}: {args}");
        }
    }

    /// `agr:review-validator`: подсказка называет только показанную координату конкретного diff.
    #[test]
    fn suggests_only_an_artifact_showing_the_requested_diff_line() {
        let mut registry = Registry::default();
        let id = registry.register("get_merge_request_file_diff", &mr_args(), diff_payload());
        assert_eq!(registry.mr_diff_at("src/records.rs", 50), Some(id.as_str()));
        assert_eq!(registry.mr_diff_at("src/other.rs", 50), None);
        assert_eq!(registry.mr_diff_at("src/records.rs", 999), None);
        registry.items[0].clipped = true;
        assert_eq!(registry.mr_diff_at("src/records.rs", 50), None);
    }

    fn diff_payload() -> Value {
        // Старая сторона 20..22, новая 50..53: номера строк не пересекаются,
        // ответ однозначный.
        json!([{
            "old_path": "src/records.rs",
            "new_path": "src/records.rs",
            "diff": "@@ -20,3 +50,4 @@ fn check(record: Record) {\n ctx\n-removed line\n ctx\n+added line"
        }])
    }

    /// `agr:review-coverage`: бинарный файл (индекс, картинка, архив) читать нечем — он не требуется
    /// для полного охвата и не лежит в `missing`, как и lock-файл; текстовый файл рядом — по-прежнему.
    #[test]
    fn a_binary_file_does_not_make_the_coverage_incomplete() {
        let changed: Vec<String> = ["a.rs", "agent/assets/rag_index.bin", "docs/logo.PNG", "dump.tar.bz2", "report.DOCX", "pkg.deb"].iter().map(|s| s.to_string()).collect();
        let mut registry = Registry::default();
        registry.register("get_merge_request_file_diff", &mr_args(), json!([{"new_path": "a.rs", "diff": "@@ -1 +1 @@\n-a\n+b"}]));
        let coverage = registry.path_coverage(&changed, HEAD, &SCOPE);
        assert!(coverage.is_full(), "{coverage:?}");
        assert_eq!((coverage.files, coverage.read), (6, 1));
        assert_eq!(
            coverage.skipped,
            vec!["agent/assets/rag_index.bin", "docs/logo.PNG", "dump.tar.bz2", "report.DOCX", "pkg.deb"]
        );
        // Непрочитанный текстовый файл по-прежнему делает охват неполным.
        let partial = Registry::default().path_coverage(&["b.rs".to_string(), "x.bin".to_string()], HEAD, &SCOPE);
        assert_eq!(partial.missing, vec!["b.rs"]);
        assert!(!partial.is_full());
    }

    /// `agr:review-coverage`: охват дают только diff самого MR (`get_merge_request_file_diff`,
    /// `list_merge_request_diffs`); diff отдельного коммита или ветки — нет, даже если он
    /// трогает те же файлы.
    #[test]
    fn only_the_merge_request_diffs_count_as_reading_the_diff() {
        let changed = vec!["a.rs".to_string()];
        let diff = json!([{"new_path": "a.rs", "diff": "@@ -1 +1 @@\n-a\n+b"}]);
        for tool in ["get_commit_diff", "get_branch_diffs"] {
            let mut registry = Registry::default();
            registry.register(tool, &mr_args(), diff.clone());
            let coverage = registry.path_coverage(&changed, HEAD, &SCOPE);
            assert_eq!(coverage.missing, vec!["a.rs"], "{tool}");
            assert!(!coverage.is_full(), "{tool}");
        }
        for tool in ["get_merge_request_file_diff", "list_merge_request_diffs"] {
            let mut registry = Registry::default();
            registry.register(tool, &mr_args(), diff.clone());
            assert!(registry.path_coverage(&changed, HEAD, &SCOPE).is_full(), "{tool}");
        }
    }

    const SCOPE: MrScope = MrScope { project: "g/p", project_id: "42", iid: "7" };

    fn mr_args() -> Value {
        json!({"project_id": "g/p", "merge_request_iid": "7"})
    }

    /// `agr:review-coverage`: diff засчитывается, только если вызван для этого проекта и этого MR
    /// (путь проекта, в том числе URL-кодированный, или числовой id; iid строкой или числом).
    #[test]
    fn a_diff_of_another_merge_request_or_project_does_not_count() {
        let changed = vec!["a.rs".to_string()];
        let diff = json!([{"new_path": "a.rs", "diff": "@@ -1 +1 @@\n-a\n+b"}]);
        let counts = |args: Value| {
            let mut registry = Registry::default();
            registry.register("get_merge_request_file_diff", &args, diff.clone());
            registry.path_coverage(&changed, HEAD, &SCOPE).is_full()
        };
        assert!(counts(json!({"project_id": "g/p", "merge_request_iid": "7"})));
        assert!(counts(json!({"project_id": "G%2Fp", "merge_request_iid": 7})));
        assert!(counts(json!({"project_id": 42, "merge_request_iid": "7"})));
        assert!(!counts(json!({"project_id": "g/p", "merge_request_iid": "8"})), "другой MR");
        assert!(!counts(json!({"project_id": "g/other", "merge_request_iid": "7"})), "другой проект");
        assert!(!counts(json!({"project_id": 43, "merge_request_iid": "7"})), "другой числовой проект");
        assert!(!counts(json!({"merge_request_iid": "7"})), "проект не назван");
        assert!(!counts(json!({})), "аргументов нет");
    }

    /// `agr:review-coverage`: список изменённых файлов берётся из последнего результата
    /// `list_merge_request_changed_files` — объекты GitLab или просто строки.
    #[test]
    fn reads_the_changed_files_from_the_latest_listing() {
        let mut registry = Registry::default();
        assert_eq!(registry.changed_files(), None);
        registry.register("list_merge_request_changed_files", &json!({}), json!([{"new_path": "a.rs"}, {"new_path": "b.rs"}]));
        assert_eq!(registry.changed_files(), Some(vec!["a.rs".to_string(), "b.rs".to_string()]));
        registry.register("list_merge_request_changed_files", &json!({}), json!(["c.rs"]));
        assert_eq!(registry.changed_files(), Some(vec!["c.rs".to_string()]));
        assert_eq!(changed_paths(&json!({"error": "x"})), None);
    }

    const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

    /// `agr:review-coverage`: файл прочитан, если diff получен целиком; обрезка, `too_large`
    /// и ошибка не считаются; lock-файлы читать не обязательно.
    /// `agr:review-file-context`: окно или другая ревизия не удостоверяет весь файл.
    #[test]
    fn binds_file_evidence_to_the_shown_revision_and_absolute_lines() {
        let mut registry = Registry::default();
        let args = json!({"file_path":"p","ref":"head"});
        let excerpt = registry.register(
            "get_file_contents",
            &args,
            json!({"content":"line 40\nline 41\n",
            "start_line":40, "whole_file":false, "review_head_file":true}),
        );
        let old = registry.register(
            "get_file_contents",
            &args,
            json!({"content":"old 1\n","review_head_file":false}),
        );
        assert_eq!(
            registry.location_for_evidence(&excerpt, "p", 1),
            LineSeen::NotSeen
        );
        assert_eq!(
            registry.location_for_evidence(&old, "p", 1),
            LineSeen::InFile
        );
        assert_eq!(
            registry.location_for_evidence(&excerpt, "p", 41),
            LineSeen::InFile
        );
        assert_eq!(registry.new_side_lines("p")[0], (40, "line 40".to_string()));
        assert!(registry.complete_text("p").is_none());
        assert_eq!(registry.path_coverage(&["p".into()], HEAD, &SCOPE).read, 0);
        registry.mark_clipped(&excerpt);
        assert_eq!(
            registry.location_for_evidence(&excerpt, "p", 41),
            LineSeen::NotSeen
        );
    }

    /// `agr:review-file-context`: старые координаты патча push не служат свидетельством
    /// текущего файла, сам патч не закрывает MR, связь замечания сохраняется в манифесте.
    #[test]
    fn push_evidence_has_revision_local_ranges_without_closing_mr_coverage() {
        let mut registry = Registry::default();
        let id = registry.register(
            "review_push_diff",
            &json!({"from":"old","to":"new"}),
            diff_payload(),
        );
        assert_eq!(
            registry.location_for_evidence(&id, "src/records.rs", 50),
            LineSeen::InFile
        );
        assert_eq!(
            registry.location_for_evidence(&id, "src/records.rs", 20),
            LineSeen::NotSeen
        );
        let comment = serde_json::from_value(
            json!({"file":"src/records.rs","line":50,"type":"fact","text":"граница",
            "severity":"major","evidence":id}),
        )
        .unwrap();
        let spans = registry.review_reads("new", "base", &[comment]);
        assert_eq!(
            spans
                .iter()
                .map(|r| (r.revision.as_str(), r.start, r.end))
                .collect::<Vec<_>>(),
            [("old", 20, 22), ("new", 50, 52)]
        );
        assert!(spans[0].findings.is_empty() && spans[1].findings == [0]);
        assert!(!registry.path_coverage(&["src/records.rs".into()], HEAD, &SCOPE).is_full());
    }

    /// `agr:review-file-context`: после обрезки сохраняются только целиком показанные строки.
    #[test]
    fn a_clipped_window_remembers_only_lines_transmitted_in_full() {
        let mut registry = Registry::default();
        let id = registry.register(
            "get_file_contents",
            &json!({}),
            json!({"file_path":"p","encoding":"utf8",
            "commit_id":"new","content":"first\nsecond\nthird\n","start_line":7,"blob_id":"blob"}),
        );
        registry.record_clipped_prefix(
            &id,
            "артефакт ev1:\n{}\n───── content p ─────\nfirst\n".into(),
        );
        let spans = registry.review_reads("new", "base", &[]);
        assert_eq!((spans[0].start, spans[0].end), (7, 7));
        assert!(spans[0].clipped && !spans[0].whole);
    }

    fn file_window(registry: &mut Registry, revision: &str, first: u64, last: u64) -> String {
        registry.register("get_file_contents", &json!({"end_line":100}), json!({
            "file_path":"p", "commit_id":revision, "blob_id":"blob", "encoding":"utf8",
            "whole_file":false, "start_line":first, "total_lines":100,
            "content":"x\n".repeat((last - first + 1) as usize)
        }))
    }

    /// `agr:review-coverage`: только показанные строки закрывают пересечения и границы разных проходов.
    #[test]
    fn joins_overlapping_windows_and_reports_a_single_unread_line() {
        let changes = [json!({"new_path":"p"})];
        let mut previous = Registry::default();
        file_window(&mut previous, HEAD, 51, 100);
        let mut history = previous.file_reads(HEAD, "base");
        history[0].review_id = "p123".into();
        let mut current = Registry::default();
        file_window(&mut current, HEAD, 1, 23);
        file_window(&mut current, HEAD, 25, 50);
        let partial = current.diff_coverage(&changes, HEAD, "base", &SCOPE, &history, None);
        assert_eq!(partial.missing, ["p"]);
        assert_eq!(partial.line_gaps["p"], [(24, 24)]);
        assert!(partial.missing_label("p").contains("24–24"));
        file_window(&mut current, HEAD, 1, 30);
        let full = current.diff_coverage(&changes, HEAD, "base", &SCOPE, &history, None);
        assert_eq!((full.read, full.inherited), (1, 1));
        assert!(full.is_full() && full.line_gaps.is_empty());
        let same_run = current.diff_coverage(&changes, HEAD, "base", &SCOPE, &history, Some("p123"));
        assert_eq!((same_run.read, same_run.inherited), (1, 0));
        file_window(&mut current, HEAD, 51, 100);
        let direct = current.diff_coverage(&changes, HEAD, "base", &SCOPE, &history, None);
        assert_eq!((direct.read, direct.inherited), (1, 0));
    }

    /// `agr:review-coverage`: конец запроса и недопоказанная строка не дают охват.
    #[test]
    fn a_clipped_response_only_covers_complete_lines_before_the_cut() {
        let changes = [json!({"new_path":"p"})];
        let mut registry = Registry::default();
        let id = file_window(&mut registry, HEAD, 1, 100);
        registry.record_clipped_prefix(&id, "артефакт ev1:\n{}\n───── content p ─────\nx\n".into());
        let coverage = registry.diff_coverage(&changes, HEAD, "base", &SCOPE, &[], None);
        assert_eq!(coverage.line_gaps["p"], [(2, 100)]);
        registry.record_clipped_prefix(&id, "{}\n───── content p ─────\n".into());
        assert!(registry.file_reads(HEAD, "base").is_empty());
        assert_eq!(registry.diff_coverage(&changes, HEAD, "base", &SCOPE, &[], None).read, 0);
    }

    /// `agr:review-coverage`: удаление требует полного старого файла на базе этого MR.
    #[test]
    fn deletion_requires_the_entire_base_side() {
        let changes = [json!({"old_path":"p", "new_path":"p", "deleted_file":true})];
        let mut registry = Registry::default();
        file_window(&mut registry, HEAD, 1, 100);
        file_window(&mut registry, "wrong-base", 1, 100);
        file_window(&mut registry, "base", 10, 100);
        assert_eq!(registry.diff_coverage(&changes, HEAD, "base", &SCOPE, &[], None).line_gaps["p"], [(1, 9)]);
        file_window(&mut registry, "base", 1, 9);
        assert!(registry.diff_coverage(&changes, HEAD, "base", &SCOPE, &[], None).is_full());
    }

    #[test]
    fn measures_how_much_of_the_diff_was_read() {
        let changed: Vec<String> = ["a.rs", "b.rs", "c.rs", "d.rs", "Cargo.lock"].iter().map(|s| s.to_string()).collect();
        let mut registry = Registry::default();
        registry.register("get_merge_request_file_diff", &mr_args(), json!([
            {"new_path": "a.rs", "diff": "@@ -1 +1 @@\n-a\n+b"},
            {"new_path": "b.rs", "diff": "", "too_large": true},
            {"new_path": "c.rs", "error": "file is not in the merge request diff"},
        ]));
        let coverage = registry.path_coverage(&changed, HEAD, &SCOPE);
        assert_eq!((coverage.files, coverage.read), (5, 1));
        assert_eq!(coverage.missing, vec!["b.rs", "c.rs", "d.rs"]);
        assert_eq!(coverage.skipped, vec!["Cargo.lock"]);
        assert!(!coverage.is_full());
        // d.rs прочитан отдельным запросом, но показан модели обрезанным: не считается.
        let id = registry.register("get_merge_request_file_diff", &mr_args(), json!([{"new_path": "d.rs", "diff": "@@ -1 +1 @@\n-x\n+y"}]));
        registry.mark_clipped(&id);
        assert!(registry.path_coverage(&changed, HEAD, &SCOPE).missing.contains(&"d.rs".to_string()));
        // Повторное чтение целиком и полный файл вместо too_large закрывают пропуски.
        registry.register("get_merge_request_file_diff", &mr_args(), json!([
            {"new_path": "b.rs", "diff": "@@ -1 +1 @@\n-a\n+b"}, {"new_path": "c.rs", "diff": "@@ -1 +1 @@\n-a\n+b"},
            {"new_path": "d.rs", "diff": "@@ -1 +1 @@\n-a\n+b"}]));
        let full = registry.path_coverage(&changed, HEAD, &SCOPE);
        assert!(full.is_full(), "{full:?}");
        assert_eq!((full.read, full.skipped.len()), (4, 1));
        assert!(!Registry::default().path_coverage(&[], HEAD, &SCOPE).is_full(), "пустой MR полным не считается");
        // Файл с тем же концом пути (другой каталог) прочитанным не считается: нужно точное совпадение.
        let mut other = Registry::default();
        other.register("get_file_contents", &json!({"file_path": "docs/README.md"}), json!({"content": "x", "encoding": "utf8"}));
        assert_eq!(other.path_coverage(&["README.md".to_string()], HEAD, &SCOPE).missing, vec!["README.md"]);
        // Без ref (ветка по умолчанию), ветка и чужой SHA — не то состояние файла.
        for reference in [None, Some("master"), Some("feature/x"), Some("deadbeefdeadbeef"), Some("abc")] {
            let mut args = json!({"file_path": "README.md"});
            if let Some(reference) = reference {
                args["ref"] = json!(reference);
            }
            other.register("get_file_contents", &args, json!({"content": "x", "encoding": "utf8"}));
            assert_eq!(other.path_coverage(&["README.md".to_string()], HEAD, &SCOPE).missing, vec!["README.md"], "{reference:?}");
        }
        // Полный и сокращённый SHA проверяемого коммита засчитываются.
        other.register("get_file_contents", &json!({"file_path": "README.md", "ref": &HEAD[..8]}), json!({"content": "x", "encoding": "utf8"}));
        assert!(other.path_coverage(&["README.md".to_string()], HEAD, &SCOPE).is_full());
        let mut full = Registry::default();
        full.register("get_file_contents", &json!({"file_path": "README.md", "ref": HEAD}), json!({"content": "x", "encoding": "utf8"}));
        assert!(full.path_coverage(&["README.md".to_string()], HEAD, &SCOPE).is_full());
    }

    /// `agr:review-line-position`: old/new контекста не взаимозаменяемы.
    #[test]
    fn refuses_the_other_sides_context_coordinate() {
        let diff =
            json!({"diff": "@@ -20,2 +50,2 @@\n context\n context2\n\\ No newline at end of file"});
        assert!(hunk_covers(&diff, 50, Side::New));
        assert!(hunk_covers(&diff, 20, Side::Old));
        assert!(!hunk_covers(&diff, 20, Side::New));
        assert!(!hunk_covers(&diff, 50, Side::Old));
        assert!(!hunk_covers(&diff, 52, Side::New));
        assert_eq!(covered_new_lines(&diff), vec![50, 51]);
    }

    /// `agr:review-line-position`: добавленная, контекстная и удалённая строки.
    #[test]
    fn maps_diff_lines_to_their_sides() {
        let mut registry = Registry::default();
        registry.register("get_merge_request_file_diff", &mr_args(), diff_payload());
        // Добавленная строка: ctx 50, ctx 51, добавленная 52.
        assert_eq!(registry.line_seen("src/records.rs", 52), LineSeen::DiffNew);
        // Контекстная строка новой стороны.
        assert_eq!(registry.line_seen("src/records.rs", 50), LineSeen::DiffNew);
        // Удалённая строка живёт на старой стороне и только там.
        assert_eq!(registry.line_seen("src/records.rs", 21), LineSeen::DiffOld);
        assert_eq!(registry.line_seen("src/records.rs", 999), LineSeen::NotSeen);
        assert_eq!(registry.line_seen("src/other.rs", 1), LineSeen::NotSeen);
        // Заголовок без счётчиков тоже разбирается.
        let mut bare = Registry::default();
        bare.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "a.rs", "new_path": "a.rs", "diff": "@@ -5 +7 @@\n-old\n+new"}]),
        );
        assert_eq!(bare.line_seen("a.rs", 7), LineSeen::DiffNew);
        assert_eq!(bare.line_seen("a.rs", 5), LineSeen::DiffOld);
    }

    /// `agr:evidence-seen`: строка в прочитанном файле проходит как InFile,
    /// непрочитанный файл — не проходит.
    #[test]
    fn knows_lines_of_files_read_in_this_run() {
        let mut registry = Registry::default();
        let content = (1..=30)
            .map(|n| format!("line {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        registry.register(
            "get_file_contents",
            &json!({"file_path": "CONTRIBUTING.md", "ref": "main"}),
            json!({"content": content, "ref": "main"}),
        );
        assert_eq!(registry.line_seen("CONTRIBUTING.md", 14), LineSeen::InFile);
        assert_eq!(registry.line_seen("CONTRIBUTING.md", 31), LineSeen::NotSeen);
        assert!(registry.file_seen("CONTRIBUTING.md"));
        assert!(registry.commit_seen("")); // отсутствие коммита не ссылка, но и не подделка
    }

    /// Hunk 109..197 содержит добавленную
    /// строку 172, и заголовки с счётчиками (`-84,22 +109,89`) должны давать
    /// верный старт новой стороны.
    #[test]
    fn parses_real_gitlab_hunk_headers_with_counts() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{
                "old_path": "Sample.java", "new_path": "Sample.java",
                "diff": "@@ -12,12 +12,14 @@ import a;\n import b;\n@@ -84,22 +109,89 @@ public class T {\n context\n+updated body line\n context"
            }]),
        );
        // context первого hunk — new 12; второй hunk стартует с new 109.
        assert_eq!(
            registry.line_seen("Sample.java", 12),
            LineSeen::DiffNew
        );
        assert_eq!(
            registry.line_seen("Sample.java", 110),
            LineSeen::DiffNew
        );
        assert_eq!(
            registry.line_seen("Sample.java", 172),
            LineSeen::NotSeen
        ); // вне этого маленького фикстура
        assert_eq!(
            registry.line_seen("Sample.java", 200),
            LineSeen::NotSeen
        );
    }

    /// Контекстная строка знает обе стороны; добавленная — только новую.
    #[test]
    fn knows_the_old_side_of_context_lines() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "x.rs", "new_path": "x.rs", "diff": "@@ -20,3 +50,4 @@\n ctx\n-removed\n ctx2\n+added"}]),
        );
        // ctx2: new 51, old 22 (removed занимает old 21).
        assert_eq!(registry.old_line_of("x.rs", 51), Some(22));
        // added: new 52 без старой стороны.
        assert_eq!(registry.old_line_of("x.rs", 52), None);
    }

    /// `agr:review-line-position`: строка вне hunk привязывается к ближайшей
    /// видимой строке diff того же файла.
    #[test]
    fn finds_the_nearest_visible_diff_line() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "x.rs", "new_path": "x.rs", "diff": "@@ -20,3 +50,4 @@\n ctx\n-removed\n ctx\n+added"}]),
        );
        assert_eq!(registry.nearest_diff_line("x.rs", 53), Some(52));
        assert_eq!(registry.nearest_diff_line("x.rs", 1), Some(50));
        assert_eq!(registry.nearest_diff_line("y.rs", 1), None);
    }

    #[test]
    fn ids_are_stable_and_lookup_works() {
        let mut registry = Registry::default();
        let first = registry.register("get_merge_request", &json!({}), json!({"iid": 42}));
        let second = registry.register("get_file_contents", &json!({}), json!({"file_path": "x.rs"}));
        assert_eq!(first, "ev1");
        assert_eq!(second, "ev2");
        assert!(registry.get("ev1").is_some());
        assert!(registry.get("ev404").is_none());
    }

    /// `agr:review-publish`: секрет в добавленной строке находит детектор по
    /// сырому тексту; буквальный маркер в исходнике — не секрет; в удалённой и
    /// контекстной строке автор MR секрет не приносил.
    #[test]
    fn flags_secrets_only_in_added_lines_by_the_detector() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{
                "old_path": "src/conf.rs", "new_path": "src/conf.rs",
                // ctx — 1, удалённая не двигает новую сторону, ctx — 2,
                // добавленная с секретом — 3, добавленный литерал маркера — 4.
                "diff": "@@ -1,3 +1,4 @@\n ctx\n-token=OLDSECRET\n ctx\n+password: SECRET\n+x = \"[СЕКРЕТ]\""
            }]),
        );
        let is_secret = |line: &str| line.contains("SECRET") && !line.contains("[СЕКРЕТ]");
        let hits = registry.secret_lines(&is_secret);
        assert_eq!(hits, vec![("src/conf.rs".to_string(), 3)]);
        assert!(registry.secret_lines(&|_| false).is_empty());
    }

    /// `req:secrets`: в Rust-файле секретоподобное значение внутри тестов —
    /// фикстура: модуль `mod tests` (в том числе по контексту заголовка hunk),
    /// `#[cfg(test)]`, тело функции под `#[test]`/`#[tokio::test]`. Код после
    /// теста и обычные файлы не прощаются.
    #[test]
    fn ignores_secret_looking_lines_inside_rust_tests() {
        let mut registry = Registry::default();
        let diff = |path: &str, body: &str| json!({"old_path": path, "new_path": path, "diff": body});
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([
                // Заголовок hunk называет модуль тестов: строка внутри него.
                diff("a/ctx.rs", "@@ -10,2 +10,3 @@ mod tests {\n ctx\n+    let k = \"SECRET\";"),
                // Маркер модуля среди добавленных строк.
                diff("a/mod.rs", "@@ -1,1 +1,4 @@\n ctx\n+#[cfg(test)]\n+mod tests {\n+    const K: &str = \"SECRET\";"),
                // Тело теста закрыто `}`: следующая добавленная строка — уже код.
                diff("a/fn.rs", "@@ -1,1 +1,7 @@\n ctx\n+    #[tokio::test]\n+    async fn t() {\n+        let a = \"SECRET\";\n+    }\n+    let b = \"SECRET\";\n+    let c = 1;"),
                // Без тестового контекста и не Rust — находка остаётся.
                diff("a/plain.rs", "@@ -1,1 +1,2 @@\n ctx\n+let k = \"SECRET\";"),
                diff("a/tests_in_name.py", "@@ -1,1 +1,3 @@\n ctx\n+#[test]\n+k = \"SECRET\""),
                // Модуль тестов закрыт: код ниже в том же hunk проверяется; хвостовой комментарий закрытию не мешает.
                diff("a/closed.rs", "@@ -1,1 +1,8 @@\n ctx\n+#[cfg(test)]\n+mod tests {\n+    const K: &str = \"SECRET\";\n+} // конец тестов\n+const REAL: &str = \"SECRET\";"),
                // `mod tests;` без тела и `#[cfg(test)]` над одной функцией область не оставляют.
                diff("a/decl.rs", "@@ -1,1 +1,6 @@\n ctx\n+#[cfg(test)]\n+mod tests;\n+const A: &str = \"SECRET\";\n+#[cfg(test)]\n+fn helper() { let _ = \"SECRET\"; }\n+const B: &str = \"SECRET\";"),
                // Заголовок hunk — модуль тестов; его `}` в начале строки закрывает область.
                // Атрибут и тело в одной строке область не оставляют; незакрытая скобка — область до `}`.
                diff("a/oneline.rs", "@@ -1,1 +1,5 @@\n ctx\n+#[test] fn t() { let _ = \"SECRET\"; }\n+const A: &str = \"SECRET\";\n+#[test] fn u() {\n+    let _ = \"SECRET\";\n+}\n+const B: &str = \"SECRET\";"),
                diff("a/hdr.rs", "@@ -10,3 +10,5 @@ mod tests {\n     fn x() {}\n+    let k = \"SECRET\";\n }\n+const REAL: &str = \"SECRET\";")
            ]),
        );
        let hits = registry.secret_lines(&|line: &str| line.contains("SECRET"));
        assert_eq!(
            hits,
            vec![
                ("a/fn.rs".to_string(), 6),
                ("a/plain.rs".to_string(), 2),
                ("a/tests_in_name.py".to_string(), 3),
                ("a/closed.rs".to_string(), 6),
                ("a/decl.rs".to_string(), 4),
                ("a/decl.rs".to_string(), 7),
                ("a/oneline.rs".to_string(), 3),
                ("a/oneline.rs".to_string(), 7),
                ("a/hdr.rs".to_string(), 13),
            ]
        );
    }

    /// `agr:review-validator`: путь «виден» по diff, прочитанному файлу и прочим
    /// результатам; полный текст есть у прочитанного файла и у нового файла,
    /// у частичного hunk — нет.
    #[test]
    fn knows_which_paths_and_files_the_run_has_seen() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([
                {"old_path": "a/new.rs", "new_path": "a/new.rs", "new_file": true,
                 "diff": "@@ -0,0 +1,2 @@\n+fn alpha() {}\n+fn beta() {}"},
                {"old_path": "a/old.rs", "new_path": "a/old.rs", "new_file": false,
                 "diff": "@@ -1,1 +1,2 @@\n ctx\n+fn gamma() {}"}
            ]),
        );
        registry.register(
            "list_merge_request_changed_files",
            &json!({}),
            json!(["docs/listed.md"]),
        );
        assert!(registry.path_seen("new.rs") && registry.path_seen("a/old.rs"));
        assert!(registry.path_seen("docs/listed.md"));
        assert!(!registry.path_seen("crash.rs"));
        assert!(registry.complete_text("new.rs").unwrap().contains("alpha"));
        assert!(
            registry.complete_text("old.rs").is_none(),
            "hunk — не файл целиком"
        );
    }

    /// `agr:ticket-intake`: ссылки `[evN]` в итоге по тикету сверяются с реестром прогона.
    #[test]
    fn checks_ticket_citations_against_the_registry() {
        let mut registry = Registry::default();
        let mr = registry.register("get_merge_request", &json!({"project_id": "group/reports", "merge_request_iid": 32}), json!({"sha": "a1a1a1a", "state": "opened"}));
        let wiki = registry.register("wiki_read", &json!({"title": "Методика"}), json!({}));
        assert_eq!((mr.as_str(), wiki.as_str()), ("ev1", "ev2"));
        assert_eq!(registry.cited("Факт [ev1], ещё [ev2], снова [ev1]; [ev] и [evx] не ссылки").unwrap(), ["ev1", "ev2"]);
        assert_eq!(registry.cited("Выдумка [ev7] и [ev1] и [ev9]").unwrap_err(), ["ev7", "ev9"]);
        assert!(registry.cited("без ссылок").unwrap().is_empty());
        assert_eq!(registry.get("ev1").unwrap().describe(), "get_merge_request project_id=group/reports merge_request_iid=32");
        let diff = registry.register("get_merge_request_file_diff", &json!({"project_id": "group/reports", "merge_request_iid": "32", "file_paths": ["a.go", "b.go", "c.go", "d.go", "e.go"]}), json!({}));
        let find = registry.register("search_project_code", &json!({"project_id": "group/reports", "search": "GetTotal"}), json!({}));
        assert_eq!(registry.get(&diff).unwrap().describe(), "get_merge_request_file_diff project_id=group/reports merge_request_iid=32 file_paths=a.go,b.go,c.go,d.go +1");
        assert!(registry.get(&find).unwrap().describe().ends_with("search=GetTotal"));
    }

    /// Перечитывание MR и пайплайна: сравниваются только изменчивые поля.
    #[test]
    fn reports_drift_only_in_volatile_fields() {
        let mut registry = Registry::default();
        registry.register("get_merge_request", &json!({}), json!({"sha": "a1a1a1aaa", "state": "opened", "title": "a"}));
        let artifact = registry.get("ev1").unwrap();
        let now = json!({"sha": "b2b2b2b22", "state": "opened", "title": "b"});
        assert_eq!(drift(&artifact.payload, &now, artifact.volatile_fields()), ["sha: a1a1a1aaa → b2b2b2b22"]);
        assert!(drift(&artifact.payload, &artifact.payload, artifact.volatile_fields()).is_empty());
        registry.register("repository_file", &json!({}), json!({}));
        assert!(registry.get("ev2").unwrap().volatile_fields().is_empty());
    }
}


/// конверсия только дат с явным offset; оригинал остаётся в payload.
pub(crate) fn source_times(payload: &Value) -> Value {
    fn visit(value:&Value,path:&str,out:&mut serde_json::Map<String,Value>) {
        match value {
            Value::Object(map)=>for (key,value) in map {
                let path=format!("{path}/{key}");
                if key.ends_with("_at") {
                    if let Some(raw)=value.as_str() {
                        if let Ok(date)=chrono::DateTime::parse_from_rfc3339(raw) {
                            out.insert(path.clone(),serde_json::json!({"source":raw,
                                "moscow":date.with_timezone(&chrono::FixedOffset::east_opt(10800).unwrap()).to_rfc3339()}));
                        }
                    }
                }
                if value.is_object() || value.is_array() {visit(value,&path,out);}
            },
            Value::Array(items)=>for (i,item) in items.iter().enumerate(){visit(item,&format!("{path}/{i}"),out);},
            _=>{}
        }
    }
    let mut out=serde_json::Map::new();visit(payload,"",&mut out);Value::Object(out)
}

#[cfg(test)]
mod time_tests {
    use super::*;
    /// UTC, offset и смена даты считаются кодом, время без зоны не угадывается.
    #[test]
    fn converts_explicit_offsets_and_preserves_unknown_timezone() {
        let payload=serde_json::json!([{"started_at":"2026-11-26T17:44:00Z"},
            {"finished_at":"2026-11-26T23:44:00+02:00"}, {"started_at":"17:44"}]);
        let times=source_times(&payload);
        assert_eq!(times["/0/started_at"]["moscow"],"2026-11-26T20:44:00+03:00");
        assert_eq!(times["/1/finished_at"]["moscow"],"2026-11-27T00:44:00+03:00");
        assert!(times.get("/2/started_at").is_none());
        assert_eq!(times["/0/started_at"]["source"],payload[0]["started_at"]);
    }
}
