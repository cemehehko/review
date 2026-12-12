//! От каких соседних сервисов зависит правка (`agr:contract-peers`) — без
//! модели, по двум признакам. Первый: diff читает или пишет поле сообщения из
//! общей схемы, а другой проект обращается к тому же полю того же сообщения.
//! Второй: круг проектов сужается теми, чей манифест пакетов зависит от этой
//! схемы. Только чтение GitLab.
//!
//! У соседа берётся ветка с именем целевой ветки MR (релизные ветки сервисов
//! называются одинаково), затем основная, затем самая свежая с манифестом:
//! бывает, что в основной один README.
//!
//! Разбор кода — текстовый: тип переменной берётся из объявления в файле, и
//! когда он не виден, связь помечается неточной. У соседа то же правило:
//! строка про переменную другого типа сообщения не засчитывается, иначе общие
//! поля вроде `header.status` совпадают с любым сообщением.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;
use serde_json::{json, Value};

use crate::config::{ContractsConfig, SchemeSource};
use crate::gitlab::Gitlab;

/// Сообщение → пути его полей через точку.
pub type Scheme = BTreeMap<String, BTreeSet<String>>;

const MAX_DEPTH: usize = 4;
const SOURCE_SUFFIXES: [&str; 6] = [".cpp", ".cc", ".cxx", ".h", ".hpp", ".py"];
const SEARCH_PAGE: u64 = 100;
const BRANCHES_TRIED: usize = 5;
const SEARCH_PAGES: u64 = 5;

/// Разобрать YAML-схему: список записей `name` + `fields`. Записи `t_*` —
/// вложенные структуры, они раскрываются внутри сообщений.
pub fn parse_scheme(texts: &[String]) -> Result<Scheme, String> {
    let mut entries: Vec<serde_yaml_ng::Value> = Vec::new();
    for text in texts {
        let parsed: Vec<serde_yaml_ng::Value> =
            serde_yaml_ng::from_str(text).map_err(|e| format!("схема не разбирается: {e}"))?;
        entries.extend(parsed);
    }
    let mut raw: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for entry in &entries {
        let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let fields = entry
            .get("fields")
            .and_then(|v| v.as_sequence())
            .into_iter()
            .flatten()
            .filter_map(|field| {
                let name = field.get("name")?.as_str()?;
                let kind = field.get("type").and_then(|v| v.as_str()).unwrap_or("");
                Some((name.to_string(), kind.to_string()))
            })
            .collect();
        raw.insert(name.to_string(), fields);
    }
    fn expand(
        raw: &BTreeMap<String, Vec<(String, String)>>,
        name: &str,
        prefix: &str,
        depth: usize,
        out: &mut BTreeSet<String>,
    ) {
        for (field, kind) in raw.get(name).into_iter().flatten() {
            let path = format!("{prefix}{field}");
            if depth < MAX_DEPTH && raw.contains_key(kind.as_str()) {
                expand(raw, kind, &format!("{path}."), depth + 1, out);
            }
            out.insert(path);
        }
    }
    Ok(raw
        .keys()
        .filter(|name| !name.starts_with("t_"))
        .map(|name| {
            let mut paths = BTreeSet::new();
            expand(&raw, name, "", 0, &mut paths);
            (name.clone(), paths)
        })
        .collect())
}

/// Обращение к полю в изменённой строке.
#[derive(Debug, Clone, PartialEq)]
pub struct Access {
    pub root: String,
    pub parts: Vec<String>,
    pub write: bool,
}

fn chain_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(r"([A-Za-z_]\w*|\))((?:(?:->|\.)[A-Za-z_]\w*)+)").expect("chain pattern")
    })
}

/// Цепочки `a->b.c` в одной строке кода.
fn chains(code: &str) -> Vec<Access> {
    chain_pattern()
        .captures_iter(code)
        .map(|hit| {
            let end = hit.get(0).map_or(0, |m| m.end());
            let rest = code[end..].trim_start();
            Access {
                root: hit[1].to_string(),
                parts: hit[2]
                    .replace("->", ".")
                    .split('.')
                    .filter(|part| !part.is_empty())
                    .map(str::to_string)
                    .collect(),
                write: rest.starts_with('=') && !rest.starts_with("=="),
            }
        })
        .collect()
}

/// Цепочки `a->b.c` из добавленных и удалённых строк unified diff.
pub fn accesses(diff: &str) -> Vec<Access> {
    let mut found = Vec::new();
    for line in diff.lines() {
        if !(line.starts_with('+') || line.starts_with('-'))
            || line.starts_with("+++")
            || line.starts_with("---")
        {
            continue;
        }
        let code = line[1..].trim_start();
        if code.starts_with("//") || code.starts_with('#') || code.starts_with('*') {
            continue;
        }
        for access in chains(code) {
            if !found.contains(&access) {
                found.push(access);
            }
        }
    }
    found
}

/// `drop_record` → `DropRecord`: вложенное сообщение названо типом.
fn camel(name: &str) -> String {
    name.split('_')
        .map(|word| {
            let mut letters = word.chars();
            letters
                .next()
                .map(|first| first.to_uppercase().chain(letters).collect::<String>())
                .unwrap_or_default()
        })
        .collect()
}

fn mentioned<'a>(source: &str, scheme: &'a Scheme) -> Vec<&'a str> {
    let words: BTreeSet<&str> = source
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect();
    scheme
        .keys()
        .map(String::as_str)
        .filter(|name| words.contains(name))
        .collect()
}

/// Типы сообщений, объявленные для переменной в этом файле.
fn declared<'a>(source: &str, variable: &str, messages: &[&'a str]) -> Vec<&'a str> {
    if variable == ")" {
        return Vec::new();
    }
    messages
        .iter()
        .copied()
        .filter(|message| {
            let pattern = format!(
                r"\b{message}\b(?:\s+const)?\s*[*&>]*\s+[*&]?\s*{variable}\b|\b{variable}\s*=[^;\n]*<[^>\n]*\b{message}\b"
            );
            regex::Regex::new(&pattern).is_ok_and(|p| p.is_match(source))
        })
        .collect()
}

/// Поле общего сообщения, которое задевает правка.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Item {
    pub package: String,
    pub message: String,
    pub field: String,
    pub write: bool,
    /// Тип переменной виден в коде; иначе сообщение взято из упомянутых в файле.
    pub exact: bool,
    pub file: String,
}

/// Части пути после имени сообщения, возможные типы и точен ли выбор.
fn resolve<'a, 'b>(
    access: &'b Access,
    scheme: &'a Scheme,
    messages: &[&'a str],
    source: &str,
) -> (&'b [String], Vec<&'a str>, bool) {
    // Вложенное сообщение в цепочке называет тип точнее объявления корня.
    let nested = access.parts.iter().enumerate().find_map(|(at, part)| {
        scheme
            .get_key_value(&camel(part))
            .map(|(key, _)| (at + 1, key.as_str()))
    });
    if let Some((skip, message)) = nested {
        return (&access.parts[skip..], vec![message], true);
    }
    let typed = declared(source, &access.root, messages);
    if typed.is_empty() {
        (&access.parts[..], messages.to_vec(), false)
    } else {
        (&access.parts[..], typed, true)
    }
}

/// Самый длинный префикс цепочки, который есть полем сообщения: хвост вроде
/// `.value` или вызова метода отбрасывается.
fn longest_field(scheme: &Scheme, message: &str, parts: &[String]) -> Option<String> {
    (1..=parts.len())
        .rev()
        .map(|len| parts[..len].join("."))
        .find(|field| {
            scheme
                .get(message)
                .is_some_and(|fields| fields.contains(field))
        })
}

/// Поля схемы, к которым обращаются изменённые строки файла.
pub fn items(package: &str, scheme: &Scheme, path: &str, diff: &str, source: &str) -> Vec<Item> {
    let messages = mentioned(source, scheme);
    if messages.is_empty() {
        return Vec::new();
    }
    let mut found = BTreeSet::new();
    for access in accesses(diff) {
        let (parts, types, exact) = resolve(&access, scheme, &messages, source);
        for message in types {
            let field = longest_field(scheme, message, parts);
            let Some(field) = field else { continue };
            // Одно слово без известного типа — слишком общий признак.
            if !exact && !field.contains('.') {
                continue;
            }
            found.insert(Item {
                package: package.to_string(),
                message: message.to_string(),
                field,
                write: access.write,
                exact,
                file: path.to_string(),
            });
        }
    }
    found.into_iter().collect()
}

/// Манифест пакетов называет этот пакет (с суффиксом версии или `-dev`).
pub fn depends_on(manifest: &str, package: &str) -> bool {
    let pattern = format!(
        r"(?m)(^|[\s,|:]){}(-dev|-scheme|-\d[\d.-]*)*($|[\s,|(])",
        regex::escape(package)
    );
    regex::Regex::new(&pattern).is_ok_and(|p| p.is_match(manifest))
}

/// Место в соседнем проекте, где читают или пишут то же поле.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub message: String,
    pub field: String,
    pub file: String,
    pub line: u64,
    pub write: bool,
    /// Тип переменной в этой строке виден и это то самое сообщение.
    pub exact: bool,
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct Peer {
    pub project: String,
    /// Ветка, в которой найдены обращения; пусто — основная.
    pub reference: Option<String>,
    /// Есть встречное обращение: правка пишет — сосед читает, или наоборот.
    pub opposite: bool,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub items: Vec<Item>,
    /// Проекты зоны, чей манифест зависит от задетых схем.
    pub candidates: Vec<String>,
    pub peers: Vec<Peer>,
    pub searches: usize,
    /// Поиски, выдача которых не поместилась в предел страниц.
    pub truncated: Vec<String>,
}

const LINES_PER_PEER: usize = 8;

impl Report {
    /// Проекты, где то же поле того же сообщения обрабатывается с другой
    /// стороны и тип переменной виден, и по нескольку таких строк на каждый —
    /// сначала из разных файлов.
    pub fn confirmed(&self) -> Vec<(&Peer, Vec<&Evidence>)> {
        self.peers
            .iter()
            .filter_map(|peer| {
                let met = peer.evidence.iter().filter(|e| {
                    e.exact
                        && self.items.iter().any(|item| {
                            item.message == e.message && item.field == e.field && item.write != e.write
                        })
                });
                let mut seen = BTreeSet::new();
                let (mut lines, rest): (Vec<_>, Vec<_>) =
                    met.partition(|e| seen.insert((&e.message, &e.field, &e.file)));
                lines.extend(rest);
                lines.truncate(LINES_PER_PEER);
                (!lines.is_empty()).then_some((peer, lines))
            })
            .collect()
    }

    /// Раздел стартового сообщения ревью; пусто — подтверждённых проектов нет.
    pub fn context(&self) -> String {
        let confirmed = self.confirmed();
        if confirmed.is_empty() {
            return String::new();
        }
        let mut text = String::from(
            "\n[Контрагенты по общей схеме сообщений — найдены кодом, данные]\n\
             MR меняет обращения к полям сообщений; здесь те же поля обрабатываются с другой стороны. \
             Поиск текстовый: проверь, та ли это ветка и тот ли поток сообщений.\n",
        );
        for (peer, lines) in confirmed {
            let branch = peer.reference.as_deref().map_or_else(
                || "основная ветка".to_string(),
                |name| format!("ветка {name}"),
            );
            text.push_str(&format!("{} ({branch}):\n", peer.project));
            for e in lines {
                let verb = if e.write { "пишет" } else { "читает" };
                text.push_str(&format!(
                    "  {} {}.{} — {}:{} `{}`\n",
                    verb, e.message, e.field, e.file, e.line, e.code
                ));
            }
        }
        text.push_str("[Конец списка]\n");
        text
    }
}

struct Reader<'a> {
    gitlab: &'a Gitlab,
    cache: HashMap<(String, String), Vec<Value>>,
    sources: HashMap<(String, String), String>,
    searches: usize,
    truncated: BTreeSet<String>,
}

impl Reader<'_> {
    async fn file(
        &self,
        project: &str,
        path: &str,
        reference: Option<&str>,
    ) -> Result<String, String> {
        let mut args = json!({"project_id": project, "file_path": path});
        if let Some(reference) = reference {
            args["ref"] = json!(reference);
        }
        let file = self.gitlab.call("get_file_contents", &args).await?;
        file["content"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{project} {path}: нет содержимого"))
    }

    /// Ветка соседа и манифест из неё; `None` — манифеста нет нигде.
    async fn manifest(
        &self,
        project: &str,
        path: &str,
        target: &str,
    ) -> Option<(Option<String>, String)> {
        let branches = self
            .gitlab
            .call(
                "list_branches",
                &json!({"project_id": project, "per_page": SEARCH_PAGE}),
            )
            .await
            .ok()
            .and_then(|list| list.as_array().cloned())
            .unwrap_or_default();
        let mut dated: Vec<(&str, &str)> = branches
            .iter()
            .filter_map(|b| {
                Some((
                    b["commit"]["committed_date"].as_str().unwrap_or(""),
                    b["name"].as_str()?,
                ))
            })
            .collect();
        // Даты в ISO 8601 с разными поясами сравниваются по дню достаточно точно.
        dated.sort_unstable_by(|a, b| b.cmp(a));
        if dated.iter().any(|(_, name)| *name == target) {
            if let Ok(text) = self.file(project, path, Some(target)).await {
                return Some((Some(target.to_string()), text));
            }
        }
        if let Ok(text) = self.file(project, path, None).await {
            return Some((None, text));
        }
        for (_, name) in dated.into_iter().take(BRANCHES_TRIED) {
            if let Ok(text) = self.file(project, path, Some(name)).await {
                return Some((Some(name.to_string()), text));
            }
        }
        None
    }

    /// Файл соседа; не прочитался — тип переменных в нём остаётся неизвестен.
    async fn source(&mut self, project: &str, path: &str, reference: Option<&str>) -> String {
        let key = (project.to_string(), path.to_string());
        if let Some(text) = self.sources.get(&key) {
            return text.clone();
        }
        let text = self
            .file(project, path, reference)
            .await
            .unwrap_or_default();
        self.sources.insert(key, text.clone());
        text
    }

    async fn search(
        &mut self,
        project: &str,
        reference: Option<&str>,
        text: &str,
    ) -> Result<Vec<Value>, String> {
        let key = (project.to_string(), text.to_string());
        if let Some(found) = self.cache.get(&key) {
            return Ok(found.clone());
        }
        // Без фильтра первую сотню занимают changelog, автотесты и YAML,
        // и до исходников выдача не доходит.
        let mut found = Vec::new();
        for suffix in SOURCE_SUFFIXES {
            for page in 1..=SEARCH_PAGES {
                let mut args = json!({
                    "project_id": project,
                    "search": format!("{text} extension:{}", &suffix[1..]),
                    "per_page": SEARCH_PAGE,
                    "page": page,
                });
                if let Some(reference) = reference {
                    args["ref"] = json!(reference);
                }
                self.searches += 1;
                let batch = self.gitlab.call("search_project_code", &args).await?;
                let batch = batch.as_array().cloned().unwrap_or_default();
                let last = (batch.len() as u64) < SEARCH_PAGE;
                found.extend(batch);
                if last {
                    break;
                }
                if page == SEARCH_PAGES {
                    self.truncated
                        .insert(format!("{project}: {text} .{}", &suffix[1..]));
                }
            }
        }
        self.cache.insert(key, found.clone());
        Ok(found)
    }
}

fn source_file(path: &str) -> bool {
    SOURCE_SUFFIXES.iter().any(|suffix| path.ends_with(suffix))
        && !path
            .split('/')
            .any(|part| part == "test" || part == "tests")
}

/// Строки найденного фрагмента, где стоит это поле этого сообщения. `source` —
/// весь файл соседа: по нему видно тип переменной.
fn evidence(
    hit: &Value,
    scheme: &Scheme,
    source: &str,
    message: &str,
    field: &str,
) -> Vec<Evidence> {
    let (Some(file), Some(data)) = (hit["path"].as_str(), hit["data"].as_str()) else {
        return Vec::new();
    };
    let start = hit["startline"].as_u64().unwrap_or(1);
    let messages = mentioned(source, scheme);
    data.lines()
        .enumerate()
        .filter_map(|(offset, line)| {
            let (write, exact) = chains(line).iter().find_map(|access| {
                let (parts, types, exact) = resolve(access, scheme, &messages, source);
                let matches = types.contains(&message)
                    && longest_field(scheme, message, parts).as_deref() == Some(field);
                matches.then_some((access.write, exact))
            })?;
            Some(Evidence {
                message: message.to_string(),
                field: field.to_string(),
                file: file.to_string(),
                line: start + offset as u64,
                write,
                exact,
                code: line.trim().chars().take(160).collect(),
            })
        })
        .collect()
}

/// Разобрать один MR. `projects` — круг возможных контрагентов.
pub async fn detect(
    gitlab: &Gitlab,
    config: &ContractsConfig,
    projects: &[String],
    project: &str,
    iid: &str,
) -> Result<Report, String> {
    let mut reader = Reader {
        gitlab,
        cache: HashMap::new(),
        sources: HashMap::new(),
        searches: 0,
        truncated: BTreeSet::new(),
    };
    let mut schemes: Vec<(&SchemeSource, Scheme)> = Vec::new();
    for source in &config.schemes {
        let mut texts = Vec::new();
        for file in &source.files {
            texts.push(
                reader
                    .file(&source.project, file, source.reference.as_deref())
                    .await?,
            );
        }
        schemes.push((
            source,
            parse_scheme(&texts).map_err(|e| format!("{}: {e}", source.package))?,
        ));
    }

    let mr_args = json!({"project_id": project, "merge_request_iid": iid});
    let mr = gitlab.call("get_merge_request", &mr_args).await?;
    let head = mr["sha"]
        .as_str()
        .ok_or("GitLab: MR без head SHA")?
        .to_string();
    let target = mr["target_branch"].as_str().unwrap_or_default().to_string();
    let changed = gitlab
        .call("list_merge_request_changed_files", &mr_args)
        .await?;
    let paths: Vec<String> = changed
        .as_array()
        .into_iter()
        .flatten()
        .filter(|file| file["deleted_file"] != true)
        .filter_map(|file| file["new_path"].as_str())
        .filter(|path| source_file(path))
        .map(str::to_string)
        .collect();

    let mut touched = BTreeSet::new();
    if !paths.is_empty() {
        let diffs = gitlab
            .call(
                "get_merge_request_file_diff",
                &json!({"project_id": project, "merge_request_iid": iid, "file_paths": paths, "unidiff": true}),
            )
            .await?;
        for diff in diffs.as_array().into_iter().flatten() {
            let (Some(path), Some(text)) = (diff["new_path"].as_str(), diff["diff"].as_str())
            else {
                continue;
            };
            let source = reader.file(project, path, Some(&head)).await?;
            for (scheme_source, scheme) in &schemes {
                touched.extend(items(&scheme_source.package, scheme, path, text, &source));
            }
        }
    }

    let packages: BTreeSet<&str> = touched.iter().map(|item| item.package.as_str()).collect();
    let mut candidates: Vec<(String, Option<String>, BTreeSet<String>)> = Vec::new();
    for peer in projects
        .iter()
        .filter(|peer| !peer.eq_ignore_ascii_case(project))
    {
        // Нет манифеста — нет и объявленной зависимости.
        let Some((reference, manifest)) = reader.manifest(peer, &config.manifest, &target).await
        else {
            continue;
        };
        let shared: BTreeSet<String> = packages
            .iter()
            .filter(|package| depends_on(&manifest, package))
            .map(|package| package.to_string())
            .collect();
        if !shared.is_empty() {
            candidates.push((peer.clone(), reference, shared));
        }
    }

    // Одно поле одного сообщения ищем один раз, сколько бы файлов его ни задели.
    let mut wanted: BTreeMap<(String, String, String), BTreeSet<bool>> = BTreeMap::new();
    for item in &touched {
        wanted
            .entry((
                item.package.clone(),
                item.message.clone(),
                item.field.clone(),
            ))
            .or_default()
            .insert(item.write);
    }
    let mut peers = Vec::new();
    for (peer, reference, shared) in &candidates {
        let reference = reference.as_deref();
        let mut found: Vec<Evidence> = Vec::new();
        let mut opposite = false;
        for ((package, message, field), writes) in &wanted {
            if !shared.contains(package) {
                continue;
            }
            let with_message: BTreeSet<String> = reader
                .search(peer, reference, message)
                .await?
                .iter()
                .filter_map(|hit| hit["path"].as_str())
                .filter(|path| source_file(path))
                .map(str::to_string)
                .collect();
            if with_message.is_empty() {
                continue;
            }
            // Поиск GitLab буквальный: поле пишут и через `.`, и через `->`.
            let leaf = field.rsplit('.').next().unwrap_or(field);
            let Some((_, scheme)) = schemes.iter().find(|(s, _)| s.package == *package) else {
                continue;
            };
            for hit in reader.search(peer, reference, leaf).await? {
                let Some(path) = hit["path"]
                    .as_str()
                    .filter(|path| with_message.contains(*path))
                else {
                    continue;
                };
                let source = reader.source(peer, path, reference).await;
                // Без самого файла хотя бы фрагмент назовёт тип.
                let source = if source.is_empty() {
                    hit["data"].as_str().unwrap_or_default()
                } else {
                    &source
                };
                for place in evidence(&hit, scheme, source, message, field) {
                    opposite |= writes.iter().any(|write| *write != place.write);
                    if !found.iter().any(|e| {
                        e.file == place.file && e.line == place.line && e.message == place.message
                    }) {
                        found.push(place);
                    }
                }
            }
        }
        // Первыми — встречные обращения с известным типом.
        found.sort_by_key(|e| {
            let met = wanted.iter().any(|((_, message, field), writes)| {
                *message == e.message && *field == e.field && writes.iter().any(|w| *w != e.write)
            });
            (!(met && e.exact), !met, !e.exact, e.file.clone(), e.line)
        });
        if !found.is_empty() {
            peers.push(Peer {
                project: peer.clone(),
                reference: reference.map(str::to_string),
                opposite,
                evidence: found,
            });
        }
    }
    peers.sort_by_key(|peer| (!peer.opposite, usize::MAX - peer.evidence.len()));
    Ok(Report {
        items: touched.into_iter().collect(),
        candidates: candidates
            .into_iter()
            .map(|(name, reference, _)| match reference {
                Some(reference) => format!("{name}@{reference}"),
                None => name,
            })
            .collect(),
        peers,
        searches: reader.searches,
        truncated: reader.truncated.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEME: &str = r#"
- name:
  options: {version: 1}
- name: t_header
  id: 2
  fields:
    - {name: status, type: int32}
    - {name: item_id, type: int64}
- name: AddRecord
  id: 3
  fields:
    - {name: header, type: t_header}
    - {name: count, type: int32}
- name: DropRecord
  id: 4
  fields:
    - {name: header, type: t_header}
    - {name: reason, type: int32}
"#;

    #[test]
    fn flattens_nested_structures_into_message_fields() {
        let scheme = parse_scheme(&[SCHEME.to_string()]).unwrap();
        assert!(!scheme.contains_key("t_header"));
        assert!(scheme["AddRecord"].contains("header.status"));
        assert!(scheme["DropRecord"].contains("reason"));
    }

    /// `agr:contract-peers`: тип берётся из объявления переменной или из имени
    /// вложенного сообщения, а не из всего файла.
    #[test]
    fn names_the_message_and_field_touched_by_a_changed_line() {
        let scheme = parse_scheme(&[SCHEME.to_string()]).unwrap();
        let source = "void f(api::AddRecord& out, Reply& r) { DropRecord c; }";
        let diff = "@@\n-\tout.header.status = OK;\n+\tout.header.status = code;\n+\tr.drop_record.reason = 1;\n+\tif (out.count == 0) {}\n \tc.reason = 2;\n";
        let found = items("sample-scheme", &scheme, "src/a.cpp", diff, source);
        let seen: Vec<_> = found
            .iter()
            .map(|i| (i.message.as_str(), i.field.as_str(), i.write, i.exact))
            .collect();
        assert_eq!(
            seen,
            vec![
                ("AddRecord", "count", false, true),
                ("AddRecord", "header.status", true, true),
                ("DropRecord", "reason", true, true),
            ]
        );
    }

    #[test]
    fn marks_an_unknown_variable_type_as_inexact_and_skips_single_words() {
        let scheme = parse_scheme(&[SCHEME.to_string()]).unwrap();
        let source = "auto x = make(); // AddRecord";
        let found = items(
            "p",
            &scheme,
            "a.cpp",
            "+x.header.status = 1;\n+x.count = 2;\n",
            source,
        );
        assert_eq!(found.len(), 1);
        assert!(!found[0].exact && found[0].field == "header.status");
    }

    /// `agr:contract-peers`: в ревью идут только встречные обращения с видимым
    /// типом переменной.
    #[test]
    fn passes_on_only_peers_with_a_certain_opposite_access() {
        let line = |write: bool, exact: bool| Evidence {
            message: "AddRecord".into(),
            field: "header.status".into(),
            file: "a.cpp".into(),
            line: 3,
            write,
            exact,
            code: "x".into(),
        };
        let peer = |project: &str, evidence| Peer {
            project: project.into(),
            reference: None,
            opposite: true,
            evidence,
        };
        let report = Report {
            items: vec![Item {
                package: "p".into(),
                message: "AddRecord".into(),
                field: "header.status".into(),
                write: true,
                exact: true,
                file: "s.cpp".into(),
            }],
            candidates: vec![],
            peers: vec![
                peer("g/reads", vec![line(false, true)]),
                peer("g/writes", vec![line(true, true)]),
                peer("g/unsure", vec![line(false, false)]),
            ],
            searches: 0,
            truncated: vec![],
        };
        let found: Vec<_> = report.confirmed().iter().map(|(p, _)| p.project.as_str()).collect();
        assert_eq!(found, vec!["g/reads"]);
        assert!(report.context().contains("читает AddRecord.header.status — a.cpp:3"));
    }

    #[test]
    fn reads_package_dependencies_from_a_debian_control() {
        let control = "Build-Depends: cmake, sample-scheme(>= 1.53), common-dev (>= 0.8),\n libsample-links,\n gate-scheme-1-2";
        for package in [
            "sample-scheme",
            "common",
            "libsample-links",
            "gate",
        ] {
            assert!(depends_on(control, package), "{package}");
        }
        assert!(!depends_on(control, "other-scheme"));
        assert!(!depends_on(control, "sample-links"));
    }

    #[test]
    fn takes_evidence_lines_and_direction_from_a_search_hit() {
        let scheme = parse_scheme(&[SCHEME.to_string()]).unwrap();
        let data =
            "x\nif (msg->header.status == OK)\nout->header.status = e;\nr.header.statuses();";
        let hit = json!({"path":"src/m.cpp","startline":10,"data":data});
        let source = "api::AddRecord* out; void f(Any* msg); // DropRecord";
        let found = evidence(&hit, &scheme, source, "AddRecord", "header.status");
        let lines: Vec<_> = found.iter().map(|e| (e.line, e.write, e.exact)).collect();
        assert_eq!(lines, vec![(11, false, false), (12, true, true)]);
        // Переменная объявлена другим сообщением — это не обращение к AddRecord.
        let other = evidence(
            &hit,
            &scheme,
            "api::DropRecord* out; // AddRecord",
            "AddRecord",
            "header.status",
        );
        assert_eq!(other.iter().map(|e| e.line).collect::<Vec<_>>(), vec![11]);
    }
}
